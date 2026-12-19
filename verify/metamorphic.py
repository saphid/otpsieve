"""Metamorphic properties of the extractor.

Each property takes a corpus case the extractor already gets right and changes it in a way that
must not change the answer (or, for substitution, must change it to exactly the new code):

a. ``substitution``  swap the code for a random code of the same shape.
b. ``noise``         add marketing or legal footers, far-away numbers, URL and address blocks.
c. ``rendering``     re-render the same blocks as plain text, flattened text and HTML.
d. ``whitespace``    CRLF, indentation, doubled spaces, tabs, NBSP, hard wraps, zero-width padding.
e. ``neg_*``         the same b-d perturbations on hard negatives, which must stay null.

A property is only checked where the base case passes, so a violation is always new information
rather than the base failure seen again.
"""
from __future__ import annotations

import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace

from .codes import SHAPES
from .corpus import NEGATIVE_BY_KEY, POSITIVE_BY_KEY, Case, case_rng
from .evaluate import Outcome, extract_message, shrink
from .render import NOISE, WHITESPACE, add_noise, perturb_whitespace, render

PROPERTIES: tuple[str, ...] = (
    "substitution", "noise", "rendering", "whitespace", "neg_noise", "neg_rendering", "neg_whitespace",
)
_RENDER_VARIANTS: tuple[str, ...] = ("plain", "flat", "html", "htmlflat")
SUBSTITUTION_DRAWS = 4

Transform = Callable[[Case], Case]


@dataclass(frozen=True)
class Check:
    id: str
    prop: str
    variant: str
    base: Case
    transform: Transform


@dataclass(frozen=True)
class Violation:
    check: Check
    expected: str | None
    got: str | None

    @property
    def id(self) -> str:
        return self.check.id


def swap_code(case: Case, new_raw: str) -> Case:
    old = case.message.raw_code
    if not old or case.shape is None:
        raise ValueError("swap_code needs a positive case with a known shape")
    msg = replace(
        case.message,
        subject=case.message.subject.replace(old, new_raw),
        blocks=tuple(b.replace(old, new_raw) for b in case.message.blocks),
        raw_code=new_raw,
        snippet_override=(
            case.message.snippet_override.replace(old, new_raw)
            if case.message.snippet_override is not None else None
        ),
    )
    return replace(case, message=msg, expected=SHAPES[case.shape].norm(new_raw))


def _noise_transform(noise: str) -> Transform:
    def fn(case: Case) -> Case:
        return replace(case, message=replace(case.message, blocks=tuple(add_noise(case.message.blocks, noise))))

    return fn


def _render_transform(rendering: str) -> Transform:
    def fn(case: Case) -> Case:
        return replace(case, message=replace(case.message, rendering=rendering))

    return fn


def _whitespace_transform(op: str) -> Transform:
    def fn(case: Case) -> Case:
        msg = case.message
        body = perturb_whitespace(render(msg.blocks, msg.rendering, msg.raw_code), op, msg.raw_code)
        return replace(case, message=replace(msg, body_override=body))

    return fn


def _substitution_transform(seed: int, case_id: str, draw: int, shape: str) -> Transform:
    new_raw = SHAPES[shape].draw(case_rng(seed, "subst", case_id, draw), uniform=True)

    def fn(case: Case) -> Case:
        return swap_code(case, new_raw)

    return fn


def _special_transform(seed: int, case_id: str, shape: str, special: str) -> Transform:
    gen = dict(SHAPES[shape].specials)[special]
    new_raw = gen(case_rng(seed, "special", case_id, special))

    def fn(case: Case) -> Case:
        return swap_code(case, new_raw)

    return fn


def _template_renderings(case: Case) -> tuple[str, ...]:
    if case.polarity == "pos" and case.template in POSITIVE_BY_KEY:
        return POSITIVE_BY_KEY[case.template].renderings
    if case.polarity == "neg" and case.template in NEGATIVE_BY_KEY:
        return NEGATIVE_BY_KEY[case.template].renderings
    return (case.message.rendering,)


def is_base(case: Case) -> bool:
    """One base per logical message: first draw of a template, or a hand-written edge case."""
    if case.category == "split_digits":
        return False
    return case.id.endswith("/0") or case.category == "edge"


# Templates the quick subset always includes, so it exercises every kind of known violation.
_QUICK_ALWAYS: frozenset[str] = frozenset({
    "notion/subject_is_body_token", "disney/passcode_login", "order/invoice_due", "meeting/meet_phone_pin",
    "weak_subject/passcode_then_code__welcome",
})


def in_quick_subset(case: Case) -> bool:
    return case.template in _QUICK_ALWAYS or zlib.crc32(case.id.encode("utf-8")) % 10 == 0


def checks_for(case: Case, seed: int) -> list[Check]:
    msg = case.message
    neg = case.polarity == "neg"
    out: list[Check] = []

    def add(prop: str, variant: str, transform: Transform, suffix: str = "") -> None:
        name = f"neg_{prop}" if neg else prop
        out.append(Check(f"meta/{name}/{variant}{suffix}/{case.id}", name, variant, case, transform))

    if not neg and case.shape is not None and case.category != "edge":
        for draw in range(SUBSTITUTION_DRAWS):
            add("substitution", f"draw{draw}", _substitution_transform(seed, case.id, draw, case.shape))
        for special, _gen in SHAPES[case.shape].specials:
            add("substitution", special, _special_transform(seed, case.id, case.shape, special))

    if msg.rendering != "glued" and msg.body_override is None:
        for noise in NOISE:
            add("noise", noise, _noise_transform(noise))

    own = _template_renderings(case)
    if msg.rendering == own[0]:
        for rendering in _RENDER_VARIANTS:
            if rendering not in own:
                add("rendering", rendering, _render_transform(rendering))

    if msg.rendering not in ("html", "htmlflat"):
        base_body = msg.body
        for op in WHITESPACE:
            transform = _whitespace_transform(op)
            if transform(case).message.body != base_body:
                add("whitespace", op, transform)
    return out


def _passes(case: Case) -> bool:
    return extract_message(case.message).code == case.expected


def run_check(check: Check) -> Violation | None:
    variant = check.transform(check.base)
    got = extract_message(variant.message).code
    if got == variant.expected:
        return None
    return Violation(check=check, expected=variant.expected, got=got)


@dataclass
class MetaReport:
    checks: dict[str, int]
    skipped_bases: int
    violations: list[Violation]
    checked_ids: set[str]

    def violations_by_prop(self) -> dict[str, list[Violation]]:
        out: dict[str, list[Violation]] = {p: [] for p in PROPERTIES}
        for v in self.violations:
            out[v.check.prop].append(v)
        return out


def run_metamorphic(outcomes: Iterable[Outcome], seed: int, *, quick: bool = False) -> MetaReport:
    counts = dict.fromkeys(PROPERTIES, 0)
    violations: list[Violation] = []
    checked: set[str] = set()
    skipped = 0
    for outcome in outcomes:
        case = outcome.case
        if not is_base(case) or (quick and not in_quick_subset(case)):
            continue
        if outcome.got != case.expected:
            skipped += 1
            continue
        for check in checks_for(case, seed):
            counts[check.prop] += 1
            checked.add(check.id)
            violation = run_check(check)
            if violation is not None:
                violations.append(violation)
    return MetaReport(checks=counts, skipped_bases=skipped, violations=violations, checked_ids=checked)


def minimise(violation: Violation) -> tuple[Case, Case]:
    """Smallest base that still passes while its variant still fails. Returns (base, variant)."""
    check = violation.check

    def still_failing(base: Case) -> bool:
        if not _passes(base):
            return False
        variant = check.transform(base)
        return extract_message(variant.message).code != variant.expected

    small = shrink(check.base, still_failing)
    return small, check.transform(small)
