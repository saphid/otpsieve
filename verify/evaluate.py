"""Run the extractor over corpus cases, score them, and minimise failing examples."""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace

from otpsieve import extract_otp_codes, html_to_text

from .corpus import Case, Message

_CONFIDENCES = frozenset({"high", "med", "low"})
_LOOKS_HTML_RE = re.compile(r"<(?:!doctype\s+html|html|body|table|div|p|br|span)\b", re.I)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


@dataclass(frozen=True)
class Extraction:
    code: str | None
    kind: str | None
    raw_code: str | None
    schema_errors: tuple[str, ...]


def _as_text(body: str) -> str:
    text = html_to_text(body) if _LOOKS_HTML_RE.search(body) else body
    return unicodedata.normalize("NFKC", text)


def _code_matches_raw(code: str, raw: str) -> bool:
    return code == raw or code == re.sub(r"[- ]", "", raw) or raw.endswith(f"-{code}")


def extract(subject: str, snippet: str, body: str) -> Extraction:
    """Call the extractor and check the shape of what it returned."""
    res = extract_otp_codes(subject, snippet, body)
    errors: list[str] = []
    code, raw, conf, cands = res["code"], res["raw_code"], res["confidence"], res["candidates"]
    kind: str | None = None
    if code is None:
        if raw is not None or conf is not None or cands:
            errors.append("no code but raw_code, confidence or candidates are set")
    else:
        if not cands or cands[0]["code"] != code:
            errors.append("top candidate is not the returned code")
        else:
            kind = str(cands[0].get("kind"))
        if conf not in _CONFIDENCES:
            errors.append("confidence is not one of high, med, low")
        if not isinstance(raw, str) or not raw:
            errors.append("code without raw_code")
        else:
            haystack = "\n".join(unicodedata.normalize("NFKC", p) for p in (subject, snippet)) + "\n" + _as_text(body)
            if raw not in haystack:
                errors.append("raw_code does not occur in the message")
            if not _code_matches_raw(code, raw):
                errors.append("code is not a normalisation of raw_code")
        if len({c["code"] for c in cands}) != len(cands):
            errors.append("duplicate codes in candidates")
    if res["magic_links"]:
        errors.append("magic links returned without include_link")
    return Extraction(code=code, kind=kind, raw_code=raw, schema_errors=tuple(errors))


def extract_message(msg: Message) -> Extraction:
    return extract(msg.subject, msg.snippet, msg.body)


@dataclass(frozen=True)
class Outcome:
    case: Case
    got: str | None
    got_kind: str | None
    status: str  # pass | miss | wrong | fp | kind
    schema_errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.status == "pass"


def status_of(case: Case, ext: Extraction) -> str:
    if case.expected is None:
        return "pass" if ext.code is None else "fp"
    if ext.code is None:
        return "miss"
    if ext.code != case.expected:
        return "wrong"
    if case.expected_kind is not None and ext.kind != case.expected_kind:
        return "kind"
    return "pass"


def evaluate_case(case: Case) -> Outcome:
    ext = extract_message(case.message)
    return Outcome(case=case, got=ext.code, got_kind=ext.kind, status=status_of(case, ext),
                   schema_errors=ext.schema_errors)


# --- counterexample minimisation ------------------------------------------------------------------


# Words that tell a reader the number next to them is a login code. Text carrying one is kept when
# a missed positive is minimised; without it the leftover would no longer deserve its label.
_AUTH_WORDS_RE = re.compile(
    r"\b(?:code|passcode|pin|otp|token|password|verif\w*|confirm\w*|sign(?:ing)?[- ]?in|log(?:ging)?[- ]?in|login)\b",
    re.I,
)


def says_it_is_a_code(text: str) -> bool:
    return bool(_AUTH_WORDS_RE.search(text))


def shrink(
    case: Case,
    still_failing: Callable[[Case], bool],
    *,
    keep: Callable[[str], bool] | None = None,
    max_rounds: int = 6,
) -> Case:
    """Greedy minimisation: drop blocks, then sentences, then the snippet, while the failure holds.

    Never dropped: the block carrying the code, blocks the case pins, and any text ``keep`` accepts.
    """
    cur = case
    if not still_failing(cur):
        return cur

    def fixed(text: str) -> bool:
        raw = cur.message.raw_code
        return bool(raw and raw in text) or text in case.pinned or bool(keep and keep(text))
    for _ in range(max_rounds):
        changed = False
        blocks = list(cur.message.blocks)
        i = 0
        while i < len(blocks):
            if len(blocks) > 1 and not fixed(blocks[i]):
                trial = replace(cur, message=replace(cur.message, blocks=tuple(blocks[:i] + blocks[i + 1:])))
                if still_failing(trial):
                    cur, blocks, changed = trial, list(trial.message.blocks), True
                    continue
            i += 1
        for bi, block in enumerate(list(cur.message.blocks)):
            sentences = _SENTENCE_SPLIT_RE.split(block)
            si = 0
            while len(sentences) > 1 and si < len(sentences) and block not in case.pinned:
                rest = sentences[:si] + sentences[si + 1:]
                new_block = " ".join(rest)
                if fixed(sentences[si]):
                    si += 1
                    continue
                new_blocks = list(cur.message.blocks)
                new_blocks[bi] = new_block
                trial = replace(cur, message=replace(cur.message, blocks=tuple(new_blocks)))
                if still_failing(trial):
                    cur, sentences, changed = trial, rest, True
                    continue
                si += 1
        if cur.message.snippet:
            trial = replace(cur, message=replace(cur.message, snippet_override=""))
            if still_failing(trial):
                cur, changed = trial, True
        if not changed:
            break
    return cur


def minimal_failing_case(case: Case) -> Case:
    """Smallest version of a failing corpus case that fails the same way."""
    want = status_of(case, extract_message(case.message))
    if want == "pass":
        return case
    keep = says_it_is_a_code if case.polarity == "pos" else None
    return shrink(case, lambda c: status_of(c, extract_message(c.message)) == want, keep=keep)
