"""Run every layer, score it, and ratchet the result against ``known_failures.json``.

The ratchet: a run passes when the set of failing checks is exactly the checked-in known set.
A failure that is not listed is NEW; a listed failure that now passes is FIXED and must be removed
from the list (``--write-known`` does it). Both fail the run, so the list can only shrink on purpose.

With a seed other than the one the list was recorded at, generated codes and random cases
differ, so ids no longer line up one to one. There a failure is new only if its *class* (template
and shape, property and variant, or invariant) is not already known, and FIXED is not judged.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from otpsieve import extract_otp_codes

from . import DEFAULT_SEED
from .corpus import Case, Corpus, build_corpus
from .evaluate import Outcome, evaluate_case, extract_message, minimal_failing_case
from .metamorphic import PROPERTIES, MetaReport, Violation, minimise, run_metamorphic
from .reasons import reason_for

KNOWN_FAILURES_PATH = Path(__file__).with_name("known_failures.json")
PERF_ID = "perf/one_line_64kb"
PERF_BUDGET_SECONDS = 5.0


@dataclass(frozen=True)
class Fail:
    id: str
    klass: str
    layer: str  # corpus | schema | metamorphic | scenario | perf
    status: str
    detail: str = ""


@dataclass
class Report:
    seed: int
    quick: bool
    corpus: Corpus
    outcomes: list[Outcome]
    meta: MetaReport
    perf_seconds: float
    failures: list[Fail]
    checked_ids: set[str]
    seconds: float
    new: list[Fail] = field(default_factory=list)
    fixed: list[dict[str, str]] = field(default_factory=list)
    changed: list[tuple[Fail, str]] = field(default_factory=list)
    orphans: list[dict[str, str]] = field(default_factory=list)
    known_count: int = 0
    exact_ratchet: bool = True

    @property
    def passed(self) -> bool:
        return not (self.new or self.fixed or self.changed or self.orphans)


# --- classes ---------------------------------------------------------------------------------------


def case_class(case_id: str) -> str:
    """Corpus id without rendering and draw: ``pos/<family>/<layout>/<shape>`` or ``neg/<cat>/<name>``."""
    parts = case_id.split("/")
    if parts[0] == "pos" and parts[1] != "edge":
        return "/".join(parts[:4])
    return "/".join(parts[:3])


def _meta_class(v: Violation) -> str:
    if v.check.prop == "substitution":
        # Random draws and directed draws hit the same defects, so the class ignores which draw it was.
        return f"meta/substitution/{case_class(v.check.base.id)}"
    return f"meta/{v.check.prop}/{v.check.variant}/{case_class(v.check.base.id)}"


# --- collecting ------------------------------------------------------------------------------------


def _perf_probe() -> float:
    sentence = "We take the safety of your account seriously and will never ask you to share your password. "
    body = sentence * (64 * 1024 // len(sentence)) + "Your verification code is 482913."
    started = time.perf_counter()
    extract_otp_codes("Your Tallybird verification code", "", body)
    return time.perf_counter() - started


LAYERS: frozenset[str] = frozenset({"metamorphic"})


def collect(seed: int = DEFAULT_SEED, *, quick: bool = False, layers: frozenset[str] = LAYERS) -> Report:
    """Run the corpus plus the requested layers. A skipped layer checks nothing, so it fixes nothing."""
    started = time.perf_counter()
    corpus = build_corpus(seed)
    outcomes = [evaluate_case(c) for c in corpus.cases]
    meta = (
        run_metamorphic(outcomes, seed, quick=quick) if "metamorphic" in layers
        else MetaReport(checks=dict.fromkeys(PROPERTIES, 0), skipped_bases=0, violations=[], checked_ids=set())
    )
    perf = _perf_probe()

    failures: list[Fail] = []
    checked: set[str] = {PERF_ID}
    for o in outcomes:
        checked.add(o.case.id)
        checked.add(f"schema/{o.case.id}")
        if o.status != "pass":
            failures.append(Fail(o.case.id, case_class(o.case.id), "corpus", o.status,
                                 f"expected {o.case.expected!r}, got {o.got!r}"))
        if o.schema_errors:
            failures.append(Fail(f"schema/{o.case.id}", "schema", "schema", "schema", "; ".join(o.schema_errors)))
    checked |= meta.checked_ids
    for v in meta.violations:
        failures.append(Fail(v.id, _meta_class(v), "metamorphic", "violation",
                             f"expected {v.expected!r}, got {v.got!r}"))
    if perf > PERF_BUDGET_SECONDS:
        failures.append(Fail(PERF_ID, PERF_ID, "perf", "slow", f"{perf:.2f}s for a 64 KB one-line body"))

    return Report(
        seed=seed, quick=quick, corpus=corpus, outcomes=outcomes, meta=meta, perf_seconds=perf,
        failures=failures, checked_ids=checked, seconds=time.perf_counter() - started,
    )


# --- ratchet ---------------------------------------------------------------------------------------


def load_known(path: Path = KNOWN_FAILURES_PATH) -> dict[str, Any]:
    if not path.exists():
        return {"version": 1, "seed": DEFAULT_SEED, "failures": []}
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("failures"), list):
        raise ValueError(f"{path} is not a known-failures file")
    return doc


def apply_ratchet(report: Report, known: dict[str, Any]) -> Report:
    entries: dict[str, dict[str, str]] = {e["id"]: e for e in known["failures"]}
    report.known_count = len(entries)
    report.exact_ratchet = report.seed == int(known.get("seed", DEFAULT_SEED))
    failing = {f.id: f for f in report.failures}
    if report.exact_ratchet:
        report.new = [f for f in report.failures if f.id not in entries]
        report.changed = [
            (f, entries[f.id]["status"]) for f in report.failures
            if f.id in entries and entries[f.id].get("status") not in (None, f.status)
        ]
        report.fixed = [e for i, e in entries.items() if i in report.checked_ids and i not in failing]
        if not report.quick and report.meta.checked_ids:
            report.orphans = [e for i, e in entries.items() if i not in report.checked_ids]
    else:
        classes = {e["class"] for e in entries.values()}
        report.new = [f for f in report.failures if f.klass not in classes]
    return report


def known_document(report: Report, previous: dict[str, Any]) -> dict[str, Any]:
    kept = {e["id"]: e.get("reason", "") for e in previous.get("failures", [])}
    rows = []
    for f in sorted(report.failures, key=lambda f: f.id):
        reason = reason_for(f.id, f.klass) or kept.get(f.id) or "UNCLASSIFIED"
        rows.append({"id": f.id, "class": f.klass, "status": f.status, "reason": reason})
    return {"version": 1, "seed": report.seed, "failures": rows}


# --- metrics ---------------------------------------------------------------------------------------


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def category_metrics(outcomes: Sequence[Outcome]) -> list[dict[str, Any]]:
    cats: dict[str, dict[str, Any]] = {}
    for o in outcomes:
        row = cats.setdefault(o.case.category, {
            "category": o.case.category, "n": 0, "tp": 0, "miss": 0, "wrong": 0, "kind": 0, "fp": 0, "tn": 0,
        })
        row["n"] += 1
        if o.case.polarity == "neg":
            row["fp" if o.status == "fp" else "tn"] += 1
        elif o.status in ("pass", "kind"):
            row["tp"] += 1
            row["kind"] += o.status == "kind"
        else:
            row[o.status] += 1
    rows = []
    for name in sorted(cats, key=lambda c: (c.startswith("neg:"), c)):
        row = cats[name]
        if name.startswith("neg:"):
            row["precision"] = row["recall"] = None
            row["fp_rate"] = _ratio(row["fp"], row["n"])
        else:
            row["precision"] = _ratio(row["tp"], row["tp"] + row["wrong"])
            row["recall"] = _ratio(row["tp"], row["n"])
            row["fp_rate"] = None
        rows.append(row)
    return rows


def overall_metrics(outcomes: Sequence[Outcome]) -> dict[str, Any]:
    pos = [o for o in outcomes if o.case.polarity == "pos"]
    neg = [o for o in outcomes if o.case.polarity == "neg"]
    tp = sum(o.status in ("pass", "kind") for o in pos)
    wrong = sum(o.status == "wrong" for o in pos)
    fp = sum(o.status == "fp" for o in neg)
    return {
        "cases": len(outcomes), "positives": len(pos), "negatives": len(neg), "tp": tp,
        "miss": sum(o.status == "miss" for o in pos), "wrong": wrong, "fp": fp,
        "precision": _ratio(tp, tp + wrong + fp), "recall": _ratio(tp, len(pos)),
        "negative_fp_rate": _ratio(fp, len(neg)),
    }


def _breakdown(outcomes: Sequence[Outcome], key: str) -> list[tuple[str, int, int]]:
    rows: dict[str, list[int]] = {}
    for o in outcomes:
        if o.case.polarity != "pos" or o.case.shape is None:
            continue
        name = o.case.shape if key == "shape" else o.case.message.rendering
        cell = rows.setdefault(name, [0, 0])
        cell[0] += 1
        cell[1] += o.status in ("pass", "kind")
    return [(k, v[0], v[1]) for k, v in sorted(rows.items())]


# --- text output -----------------------------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "    -" if value is None else f"{value * 100:5.1f}"


def _example(case: Case) -> str:
    return (f"      subject: {case.subject!r}\n      snippet: {case.snippet!r}\n"
            f"      body:    {case.body!r}")


def explain(report: Report, fail_id: str) -> str:
    """Minimal synthetic reproduction for one failing id."""
    for o in report.outcomes:
        if o.case.id == fail_id or f"schema/{o.case.id}" == fail_id:
            small = minimal_failing_case(o.case)
            got = extract_message(small.message).code
            return f"{fail_id}: expected {o.case.expected!r}, got {got!r}\n{_example(small)}"
    for v in report.meta.violations:
        if v.id == fail_id:
            base, variant = minimise(v)
            return (f"{fail_id}: expected {v.expected!r}, got {v.got!r}\n    base (passes):\n{_example(base)}\n"
                    f"    variant (fails):\n{_example(variant)}")
    return f"{fail_id}: not a failing check in this run"


def format_text(report: Report, *, show_new: int = 15) -> str:
    out: list[str] = []
    ov = overall_metrics(report.outcomes)
    out.append(f"otpsieve verification  seed={report.seed}  mode={'quick' if report.quick else 'full'}  "
               f"{report.seconds:.1f}s")
    out.append("")
    out.append("1. Extraction corpus")
    out.append(f"   {'category':<18}{'n':>5}{'TP':>5}{'miss':>6}{'wrong':>7}{'FP':>5}{'prec%':>8}{'recall%':>9}")
    for row in category_metrics(report.outcomes):
        out.append(
            f"   {row['category']:<18}{row['n']:>5}{row['tp']:>5}{row['miss']:>6}{row['wrong']:>7}{row['fp']:>5}"
            f"{_pct(row['precision']):>8}{_pct(row['recall']):>9}"
        )
    out.append(
        f"   {'ALL':<18}{ov['cases']:>5}{ov['tp']:>5}{ov['miss']:>6}{ov['wrong']:>7}{ov['fp']:>5}"
        f"{_pct(ov['precision']):>8}{_pct(ov['recall']):>9}"
    )
    out.append(f"   positives {ov['positives']}, hard negatives {ov['negatives']} "
               f"(false-positive rate {_pct(ov['negative_fp_rate']).strip()}%)")
    for key in ("shape", "rendering"):
        weak = [f"{name} {ok}/{n}" for name, n, ok in _breakdown(report.outcomes, key) if ok < n]
        out.append(f"   recall gaps by {key}: {', '.join(weak) if weak else 'none'}")
    schema = sum(f.layer == "schema" for f in report.failures)
    out.append(f"   result-shape errors: {schema}")
    out.append("")
    out.append("2. Metamorphic properties")
    known_ids = {f.id for f in report.failures} - {f.id for f in report.new}
    by_prop = report.meta.violations_by_prop()
    out.append(f"   {'property':<16}{'checks':>8}{'violations':>12}{'known':>7}{'new':>5}")
    for prop in PROPERTIES:
        vs = by_prop[prop]
        kn = sum(v.id in known_ids for v in vs)
        out.append(f"   {prop:<16}{report.meta.checks[prop]:>8}{len(vs):>12}{kn:>7}{len(vs) - kn:>5}")
    out.append(f"   bases skipped because the corpus case itself fails: {report.meta.skipped_bases}")
    out.append("")
    out.append(f"3. Speed: 64 KB one-line body extracted in {report.perf_seconds * 1000:.0f} ms "
               f"(budget {PERF_BUDGET_SECONDS:.0f} s)")
    out.append("")
    out.append("4. Ratchet")
    out.append(f"   failing checks {len(report.failures)}; known {report.known_count}; "
               f"new {len(report.new)}; fixed {len(report.fixed)}; changed {len(report.changed)}; "
               f"orphaned {len(report.orphans)}")
    if not report.exact_ratchet:
        out.append("   seed differs from the recorded one: failures are matched by class, FIXED is not judged")
    for f in report.new[:show_new]:
        out.append(f"   NEW     {f.id}  [{f.status}] {f.detail}")
        out.extend(f"   {line}" for line in explain(report, f.id).splitlines()[1:])
    if len(report.new) > show_new:
        out.append(f"   ... and {len(report.new) - show_new} more new failures (--list new)")
    for e in report.fixed[:show_new]:
        out.append(f"   FIXED   {e['id']}  (was: {e.get('reason', '')}) -- remove it with --write-known")
    if len(report.fixed) > show_new:
        out.append(f"   ... and {len(report.fixed) - show_new} more fixed")
    for f, was in report.changed[:show_new]:
        out.append(f"   CHANGED {f.id}  {was} -> {f.status}  {f.detail}")
    for e in report.orphans[:show_new]:
        out.append(f"   ORPHAN  {e['id']}  listed as known but no such check exists any more")
    out.append("")
    out.append(f"RESULT: {'PASS' if report.passed else 'FAIL'}")
    return "\n".join(out)


def to_json(report: Report) -> dict[str, Any]:
    by_prop = report.meta.violations_by_prop()
    return {
        "passed": report.passed,
        "seed": report.seed,
        "mode": "quick" if report.quick else "full",
        "seconds": round(report.seconds, 2),
        "corpus": {"overall": overall_metrics(report.outcomes), "categories": category_metrics(report.outcomes)},
        "metamorphic": {
            p: {"checks": report.meta.checks[p], "violations": len(by_prop[p])} for p in PROPERTIES
        },
        "perf_seconds": round(report.perf_seconds, 4),
        "ratchet": {
            "exact": report.exact_ratchet,
            "failing": len(report.failures),
            "known": report.known_count,
            "new": [{"id": f.id, "class": f.klass, "status": f.status, "detail": f.detail} for f in report.new],
            "fixed": [e["id"] for e in report.fixed],
            "changed": [{"id": f.id, "was": was, "now": f.status} for f, was in report.changed],
            "orphans": [e["id"] for e in report.orphans],
        },
    }


# --- CLI -------------------------------------------------------------------------------------------


def run(
    seed: int = DEFAULT_SEED,
    *,
    quick: bool = False,
    known_path: Path = KNOWN_FAILURES_PATH,
    layers: frozenset[str] = LAYERS,
) -> Report:
    return apply_ratchet(collect(seed, quick=quick, layers=layers), load_known(known_path))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m verify", description="Offline synthetic verification of otpsieve")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED, help=f"RNG seed (default {DEFAULT_SEED})")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--quick", action="store_true", help="the fast subset that tests/test_verify.py runs")
    p.add_argument("--known", type=Path, default=KNOWN_FAILURES_PATH, help="known-failures file")
    p.add_argument("--write-known", action="store_true",
                   help="rewrite the known-failures file from this run (full run at the default seed only)")
    p.add_argument("--explain", metavar="ID", action="append", default=[],
                   help="print a minimised synthetic reproduction of a failing id (repeatable)")
    p.add_argument("--list", choices=("failures", "new", "classes"), help="list failing ids or classes")
    p.add_argument("--dump-corpus", type=Path, metavar="PATH", help="write the labelled corpus as JSONL")
    args = p.parse_args(argv)

    report = run(args.seed, quick=args.quick, known_path=args.known)

    if args.dump_corpus:
        with args.dump_corpus.open("w", encoding="utf-8") as fh:
            for case in report.corpus.cases:
                fh.write(json.dumps(case.as_record(), ensure_ascii=False) + "\n")

    if args.write_known:
        if args.quick or args.seed != DEFAULT_SEED:
            print("--write-known needs a full run at the default seed", file=sys.stderr)
            return 2
        doc = known_document(report, load_known(args.known))
        args.known.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {len(doc['failures'])} known failures to {args.known}")
        unclassified = sum(e["reason"] == "UNCLASSIFIED" for e in doc["failures"])
        if unclassified:
            print(f"{unclassified} entries have no reason yet: add a rule to verify/reasons.py",
                  file=sys.stderr)
            return 1
        return 0

    if args.explain:
        for fail_id in args.explain:
            print(explain(report, fail_id))
        return 0
    if args.list:
        rows = report.new if args.list == "new" else report.failures
        if args.list == "classes":
            counts: dict[str, int] = {}
            for f in rows:
                counts[f.klass] = counts.get(f.klass, 0) + 1
            for klass, n in sorted(counts.items()):
                print(f"{n:4d}  {klass}")
        else:
            for f in rows:
                print(f"{f.id}\t{f.status}\t{f.detail}")
        return 0

    if args.json:
        print(json.dumps(to_json(report), indent=1, sort_keys=True))
    else:
        print(format_text(report))
    return 0 if report.passed else 1
