"""Contributed cases (cases/contributed.jsonl) and the conformance file (conformance/cases.jsonl)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from otpsieve import extract, extract_otp_codes

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _norm(code: str | None) -> str | None:
    return None if code is None else code.replace("-", "").replace(" ", "")


class TestContributedCases(unittest.TestCase):
    def test_contributed(self) -> None:
        path = ROOT / "cases/contributed.jsonl"
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            case = json.loads(line)
            with self.subTest(case=case.get("id", n)):
                got = extract(case["subject"], case["body"]).code
                hit = got == case["expect"] or _norm(got) == _norm(case["expect"])
                if case.get("status", "pass") == "pass":
                    self.assertTrue(hit, f"expected {case['expect']!r}, got {got!r}")
                else:
                    # A known miss that now passes: flip its status to "pass" so it stays fixed.
                    self.assertFalse(hit, "now passes: set status to \"pass\"")


class TestConformanceFile(unittest.TestCase):
    path = ROOT / "conformance/cases.jsonl"

    def test_cases_match_synthetic_corpus(self) -> None:
        from verify import DEFAULT_SEED
        from verify.corpus import build_corpus

        remaining = {case.id: case.as_record() for case in build_corpus(DEFAULT_SEED).cases}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            case_id = rec["id"]
            if case_id not in remaining:
                self.fail(f"Duplicate or unknown conformance case {case_id}")
            del rec["reference"]
            self.assertEqual(rec, remaining.pop(case_id), case_id)
        self.assertEqual(list(remaining)[:10], [], f"{len(remaining)} missing conformance cases")

    def test_reference_answers_are_current(self) -> None:
        """If this fails the extractor changed: rerun conformance/build.py and review the diff."""
        changed = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            got = extract_otp_codes(rec["subject"], rec["snippet"], rec["body"])["code"]
            if got != rec["reference"]:
                changed.append(rec["id"])
        self.assertEqual(changed[:10], [], f"{len(changed)} reference answers changed")


if __name__ == "__main__":
    unittest.main()
