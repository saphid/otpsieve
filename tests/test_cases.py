"""Contributed cases (cases/contributed.jsonl) and the conformance file (conformance/cases.jsonl)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from otpsieve import extract, extract_otp_codes

ROOT = Path(__file__).resolve().parents[1]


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
    def test_reference_answers_are_current(self) -> None:
        """If this fails the extractor changed: rerun conformance/build.py and review the diff."""
        changed = []
        for line in (ROOT / "conformance/cases.jsonl").read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            got = extract_otp_codes(rec["subject"], rec["snippet"], rec["body"])["code"]
            if got != rec["reference"]:
                changed.append(rec["id"])
        self.assertEqual(changed[:10], [], f"{len(changed)} reference answers changed")


if __name__ == "__main__":
    unittest.main()
