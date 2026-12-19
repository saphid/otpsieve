"""The synthetic harness's quick mode runs with the unit tests; the full run is a separate CI step."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verify.runner import run  # noqa: E402


class TestHarness(unittest.TestCase):
    def test_quick_run_has_no_new_failures(self) -> None:
        report = run(quick=True)
        self.assertEqual([f.id for f in report.new], [])


if __name__ == "__main__":
    unittest.main()
