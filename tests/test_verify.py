"""The synthetic harness's quick mode runs with the unit tests; the full run is a separate CI step."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verify.agent_triage import replay, score, task  # noqa: E402
from verify.runner import run  # noqa: E402


class TestHarness(unittest.TestCase):
    def test_quick_run_has_no_new_failures(self) -> None:
        report = run(quick=True)
        self.assertEqual([f.id for f in report.new], [])


class TestAgentTriage(unittest.TestCase):
    def test_only_skeletons_reach_the_task(self) -> None:
        data = task()
        report = data["report"]
        self.assertEqual((report["messages"], report["codes_found"]), (10, 1))
        self.assertEqual(set(data["show"]), {f"mbox:{i}" for i in (2, 3, 4, 5, 6, 7, 9)})
        text = json.dumps(data).lower()
        for marker in ("week7day", "81342", "spring3day", "ax8a", "pq7j", "bz2m", "xb2m", "384291",
                       "nd6t", "8c2", "linkcanary", "https://", "sender@", "window"):
            self.assertNotIn(marker, text)

    def test_grouped_login_needs_its_own_skeleton(self) -> None:
        data = task()
        group = next(row for row in data["report"]["flagged"] if row["ref"] == "mbox:3")
        self.assertEqual(group["also"], ["mbox:4", "mbox:5", "mbox:9"])
        self.assertEqual(group["hint"], "promo_or_booking")
        self.assertNotIn("account", group["context"].lower())
        plans = replay(data)
        self.assertEqual(plans["all primary suspects"], ["mbox:2", "mbox:3", "mbox:7"])
        self.assertEqual(plans["skip promo hints"], ["mbox:7"])
        self.assertEqual(plans["check primary skeletons"], ["mbox:7"])
        self.assertCountEqual(plans["check grouped skeletons"], ["mbox:4", "mbox:9", "mbox:7"])
        self.assertCountEqual(plans["ask once per finding"], ["mbox:4", "mbox:7"])

    def test_only_matching_wording_is_a_repeat_within_a_group(self) -> None:
        data = task()
        first, repeat = data["show"]["mbox:4"], data["show"]["mbox:9"]
        self.assertEqual(first["body"], repeat["body"])
        repeat["body"] = "Confirm your password reset. " + repeat["body"]
        self.assertCountEqual(replay(data)["ask once per finding"], ["mbox:4", "mbox:9", "mbox:7"])

    def test_either_copy_earns_credit_only_once(self) -> None:
        self.assertEqual(score(["mbox:9", "mbox:7"]), {"correct": 2, "missed": 0, "extra": 0})
        self.assertEqual(score(["mbox:4", "mbox:9", "mbox:7"]), {"correct": 2, "missed": 0, "extra": 1})
        self.assertEqual(score(["mbox:4", "mbox:9"]), {"correct": 1, "missed": 1, "extra": 1})

    def test_grade_counts_duplicates_and_unknown_refs_as_extra(self) -> None:
        self.assertEqual(score(["mbox:7", "mbox:4"]), {"correct": 2, "missed": 0, "extra": 0})
        self.assertEqual(score(["mbox:4", "mbox:4", "unknown"]), {"correct": 1, "missed": 1, "extra": 2})


if __name__ == "__main__":
    unittest.main()
