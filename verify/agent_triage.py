"""Offline replay of steps 2–4 of prompts/improve-with-your-mailbox.md.

The audit fixes in 2d2b366, bb91aba and 633d77b cover non-login codes,
repeated rows and price cuts. Here two sales and a login also share the
same excerpt. Only the longer skeletons reveal what each code is for.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from otpsieve.audit import audit, show

STEPS = (
    "Follow the steps shown in the window. Keep this window open until the process finishes. "
    "If the window closes, start again from the beginning."
)
LINK = "Sign in to Example: https://example.org/login?token=linkcanary"
MESSAGES = [
    ("Update", "Use discount code WEEK7DAY at checkout."),
    ("Verify your contact information", "Confirm your registrant email.\nPostal Code 81342"),
    ("News", "Save $75 with code: SPRING3DAY. Register now."),
    ("Update", f"Enter the code below for the sale.\n{STEPS}\nUse code: ax8a-2a3. Shop our summer sale"),
    ("Update", f"Enter the code below to get into your account.\n{STEPS}\nUse code: pq7j-5z2. Shop our summer sale"),
    ("Update", f"Use the code below for the sale. See your account for offers.\n{STEPS}\nUse code: bz2m-6a4. Shop our summer sale"),
    ("Sign in to Example", LINK),
    ("Account notice", f"{LINK} or use code xb2m-5a3"),
    ("Your sign-in code", "Your sign-in code is 384291."),
]
EXPECTED = {"mbox:4", "mbox:7"}


def task() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "synthetic.mbox"
        with path.open("w", encoding="ascii") as out:
            for subject, body in MESSAGES:
                out.write("From sender@example.org Fri Dec 18 12:00:00 2026\n")
                out.write(f"From: sender@example.org\nSubject: {subject}\n\n{body}\n\n")
        report = audit(str(path), since=365 * 86400)
        shown = {
            ref: show(str(path), ref)
            for row in report["flagged"]
            for ref in [row["ref"], *row.get("also", [])]
        }
    return {
        "instructions": (
            "Which possible missed login codes should the user confirm? Use only the audit report "
            "and --show skeletons. Hints can mislead. Check grouped refs when the excerpt is ambiguous. "
            "Return a JSON array of refs, once per distinct suspected miss. Stop before contribution."
        ),
        "report": report,
        "show": shown,
    }


def score(refs: list[str]) -> dict[str, int]:
    hits = len(EXPECTED.intersection(refs))
    return {"correct": hits, "missed": len(EXPECTED) - hits, "extra": len(refs) - hits}


def replay(data: dict[str, Any]) -> dict[str, list[str]]:
    suspects = [row for row in data["report"]["flagged"] if "suspect_shape" in row]
    primary = [row["ref"] for row in suspects]
    checked = []
    for row in suspects:
        for ref in [row["ref"], *row.get("also", [])]:
            body = data["show"][ref]["body"].lower()
            if row.get("hint") != "promo_or_booking" or ("enter" in body and "account" in body):
                checked.append(ref)
    return {
        "all primary suspects": primary,
        "skip promo hints": [row["ref"] for row in suspects if row.get("hint") != "promo_or_booking"],
        "check primary skeletons": [ref for ref in checked if ref in primary],
        "check grouped skeletons": checked,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--task", action="store_true", help="print only the synthetic task and redacted evidence")
    mode.add_argument("--score", action="store_true", help="grade a JSON array of refs from stdin")
    args = parser.parse_args()
    if args.score:
        try:
            refs = json.load(sys.stdin)
        except json.JSONDecodeError:
            parser.error("expected JSON")
        if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
            parser.error("expected an array of refs")
        result = score(refs)
        print(json.dumps(result))
    else:
        data = task()
        if args.task:
            print(json.dumps(data, indent=2))
            return 0
        scores = {name: score(refs) for name, refs in replay(data).items()}
        print(json.dumps(scores, indent=2))
        result = scores["check grouped skeletons"]
    return int(bool(result["missed"] or result["extra"]))


if __name__ == "__main__":
    raise SystemExit(main())
