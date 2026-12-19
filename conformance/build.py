"""Write conformance/cases.jsonl: every synthetic case with the true answer and this implementation's answer.

A port (Rust, JS, ...) is conformant when it returns ``reference`` for every case. ``expected`` is
the truth; where the two differ the case is a known failure (see verify/known_failures.json).

    PYTHONPATH=src:. python conformance/build.py
"""

from __future__ import annotations

import json
from pathlib import Path

from otpsieve import extract_otp_codes
from verify import DEFAULT_SEED
from verify.corpus import build_corpus

OUT = Path(__file__).with_name("cases.jsonl")


def main() -> None:
    lines = []
    for case in build_corpus(DEFAULT_SEED).cases:
        rec = case.as_record()
        res = extract_otp_codes(case.subject, case.snippet, case.body)
        rec["reference"] = res["code"]
        lines.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} cases to {OUT}")


if __name__ == "__main__":
    main()
