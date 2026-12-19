"""Command line: ``otpsieve [FILE]`` reads an .eml (or plain text with ``--text``) and prints JSON."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__, extract, extract_eml


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="otpsieve",
        description="Print the one-time code in an email. Exit 0 if a code was found, 1 if not.",
    )
    p.add_argument("file", nargs="?", default="-", help="an .eml file, or - for stdin (default)")
    p.add_argument("--text", action="store_true", help="input is a plain or HTML body, not an .eml")
    p.add_argument("--subject", default="", help="subject line, with --text")
    p.add_argument("--links", action="store_true", help="also return verified https sign-in links")
    p.add_argument("--raw", action="store_true", help="print only the code (or the first link)")
    p.add_argument("--version", action="version", version=f"otpsieve {__version__}")
    args = p.parse_args(argv)

    data = sys.stdin.buffer.read() if args.file == "-" else open(args.file, "rb").read()
    if args.text:
        res = extract(args.subject, data.decode("utf-8", "replace"), include_links=args.links)
    else:
        res = extract_eml(data, include_links=args.links)

    if args.raw:
        value = res.code or (res.links[0] if res.links else None)
        if value:
            print(value)
        return 0 if value else 1
    print(json.dumps({"code": res.code, "raw_code": res.raw_code, "confidence": res.confidence,
                      "auth_context": res.auth_context, "links": res.links}, indent=1))
    return 0 if res.code or res.links else 1


if __name__ == "__main__":
    raise SystemExit(main())
