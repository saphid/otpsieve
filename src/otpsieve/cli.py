"""Command line.

    otpsieve [FILE]                      an .eml/.emlx (or stdin) -> JSON; exit 0 if a code was found
    otpsieve --text --subject S [FILE]   a plain or HTML body instead of a whole message
    otpsieve imap imaps://me@gmail.com@gmail --since 10m [--wait 120] [--from github.com]
    otpsieve serve [--port 8765]         local HTTP API: POST /extract
    otpsieve mcp                         MCP server on stdio
    otpsieve audit SOURCE                find likely misses in your own mailbox (no codes in the output)
    otpsieve contribute MESSAGE.eml      turn one email into a redacted test case
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__, extract, extract_eml

COMMANDS = ("imap", "serve", "mcp", "audit", "contribute")


def _print_result(res: dict[str, object], raw: bool) -> int:
    value = res.get("code") or ((res.get("links") or [None])[0])  # type: ignore[index]
    if raw:
        if value:
            print(value)
        return 0 if value else 1
    print(json.dumps(res, indent=1))
    return 0 if value else 1


def _extract_main(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(
        prog="otpsieve",
        description="Print the one-time code in an email. Exit 0 if a code was found, 1 if not.",
        epilog="Other commands: " + ", ".join(COMMANDS) + " (otpsieve COMMAND --help).",
    )
    p.add_argument("file", nargs="?", default="-", help="an .eml/.emlx file, or - for stdin (default)")
    p.add_argument("--text", action="store_true", help="input is a plain or HTML body, not a whole message")
    p.add_argument("--subject", default="", help="subject line, with --text")
    p.add_argument("--links", action="store_true", help="also return verified https sign-in links")
    p.add_argument("--raw", action="store_true", help="print only the code (or the first link)")
    p.add_argument("--version", action="version", version=f"otpsieve {__version__}")
    args = p.parse_args(argv)
    with (sys.stdin.buffer if args.file == "-" else open(args.file, "rb")) as fh:
        data = fh.read()
    if args.text:
        res = extract(args.subject, data.decode("utf-8", "replace"), include_links=args.links)
    else:
        res = extract_eml(data, include_links=args.links)
    return _print_result(res.to_dict(), args.raw)


def _imap_main(argv: Sequence[str]) -> int:
    from .mailbox import latest_code, since_seconds

    p = argparse.ArgumentParser(prog="otpsieve imap", description=(
        "Newest code in an IMAP folder. Password from OTPSIEVE_IMAP_PASSWORD (use an app password). "
        "Host shortcuts: gmail, fastmail, icloud, outlook, yahoo."))
    p.add_argument("url", help="imaps://user@host[:port][/folder], e.g. imaps://me@gmail.com@gmail")
    p.add_argument("--since", default="10m", help="how far back to look (90s, 10m, 2h; default 10m)")
    p.add_argument("--wait", default="0s", help="keep polling this long for a new code (default 0s)")
    p.add_argument("--from", dest="sender", help="only mail from this domain (github.com)")
    p.add_argument("--links", action="store_true", help="also accept verified https sign-in links")
    p.add_argument("--raw", action="store_true", help="print only the code (or the first link)")
    args = p.parse_args(argv)
    res = latest_code(args.url, since=since_seconds(args.since), wait=since_seconds(args.wait),
                      sender=args.sender, include_links=args.links)
    return _print_result(res, args.raw)


def _serve_main(argv: Sequence[str]) -> int:
    from .server import serve

    p = argparse.ArgumentParser(prog="otpsieve serve", description="Local HTTP API: POST /extract.")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args(argv)
    serve(args.host, args.port)
    return 0


def _mcp_main(argv: Sequence[str]) -> int:
    from .mcp import run

    argparse.ArgumentParser(prog="otpsieve mcp", description="MCP server on stdio.").parse_args(argv)
    run()
    return 0


def _audit_main(argv: Sequence[str]) -> int:
    from .audit import audit, dumps, show
    from .mailbox import since_seconds

    p = argparse.ArgumentParser(prog="otpsieve audit", description=(
        "List messages where otpsieve may have missed or misread a code. Output holds code shapes and "
        "vocabulary skeletons only, never a code, link or free text."))
    p.add_argument("source", help=".eml/.emlx file or folder, mbox, Maildir, or imaps://user@host")
    p.add_argument("--since", default=None, help="only mail from the last 30d, 12h, ... (IMAP default 30d)")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--show", metavar="REF", help="print one flagged message as a skeleton")
    p.add_argument("--out", help="write the report here instead of stdout")
    args = p.parse_args(argv)
    since = since_seconds(args.since) if args.since else None
    if args.show:
        print(json.dumps(show(args.source, args.show), indent=1))
        return 0
    report = audit(args.source, since=since, limit=args.limit)
    text = dumps(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(json.dumps({k: report[k] for k in ("messages", "codes_found", "flag_counts")}, indent=1))
    else:
        print(text)
    return 0


def _contribute_main(argv: Sequence[str]) -> int:
    from .contribute import case_line, contribute

    p = argparse.ArgumentParser(prog="otpsieve contribute", description=(
        "Turn one email into a redacted test case. Run once to see the redacted text and token labels, "
        "then again with --expect."))
    p.add_argument("file", help="the .eml/.emlx file")
    p.add_argument("--replace", action="append", default=[], metavar="OLD=NEW",
                   help="replace a name, place or other detail (repeatable)")
    p.add_argument("--also", action="append", default=[], metavar="WORD",
                   help="also randomise this word, e.g. a lowercase letter-only code (repeatable)")
    p.add_argument("--keep", action="append", default=[], metavar="TOKEN",
                   help="leave this token as it is, e.g. a brand name like PayPal (repeatable)")
    p.add_argument("--expect", metavar="tN|none", help="which token is the code, or none")
    p.add_argument("--note", default="", help="one line: what kind of mail and what goes wrong")
    args = p.parse_args(argv)
    bad = [r for r in args.replace if "=" not in r or not r.split("=", 1)[0]]
    if bad:
        p.error(f"--replace needs OLD=NEW, got {bad[0]!r}")
    replace = dict(r.split("=", 1) for r in args.replace)
    with open(args.file, "rb") as fh:
        out = contribute(fh.read(), replace=replace, also=args.also, keep=args.keep, expect=args.expect,
                         note=args.note)
    if "case" in out:
        print(f"# original: {out['original_result']}; redacted: {out['redacted_result']}; "
              f"status: {out['case']['status']}", file=sys.stderr)
        print(case_line(out["case"]))
    else:
        print(json.dumps({k: out[k] for k in ("original_result", "redacted_result", "tokens", "subject", "body")},
                         indent=1, ensure_ascii=False))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in COMMANDS:
        cmd, rest = args[0], args[1:]
        return {"imap": _imap_main, "serve": _serve_main, "mcp": _mcp_main, "audit": _audit_main,
                "contribute": _contribute_main}[cmd](rest)
    return _extract_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
