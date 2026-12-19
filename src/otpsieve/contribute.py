"""Turn one of your emails into a redacted test case you can share.

    otpsieve contribute MESSAGE.eml [--replace "Alex=Sam"] [--also WORD] [--keep WORD]
    otpsieve contribute MESSAGE.eml ... --expect t3 --note "bank login code, missed"   # or --expect none

Step 1 (no ``--expect``) prints the redacted subject and body with every replaced token labelled
``t1``, ``t2``, ...: digits and code-like tokens become random values of the same shape (``482913``
-> ``731065``, ``QvZkmx`` -> ``KpWdre``), links become ``https://example.com/...`` and addresses
``user1@example.com``. The real code is never printed. Read the redacted text, add
``--replace`` for any name, street, company or account detail still visible, and pick the token
that is the code.

Step 2 (``--expect tN`` or ``--expect none``) prints one JSON line for ``cases/contributed.jsonl``.
It also reports what otpsieve returns for the original and for the redacted copy, so you can see
the redaction kept the behaviour you are reporting.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any

from . import _parse, extract

_URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"')\]]+", re.I)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Anything with a digit, or a word with two or more capitals after the first letter (codes, IDs).
_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]*\d[A-Za-z0-9]*|[A-Za-z][a-z]*[A-Z][A-Za-z]*[A-Z][A-Za-z]*)(?![A-Za-z0-9])")


def _same_shape(tok: str, rng: secrets.SystemRandom) -> str:
    out = []
    for ch in tok:
        if ch.isdigit():
            out.append(rng.choice("0123456789"))
        elif ch.isupper():
            out.append(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"))
        elif ch.islower():
            out.append(rng.choice("abcdefghijkmnpqrstuvwxyz"))
        else:
            out.append(ch)
    return "".join(out)


@dataclass
class Redaction:
    subject: str
    body: str
    tokens: dict[str, str] = field(default_factory=dict)  # label -> synthetic value
    shapes: dict[str, str] = field(default_factory=dict)  # label -> original shape


def redact(subject: str, body: str, *, replace: dict[str, str] | None = None, also: list[str] | None = None,
           keep: list[str] | None = None) -> Redaction:
    rng = secrets.SystemRandom()
    keep_set = set(keep or [])
    mapping: dict[str, str] = {}
    labels: dict[str, str] = {}
    red = Redaction("", "")

    def token(orig: str) -> str:
        if orig in keep_set:
            return orig
        if orig not in mapping:
            new = _same_shape(orig, rng)
            while new == orig or new in mapping.values():
                new = _same_shape(orig, rng)
            mapping[orig] = new
            label = f"t{len(labels) + 1}"
            labels[orig] = label
            red.tokens[label] = new
            red.shapes[label] = re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", re.sub(r"\d", "9", orig)))
        return mapping[orig]

    links: dict[str, str] = {}
    mails: dict[str, str] = {}

    def scrub(text: str) -> str:
        for old, new in (replace or {}).items():
            text = re.sub(re.escape(old), new, text, flags=re.I)
        text = _URL_RE.sub(lambda m: links.setdefault(m.group(0), f"https://example.com/link{len(links) + 1}"), text)
        text = _EMAIL_RE.sub(lambda m: mails.setdefault(m.group(0), f"user{len(mails) + 1}@example.com"), text)
        for word in also or []:
            text = re.sub(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", lambda m: token(m.group(0)), text)
        return _TOKEN_RE.sub(lambda m: token(m.group(0)), text)

    red.subject, red.body = scrub(subject), scrub(body)
    return red


def _summary(res: Any) -> str:
    if res.code is None:
        return "no code" + (" (reads like auth mail)" if res.auth_context else "")
    return f"a code shaped {re.sub(r'[a-z]', 'a', re.sub(r'[A-Z]', 'A', re.sub(r'[0-9]', '9', res.raw_code)))}"


def contribute(raw: bytes, *, replace: dict[str, str] | None = None, also: list[str] | None = None,
               keep: list[str] | None = None, expect: str | None = None, note: str = "") -> dict[str, Any]:
    subject, plain, html_text = _parse(raw)
    body = plain if plain.strip() else html_text
    original = extract(subject, body)
    if original.code is None and html_text and plain.strip():
        alt = extract(subject, html_text)
        if alt.code:
            body, original = html_text, alt
    red = redact(subject, body, replace=replace, also=also, keep=keep)
    redacted = extract(red.subject, red.body)
    out: dict[str, Any] = {
        "original_result": _summary(original),
        "redacted_result": _summary(redacted),
        "tokens": {k: {"shape": red.shapes[k], "now": v} for k, v in red.tokens.items()},
        "subject": red.subject,
        "body": red.body,
    }
    if expect is not None:
        if expect != "none" and expect not in red.tokens:
            raise ValueError(f"--expect must be one of {sorted(red.tokens)} or none")
        want = None if expect == "none" else red.tokens[expect]
        digest = hashlib.sha256((red.subject + red.body).encode()).hexdigest()[:10]
        out["case"] = {
            "id": f"case-{digest}",
            "subject": red.subject,
            "body": red.body,
            "expect": want,
            "status": "pass" if _matches(redacted.code, want) else "known_miss",
            "note": note,
        }
    return out


def _matches(got: str | None, want: str | None) -> bool:
    if got is None or want is None:
        return got is want
    return got == want or _norm(got) == _norm(want)


def _norm(code: str) -> str:
    return code.replace("-", "").replace(" ", "")


def case_line(case: dict[str, Any]) -> str:
    return json.dumps(case, ensure_ascii=False, sort_keys=True)
