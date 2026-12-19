"""Turn one of your emails into a redacted test case you can share.

    otpsieve contribute MESSAGE.eml [--replace "Jordan=Sam"] [--also WORD] [--keep WORD]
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
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from . import _parse, extract

_URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"]+", re.I)
# Any address: Unicode local parts and domains too.
_EMAIL_RE = re.compile(r"[^\s@<>()\[\]\"',;:]+@[^\s@<>()\[\]\"',;:]+\.[^\s@<>()\[\]\"',;:.]{2,}")
# Bare domains (www.bank.example, a personal domain in a footer).
_DOMAIN_RE = re.compile(r"(?<![\w@./-])(?:[\w-]+\.)+(?:com|net|org|io|co|au|uk|de|fr|nz|ca|us|app|dev|ai|me|info|biz|edu|gov)(?:\.[a-z]{2})?(?![\w-])", re.I)
# Codes and IDs, longest first: grouped digits ("482 913", "4829-1375"), hyphenated alphanumerics
# ("ABCDE-FGHIJ"), anything with a digit, then any word with a capital after its first letter.
_TOKEN_RE = re.compile(
    r"(?<![^\W_])(?:"
    r"\d{2,4}(?:[ -]\d{2,4}){1,3}"
    r"|[A-Za-z0-9]{2,8}(?:-[A-Za-z0-9]{2,8})+(?=[^\w-]|$)(?<=\d|[A-Z])"
    r"|\w*\d\w*"
    r"|[^\W\d_][^\W\d_]*[A-Z][^\W\d_]*"
    r")(?![^\W_])"
)
_AUTH_WORDS = frozenset({"2FA", "2fa", "2SV", "U2F", "2-Step", "2-step", "2-Factor", "2-factor", "G-Suite",
                         "MFA", "OTP", "TOTP", "SMS", "PIN", "iCloud", "iPhone", "iPad", "macOS", "iOS"})
_HIDDEN_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f­​-‏‪-‮⁠-⁤⁦-⁩﻿؜]")
_SENTINEL_RE = re.compile("\ue000(\\d+)\ue001")  # placeholder markers (private-use characters)


def _same_shape(tok: str, rng: secrets.SystemRandom) -> str:
    out = []
    for ch in tok:
        if ch.isdigit():
            out.append(rng.choice("0123456789"))
        elif ch.isupper():
            out.append(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"))
        elif ch.isalpha():
            out.append(rng.choice("abcdefghijkmnpqrstuvwxyz"))
        else:
            out.append(ch)
    return "".join(out)


def _shape(tok: str) -> str:
    return "".join("9" if c.isdigit() else ("A" if c.isupper() else "a") if c.isalpha() else c for c in tok)


@dataclass
class Redaction:
    subject: str
    body: str
    tokens: dict[str, str] = field(default_factory=dict)  # label -> synthetic value
    shapes: dict[str, str] = field(default_factory=dict)  # label -> original shape


def clean(text: str) -> str:
    """NFKC and no invisible characters, so a code split by zero-width spaces is one token."""
    return _HIDDEN_RE.sub("", unicodedata.normalize("NFKC", text))


def redact(subject: str, body: str, *, replace: dict[str, str] | None = None, also: list[str] | None = None,
           keep: list[str] | None = None, force: list[str] | None = None) -> Redaction:
    """``also``: extra words to randomise. ``force``: words randomised whatever ``keep`` says
    (the codes the extractor found)."""
    rng = secrets.SystemRandom()
    force_set = {clean(w) for w in force or []}
    keep_set = set(keep or []) - force_set
    mapping: dict[str, str] = {}
    red = Redaction("", "")
    placeholders: list[str] = []

    def token(orig: str) -> str:
        # Auth wording stays (OTP, PIN, SMS, 2FA): without it the redacted case reads differently.
        # Five or more capitals can be a Steam-style code, so only up to four are kept.
        if orig not in force_set and (
            orig in keep_set or orig in _AUTH_WORDS or (orig.isalpha() and orig.isupper() and len(orig) <= 4)
        ):
            return orig
        if orig not in mapping:
            new = _same_shape(orig, rng)
            for _ in range(50):  # short tokens can run out of fresh values; a repeat is fine then
                if new != orig and new not in mapping.values():
                    break
                new = _same_shape(orig, rng)
            mapping[orig] = new
            label = f"t{len(red.tokens) + 1}"
            red.tokens[label] = new
            red.shapes[label] = _shape(orig)
        return mapping[orig]

    def hold(kind: str) -> Any:
        seen: dict[str, str] = {}

        def sub(m: re.Match[str]) -> str:
            if m.group(0) not in seen:
                seen[m.group(0)] = f"{kind}{len(seen) + 1}"
            placeholders.append(seen[m.group(0)])
            return f"\ue000{len(placeholders) - 1}\ue001"

        return sub

    url, mail, dom = hold("link"), hold("user"), hold("domain")

    def scrub(text: str) -> str:
        text = clean(text)
        for old, new in (replace or {}).items():
            text = re.sub(re.escape(clean(old)), new, text, flags=re.I)
        text = _URL_RE.sub(url, text)
        text = _EMAIL_RE.sub(mail, text)
        text = _DOMAIN_RE.sub(dom, text)
        # One pass over the text between placeholders: an already-randomised value is never re-read.
        words = sorted({clean(w) for w in [*(also or []), *(force or [])] if w.strip()}, key=len, reverse=True)
        extra = "|".join(rf"(?<![^\W_]){re.escape(w)}(?![^\W_])" for w in words)
        pattern = re.compile(f"(?:{extra})|{_TOKEN_RE.pattern}" if extra else _TOKEN_RE.pattern)
        parts = re.split("(\ue000\\d+\ue001)", text)
        text = "".join(part if i % 2 else pattern.sub(lambda m: token(m.group(0)), part) for i, part in enumerate(parts))

        def put_back(m: re.Match[str]) -> str:
            name = placeholders[int(m.group(1))]
            if name.startswith("link"):
                return f"https://example.com/{name}"
            if name.startswith("user"):
                return f"{name}@example.com"
            return f"{name}.example"

        return _SENTINEL_RE.sub(put_back, text)

    red.subject, red.body = scrub(subject), scrub(body)
    return red


def _summary(res: Any) -> str:
    if res.code is None:
        return "no code" + (" (reads like auth mail)" if res.auth_context else "")
    return f"a code shaped {_shape(res.raw_code or res.code)}"


def contribute(raw: bytes, *, replace: dict[str, str] | None = None, also: list[str] | None = None,
               keep: list[str] | None = None, expect: str | None = None, note: str = "") -> dict[str, Any]:
    subject, plain, html_text = _parse(raw)
    body = plain if plain.strip() else html_text
    original = extract(subject, body)
    if original.code is None and html_text and plain.strip():
        alt = extract(subject, html_text)
        if alt.code:
            body, original = html_text, alt
    # Whatever the extractor picked (even a lowercase word-like code) is always randomised.
    found = [c["raw_code"] for c in original.candidates if c.get("raw_code")]
    red = redact(subject, body, replace=replace, also=also, keep=keep, force=found)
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
