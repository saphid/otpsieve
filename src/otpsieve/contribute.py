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

from . import extract
from ._extract import _normalize_text
from .audit import _read

# Every pattern below starts only where a run starts and never gives a run back, so a 200 KB body of
# "a" or "a." or "_" is one linear scan.
#
# Links: any scheme (https://, myapp://), protocol-relative //host, and "(url with spaces)" as
# html_to_text renders a link whose href contains spaces.
_URL_RE = re.compile(
    r"\((?:[a-z][a-z0-9+.-]*+:)?//[^)\n]*\)"
    r"|(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*+://[^\s<>\"]++"
    r"|(?<![\w:/])//[\w-]++(?:\.[\w-]++)+[^\s<>\"]*+",
    re.I,
)
# Addresses: Unicode or quoted local parts; any host, with or without a dot, or an [IP literal].
_EMAIL_RE = re.compile(
    r"(?:\"[^\"\n]++\"|(?<![^\s<>()\[\]\"',;:])[^\s@<>()\[\]\"',;:]++)"
    r"@(?:\[[^\]\s]++\]|[^\s@<>()\[\]\"',;:]++)"
)
# Bare hosts, with an optional port, path, query or fragment: www.bank.example/users/name,
# portal.bank.xyz:8443/login, bank.example?user=name, a personal domain in a footer.
_DOMAIN_RE = re.compile(
    r"(?<![\w@./-])(?:www\.[\w.-]++|(?:[\w-]++\.)++[^\W\d_]{2,24}+)(?![\w-])"
    r"(?::\d{1,5})?(?:[/?#][^\s<>\"]*+)?"
)
# Candidate tokens: an IBAN-like run, grouped digits ("482 913"), or a word made of letters and
# digits, hyphenated parts included. _should_redact decides which of these are codes.
_TOKEN_RE = re.compile(
    r"(?<![^\W_])(?:"
    r"[^\W\d_]{2}\d{2}(?:[ ]?[^\W_]{4}){2,7}(?:[ ]?[^\W_]{1,4})?"
    r"|\d{2,4}(?:[ -]\d{2,4}){1,3}"
    r"|[^\W_]++(?:-[^\W_]++)*+"
    r")(?![^\W_])"
)


# A word right after "code:", "code is:", "PIN =" is treated as a code even when it looks like a
# word (a lowercase letter-only code the extractor missed would otherwise survive).
_AFTER_LABEL_RE = re.compile(
    r"\b(?:code|pin|passcode|otp|password|token)\b(?:\s+is)?\s*[:=]\s*[*_\"'`(\[\s]*([^\W\d_]{4,}+)", re.I
)
_NOT_A_CODE = frozenset({"below", "above", "none", "here", "required", "sent", "expired", "invalid"})
_PLAIN_WORD_RE = re.compile(r"[A-Za-z][a-z]*(?:-[A-Za-z][a-z]*)*")


def _should_redact(tok: str) -> bool:
    """A digit anywhere, a capital after the first letter of any part, or more than one script."""
    if _PLAIN_WORD_RE.fullmatch(tok):  # fast path: an ordinary ASCII word ("verification", "Sign-In")
        return False
    if any(c.isdigit() for c in tok):
        return True
    for part in tok.split("-"):
        if any(c.isupper() for c in part[1:]):
            return True
    letters = [c for c in tok if c.isalpha()]
    return any(ord(c) < 128 for c in letters) and any(ord(c) >= 128 for c in letters)


# Words kept as they are so the redacted mail reads the same. An explicit list: any other short
# capitalised word could be a code.
_AUTH_WORDS = frozenset({
    "2FA", "2fa", "2SV", "U2F", "2-Step", "2-step", "2-Factor", "2-factor", "MFA", "OTP", "TOTP", "SMS",
    "PIN", "ID", "IP", "URL", "UTC", "GMT", "FAQ", "API", "PDF", "HTML", "USA", "US", "UK", "AU", "EU",
    "AM", "PM", "OK", "TV", "iCloud", "iPhone", "iPad", "macOS", "iOS",
})
_SENTINEL_RE = re.compile("\ue000(\\d+)\ue001")  # placeholder markers (private-use characters)


def _invisible(ch: str) -> bool:
    """Format characters (zero-width, bidi, tags), joiners, variation selectors, private-use markers."""
    o = ord(ch)
    return (
        unicodedata.category(ch) in ("Cf", "Cc") and ch not in "\n\t"
        or o in (0x034F, 0x180E, 0x3164, 0xFFA0, 0x115F, 0x1160) or 0xE000 <= o <= 0xE003
        or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF
    )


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


def _replace_pattern(old: str) -> re.Pattern[str]:
    """``--replace`` matches case-insensitively, across line wraps, and with ß/ss folded either way."""
    variants = {old, old.casefold(), old.replace("ss", "ß"), old.casefold().replace("ss", "ß")}
    alts = ["\\s+".join(re.escape(w) for w in v.split()) for v in variants if v.strip()]
    return re.compile("|".join(sorted(alts, key=len, reverse=True)), re.I)


_ASCII_CONTROL_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f]")


def clean(text: str) -> str:
    """NFKC with every invisible character removed, so a code split by them is one token again."""
    if text.isascii():  # fast path: only control characters can hide in ASCII
        return _ASCII_CONTROL_RE.sub("", text)
    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if not _invisible(ch))


def redact(subject: str, body: str, *, replace: dict[str, str] | None = None, also: list[str] | None = None,
           keep: list[str] | None = None, force: list[str] | None = None) -> Redaction:
    """``also``: extra words to randomise. ``force``: words randomised whatever ``keep`` says
    (the codes the extractor found)."""
    rng = secrets.SystemRandom()
    force_set = {clean(w) for w in force or []}
    keep_set = set(keep or []) - force_set
    mapping: dict[str, str] = {}
    used: set[str] = set()
    red = Redaction("", "")
    placeholders: list[str] = []

    def token(orig: str) -> str:
        # Auth wording stays (OTP, PIN, 2FA) so the redacted mail reads the same; a found code never does.
        if orig not in force_set and (orig in keep_set or orig in _AUTH_WORDS):
            return orig
        if orig not in mapping:
            new = _same_shape(orig, rng)
            for _ in range(50):  # short tokens can run out of fresh values; a repeat is fine then
                if new != orig and new not in used:
                    break
                new = _same_shape(orig, rng)
            mapping[orig] = new
            used.add(new)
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
        text = clean(_normalize_text(text))  # entities, HTML in a "plain" part, NFKC, invisible characters
        for old, new in (replace or {}).items():
            text = _replace_pattern(clean(old)).sub(new.replace("\\", "\\\\"), text)
        if "//" in text:
            text = _URL_RE.sub(url, text)
        if "@" in text:
            text = _EMAIL_RE.sub(mail, text)
        if "." in text:
            text = _DOMAIN_RE.sub(dom, text)
        # One pass over the text between placeholders: an already-randomised value is never re-read.
        labelled = [m.group(1) for m in _AFTER_LABEL_RE.finditer(text) if m.group(1).lower() not in _NOT_A_CODE]
        words = sorted({clean(w) for w in [*(also or []), *(force or []), *labelled] if w.strip()}, key=len, reverse=True)
        words_set = set(words)
        extra = "|".join(rf"(?<![^\W_]){re.escape(w)}(?![^\W_])" for w in words)
        extra_re = re.compile(extra) if extra else None

        def one(m: re.Match[str]) -> str:
            tok = m.group(0)
            return token(tok) if tok in words_set or _should_redact(tok) else tok

        def segment(part: str) -> str:
            if extra_re is not None:
                part = extra_re.sub(lambda m: "\ue002" + token(m.group(0)) + "\ue003", part)
            # Text already randomised by the pass above sits between \ue002 and \ue003 and is kept.
            pieces = re.split("(\ue002[^\ue003]*\ue003)", part)
            return "".join(p[1:-1] if k % 2 else _TOKEN_RE.sub(one, p) for k, p in enumerate(pieces))

        parts = re.split("(\ue000\\d+\ue001)", text)
        text = "".join(part if i % 2 else segment(part) for i, part in enumerate(parts))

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
    subject, body, _, original = _read(raw)  # same part choice as audit: HTML when plain is a stub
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
