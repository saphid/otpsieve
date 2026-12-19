"""Run otpsieve over your own mailbox and list the messages where it may have missed or misread a code.

    otpsieve audit SOURCE [--since 365d] [--limit N] [--out report.json]
    otpsieve audit SOURCE --show REF

SOURCE is an .eml/.emlx file or folder, an mbox, a Maildir, or ``imaps://user@host``
(see :mod:`otpsieve.mailbox`).

The report never contains a code, a link or free mail text. For each flagged message it gives the
sender domain, the flags, the *shape* of the suspicious token (``9`` digit, ``A``/``a`` letter)
and a *skeleton* of the words around it: words from a fixed list of auth and commerce vocabulary
stay, everything else becomes ``_``. That is enough to tell "Your _ verification code is [[CODE]]"
from "Order [[CODE]] has shipped", and safe to paste into an issue or show to an AI agent.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from . import _parse, extract
from .mailbox import _from_domain, get_message, iter_messages

# Fixed, hand-written vocabulary. Only these words are ever shown from a message.
VOCAB = frozenset("""
a access account activate activation address all amount and app are as at auth authentication authenticator
authorisation authorization below billed booking browser by can card change charge code codes complete confirm
confirmation copy credit customer dear device dialog did didn't discount do don't email ending enter expire
expires following for from gift hello here hi id if in invoice is it key link log login logged member membership
minute minutes never new not number of on one one-time only or order otp page passcode password payment pin
please promo receipt recovery ref reference request requested reset secure security send sent share sign
sign-in signed someone subscription temporary the this ticket to token total transaction two-factor two-step
use used valid verification verify voucher was we welcome will you your
""".split())

_ANCHOR_RE = re.compile(r"\b(?:code|pin|passcode|otp|password|verification|security)\b", re.I)
_TOKEN_RE = re.compile(r"(?<![\w@/.-])(?=[A-Za-z0-9-]*\d)[A-Za-z0-9]{4,12}(?:-[A-Za-z0-9]{2,8})*(?![\w@/-])")


def shape(text: str) -> str:
    return "".join("9" if c.isdigit() else ("A" if c.isupper() else "a") if c.isalpha() else c for c in text)


def skeleton(text: str, start: int = 0, end: int = 0, width: int = 120) -> str:
    """Vocabulary words kept, every other word ``_``; the span [start, end) shown as ``[[CODE]]``."""
    if end > start:
        seg = text[max(0, start - width):start] + " [[CODE]] " + text[end:end + width]
    else:
        seg = text[:2 * width]
    words = (w if w == "[[CODE]]" or w.lower().strip(".,:;()!?\"'*") in VOCAB else "_" for w in seg.split())
    return re.sub(r"(?:_ ){3,}", "_ … ", " ".join(words) + " ").strip()


def _read(raw: bytes) -> tuple[str, str, list[str], Any]:
    """subject, the body the result came from, every text worth scanning, and the result.

    The plain part is tried first, then the HTML part (a plain part is often just "view this
    email in your browser").
    """
    subject, plain, html_text = _parse(raw)
    body = plain if plain.strip() else html_text
    res = extract(subject, body)
    texts = [subject, body]
    if html_text and body is not html_text:
        texts.append(html_text)
        if res.code is None:
            alt = extract(subject, html_text)
            if alt.code or (alt.auth_context and not res.auth_context):
                res, body = alt, html_text
    return subject, body, texts, res


def audit_message(ref: str, raw: bytes) -> dict[str, Any]:
    """The audit row for one message; ``flags`` is empty when nothing looks wrong."""
    subject, body, texts, res = _read(raw)
    row: dict[str, Any] = {"ref": ref, "from_domain": _from_domain(raw), "subject": skeleton(subject),
                           "flags": []}
    if res.code is not None:
        row["code_shape"] = shape(res.raw_code or res.code)
        if res.confidence == "low":
            row["flags"].append("low_confidence")
            at = body.find(res.raw_code or "")
            row["context"] = skeleton(body, at, at + len(res.raw_code or "")) if at >= 0 else None
        return row
    if res.auth_context:
        row["flags"].append("auth_mail_no_code")
    for text in texts:
        for a in _ANCHOR_RE.finditer(text):
            t = _TOKEN_RE.search(text, a.end(), a.end() + 80)
            if t and not re.fullmatch(r"(?:19|20)\d\d", t.group(0)):
                row["flags"].append("code_shaped_token_near_code_word")
                row["suspect_shape"] = shape(t.group(0))
                row["context"] = skeleton(text, t.start(), t.end())
                break
        if "suspect_shape" in row:
            break
    return row


def audit(source: str, *, since: int | None = None, limit: int | None = None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    total = found = 0
    for msg in iter_messages(source, since=since, limit=limit):
        total += 1
        try:
            row = audit_message(msg.ref, msg.raw)
        except Exception as exc:  # noqa: BLE001 - one broken message must not end the audit
            rows.append({"ref": msg.ref, "flags": ["unreadable"], "error": type(exc).__name__})
            continue
        found += "code_shape" in row
        if row["flags"]:
            rows.append(row)
    flags = Counter(f for r in rows for f in r["flags"])
    return {"messages": total, "codes_found": found, "flag_counts": dict(flags), "flagged": rows}


def show(source: str, ref: str) -> dict[str, Any]:
    """One message as a skeleton: subject and the whole body, vocabulary words only."""
    msg = get_message(source, ref)
    subject, body, _, res = _read(msg.raw)
    return {"ref": ref, "from_domain": _from_domain(msg.raw), "subject": skeleton(subject),
            "body": skeleton(body, width=4000), "code_shape": shape(res.raw_code) if res.raw_code else None,
            "auth_context": res.auth_context}


def dumps(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=1)
