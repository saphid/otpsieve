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

from . import _html_text, _parse, extract
from ._extract import _NON_AUTH_MODIFIER_RE, _PROMO_OR_BOOKING_NEAR_RE, _PROMO_OVERRIDE_RE
from .mailbox import _from_domain, get_message, iter_messages

# Fixed, hand-written vocabulary. Only these words are ever shown from a message.
VOCAB = frozenset("""
a access account activate activation address all amount and app are as at auth authentication authenticator
authorisation authorization below billed billing booking browser by can card change charge checkout code codes
complete confirm confirmation country coupon copy credit customer dear device dialog did didn't discount do
don't email ending enter error exit expire expires following for from gift hello here hi id if in invoice is it
key link log login logged member membership minute minutes never new not number of off offer on one one-time
only or order otp page passcode password payment pin please postal postcode promo receipt recovery redeem ref
reference request requested reset sale secure security send sent share sign sign-in signed someone status
subscription temporary the this ticket to token total transaction two-factor two-step use used valid
verification verify voucher was we welcome will you your zip
""".split())

_ANCHOR_RE = re.compile(r"\b(?:code|pin|passcode|otp|password|verification|security)\b", re.I)
_TOKEN_RE = re.compile(r"(?<![\w@/.-])(?=[A-Za-z0-9-]*\d)[A-Za-z0-9]{4,12}(?:-[A-Za-z0-9]{2,8})*(?![\w@/-])")
# Sign-in alerts are auth mail with nothing to extract; saying so lets a reviewer leave them for last.
_NOTICE_RE = re.compile(
    r"\bnew\s+(?:sign[- ]?in|log[- ]?in|device|browser)\b|\b(?:signed|logged)\s+in\s+(?:from|on|to)\b"
    r"|\bwas\s+(?:this|it)\s+you\b|\bif\s+this\s+was\s+(?:not\s+)?you\b",
    re.I,
)
# "Save $135 with code", "£10 off": a price cut that names no promo word. Only the audit hint uses
# this; extraction is unaffected.
_SAVING_RE = re.compile(r"\bsave\s+(?:up\s+to\s+)?(?:[$€£]\s?\d|\d+\s?%)|[$€£]\s?\d[\d,.]*\s+off\b", re.I)


def _named_as_other_code(text: str, start: int, end: int) -> bool:
    """The code word closest before the token names another kind of code: "discount code SAVE20",
    "Postal Code 94107". Only the word right before it counts, so "product login code" stays in."""
    at = max((m.start() for m in _ANCHOR_RE.finditer(text, start, end)), default=start)
    before = text[max(0, at - 24):at].rstrip()
    return any(m.end() == len(before) for m in _NON_AUTH_MODIFIER_RE.finditer(before))


def _promo_near(subject: str, text: str, start: int, end: int) -> bool:
    near = subject + "\n" + text[max(0, start - 200):end + 200]
    promo = _PROMO_OR_BOOKING_NEAR_RE.search(near) or _SAVING_RE.search(near)
    return bool(promo) and not _PROMO_OVERRIDE_RE.search(near)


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
    subject, plain, html_parts = _parse(raw)
    if not plain.strip():
        body = _html_text(html_parts)
        return subject, body, [subject, body], extract(subject, body, include_links=True)
    res = extract(subject, plain, include_links=True)
    texts = [subject, plain]
    if res.code is None and (html_text := _html_text(html_parts)):
        texts.append(html_text)
        alt = extract(subject, html_text, include_links=True)
        if alt.code or (alt.auth_context and not res.auth_context):
            return subject, html_text, texts, alt
    return subject, plain, texts, res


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
            if (
                t
                and not re.fullmatch(r"(?:19|20)\d\d", t.group(0))
                and not _named_as_other_code(text, a.start(), t.start())
            ):
                row["flags"].append("code_shaped_token_near_code_word")
                row["suspect_shape"] = shape(t.group(0))
                row["context"] = skeleton(text, t.start(), t.end())
                # A hint, never a reason to drop the row: a login code above a "shop our sale" footer
                # is exactly the miss this audit exists to find.
                if _promo_near(subject, text, t.start(), t.end()):
                    row["hint"] = "promo_or_booking"
                break
        if "suspect_shape" in row:
            break
    else:
        # Only with no suspicious token: a mail can carry both a link and a code that was missed.
        if res.auth_context:
            if res.links:
                row["hint"] = "link"
            elif any(_NOTICE_RE.search(t) for t in texts):
                row["hint"] = "sign_in_notice"
    return row


def _group_repeats(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per distinct finding. A sender's footer trips the same check in every mail it sends,
    so later rows with the same sender, flags, shapes and context become refs in the first row's ``also``.
    The subject counts only when there is no context to compare."""
    out: list[dict[str, Any]] = []
    first: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not row.get("from_domain"):  # unreadable, or no sender to compare
            out.append(row)
            continue
        ignore = {"ref", "subject"} if row.get("context") else {"ref"}
        key = json.dumps({k: v for k, v in row.items() if k not in ignore}, sort_keys=True)
        if key in first:
            first[key].setdefault("also", []).append(row["ref"])
        else:
            first[key] = row
            out.append(row)
    return out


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
    return {"messages": total, "codes_found": found, "flag_counts": dict(flags),
            "flagged": _group_repeats(rows)}


def show(source: str, ref: str) -> dict[str, Any]:
    """One message as a skeleton: subject and the whole body, vocabulary words only."""
    msg = get_message(source, ref)
    subject, body, _, res = _read(msg.raw)
    return {"ref": ref, "from_domain": _from_domain(msg.raw), "subject": skeleton(subject),
            "body": skeleton(body, width=4000), "code_shape": shape(res.raw_code) if res.raw_code else None,
            "auth_context": res.auth_context}


def dumps(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=1)
