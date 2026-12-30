"""otpsieve: pull the one-time code out of an email, deterministically.

    >>> from otpsieve import extract
    >>> extract(subject="Your sign-in code", body="Use 482913 to sign in.").code
    '482913'
"""

from __future__ import annotations

import email
import email.policy
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from ._extract import extract_otp_codes
from ._html import html_to_text

__all__ = ["Result", "extract", "extract_eml", "extract_otp_codes", "html_to_text", "parse_eml"]
__version__ = "0.1.1"


@dataclass(frozen=True)
class Result:
    """What :func:`extract` found.

    ``code`` is the code to type (hyphens and spaces in uppercase or numeric codes removed),
    ``raw_code`` how it appeared, ``confidence`` ``"high"``/``"med"``/``"low"`` or ``None``.
    ``auth_context`` says whether the mail reads like sign-in/verification mail at all, so a caller
    can tell "no code in this mail" from "this auth mail has no code we could read".
    ``links`` holds verified https sign-in links, only when asked for.
    """

    code: str | None
    raw_code: str | None
    confidence: str | None
    auth_context: bool
    links: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list, repr=False)

    def __bool__(self) -> bool:
        return self.code is not None

    def to_dict(self) -> dict[str, Any]:
        """The JSON shape every interface returns (CLI, HTTP, MCP)."""
        return {"code": self.code, "raw_code": self.raw_code, "confidence": self.confidence,
                "auth_context": self.auth_context, "links": self.links}


def extract(subject: str = "", body: str = "", *, snippet: str = "", include_links: bool = False) -> Result:
    """Find the one-time code in an email. ``body`` may be plain text or HTML."""
    res = extract_otp_codes(subject or "", snippet or "", body or "", include_link=include_links)
    return Result(
        code=res["code"],
        raw_code=res["raw_code"],
        confidence=res["confidence"],
        auth_context=bool(res["auth_context"]),
        links=list(res["magic_links"]),
        candidates=list(res["candidates"]),
    )


def _decode(part: Any) -> str:
    try:
        return str(part.get_content())
    except (LookupError, ValueError, AttributeError):  # unknown charset or broken MIME
        payload = part.get_payload(decode=True)
        return payload.decode("utf-8", "replace") if isinstance(payload, bytes) else ""


def _inline_parts(root: Any, limit: int = 500) -> Any:
    """Leaf parts shown inline, in order: attachments and attached messages (any message/*) are
    skipped. Iterative and capped, so deeply nested or huge MIME trees can't recurse or stall."""
    stack, seen = [root], 0
    while stack and seen < limit:
        part = stack.pop()
        seen += 1
        if part.get_content_disposition() == "attachment" or part.get_content_maintype() == "message":
            continue
        if part.is_multipart():
            stack.extend(reversed(list(part.iter_parts())))
        else:
            yield part


def _html_text(parts: list[EmailMessage]) -> str:
    return html_to_text("\n".join(filter(None, map(_decode, parts)))) if parts else ""


def _strip_emlx(raw: bytes) -> bytes:
    """Apple Mail ``.emlx``: a byte-count line, the RFC 822 message, then a plist. Keep the message."""
    # Splitting off the remainder would copy the entire body even for ordinary mail.
    newline = raw.find(b"\n")
    if newline < 0:
        return raw
    count = raw[:newline].strip()
    if len(count) > 12 or not count.isdigit():
        return raw
    start = newline + 1
    return raw[start : start + int(count)]


def _parse(raw: bytes | str) -> tuple[str, str, list[EmailMessage]]:
    """Read inline parts in order. Leave HTML undecoded until a caller needs it."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogateescape")
    raw = _strip_emlx(raw)
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except RecursionError:  # absurdly nested MIME: read the headers, give up on the body
        head = email.message_from_bytes(raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0],
                                        policy=email.policy.default)
        return str(head.get("subject", "")), "", []
    assert isinstance(msg, EmailMessage)
    plain: list[str] = []
    html_parts: list[EmailMessage] = []
    for part in _inline_parts(msg):
        content_type = part.get_content_type()
        if content_type == "text/plain":
            plain.append(_decode(part))
        elif content_type == "text/html":
            html_parts.append(part)
    return str(msg.get("subject", "")), "\n".join(filter(None, plain)), html_parts


def parse_eml(raw: bytes | str) -> tuple[str, str]:
    """(subject, body text) of a raw message: the text/plain part, or the flattened HTML part."""
    subject, plain, html_parts = _parse(raw)
    return subject, plain if plain.strip() else _html_text(html_parts)


def extract_eml(raw: bytes | str, *, include_links: bool = False) -> Result:
    """Find the one-time code in a raw RFC 822 message (``.eml``, or Apple Mail ``.emlx``).

    The plain part is read first; if it has no code (some senders put only "view this email in
    your browser" there), the HTML part is read too.
    """
    subject, plain, html_parts = _parse(raw)
    res = extract(subject, plain, include_links=include_links)
    if res.code is not None and (not include_links or res.links):
        return res
    html_text = _html_text(html_parts)
    if html_text:
        alt = extract(subject, html_text, include_links=include_links)
        links = list(dict.fromkeys(res.links + alt.links))
        best = res if res.code else alt
        return Result(best.code, best.raw_code, best.confidence, res.auth_context or alt.auth_context,
                      links, best.candidates)
    return res
