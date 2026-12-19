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

__all__ = ["Result", "extract", "extract_eml", "extract_otp_codes", "html_to_text"]
__version__ = "0.1.0"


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


def _body_of(msg: EmailMessage) -> str:
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return ""
    text = part.get_content()
    if part.get_content_subtype() == "html":
        return html_to_text(text)
    # A plain part that is really HTML (some senders do this) still gets flattened by extract().
    return str(text)


def extract_eml(raw: bytes | str, *, include_links: bool = False) -> Result:
    """Find the one-time code in a raw RFC 822 message (an ``.eml`` file)."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogateescape")
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)
    return extract(str(msg.get("subject", "")), _body_of(msg), include_links=include_links)
