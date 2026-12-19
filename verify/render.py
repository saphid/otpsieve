"""Renderings of a block list, plus the noise and whitespace perturbations used by the properties.

A message is a subject and an ordered list of text blocks. A rendering turns the blocks into the
body text the extractor receives:

- ``plain``    blocks separated by blank lines (a text/plain part).
- ``tight``    blocks on consecutive lines.
- ``flat``     one long line, blocks joined by single spaces (HTML flattened by the gateway).
- ``glued``    one long line with no separator at all (tags dropped without whitespace).
- ``long``     ``flat`` inside several kilobytes of digit-free header and footer text.
- ``html``     a table layout handed over as raw HTML (the extractor converts it itself).
- ``htmlflat`` inline HTML with no block tags, which converts to a single line.
"""
from __future__ import annotations

import html
import re
import textwrap
from collections.abc import Callable, Sequence

_LONG_HEADER = (
    "View this email in your browser Home Account Help Centre Status Community "
    "You are receiving this message because a sign-in or account action was started with your address. "
)
_LONG_FOOTER_SENTENCES = (
    "We take the safety of your account seriously and will never ask you to share your password.",
    "If you did not start this request, no further action is needed and your account remains safe.",
    "You can review recent activity and connected devices at any time from your account settings.",
    "This is an automated message, so replies to this address are not monitored by our team.",
    "For help, visit our support centre where guides and answers are available around the clock.",
    "Please keep this message private and do not forward it to anyone, including people who say they work for us.",
    "Our privacy statement explains how we look after your information and the choices you have.",
    "You received this service message because it relates to the security of your account.",
)


def _long_footer() -> str:
    return " ".join(_LONG_FOOTER_SENTENCES * 5)


def _html_block(block: str, code_raw: str | None) -> str:
    esc = html.escape(block)
    if code_raw and block.strip() == code_raw:
        return (
            '<tr><td align="center" style="font-size:32px;letter-spacing:6px;color:#1a2b3c;'
            f'padding:16px 0"><strong>{esc}</strong></td></tr>'
        )
    if code_raw and code_raw in block:
        esc = esc.replace(html.escape(code_raw), f"<strong>{html.escape(code_raw)}</strong>")
    return f'<tr><td style="font-size:14px;line-height:20px;color:#333333"><p>{esc}</p></td></tr>'


def to_html(blocks: Sequence[str], code_raw: str | None = None) -> str:
    rows = "".join(_html_block(b, code_raw) for b in blocks)
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        "<style>body{margin:0;background:#f4f5f7}.btn{padding:12px 24px;border-radius:6px}</style></head>"
        '<body><table role="presentation" width="600" cellpadding="0" cellspacing="0">'
        f"{rows}</table></body></html>"
    )


def to_html_flat(blocks: Sequence[str], code_raw: str | None = None) -> str:
    spans = []
    for b in blocks:
        esc = html.escape(b)
        if code_raw and code_raw in b:
            esc = esc.replace(html.escape(code_raw), f"<b>{html.escape(code_raw)}</b>")
        spans.append(f'<span style="font-size:14px">{esc}</span>')
    return f'<html><body><span class="wrap">{"".join(spans)}</span></body></html>'


def render(blocks: Sequence[str], rendering: str, code_raw: str | None = None) -> str:
    live = [b for b in blocks if b]
    if rendering == "plain":
        return "\n\n".join(live)
    if rendering == "tight":
        return "\n".join(live)
    if rendering == "flat":
        return " ".join(live)
    if rendering == "glued":
        return "".join(live)
    if rendering == "long":
        return f"{_LONG_HEADER}{' '.join(live)} {_long_footer()}"
    if rendering == "html":
        return to_html(live, code_raw)
    if rendering == "htmlflat":
        return to_html_flat(live, code_raw)
    raise ValueError(f"unknown rendering: {rendering}")


def snippet_of(blocks: Sequence[str], limit: int = 160) -> str:
    """Gmail-style snippet: the start of the body text, whitespace collapsed, cut at a word."""
    flat = re.sub(r"\s+", " ", " ".join(b for b in blocks if b)).strip()
    if len(flat) <= limit:
        return flat
    cut = flat[:limit]
    return cut[: cut.rfind(" ")] if " " in cut else cut


# --- noise --------------------------------------------------------------------------------------

# Appended (or prepended) blocks a reader ignores without thinking. None of them is a login code.
NOISE: dict[str, tuple[str, str]] = {
    "marketing_footer": (
        "append",
        "Love the app? Download it on the App Store and Google Play, and follow us for product news. "
        "New here: take 20% off your first annual plan with the offer in your account dashboard.",
    ),
    "legal_footer": (
        "append",
        "This message was sent to sam@example.test. Tallybird Pty Ltd, ABN 12 345 678 901, "
        "Level 12, 100 Example Street, Sydney NSW 2000. (c) 2026 Tallybird Pty Ltd. All rights reserved.",
    ),
    "unrelated_numbers": (
        "append",
        "Customer reference 88442211. Support ticket 447193. Call 1300 975 707 between 9:00 and 17:30, "
        "Monday to Friday.",
    ),
    "url_email_block": (
        "append",
        "Manage preferences: https://mail.example.test/prefs?u=482913&id=77120455 | "
        "Help: https://example.test/help/4829/articles/771204 | support@example.test | "
        "bounce+771204.553019@mail.example.test",
    ),
    "security_boilerplate": (
        "append",
        "We will never ask you for your password, PIN or verification code by phone or email. "
        "If you did not request this, change your password and review your devices.",
    ),
    "sent_date_line": (
        "append",
        "Sent on 18 December 2026 at 10:42 AEDT from our notification service.",
    ),
    "preheader_padding": (
        "prepend",
        "Your sign-in details are inside." + " \u200c\u00a0\u034f\u00ad" * 40,
    ),
    "header_nav": (
        "prepend",
        "View in browser | Home | Account | Help Centre | Trouble viewing this message? Open it online.",
    ),
}

# Filler keeps appended noise well away from the code.
_FILLER = (
    "If you did not ask for this, you can ignore this message and nothing will change on your account. "
    "Someone may have typed your address by mistake, which happens from time to time and is harmless."
)


def add_noise(blocks: Sequence[str], noise: str) -> list[str]:
    where, text = NOISE[noise]
    if where == "prepend":
        return [text, *blocks]
    return [*blocks, _FILLER, text]


# --- whitespace perturbations ---------------------------------------------------------------------


def _outside_code(text: str, code_raw: str | None, fn: Callable[[str], str]) -> str:
    """Apply ``fn`` to the text around the code so the code's own characters are never touched."""
    if not code_raw or code_raw not in text:
        return fn(text)
    return code_raw.join(fn(part) for part in text.split(code_raw))


def _wrap(width: int) -> Callable[[str], str]:
    def fn(text: str) -> str:
        out = []
        for line in text.split("\n"):
            if len(line) <= width:
                out.append(line)
                continue
            out.append("\n".join(textwrap.wrap(line, width=width, break_long_words=False, break_on_hyphens=False)))
        return "\n".join(out)

    return fn


def _wrap_keeping_code(text: str, code_raw: str | None, width: int) -> str:
    """Hard-wrap long lines at spaces. A code containing spaces is shielded so it never splits."""
    if code_raw and code_raw in text and " " in code_raw:
        shield = code_raw.replace(" ", "\x00")
        return _wrap(width)(text.replace(code_raw, shield)).replace(shield, code_raw)
    return _wrap(width)(text)


WHITESPACE: tuple[str, ...] = (
    "crlf", "trailing_spaces", "indent", "double_space", "tabs", "nbsp", "blank_lines", "wrap72", "wrap40",
    "zero_width",
)


def perturb_whitespace(text: str, op: str, code_raw: str | None = None) -> str:
    if op == "crlf":
        return text.replace("\n", "\r\n")
    if op == "trailing_spaces":
        return "\n".join(f"{ln}   " for ln in text.split("\n"))
    if op == "indent":
        return "\n".join(f"    {ln}" if ln else ln for ln in text.split("\n"))
    if op == "double_space":
        return _outside_code(text, code_raw, lambda s: s.replace(" ", "  "))
    if op == "tabs":
        return _outside_code(text, code_raw, lambda s: s.replace(" ", "\t"))
    if op == "nbsp":
        return _outside_code(text, code_raw, lambda s: s.replace(" ", "\u00a0"))
    if op == "blank_lines":
        return text.replace("\n", "\n\n")
    if op == "wrap72":
        return _wrap_keeping_code(text, code_raw, 72)
    if op == "wrap40":
        return _wrap_keeping_code(text, code_raw, 40)
    if op == "zero_width":
        # Some senders pad codes with zero-width characters to stop phone-number auto-linking.
        if code_raw and code_raw in text:
            return text.replace(code_raw, f"\u200b{code_raw}\u200b")
        return text.replace(" ", " \u200b", 3)
    raise ValueError(f"unknown whitespace op: {op}")
