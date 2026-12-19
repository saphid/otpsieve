"""HTML email body to plain text, keeping https:// link targets. Single pass, linear time.

The two regexes below define what is stripped and how links render; the scanners apply them
without the quadratic rescans a plain ``re.sub`` does on unclosed tags.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable

__all__ = ["html_to_text"]

_HTML_STRIP_BLOCK_RE = re.compile(
    r"<(?:style|script|head)\b[^>]*>[\s\S]*?</(?:style|script|head)\s*>|<!--[\s\S]*?-->",
    re.I,
)
_HTML_ANCHOR_RE = re.compile(
    r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>([\s\S]*?)</a\s*>""",
    re.I,
)
_HTML_BREAK_RE = re.compile(
    r"<br\s*/?>|</(?:p|div|tr|td|th|li|h[1-6]|section|article|header|footer|blockquote)\s*>",
    re.I,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_LOOKS_LIKE_HTML_RE = re.compile(r"<(?:!doctype\s+html|html|head|body|table|div|p|br|span|a)\b", re.I)
# The two regexes above define what is stripped and how links render; the scanners below apply
# them in linear time. Run as plain `.sub`, an opening with no closer after it ("<style>" x 7000,
# '<a href="x" ' x 2500 + "</a>") is rescanned to the end from every later opening, which took
# seconds to minutes on a single crafted email.
_HTML_BLOCK_OPEN_RE = re.compile(r"<(?:style|script|head)\b|<!--", re.I)
_HTML_BLOCK_CLOSE_RE = re.compile(r"</(?:style|script|head)\s*>", re.I)
_HTML_ANCHOR_OPEN_RE = re.compile(r"<a\b", re.I)
_HTML_HREF_RE = re.compile(r"\bhref\s*=\s*", re.I)
_HTML_HREF_VALUE_RE = re.compile(r"\"([^\"]+)\"|'([^']+)'")
_HTML_ANCHOR_CLOSE_RE = re.compile(r"</a\s*>", re.I)


def _strip_html_blocks(text: str) -> str:
    """Same result as `_HTML_STRIP_BLOCK_RE.sub("\\n", text)`, in one pass."""
    out: list[str] = []
    pos = 0
    search_from = 0
    blocks_possible = comments_possible = True
    while blocks_possible or comments_possible:
        m = _HTML_BLOCK_OPEN_RE.search(text, search_from)
        if m is None:
            break
        end = -1
        if m.group(0) == "<!--":
            if comments_possible:
                close = text.find("-->", m.end())
                if close < 0:
                    comments_possible = False  # no "-->" after here, so no later comment closes either
                else:
                    end = close + 3
        elif blocks_possible:
            gt = text.find(">", m.end())
            closer = _HTML_BLOCK_CLOSE_RE.search(text, gt + 1) if gt >= 0 else None
            if closer is None:
                blocks_possible = False
            else:
                end = closer.end()
        if end < 0:
            search_from = m.start() + 1
            continue
        out.append(text[pos:m.start()])
        out.append("\n")
        pos = search_from = end
    out.append(text[pos:])
    return "".join(out)


def _strip_html_tags(text: str) -> str:
    """Same result as `_HTML_TAG_RE.sub(" ", text)`: each "<" runs to the next ">" (a lone "<" with no
    ">" after it ends the search instead of rescanning the rest of the text)."""
    out: list[str] = []
    pos = 0
    search_from = 0
    while True:
        lt = text.find("<", search_from)
        if lt < 0:
            break
        gt = text.find(">", lt + 1)
        if gt < 0:
            break
        if gt == lt + 1:  # "<>" is not a tag
            search_from = lt + 1
            continue
        out.append(text[pos:lt])
        out.append(" ")
        pos = search_from = gt + 1
    out.append(text[pos:])
    return "".join(out)


def _replace_html_anchors(text: str, repl: Callable[[str, str], str]) -> str:
    """Same matches as `_HTML_ANCHOR_RE` (href, inner text), found in one pass."""
    out: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = _HTML_ANCHOR_OPEN_RE.search(text, search_from)
        if m is None:
            break
        # `[^>]*?` lets the href sit anywhere before the first ">" of the tag.
        first_gt = text.find(">", m.end())
        if first_gt < 0:
            break
        href: str | None = None
        tag_end = -1
        for h in _HTML_HREF_RE.finditer(text, m.end(), first_gt):
            v = _HTML_HREF_VALUE_RE.match(text, h.end())  # a quoted value may run past ">"
            if v is None:
                continue
            href = v.group(1) if v.group(1) is not None else v.group(2)
            tag_end = text.find(">", v.end())
            break
        if href is None:
            # No usable href before this tag's ">": later openings inside the same tag have none either.
            search_from = first_gt + 1
            continue
        closer = _HTML_ANCHOR_CLOSE_RE.search(text, tag_end + 1) if tag_end >= 0 else None
        if closer is None:
            break  # nothing after here can close a link
        out.append(text[pos:m.start()])
        out.append(repl(href, text[tag_end + 1:closer.start()]))
        pos = search_from = closer.end()
    out.append(text[pos:])
    return "".join(out)


def html_to_text(raw_html: str) -> str:
    """Convert HTML email body to readable plain text while preserving https:// hrefs."""
    text = _strip_html_blocks(raw_html or "")

    def _anchor_repl(raw_href: str, raw_inner: str) -> str:
        href = html.unescape(raw_href.strip())
        inner = _strip_html_tags(raw_inner)
        inner = re.sub(r"\s+", " ", html.unescape(inner)).strip()
        if href.lower().startswith("https://"):
            if inner and href not in inner:
                return f"{inner} ({href})"
            return href
        return inner

    text = _replace_html_anchors(text, _anchor_repl)
    text = _HTML_BREAK_RE.sub("\n", text)
    text = _strip_html_tags(text)
    text = html.unescape(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.split("\n")]
    out = "\n".join(lines)
    out = re.sub(r"\n{3,}", "\n\n", out)
    return out.strip()
