"""Read raw messages from a local export or an IMAP account. Read-only: nothing is moved, flagged or deleted.

Sources:
- a single ``.eml`` / ``.emlx`` file, or a directory of them (searched recursively; Apple Mail
  keeps ``~/Library/Mail/V*/**/*.emlx``)
- an ``mbox`` file (Gmail Takeout, Thunderbird)
- a ``Maildir`` directory
- ``imaps://user@host[:port][/folder]``. The password comes from ``OTPSIEVE_IMAP_PASSWORD``
  (use an app password), never from the command line.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import imaplib
import mailbox
import os
import re
import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

__all__ = ["Message", "iter_messages", "imap_connect", "imap_recent", "latest_code", "since_seconds"]

IMAP_HOSTS = {
    "gmail": "imap.gmail.com",
    "fastmail": "imap.fastmail.com",
    "icloud": "imap.mail.me.com",
    "outlook": "outlook.office365.com",
    "yahoo": "imap.mail.yahoo.com",
}


@dataclass(frozen=True)
class Message:
    """One raw message. ``ref`` identifies it within its source (path, mbox index or IMAP UID)."""

    ref: str
    raw: bytes
    date: dt.datetime | None = None


def since_seconds(spec: str) -> int:
    """``"90s"``, ``"15m"``, ``"2h"``, ``"30d"`` -> seconds."""
    m = re.fullmatch(r"(\d+)([smhd])", spec.strip())
    if not m:
        raise ValueError(f"bad duration {spec!r}: use e.g. 90s, 15m, 2h, 30d")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _date_of(raw: bytes) -> dt.datetime | None:
    m = re.search(rb"^Date:[ \t]*(.+)$", raw[:20000], re.M | re.I)
    if not m:
        return None
    try:
        d = email.utils.parsedate_to_datetime(m.group(1).decode("latin-1").strip())
    except (TypeError, ValueError, IndexError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.UTC)


def _files(root: Path) -> Iterator[Message]:
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.suffix.lower() in (".eml", ".emlx"))
    for p in paths:
        raw = p.read_bytes()
        yield Message(str(p), raw, _date_of(raw))


def iter_messages(source: str, *, since: int | None = None, limit: int | None = None) -> Iterator[Message]:
    """Messages from ``source``, newest-first for IMAP, file order otherwise. ``since`` is in seconds."""
    cutoff = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=since) if since else None
    if source.startswith(("imap://", "imaps://")):
        yield from imap_recent(source, since=since or 30 * 86400, limit=limit)
        return
    path = Path(source).expanduser()
    if path.is_dir() and (path / "cur").is_dir() and (path / "new").is_dir():
        box: mailbox.Mailbox = mailbox.Maildir(str(path), create=False)
        items: Iterator[Message] = (Message(str(k), m.as_bytes(), _date_of(m.as_bytes())) for k, m in box.items())
    elif path.is_file() and path.suffix.lower() not in (".eml", ".emlx"):
        box = mailbox.mbox(str(path), create=False)
        items = (Message(f"mbox:{k}", m.as_bytes(), _date_of(m.as_bytes())) for k, m in box.items())
    elif path.exists():
        items = _files(path)
    else:
        raise FileNotFoundError(source)
    n = 0
    for msg in items:
        if cutoff and msg.date and msg.date < cutoff:
            continue
        yield msg
        n += 1
        if limit and n >= limit:
            return


def imap_connect(url: str) -> tuple[imaplib.IMAP4_SSL, str]:
    """Log in read-only. ``url``: ``imaps://user@host[:port][/folder]``; host may be a short name
    from ``IMAP_HOSTS`` (``imaps://me@gmail.com@gmail``)."""
    u = urlparse(url)
    if u.scheme != "imaps":
        raise ValueError("only imaps:// (TLS) is supported")
    # user@host where the user itself may contain "@": split on the last one
    netloc = u.netloc
    user, _, hostport = netloc.rpartition("@")
    host, _, port = hostport.partition(":")
    host = IMAP_HOSTS.get(host, host)
    password = os.environ.get("OTPSIEVE_IMAP_PASSWORD")
    if not user or not password:
        raise ValueError("need imaps://user@host and OTPSIEVE_IMAP_PASSWORD (an app password)")
    conn = imaplib.IMAP4_SSL(host, int(port or 993), ssl_context=ssl.create_default_context(), timeout=60)
    conn.login(unquote(user), password)
    folder = unquote(u.path.lstrip("/")) or "INBOX"
    typ, _ = conn.select(f'"{folder}"', readonly=True)
    if typ != "OK":
        conn.logout()
        raise ValueError(f"cannot open folder {folder!r}")
    return conn, folder


def imap_recent(url: str, *, since: int, limit: int | None = None) -> Iterator[Message]:
    """Messages received in the last ``since`` seconds, newest first, fetched with BODY.PEEK (stays unread)."""
    conn, _ = imap_connect(url)
    try:
        day = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=since)).strftime("%d-%b-%Y")
        typ, data = conn.uid("SEARCH", None, f"SINCE {day}")  # type: ignore[arg-type]
        uids = data[0].split() if typ == "OK" and data and data[0] else []
        cutoff = time.time() - since
        n = 0
        for uid in reversed(uids):
            typ, parts = conn.uid("FETCH", uid.decode(), "(INTERNALDATE BODY.PEEK[])")
            if typ != "OK" or not parts or not isinstance(parts[0], tuple):
                continue
            meta, raw = parts[0][0], parts[0][1]
            got = imaplib.Internaldate2tuple(meta)
            when = dt.datetime.fromtimestamp(time.mktime(got), dt.UTC) if got else _date_of(raw)
            if when and when.timestamp() < cutoff:
                continue
            yield Message(f"uid:{uid.decode()}", raw, when)
            n += 1
            if limit and n >= limit:
                return
    finally:
        try:
            conn.logout()
        except (imaplib.IMAP4.error, OSError):
            pass


def _from_domain(raw: bytes) -> str:
    m = re.search(rb"^From:[ \t]*(.+(?:\r?\n[ \t].+)*)$", raw[:20000], re.M | re.I)
    if not m:
        return ""
    addr = email.utils.parseaddr(m.group(1).decode("latin-1"))[1]
    return addr.rpartition("@")[2].lower()


def latest_code(url: str, *, since: int = 300, wait: int = 0, sender: str | None = None,
                poll: int = 5, include_links: bool = False) -> dict[str, object]:
    """Newest message in the IMAP folder with a code (or, with ``include_links``, a sign-in link).

    ``since``: how far back to look (seconds). ``wait``: keep polling up to this many seconds for
    one to arrive. ``sender``: only messages whose From domain ends with this (``github.com``).
    Returns the result dict plus ``from_domain`` and ``received``; ``code`` is None if nothing came.
    """
    from . import extract_eml  # local import: mailbox is usable without the extractor loaded

    deadline = time.monotonic() + max(0, wait)
    started = time.time()
    while True:
        window = since + int(time.time() - started)
        for msg in imap_recent(url, since=window, limit=50):
            domain = _from_domain(msg.raw)
            if sender and not (domain == sender.lower() or domain.endswith("." + sender.lower())):
                continue
            res = extract_eml(msg.raw, include_links=include_links)
            if res.code or res.links:
                out: dict[str, object] = dict(res.to_dict())
                out["from_domain"] = domain
                out["received"] = msg.date.isoformat() if msg.date else None
                return out
        if time.monotonic() >= deadline:
            return {"code": None, "raw_code": None, "confidence": None, "auth_context": False, "links": [],
                    "from_domain": None, "received": None}
        time.sleep(min(poll, max(1.0, deadline - time.monotonic())))
