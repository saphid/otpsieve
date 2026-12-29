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
import email.message
import email.parser
import email.utils
import imaplib
import mailbox
import os
import re
import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from urllib.parse import unquote, urlparse

__all__ = ["Message", "get_message", "iter_messages", "imap_connect", "imap_recent", "latest_code", "since_seconds"]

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
    """``"120"`` or ``"90s"``, ``"15m"``, ``"2h"``, ``"30d"`` -> seconds."""
    m = re.fullmatch(r"(\d+)([smhd]?)", spec.strip())
    if not m:
        raise ValueError(f"bad duration {spec!r}: use e.g. 120, 90s, 15m, 2h, 30d")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


_HEADER_END = re.compile(rb"\r?\n\r?\n")
_HEADER_PROBE = 8 * 1024


def _headers(raw: bytes) -> email.message.Message:
    """Only the header block: a "From:" line in the body must never count as the sender."""
    from . import _strip_emlx  # Apple Mail .emlx starts with a byte-count line

    raw = _strip_emlx(raw)
    end = _HEADER_END.search(raw)
    return email.parser.BytesHeaderParser().parsebytes(raw[: end.end()] if end else raw)


def _date_of(raw: bytes) -> dt.datetime | None:
    return _header_date(_headers(raw))


def _header_date(headers: email.message.Message) -> dt.datetime | None:
    value = headers.get("Date")
    if not value:
        return None
    try:
        d = email.utils.parsedate_to_datetime(str(value).strip())
    except (TypeError, ValueError, IndexError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.UTC)


def _files(root: Path, ref: str | None, cutoff: dt.datetime | None) -> Iterator[Message]:
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.suffix.lower() in (".eml", ".emlx"))
    for p in paths:
        if ref is not None and str(p) != ref:
            continue
        with p.open("rb", buffering=0) as fh:
            prefix = fh.read(_HEADER_PROBE) if cutoff else b""
            have_headers = _HEADER_END.search(prefix) is not None
            date = _date_of(prefix) if have_headers else None
            if cutoff and date and date < cutoff:
                continue
            raw = prefix + fh.read()
        yield Message(str(p), raw, date if have_headers else _date_of(raw))


def _dated_maildir_message(box: mailbox.Maildir, key: str, cutoff: dt.datetime) -> mailbox.Message | None:
    try:
        fh = box.get_file(key)
    except KeyError:
        return None
    with fh:
        prefix = fh.read(_HEADER_PROBE)
        if len(prefix) < _HEADER_PROBE:
            return mailbox.MaildirMessage(prefix)
        if end := _HEADER_END.search(prefix):
            headers = email.parser.BytesHeaderParser().parsebytes(prefix[:end.end()])
            date = _header_date(headers)
            if date and date < cutoff:
                return None
        fh.seek(0)
        return mailbox.MaildirMessage(fh)


def _box_messages(box: mailbox.Mailbox, prefix: str, ref: str | None, cutoff: dt.datetime | None) -> Iterator[Message]:
    for key in box.iterkeys():
        name = f"{prefix}{key}"
        if ref is not None and name != ref:
            continue
        if cutoff and isinstance(box, mailbox.Maildir):
            message = _dated_maildir_message(box, key, cutoff)
        else:
            message = box.get(key)
        if message is None:
            continue
        raw = message.as_bytes()
        yield Message(name, raw, _date_of(raw))


def iter_messages(source: str, *, since: int | None = None, limit: int | None = None) -> Iterator[Message]:
    """Messages from ``source``, newest-first for IMAP, file order otherwise. ``since`` is in seconds."""
    if source.startswith(("imap://", "imaps://")):
        yield from _recent(source, since or 30 * 86400, limit, bulk=limit != 1)
        return
    yield from _iter_local(source, since=since, limit=limit)


def _iter_local(source: str, *, since: int | None = None, limit: int | None = None,
                ref: str | None = None) -> Iterator[Message]:
    cutoff = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=since) if since else None
    path = Path(source).expanduser()
    box: mailbox.Mailbox | None = None
    if path.is_dir() and (path / "cur").is_dir() and (path / "new").is_dir():
        box = mailbox.Maildir(str(path), create=False)
        items = _box_messages(box, "", ref, cutoff)
    elif path.is_file() and path.suffix.lower() not in (".eml", ".emlx"):
        box = mailbox.mbox(str(path), create=False)
        items = _box_messages(box, "mbox:", ref, cutoff)
    elif path.exists():
        items = _files(path, ref, cutoff)
    else:
        raise FileNotFoundError(source)
    try:
        n = 0
        for msg in items:
            if cutoff and msg.date and msg.date < cutoff:
                continue
            yield msg
            n += 1
            if limit and n >= limit:
                return
    finally:
        if box is not None:
            box.close()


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
    try:
        if any(ord(c) < 32 or ord(c) == 127 for c in folder):
            raise ValueError("folder name has control characters")
        encoded = _imap_utf7(folder)
        quoted = '"' + encoded.replace("\\", "\\\\").replace('"', '\\"') + '"'
        typ, _ = conn.select(quoted, readonly=True)
        if typ != "OK":
            raise ValueError(f"cannot open folder {folder!r}")
    except BaseException:
        try:
            conn.logout()
        except (imaplib.IMAP4.error, OSError):
            pass
        raise
    return conn, folder


def _imap_utf7(name: str) -> str:
    """IMAP modified UTF-7 (RFC 3501 5.1.3) for non-ASCII folder names such as "Verificación"."""
    import base64

    out: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            b64 = base64.b64encode("".join(buf).encode("utf-16-be")).decode().rstrip("=").replace("/", ",")
            out.append("&" + b64 + "-")
            buf.clear()

    for ch in name:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def _reverse_uids(search: bytes) -> Iterator[str]:
    # imaplib already buffers SEARCH. Avoid a second mailbox-sized list of bytes objects.
    end = len(search)
    while end > 0:
        start = search.rfind(b" ", 0, end) + 1
        uid = search[start:end]
        if uid.isdigit():
            yield uid.decode()
        end = start - 1


def _bulk_fetch(conn: imaplib.IMAP4_SSL, ids: list[str], fields: str) -> list[bytes | tuple[bytes, bytes]] | None:
    try:
        status, parts = conn.uid("FETCH", ",".join(ids), fields)
    except imaplib.IMAP4.abort:
        raise
    except imaplib.IMAP4.error as exc:
        # imaplib raises for tagged BAD, but returns tagged NO.
        if "command error: BAD" not in str(exc):
            raise
    else:
        if status == "OK":
            return parts
    # A tagged NO or BAD leaves partial FETCH responses queued in imaplib.
    # Discard them before retrying individual UIDs.
    conn.response("FETCH")
    return None


def _body_groups(ids: list[str], sizes: dict[str, int]) -> Iterator[list[str]]:
    # imaplib buffers every literal until FETCH completes. Oversized messages go alone.
    budget = 1024 * 1024
    group: list[str] = []
    total = 0
    for uid in ids:
        size = sizes.get(uid, budget + 1)
        if group and total + size > budget:
            yield group
            group, total = [], 0
        group.append(uid)
        total += size
    if group:
        yield group


def _bodies(parts: list[bytes | tuple[bytes, bytes]]) -> dict[str, tuple[bytes, bytes]]:
    bodies = {}
    for i, part in enumerate(parts):
        if not isinstance(part, tuple):
            continue
        meta, raw = part
        # imaplib splits the FETCH record at the literal. UID and INTERNALDATE
        # can be on either side. Never associate a body by response order.
        tail = parts[i + 1] if i + 1 < len(parts) else None
        if isinstance(tail, bytes) and tail.startswith(b" "):
            meta += tail
        match = re.search(rb"\bUID (\d+)\b", meta, re.I)
        if match:
            bodies[match[1].decode()] = (meta, raw)
    return bodies


def _sizes(conn: imaplib.IMAP4_SSL, ids: list[str]) -> dict[str, int]:
    sizes = {}
    for line in _bulk_fetch(conn, ids, "(UID RFC822.SIZE)") or ():
        if isinstance(line, bytes):
            uid = re.search(rb"\bUID (\d+)\b", line, re.I)
            size = re.search(rb"\bRFC822\.SIZE (\d+)\b", line, re.I)
            if uid and size:
                sizes[uid[1].decode()] = int(size[1])
    return sizes


def _fetch_one(conn: imaplib.IMAP4_SSL, uid: str, *, bulk: bool) -> tuple[bytes, bytes] | None:
    typ, parts = conn.uid("FETCH", uid, "(INTERNALDATE BODY.PEEK[])")
    if bulk and typ == "OK" and parts:
        return _bodies(parts).get(uid)
    if typ == "OK" and parts and isinstance(parts[0], tuple):
        return parts[0][0], parts[0][1]
    return None


def _fetch_recent(conn: imaplib.IMAP4_SSL, search: bytes, cutoff: float,
                  limit: int | None, bulk: bool) -> Iterator[Message]:
    batching = bulk
    uids = _reverse_uids(search)
    remaining = max(1, limit) if limit else None
    while True:
        count = min(50, remaining or 50) if batching else 1
        ids = list(islice(uids, count))
        if not ids:
            return
        sizes = _sizes(conn, ids) if len(ids) > 1 else {}
        if not sizes:
            batching = False
        for group in _body_groups(ids, sizes):
            bodies = {}
            if batching and len(group) > 1:
                parts = _bulk_fetch(conn, group, "(UID INTERNALDATE BODY.PEEK[])")
                if parts is None:
                    batching = False
                else:
                    bodies = _bodies(parts)
                    del parts
            for uid in group:
                fetched = bodies.pop(uid, None) or _fetch_one(conn, uid, bulk=bulk)
                if fetched is None:
                    continue
                meta, raw = fetched
                got = imaplib.Internaldate2tuple(meta)
                when = dt.datetime.fromtimestamp(time.mktime(got), dt.UTC) if got else _date_of(raw)
                if when and when.timestamp() < cutoff:
                    continue
                yield Message(f"uid:{uid}", raw, when)
                if remaining is not None:
                    remaining -= 1
                    if not remaining:
                        return


def imap_recent(url: str, *, since: int, limit: int | None = None) -> Iterator[Message]:
    """Messages received in the last ``since`` seconds, newest first, fetched with BODY.PEEK (stays unread)."""
    yield from _recent(url, since, limit, bulk=False)


def _recent(url: str, since: int, limit: int | None, *, bulk: bool) -> Iterator[Message]:
    conn, _ = imap_connect(url)
    try:
        day = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=since)).strftime("%d-%b-%Y")
        typ, data = conn.uid("SEARCH", None, f"SINCE {day}")  # type: ignore[arg-type]
        search = data[0] if typ == "OK" and data and data[0] else b""
        cutoff = time.time() - since
        yield from _fetch_recent(conn, search, cutoff, limit, bulk)
    finally:
        try:
            conn.logout()
        except (imaplib.IMAP4.error, OSError):
            if bulk:
                # logout() can raise before it reaches shutdown() on a broken connection.
                try:
                    conn.shutdown()
                except OSError:
                    pass


def _from_domain(raw: bytes) -> str:
    """Sender domain from the From header ("" when there is no address with an @)."""
    value = _headers(raw).get("From")
    if not value:
        return ""
    addr = email.utils.parseaddr(str(value))[1]
    return addr.rsplit("@", 1)[1].lower().strip(">") if "@" in addr else ""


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


def get_message(source: str, ref: str) -> Message:
    """One message by the ``ref`` an earlier listing gave it (any age)."""
    if source.startswith(("imap://", "imaps://")):
        m = re.fullmatch(r"uid:(\d+)", ref)
        if not m:
            raise KeyError(ref)
        conn, _ = imap_connect(source)
        try:
            typ, parts = conn.uid("FETCH", m.group(1), "(BODY.PEEK[])")
            if typ != "OK" or not parts or not isinstance(parts[0], tuple):
                raise KeyError(ref)
            raw = parts[0][1]
            return Message(ref, raw, _date_of(raw))
        finally:
            try:
                conn.logout()
            except (imaplib.IMAP4.error, OSError):
                pass
    for msg in _iter_local(source, ref=ref):
        return msg
    raise KeyError(ref)
