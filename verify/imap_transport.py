"""Offline transport probe, run from the checkout.

    PYTHONPATH=src python -m verify.imap_transport
    baseline=$(mktemp -d)
    git archive 2c58521 src | tar -x -C "$baseline"
    PYTHONPATH="$baseline/src" python -m verify.imap_transport

Peak Python allocations exclude the prebuilt SEARCH reply. The fake rejects
responses above one MiB of literals (a single larger message is allowed).
"""

import imaplib
import time
import tracemalloc
from unittest.mock import patch

from otpsieve.mailbox import iter_messages


class Newsletters:
    def __init__(self, count=100, delay=0.0, size=512, drop=None):
        self.search = b" ".join(str(i).encode() for i in range(1, count + 1))
        self.delay, self.size, self.drop = delay, size, drop
        self.fetches = self.searches = self.max_bytes = 0
        self.closed = False

    def uid(self, command, *args):
        time.sleep(self.delay)
        if command == "SEARCH":
            self.searches += 1
            return "OK", [self.search]
        self.fetches += 1
        if self.fetches == self.drop:
            raise imaplib.IMAP4.abort("synthetic disconnect")
        ids, fields = args
        parts = []
        total = 0
        for uid in reversed(ids.split(",")):
            if "RFC822.SIZE" in fields:
                parts.append(f"1 (UID {uid} RFC822.SIZE {self.size})".encode())
                continue
            assert "BODY.PEEK[]" in fields
            if total and total + self.size > 1024 * 1024:
                raise MemoryError("synthetic response budget exceeded")
            raw = f"Subject: Weekly newsletter {uid}\r\n\r\nGarden news".encode().ljust(self.size)
            total += len(raw)
            meta = b'1 (INTERNALDATE "18-Dec-2099 10:00:00 +0000" BODY[] {%d}' % len(raw)
            parts.extend([(meta, raw), f" UID {uid})".encode()])
        self.max_bytes = max(self.max_bytes, total)
        return "OK", parts

    def response(self, code):
        return code, [None]

    def logout(self):
        self.closed = True


def probe(name, count, limit=None, **kwargs):
    server = Newsletters(count, **kwargs)
    seen = 0
    with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
        tracemalloc.start()
        start = time.perf_counter()
        try:
            for msg in iter_messages("imaps://offline.invalid", limit=limit):
                assert msg.ref == f"uid:{count - seen}"
                assert msg.raw.startswith(f"Subject: Weekly newsletter {count - seen}\r".encode())
                seen += 1
        except imaplib.IMAP4.abort:
            assert server.drop and server.fetches == server.drop
        else:
            assert not server.drop and seen == (limit or count)
        elapsed = time.perf_counter() - start
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    assert server.closed and server.searches == 1
    print(f"{name}: {seen} messages, {server.fetches} FETCH, {elapsed:.4f}s, "
          f"peak {peak / 1048576:.2f} MiB, max response bodies {server.max_bytes} B")


if __name__ == "__main__":
    probe("100 at 5ms", 100, delay=0.005)
    probe("slow at 25ms", 20, delay=0.025)
    probe("large search", 100_000, limit=10)
    probe("large bodies", 12, size=1048576)
    probe("drop", 100, delay=0.005, drop=2)
