"""Offline buffered-message benchmark. Run with PYTHONPATH=src python3 -B verify/emlx.py."""

import statistics
import timeit
import tracemalloc
from unittest.mock import patch

from otpsieve.mailbox import get_message


class BufferedInbox:
    def __init__(self, raw: bytes) -> None:
        self.reply = ("OK", [(b"1 (BODY[]", raw)])

    def uid(self, *args: str) -> tuple[str, list[tuple[bytes, bytes]]]:
        return self.reply

    def logout(self) -> None:
        pass


def measure(raw: bytes, label: str, number: int) -> None:
    inbox = BufferedInbox(raw)

    def fetch() -> None:
        message = get_message("imaps://example.invalid", "uid:1")
        assert message.raw is raw and message.date and message.date.year == 2026

    with patch("otpsieve.mailbox.imap_connect", lambda url: (inbox, "INBOX")):
        fetch()
        samples = timeit.repeat(fetch, number=number, repeat=7)
        tracemalloc.start()
        try:
            fetch()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    print(f"{label}: {statistics.median(samples) * 1e6 / number:.2f} us/call, {peak:,} B peak")


if __name__ == "__main__":
    headers = (b"Date: Tue, 1 Dec 2026 00:00:00 +0000\r\n"
               b"From: news@example.invalid\r\nSubject: Newsletter\r\n\r\n")
    for size, count in ((64, 100), (16 * 1024 * 1024, 3)):
        mail = headers + b"x" * size
        measure(mail, f"ordinary {size} B body", count)
        measure(b"%d\n" % len(mail) + mail + b"<plist/>", f"emlx {size} B body", count)
