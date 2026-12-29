import tracemalloc
import unittest

from otpsieve import _strip_emlx


class EmlxTests(unittest.TestCase):
    def test_count_line(self) -> None:
        for raw, expected in (
            (b" \t\v\f000000000003 \r\nabc<plist/>", b"abc"),
            (b" " * 5000 + b"2\n\xc3\xa9<plist/>", b"\xc3\xa9"),
            (b"0\n<plist/>", b""),
            (b"999999999999\nshort", b"short"),
            (b"3\n", b""),
        ):
            with self.subTest(prefix=raw[:20]):
                self.assertEqual(_strip_emlx(raw), expected)

    def test_no_valid_count(self) -> None:
        for raw in (b"", b"123", b"\r\nabc", b"+3\nabc", b"1 2\nabc", b"0000000000003\nabc",
                    b"9" * 5000 + b"\nabc", b"Subject: Hello\n\nbody"):
            with self.subTest(prefix=raw[:20]):
                self.assertIs(_strip_emlx(raw), raw)

    @unittest.skipIf(tracemalloc.is_tracing(), "requires its own allocation trace")
    def test_ordinary_message_does_not_copy_body(self) -> None:
        raw = b"Subject: Newsletter\r\n\r\n" + b"x" * (256 * 1024)
        tracemalloc.start()
        try:
            result = _strip_emlx(raw)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIs(result, raw)
        self.assertLess(peak, len(raw) // 2)
