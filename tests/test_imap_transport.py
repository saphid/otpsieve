import imaplib
import io
import unittest
from unittest.mock import patch

from otpsieve.mailbox import iter_messages
from verify.imap_transport import Newsletters


class TestBulkTransport(unittest.TestCase):
    def read(self, server, limit=None):
        with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
            return list(iter_messages("imaps://offline.invalid", since=600, limit=limit))

    def test_reverse_responses_and_trailing_uid(self):
        server = Newsletters()
        messages = self.read(server)
        self.assertEqual([m.ref for m in messages], [f"uid:{i}" for i in range(100, 0, -1)])
        for msg in messages:
            self.assertIn(b"newsletter " + msg.ref[4:].encode() + b"\r", msg.raw)
        self.assertLessEqual(server.fetches, 8)
        self.assertTrue(server.closed)

    def test_disconnect(self):
        server = Newsletters(drop=2)
        with self.assertRaises(imaplib.IMAP4.abort):
            self.read(server)
        self.assertTrue(server.closed)
        self.assertEqual(server.fetches, 2)

    def test_rejected_batches_switch_to_single_fetch(self):
        for stage in ("RFC822.SIZE", "BODY.PEEK"):
            for bad in (True, False):
                with self.subTest(stage=stage, bad=bad):
                    server = Newsletters(55)
                    original = server.uid

                    def reject(command, *args, stage=stage, bad=bad, original=original):
                        if command == "FETCH" and "," in args[0] and stage in args[1]:
                            if bad:
                                raise imaplib.IMAP4.error("UID command error: BAD unsupported")
                            return "NO", [None]
                        return original(command, *args)

                    with patch.object(server, "uid", side_effect=reject) as calls:
                        self.assertEqual(len(self.read(server)), 55)
                        self.assertEqual(len(calls.call_args_list), 57 + (stage == "BODY.PEEK"))
                    self.assertTrue(server.closed)

    def test_cutoff_and_missing_body_only_refetch_remaining(self):
        server = Newsletters(6)
        original = server.uid

        def partial(command, *args):
            if args[0] == "6,5,4" and "PEEK" in args[1]:
                return "OK", [
                    (b'1 (UID 5 INTERNALDATE "18-Dec-2099 10:00:00 +0000" BODY[] {1}', b"B"), b")",
                    (b"2 (BODY[] {1}", b"C"), b' INTERNALDATE "18-Dec-2001 10:00:00 +0000" UID 6)',
                ]
            return original(command, *args)

        with patch.object(server, "uid", side_effect=partial) as calls:
            messages = self.read(server, limit=3)
        self.assertEqual([m.ref for m in messages], ["uid:5", "uid:4", "uid:3"])
        self.assertEqual(messages[0].raw, b"B")
        self.assertEqual([c.args[1] for c in calls.call_args_list[1:]], ["6,5,4", "6,5,4", "4", "3"])

    def test_byte_budget_and_oversized_message(self):
        for size in (400_000, 1_100_000):
            server = Newsletters(5, size=size)
            with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
                self.assertEqual(sum(1 for _ in iter_messages("imaps://offline.invalid")), 5)
            self.assertLessEqual(server.max_bytes, max(size, 1024 * 1024))

    def test_limit_one_and_early_close(self):
        server = Newsletters()
        self.assertEqual(self.read(server, limit=1)[0].ref, "uid:100")
        self.assertEqual(server.fetches, 1)
        server = Newsletters()
        with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
            messages = iter_messages("imaps://offline.invalid")
            next(messages)
            messages.close()
        self.assertTrue(server.closed)
        self.assertEqual(server.fetches, 2)

    def test_incomplete_sizes_isolate_unknown_body(self):
        server = Newsletters(4)
        original = server.uid

        def missing_size(command, *args):
            if command == "FETCH" and "RFC822.SIZE" in args[1]:
                return "OK", [b"1 (RFC822.SIZE 512 UID 1)", b"3 (UID 3 RFC822.SIZE 512)",
                              b"4 (UID 4 RFC822.SIZE 512)"]
            return original(command, *args)

        with patch.object(server, "uid", side_effect=missing_size) as calls:
            self.assertEqual(len(self.read(server)), 4)
        self.assertEqual([c.args[1] for c in calls.call_args_list[2:]], ["4,3", "2", "1"])

    def test_empty_search_and_transport_error(self):
        server = Newsletters(0)
        self.assertEqual(self.read(server), [])
        self.assertEqual(server.fetches, 0)
        self.assertTrue(server.closed)
        for error in (TimeoutError(), imaplib.IMAP4.error("unexpected response")):
            server = Newsletters()
            with patch.object(server, "uid", side_effect=[("OK", [server.search]), error]), \
                    self.assertRaises(type(error)):
                self.read(server)
            self.assertTrue(server.closed)


class WireMailbox(imaplib.IMAP4):
    """Script only the I/O. imaplib builds commands and parses the actual wire bytes."""

    def __init__(self, *replies):
        self.commands = []
        self.replies = iter([
            b"* CAPABILITY IMAP4rev1\r\n@ OK ready\r\n",
            b"* 2 EXISTS\r\n@ OK selected\r\n",
            b"* SEARCH 11 22\r\n@ OK found\r\n",
            *replies,
            b"* BYE closing\r\n@ OK done\r\n",
        ])
        super().__init__()
        self.select(readonly=True)

    def open(self, *args):
        self.stream = io.BytesIO(b"* PREAUTH offline\r\n")

    def send(self, data):
        tag, command = data.rstrip().split(b" ", 1)
        self.commands.append(command)
        self.stream = io.BytesIO(next(self.replies).replace(b"@", tag))

    def read(self, size):
        return self.stream.read(size)

    def readline(self):
        return self.stream.readline()

    def shutdown(self):
        self.stream.close()


class TestWireTransport(unittest.TestCase):
    sizes = b"* 1 FETCH (UID 11 RFC822.SIZE 1)\r\n* 2 FETCH (RFC822.SIZE 1 UID 22)\r\n@ OK sizes\r\n"
    first = b'* 1 FETCH (UID 11 INTERNALDATE "18-Dec-2099 10:00:00 +0000" BODY[] {1}\r\nA)\r\n'
    second = b'* 2 FETCH (BODY[] {1}\r\nB INTERNALDATE "19-Dec-2099 10:00:00 +0000" UID 22)\r\n'

    def read(self, server):
        with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
            return list(iter_messages("imaps://offline.invalid", since=600))

    def test_literal_order_and_dates(self):
        server = WireMailbox(self.sizes, self.first + self.second + b"@ OK bodies\r\n")
        messages = self.read(server)
        self.assertEqual([(m.ref, m.raw, m.date.day) for m in messages], [("uid:22", b"B", 19), ("uid:11", b"A", 18)])
        self.assertEqual(server.commands[-2], b"UID FETCH 22,11 (UID INTERNALDATE BODY.PEEK[])")
        self.assertTrue(server.stream.closed)

    def test_partial_rejection_does_not_leak_into_next_fetch(self):
        for status in (b"NO", b"BAD"):
            with self.subTest(status=status):
                server = WireMailbox(self.sizes, self.first + b"@ " + status + b" refused\r\n",
                                     self.second + b"@ OK one\r\n", self.first + b"@ OK two\r\n")
                messages = self.read(server)
                self.assertEqual([(m.ref, m.raw) for m in messages], [("uid:22", b"B"), ("uid:11", b"A")])
                self.assertEqual(messages[0].date.day, 19)
                self.assertTrue(server.stream.closed)

    def test_eof_during_fetch_and_logout(self):
        server = WireMailbox(self.sizes, b"* 1 FETCH (BODY[] {3}\r\nA", b"")
        with self.assertRaises(imaplib.IMAP4.abort):
            self.read(server)
        self.assertEqual(server.commands[-1], b"LOGOUT")
        self.assertTrue(server.stream.closed)

    def test_rejected_literal_cannot_resurrect_vanished_uid(self):
        server = WireMailbox(self.sizes, self.second + b"@ NO refused\r\n",
                             b"@ OK vanished\r\n", self.first + b"@ OK one\r\n")
        self.assertEqual([m.ref for m in self.read(server)], ["uid:11"])

    def test_single_lookup_skips_metadata(self):
        server = WireMailbox(self.second + b"@ OK one\r\n")
        with patch("otpsieve.mailbox.imap_connect", return_value=(server, "INBOX")):
            message, = iter_messages("imaps://offline.invalid", limit=1)
        self.assertEqual((message.ref, message.raw), ("uid:22", b"B"))
        self.assertEqual(server.commands[3:], [b"UID FETCH 22 (INTERNALDATE BODY.PEEK[])", b"LOGOUT"])
