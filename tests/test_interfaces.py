"""HTTP API, MCP server, mailbox sources, audit and contribute. All values are invented."""

from __future__ import annotations

import io
import json
import mailbox
import os
import random
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, redirect_stdout
from pathlib import Path
from unittest import mock

from otpsieve import mcp
from otpsieve.audit import audit, show
from otpsieve.cli import main
from otpsieve.contribute import contribute
from otpsieve.server import make_server

CODE = "482913"
LETTERS = "QvZkmx"


def eml(subject: str, body: str, *, sender: str = "no-reply@example.com", html: bool = False) -> bytes:
    ctype = "text/html" if html else "text/plain"
    return (f"From: Example <{sender}>\r\nTo: sam@example.org\r\nSubject: {subject}\r\n"
            f"Date: Fri, 18 Dec 2026 10:00:00 +0000\r\nContent-Type: {ctype}; charset=utf-8\r\n\r\n{body}\r\n").encode()


LOGIN = eml("Your Example sign-in code", f"Hi Sam, your sign-in code is {CODE}. It expires in 10 minutes.")
NOTION = eml("Your temporary login code", f"{LETTERS} Never share this code with anyone.")
ORDER = eml("Your order has shipped", "Order 7731-2290 is on its way. Track parcel 99887766.")
MISSED = eml("Account notice", "Use the code below on the website when asked.\n\nkx7q-9p2 (one-time use)")


@contextmanager
def fixed_redaction_draws() -> Iterator[None]:
    """A random replacement can contain a fragment that a leak assertion looks for."""
    with mock.patch("otpsieve.contribute.secrets") as secrets:
        secrets.SystemRandom.return_value = random.Random(0)
        yield


class TestHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = make_server("127.0.0.1", 0)
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def post(self, data: bytes, ctype: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, object]]:
        req = urllib.request.Request(self.base + "/extract", data=data, method="POST",
                                     headers={"Content-Type": ctype, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_raw_eml_and_json(self) -> None:
        self.assertEqual(self.post(LOGIN, "message/rfc822"), (200, {
            "code": CODE, "raw_code": CODE, "confidence": "high", "auth_context": True, "links": []}))
        status, res = self.post(json.dumps({"subject": "Hello", "body": "Lunch on Friday?"}).encode(), "application/json")
        self.assertEqual((status, res["code"]), (200, None))
        status, res = self.post(json.dumps({"eml": NOTION.decode()}).encode(), "application/json")
        self.assertEqual(res["code"], LETTERS)

    def test_bad_input_and_token(self) -> None:
        self.assertEqual(self.post(b"{not json", "application/json")[0], 400)
        self.assertEqual(self.post(b"[]", "application/json")[0], 400)
        with mock.patch.dict(os.environ, {"OTPSIEVE_TOKEN": "s3cret"}):
            self.assertEqual(self.post(LOGIN, "message/rfc822")[0], 401)
            self.assertEqual(self.post(LOGIN, "message/rfc822", {"Authorization": "Bearer s3cret"})[0], 200)

    def test_healthz(self) -> None:
        with urllib.request.urlopen(self.base + "/healthz", timeout=10) as r:
            self.assertTrue(json.loads(r.read())["ok"])


class TestMcp(unittest.TestCase):
    def rpc(self, *reqs: dict[str, object], garbage: bool = False) -> list[dict[str, object]]:
        out = io.StringIO()
        mcp.run(io.StringIO("".join(json.dumps(r) + "\n" for r in reqs) + ("garbage\n" if garbage else "")), out)
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_handshake_list_call(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OTPSIEVE_IMAP_URL", None)
            init, tools, call, bad, parse_error = self.rpc(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "extract_code", "arguments": {"subject": "Your code", "body": f"Your code is {CODE}"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
                garbage=True,
            )
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")  # type: ignore[index]
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], ["extract_code"])  # type: ignore[index]
        self.assertEqual(call["result"]["structuredContent"]["code"], CODE)  # type: ignore[index]
        self.assertEqual(json.loads(call["result"]["content"][0]["text"])["code"], CODE)  # type: ignore[index]
        self.assertEqual(bad["error"]["code"], -32602)  # type: ignore[index]
        self.assertEqual(parse_error["error"]["code"], -32700)  # type: ignore[index]

    def test_latest_code_only_with_imap_configured(self) -> None:
        url = {"OTPSIEVE_IMAP_URL": "imaps://me@example.com@fastmail"}
        with mock.patch.dict(os.environ, url):
            os.environ.pop("OTPSIEVE_IMAP_PASSWORD", None)
            (no_pw,) = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        with mock.patch.dict(os.environ, {**url, "OTPSIEVE_IMAP_PASSWORD": "pw"}):
            (tools,) = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertNotIn("latest_code", [t["name"] for t in no_pw["result"]["tools"]])  # type: ignore[index]
        self.assertIn("latest_code", [t["name"] for t in tools["result"]["tools"]])  # type: ignore[index]

    def test_bad_arguments_are_tool_errors(self) -> None:
        (res,) = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "extract_code", "arguments": {}}})
        self.assertTrue(res["result"]["isError"])  # type: ignore[index]


class TestSourcesAuditContribute(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp))
        self.msgs = {"login": LOGIN, "notion": NOTION, "order": ORDER, "missed": MISSED}

    def test_folder_mbox_maildir_emlx(self) -> None:
        folder = self.tmp / "eml"
        folder.mkdir()
        for name, raw in self.msgs.items():
            (folder / f"{name}.eml").write_bytes(raw)
        (folder / "apple.emlx").write_bytes(b"%d\n" % len(LOGIN) + LOGIN + b"<?xml version=\"1.0\"?><plist/>")
        box = mailbox.mbox(str(self.tmp / "box.mbox"))
        self.addCleanup(box.close)
        md = mailbox.Maildir(str(self.tmp / "Maildir"))
        for raw in self.msgs.values():
            box.add(mailbox.mboxMessage(raw))
            md.add(mailbox.MaildirMessage(raw))
        box.flush()
        for source, n in ((folder, 5), (self.tmp / "box.mbox", 4), (self.tmp / "Maildir", 4)):
            with self.subTest(source=source.name):
                rep = audit(str(source))
                self.assertEqual(rep["messages"], n)
                self.assertEqual(rep["codes_found"], n - 2)

    def test_audit_skips_unused_html_but_keeps_the_fallback(self) -> None:
        path = self.tmp / "notice.eml"
        plain = b"Your verification code is 482913."
        raw = (b"Subject: Notice\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n"
               b"--b\r\nContent-Type: text/plain\r\n\r\n" + plain + b"\r\n--b\r\n"
               b"Content-Type: text/html\r\n\r\n<p>Your verification code is 73519.</p>\r\n--b--\r\n")
        path.write_bytes(raw)
        with mock.patch("otpsieve.html_to_text", side_effect=AssertionError("unused HTML")):
            self.assertEqual(audit(str(path))["codes_found"], 1)
            self.assertEqual(show(str(path), str(path))["code_shape"], "999999")
        for stub in (b"View online.", b"   "):
            with self.subTest(stub=stub):
                path.write_bytes(raw.replace(plain, stub))
                self.assertEqual(show(str(path), str(path))["code_shape"], "99999")

    def test_audit_limit_stops_before_a_broken_mbox_envelope(self) -> None:
        path = self.tmp / "box.mbox"
        path.write_bytes(
            b"From sender@example.com Fri Dec 18 10:00:00 2026\n" + LOGIN
            + b"\nFrom \xff Fri Dec 18 10:01:00 2026\n" + ORDER
        )
        report = audit(str(path), limit=1)
        self.assertEqual((report["messages"], report["codes_found"]), (1, 1))

    def test_show_skips_unrelated_files_and_rejects_outside_refs(self) -> None:
        folder = self.tmp / "export"
        folder.mkdir()
        (folder / "a.eml").mkdir()
        target = folder / "b.eml"
        target.write_bytes(LOGIN)
        outside = self.tmp / "outside.eml"
        outside.write_bytes(ORDER)
        self.assertEqual(show(str(folder), str(target))["code_shape"], "999999")
        with self.assertRaises(KeyError):
            show(str(folder), str(outside))

    def test_show_skips_a_broken_earlier_mbox_envelope(self) -> None:
        path = self.tmp / "box.mbox"
        path.write_bytes(
            b"From \xff Fri Dec 18 10:00:00 2026\n" + ORDER
            + b"\nFrom sender@example.com Fri Dec 18 10:01:00 2026\n" + LOGIN
        )
        self.assertEqual(show(str(path), "mbox:1")["code_shape"], "999999")
        with self.assertRaises(KeyError):
            show(str(path), "mbox:01")

    def test_since_skips_the_rest_of_an_old_file_after_its_headers(self) -> None:
        path = self.tmp / "old.eml"
        path.touch()
        raw = b"Date: Mon, 01 Jan 2001 00:00:00 +0000\r\n\r\n" + b"x" * 65536
        source = io.BytesIO(raw)
        with mock.patch.object(Path, "open", return_value=nullcontext(source)):
            self.assertEqual(audit(str(path), since=60)["messages"], 0)
        self.assertLess(source.tell(), len(raw))

    def test_since_skips_old_maildir_bodies(self) -> None:
        folder = self.tmp / "Maildir"
        box = mailbox.Maildir(folder)
        self.addCleanup(box.close)
        raw = b"Date: Mon, 01 Jan 2001 00:00:00 +0000\r\n\r\n" + b"x" * 65536
        (folder / "cur" / "old").write_bytes(raw)
        source = io.BytesIO(raw)
        with mock.patch("builtins.open", return_value=source), mock.patch.object(source, "close"):
            self.assertEqual(audit(str(folder), since=60)["messages"], 0)
        self.assertGreater(source.tell(), 0)
        self.assertLess(source.tell(), len(raw))

    def test_maildir_since_keeps_undated_and_recent_messages_intact(self) -> None:
        from otpsieve.mailbox import iter_messages

        folder = self.tmp / "Maildir"
        box = mailbox.Maildir(folder)
        self.addCleanup(box.close)
        old = b"Date: Mon, 01 Jan 2001 00:00:00 +0000\n"
        pad = b"x" * 16384
        (folder / "cur" / "old").write_bytes(b"X-Pad: " + pad + b"\n" + old + b"\nold")
        (folder / "new" / "recent").write_bytes(b"Date: Thu, 01 Jan 2099 00:00:00 +0000\n\n" + pad)
        (folder / "new" / "missing").write_bytes(b"Subject: Notice\n\n" + old + pad)
        (folder / "new" / "invalid").write_bytes(b"Date: unknown\n\n" + pad)
        expected = [msg for msg in iter_messages(str(folder)) if msg.ref != "old"]
        self.assertEqual({msg.ref for msg in expected}, {"recent", "missing", "invalid"})
        self.assertEqual(list(iter_messages(str(folder), since=60)), expected)
        self.assertEqual(list(iter_messages(str(folder), since=60, limit=1)), expected[:1])

    def test_since_reads_past_long_headers_and_keeps_undated_messages(self) -> None:
        from otpsieve.mailbox import iter_messages

        old = b"X-Pad: " + b"x" * 16384 + b"\nDate: Mon, 01 Jan 2001 00:00:00 +0000\n\nold"
        (self.tmp / "a.emlx").write_bytes(b"%d\n" % len(old) + old + b"<plist/>")
        body = b"Subject: Notice\n\nDate: Mon, 01 Jan 2001 00:00:00 +0000\n" + b"x" * 16384
        (self.tmp / "b.eml").write_bytes(body)
        (msg,) = iter_messages(str(self.tmp), since=60, limit=1)
        self.assertEqual(msg.raw, body)
        self.assertIsNone(msg.date)

    def test_audit_never_shows_a_code(self) -> None:
        folder = self.tmp / "eml"
        folder.mkdir()
        for name, raw in self.msgs.items():
            (folder / f"{name}.eml").write_bytes(raw)
        rep = audit(str(folder))
        text = json.dumps(rep)
        for secret in (CODE, LETTERS, "kx7q", "9p2", "7731", "99887766", "Sam"):
            self.assertNotIn(secret, text)
        missed = next(r for r in rep["flagged"] if r["ref"].endswith("missed.eml"))
        self.assertIn("code_shaped_token_near_code_word", missed["flags"])
        self.assertEqual(missed["suspect_shape"], "aa9a-9a9")
        shown = json.dumps(show(str(folder), missed["ref"]))
        self.assertNotIn("kx7q", shown)
        self.assertIn("code", shown)

    def _audit(self, mails: dict[str, bytes]) -> dict[str, dict[str, object]]:
        folder = Path(tempfile.mkdtemp(dir=self.tmp))
        for name, raw in mails.items():
            (folder / f"{name}.eml").write_bytes(raw)
        return {Path(r["ref"]).stem: r for r in audit(str(folder))["flagged"]}

    def test_audit_skips_codes_named_as_something_else(self) -> None:
        # From a contributor's audit: discount codes and a registrant's postal code came up as misses.
        postal = eml("Action required: verify your contact information",
                     "To confirm your registrant email, click the link below.\n\nPostal Code\n94107\n")
        flagged = self._audit({
            "discount": eml("Save 20% on your next domain", "Use discount code SAVE2DAY24 at checkout for 20% off."),
            "security": eml("Security news", "Security week: use promo code SAVE2DAY24 today."),
            "postal": postal,
        })
        self.assertEqual(flagged, {})
        path = self.tmp / "postal.eml"
        path.write_bytes(postal)
        self.assertIn("Postal Code", show(str(path), str(path))["body"])  # the skeleton says what the number is

    def test_audit_hints_but_still_lists_possible_misses(self) -> None:
        flag = "code_shaped_token_near_code_word"
        flagged = self._audit({
            "footer": eml("Your Example code", "Here is the code to get into your account: kx7q-9p2\n\nShop our winter sale"),
            "credit": eml("Your credit code", "Here is your credit code.\n\nCode: 4H7KQ2PX\n\nRedeem it in the dashboard."),
            "saving": eml("You're invited", "Join us in October. Save $135 with code: EXPO2NITE44 Register now"),
            "money_off": eml("A treat for you", "Take £10 off with code: EXPO2NITE44"),
            "safekeeping": eml("Your code", "Save this code: kx7q-9p2. It is worth $5 of your time to keep it."),
            "product": eml("Log in to Example", "Your product login code kx7q-9p2 is ready"),
            "both": eml("Sign in to Example", "Sign in to Example: https://example.com/login?token=abc or use code kx7q-9p2"),
            "link": eml("Sign in to Example", "Sign in to Example: https://example.com/login?token=abc"),
            "notice": eml("New sign-in to your account", "A new sign-in to your account. Was this you? Verify your identity."),
        })
        for name, hint in {"footer": "promo_or_booking", "credit": "promo_or_booking", "saving": "promo_or_booking",
                           "money_off": "promo_or_booking", "safekeeping": None, "product": None, "both": None}.items():
            with self.subTest(name):
                self.assertIn(flag, flagged[name]["flags"])  # type: ignore[arg-type]
                self.assertEqual(flagged[name].get("hint"), hint)
        for name, hint in {"link": "link", "notice": "sign_in_notice"}.items():
            with self.subTest(name):
                self.assertEqual((flagged[name]["flags"], flagged[name]["hint"]), (["auth_mail_no_code"], hint))
        self.assertNotIn("token=abc", json.dumps(flagged))

    def test_audit_lists_repeats_once_and_keeps_every_ref(self) -> None:
        folder = self.tmp / "repeats"
        folder.mkdir()
        footer = "Question about your password? Room k7q2 has answers."
        mails = {
            "a1": eml("Weekly news", footer), "a2": eml("Your playlist", footer), "a3": eml("Hello Jordan", footer),
            "b": eml("Weekly news", footer, sender="hi@other.example"),  # another sender is another finding
            "c": eml("Weekly news", "Your code for the website: kx7q-9p2"),  # another context is too
            "n1": eml("New sign-in to your account", "Was this you? Verify your identity."),
            "n2": eml("New sign-in to your account", "Was this you? Verify your identity."),
            "n3": eml("Password reset for your account", "Verify your identity."),
        }
        for name, raw in mails.items():
            (folder / f"{name}.eml").write_bytes(raw)
        rep = audit(str(folder))
        groups = {frozenset(Path(ref).stem for ref in [r["ref"], *r.get("also", [])]) for r in rep["flagged"]}
        self.assertEqual(groups, {frozenset(g) for g in (["a1", "a2", "a3"], ["b"], ["c"], ["n1", "n2"], ["n3"])})
        self.assertEqual(rep["flag_counts"], {"code_shaped_token_near_code_word": 5, "auth_mail_no_code": 3})
        self.assertTrue(all(show(str(folder), ref) for r in rep["flagged"] for ref in r.get("also", [])))

    @fixed_redaction_draws()
    def test_contribute_two_steps(self) -> None:
        path = self.tmp / "m.eml"
        path.write_bytes(eml("Your Example sign-in code",
                             f"Hi Jordan, your code is {CODE}. Call 0491 570 006 or visit https://example.net/x?u=jordan. "
                             f"Sent to jordan@private.example."))
        out = contribute(path.read_bytes(), replace={"Jordan": "Sam"})
        text = json.dumps(out)
        for secret in (CODE, "Jordan", "jordan", "0412", "345 678", "example.net", "private.example"):
            self.assertNotIn(secret, text)
        label = next(k for k, v in out["tokens"].items() if v["shape"] == "999999")
        case = contribute(path.read_bytes(), replace={"Jordan": "Sam"}, expect=label, note="test")["case"]
        self.assertNotIn(CODE, json.dumps(case))
        self.assertEqual(case["status"], "pass")
        self.assertEqual(case["expect"], json.loads(json.dumps(case))["expect"])

    def test_cli_contribute_and_audit(self) -> None:
        path = self.tmp / "m.eml"
        path.write_bytes(LOGIN)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["contribute", str(path)]), 0)
        self.assertNotIn(CODE, buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["audit", str(self.tmp)]), 0)
        self.assertEqual(json.loads(buf.getvalue())["codes_found"], 1)


class _FakeImap:
    """Stands in for imaplib.IMAP4_SSL: three messages, records every command."""

    instances: list[_FakeImap] = []

    def __init__(self, host: str, port: int, **_: object) -> None:
        self.host, self.port, self.calls = host, port, []
        _FakeImap.instances.append(self)
        self.msgs = {
            b"1": eml("Your order", "Order 77312290 shipped.", sender="shop@store.example"),
            b"2": eml("Your sign-in code", f"Your sign-in code is {CODE}.", sender="noreply@github.com"),
            b"3": eml("Your code", "Your verification code is 731065.", sender="no-reply@other.example"),
        }

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        self.calls.append(("login", user))
        return "OK", [b""]

    def select(self, folder: str, readonly: bool = False) -> tuple[str, list[bytes]]:
        self.calls.append(("select", folder, readonly))
        return "OK", [b"3"]

    def uid(self, command: str, *args: str | None) -> tuple[str, list[object]]:
        self.calls.append(("uid", command, *args))
        if command == "SEARCH":
            return "OK", [b" ".join(self.msgs)]
        uid = str(args[0]).encode()
        internal = b'1 (UID %s INTERNALDATE "18-Dec-2099 10:00:00 +0000" BODY[] {9}' % uid
        return "OK", [(internal, self.msgs[uid]), b")"]

    def logout(self) -> tuple[str, list[bytes]]:
        self.calls.append(("logout",))
        return "BYE", [b""]


class TestImap(unittest.TestCase):
    def test_latest_code_is_read_only_and_filters_sender(self) -> None:
        from otpsieve.mailbox import latest_code

        _FakeImap.instances.clear()
        with mock.patch("imaplib.IMAP4_SSL", _FakeImap), \
                mock.patch.dict(os.environ, {"OTPSIEVE_IMAP_PASSWORD": "app-pw"}):
            newest = latest_code("imaps://me@example.com@fastmail", since=600)
            github = latest_code("imaps://me@example.com@fastmail/Codes", since=600, sender="github.com")
        self.assertEqual((newest["code"], newest["from_domain"]), ("731065", "other.example"))
        self.assertEqual((github["code"], github["from_domain"]), (CODE, "github.com"))
        first, second = _FakeImap.instances
        self.assertEqual(first.host, "imap.fastmail.com")
        self.assertIn(("login", "me@example.com"), first.calls)
        self.assertIn(("select", '"INBOX"', True), first.calls)
        self.assertIn(("select", '"Codes"', True), second.calls)
        fetches = [c for c in first.calls + second.calls if c[:2] == ("uid", "FETCH")]
        self.assertTrue(fetches and all("PEEK" in str(c[3]) for c in fetches))
        self.assertTrue(all(c[1] in ("SEARCH", "FETCH") for c in first.calls if c[0] == "uid"))
        self.assertEqual(first.calls[-1], ("logout",))

    def test_password_only_from_environment(self) -> None:
        from otpsieve.mailbox import imap_connect

        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            imap_connect("imaps://me@example.com@fastmail")
        with self.assertRaises(ValueError):
            imap_connect("imap://me@example.com@fastmail")  # plaintext refused


class TestPrePublishReview(unittest.TestCase):
    """Reproducers from the pre-publication review (all synthetic)."""

    @fixed_redaction_draws()
    def test_contribute_never_leaks(self) -> None:
        cases = [
            ("Your temporary login code", "QvZkmx Never share this code with anyone.", ["QvZkmx"]),
            ("Your code", "Your verification code is:\n*** pqowzmvt ***", ["pqowzmvt"]),
            ("Your code", "Your verification code is Qv\u200bZkmx.", ["QvZkmx", "Qv\u200bZkmx"]),
            ("Your code", "Your verification code is \u0664\u0668\u0662\u0669\u0661\u0663.", ["\u0664\u0668\u0662", "482913"]),
            ("Hi", "Visit https://private.corp/auth_(v2)?token=SecretWord or email jos\u00e9@m\u00fcnchen.de, mybank.com.au",
             ["SecretWord", "jos\u00e9", "m\u00fcnchen", "mybank", "private.corp"]),
            ("Your code", "Your verification code is 482 913.", ["482 913", "482", "913"]),
        ]
        for subject, body, secrets in cases:
            with self.subTest(body=body[:30]):
                text = json.dumps(contribute(eml(subject, body)), ensure_ascii=False)
                for secret in secrets:
                    self.assertNotIn(secret, text)

    def test_contribute_grouped_code_is_one_token_and_passes(self) -> None:
        raw = eml("Your code", "Your verification code is 482 913.")
        out = contribute(raw)
        self.assertEqual([v["shape"] for v in out["tokens"].values()], ["999 999"])
        self.assertEqual(contribute(raw, expect="t1")["case"]["status"], "pass")
        raw = eml("Your code", "Your code is ABCDE-FGHIJ. Visit https://a.example/x or mail bob@a.example")
        self.assertEqual([v["shape"] for v in contribute(raw)["tokens"].values()], ["AAAAA-AAAAA"])

    def test_contribute_short_tokens_do_not_hang(self) -> None:
        from otpsieve.contribute import redact

        redact("S", "0 1 2 3 4 5 6 7 8 9 \uff10", also=["---"])

    def test_cli_rejects_malformed_replace(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".eml") as fh:
            fh.write(LOGIN)
            fh.flush()
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), \
                    mock.patch("sys.stderr", io.StringIO()):
                main(["contribute", fh.name, "--replace", "Alex:Sam"])

    def test_sender_comes_from_headers_only(self) -> None:
        from otpsieve.mailbox import _from_domain

        self.assertEqual(_from_domain(b"From: Alice Smith <alicesmith>\r\nSubject: x\r\n\r\nhi"), "")
        self.assertEqual(_from_domain(b"Subject: x\r\n\r\nFrom: noreply@github.com\r\ncode 999888"), "")
        self.assertEqual(_from_domain(b"From: Example <a@GitHub.com>\r\n\r\n"), "github.com")

    def test_imap_folder_cannot_inject(self) -> None:
        from otpsieve.mailbox import imap_connect

        _FakeImap.instances.clear()
        with mock.patch("imaplib.IMAP4_SSL", _FakeImap), \
                mock.patch.dict(os.environ, {"OTPSIEVE_IMAP_PASSWORD": "pw"}):
            with self.assertRaises(ValueError):
                imap_connect("imaps://u@example.com@fastmail/INBOX%22%0d%0aA999%20DELETE%20INBOX%0d%0a")
            imap_connect('imaps://u@example.com@fastmail/My%20"Codes"')
        self.assertIn(("select", '"My \\"Codes\\""', True), _FakeImap.instances[-1].calls)

    def test_mcp_survives_bad_requests(self) -> None:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": [1]},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "extract_code", "arguments": None}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        out = io.StringIO()
        mcp.run(io.StringIO("".join(json.dumps(r) + "\n" for r in reqs)), out)
        first, second, third = (json.loads(x) for x in out.getvalue().splitlines())
        self.assertEqual(first["error"]["code"], -32602)
        self.assertTrue(second["result"]["isError"])
        self.assertEqual(third["result"], {})

    def test_mcp_imap_errors_are_tool_errors(self) -> None:
        import imaplib

        env = {"OTPSIEVE_IMAP_URL": "imaps://u@example.com@fastmail", "OTPSIEVE_IMAP_PASSWORD": "pw"}
        with mock.patch.dict(os.environ, env), \
                mock.patch("otpsieve.mailbox.imap_connect", side_effect=imaplib.IMAP4.error("AUTH failed for u")):
            res = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "latest_code", "arguments": {"since_seconds": None}}})
        self.assertTrue(res["result"]["isError"])  # type: ignore[index]
        self.assertNotIn("AUTH failed", json.dumps(res))

    def test_http_requires_length_and_drops_stalled_clients(self) -> None:
        import socket
        import time

        httpd = make_server("127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10) as s:
                s.sendall(b"POST /extract HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                self.assertIn(b" 411 ", s.recv(200))
            with mock.patch("otpsieve.server._Handler.timeout", 0.5), \
                    socket.create_connection(("127.0.0.1", httpd.server_port), timeout=10) as s:
                s.sendall(b"POST /extract HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
                started = time.monotonic()
                s.recv(200)  # the server gives up on the stalled body and closes
                self.assertLess(time.monotonic() - started, 5)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_multipart_mixed_and_html_behind_plain_stub(self) -> None:
        from otpsieve import extract_eml

        mixed = (b"Subject: Your verification code\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
                 b"--b\r\nContent-Type: text/plain\r\n\r\nYour verification code is:\r\n--b\r\n"
                 b"Content-Type: image/png\r\nContent-Disposition: inline\r\n\r\nPNG\r\n--b\r\n"
                 b"Content-Type: text/plain\r\n\r\n482913\r\n--b--\r\n")
        self.assertEqual(extract_eml(mixed).code, CODE)
        stub = (b"Subject: Account notice\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n"
                b"--b\r\nContent-Type: text/plain\r\n\r\nView this email in your browser.\r\n--b\r\n"
                b"Content-Type: text/html\r\n\r\n<p>Use the code below on the website when asked.</p><p>kx7q-9p2</p>\r\n--b--\r\n")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        (folder / "stub.eml").write_bytes(stub)
        rep = audit(str(folder))
        self.assertIn("code_shaped_token_near_code_word", rep["flagged"][0]["flags"])
        self.assertNotIn("kx7q", json.dumps(rep))


class TestPrePublishRecheck(unittest.TestCase):
    """Reproducers from the re-check of the review fixes (all synthetic)."""

    def leaks(self, subject: str, body: str, secrets: list[str], **kw: object) -> list[str]:
        text = json.dumps(contribute(eml(subject, body), **kw), ensure_ascii=False)  # type: ignore[arg-type]
        return [x for x in secrets if x in text]

    @fixed_redaction_draws()
    def test_no_short_or_split_or_hyphenated_code_survives(self) -> None:
        for body, secrets in (
            ("Your verification code is XQZR.", ["XQZR"]),
            ("Your verification code is Qv\u034fZkmx.", ["QvZkmx", "Qv\u034fZkmx"]),
            ("Your verification code is QHF\u180eKXW and QHF\ufe0fKXW.", ["QHFKXW"]),
            ("Your code is ABCD-efgh.", ["ABCD", "efgh"]),
            ("Your code is K7Q-wxyz.", ["K7Q", "wxyz"]),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.leaks("Your code", body, secrets), [])

    def test_links_hosts_and_addresses(self) -> None:
        body = ('Go to www.secretbank.com/users/jordansmith/verify, portal.secretbank.bank/auth, '
                'www.secretbank.xyz/login, myapp://auth/verify?token=mysecrettoken or mail "jordan.smith"@secretcorp.com')
        self.assertEqual(self.leaks("Hi", body, ["secretbank", "jordansmith", "mysecrettoken", "jordan.smith",
                                                 "secretcorp"]), [])

    def test_auth_words_stay_and_sign_in_is_not_a_token(self) -> None:
        out = contribute(eml("Your 2FA code", "Your OTP for Sign-In is 482913. Enter your PIN."))
        self.assertIn("OTP", out["body"])
        self.assertIn("Sign-In", out["body"])
        self.assertIn("2FA", out["subject"])

    def test_sentinel_characters_in_input(self) -> None:
        for body in ("Your code is \ue0000\ue001", "Visit https://secret.example and \ue0000\ue001 482913"):
            out = contribute(eml("Your code", body))
            self.assertNotIn("482913", json.dumps(out))

    def test_replace_with_backslash(self) -> None:
        out = contribute(eml("Hi", "Hi Jordan, your code is 482913"), replace={"Jordan": "Sam\\1"})
        self.assertIn("Hi Sam\\", out["body"])  # no re.error; the digit itself is randomised like any digit

    @fixed_redaction_draws()
    def test_contribute_uses_html_behind_plain_stub(self) -> None:
        stub = (b"Subject: Account notice\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n"
                b"--b\r\nContent-Type: text/plain\r\n\r\nView this email in your browser.\r\n--b\r\n"
                b"Content-Type: text/html\r\n\r\n<p>Your verification code is below:</p><p>kx7q-9p2</p>\r\n--b--\r\n")
        out = contribute(stub)
        self.assertTrue(out["tokens"])
        self.assertNotIn("kx7q", json.dumps(out))

    def test_imap_non_ascii_folder_and_emlx_headers(self) -> None:
        from otpsieve.mailbox import _date_of, _from_domain, imap_connect

        _FakeImap.instances.clear()
        with mock.patch("imaplib.IMAP4_SSL", _FakeImap), mock.patch.dict(os.environ, {"OTPSIEVE_IMAP_PASSWORD": "pw"}):
            imap_connect("imaps://u@example.com@fastmail/Verificaci%C3%B3n")
        self.assertIn(("select", '"Verificaci&APM-n"', True), _FakeImap.instances[-1].calls)
        raw = b"From: Example <noreply@example.com>\r\nDate: Thu, 01 Jan 2020 10:00:00 +0000\r\n\r\nhi"
        emlx = b"%d\n" % len(raw) + raw + b"<plist/>"
        self.assertEqual(_from_domain(emlx), "example.com")
        self.assertEqual(_date_of(emlx).year, 2020)  # type: ignore[union-attr]

    def test_deep_json_and_list_params(self) -> None:
        out = io.StringIO()
        deep = '{"a":' * 20000 + "1" + "}" * 20000
        mcp.run(io.StringIO(deep + "\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": []}) + "\n"), out)
        first, second = (json.loads(x) for x in out.getvalue().splitlines())
        # Python 3.14 can parse this much nesting, so there it is an invalid request, not a parse error.
        self.assertIn(first["error"]["code"], (-32700, -32600))
        self.assertEqual(second["error"]["code"], -32602)

    def test_message_without_id_and_method_gets_an_error(self) -> None:
        self.assertEqual(mcp.handle({"foo": 1}),
                         {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
        self.assertIsNone(mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_attached_message_is_not_read(self) -> None:
        from otpsieve import extract_eml

        raw = (b"Subject: Fwd: old mail\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
               b"--b\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n--b\r\n"
               b"Content-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\n"
               b"Subject: Your code\r\nContent-Type: text/plain\r\n\r\nYour verification code is 482913\r\n--b--\r\n")
        self.assertIsNone(extract_eml(raw).code)


class TestPostPublishCheck(unittest.TestCase):
    """Reproducers from the post-publication review (all synthetic)."""

    def leaks(self, body: str, secrets: list[str], **kw: object) -> list[str]:
        text = json.dumps(contribute(eml("Hi", body), **kw), ensure_ascii=False)  # type: ignore[arg-type]
        return [x for x in secrets if x in text]

    @fixed_redaction_draws()
    def test_entities_scripts_and_hosts(self) -> None:
        for body, secrets in (
            ("<p>Your verification code is:</p><p>pqow&zwj;zmvt</p>", ["pqow", "zmvt"]),
            ("Codes: \u0410\u0412\u0415\u041a\u041c\u041d A\u0412\u0415\u041a\u041c\u041d "
             "\u00c9\u00c9\u00dc\u00d6\u00c4\u00c5 qv\u0410zkmx",
             ["\u0410\u0412\u0415", "A\u0412\u0415", "\u00c9\u00c9\u00dc", "qv\u0410zkmx"]),
            ("//cdn.privatebank.com/users/jordan/a.png portal.bank.com:8443/users/jordan bank.com?user=jordan "
             "jordan@localhost jordan@[10.20.30.40]", ["privatebank", "/users/jordan", "user=jordan", "jordan", "10.20.30"]),
            ('<a href="https://bank.com/u/jordan smith">Click</a>', ["jordan", "smith", "bank.com"]),
            ("IBAN gb29 nwbk 6016 1331 9268 19 and abcdefghi-123456", ["nwbk", "6016", "abcdefghi"]),
        ):
            with self.subTest(body=body[:30]):
                self.assertEqual(self.leaks(body, secrets), [])

    def test_replace_folds_case_and_wraps(self) -> None:
        self.assertEqual(self.leaks("Dear strasse and Stra\u00dfe, Jordan\nSmith", ["strasse", "Stra\u00dfe", "Smith"],
                                    replace={"Stra\u00dfe": "Main", "Jordan Smith": "Sam Lee"}), [])

    def test_big_bodies_stay_linear(self) -> None:
        import time

        for body in ("a" * 100_000, "a." * 50_000, "a-" * 50_000, "_" * 100_000, "a@" * 25_000, "//a" * 30_000):
            started = time.perf_counter()
            contribute(eml("x", body))
            self.assertLess(time.perf_counter() - started, 3.0, body[:6])

    def test_odd_mime(self) -> None:
        from otpsieve import extract_eml

        extract_eml(b"9" * 5000 + b"\nSubject: Hi\r\n\r\n482913")  # a huge .emlx count line must not raise
        nested = (b"Subject: x\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
                  + b"".join(b"--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n" % (i, i + 1) for i in range(1200))
                  + b"--b1200\r\nContent-Type: text/plain\r\n\r\nYour code is 482913\r\n")
        extract_eml(nested)  # must not raise
        attached = (b"Subject: Fwd\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n"
                    b"See attached\r\n--b\r\nContent-Type: message/global\r\nContent-Disposition: inline\r\n\r\n"
                    b"Subject: Your code\r\nContent-Type: text/plain\r\n\r\nYour verification code is 482913\r\n--b--\r\n")
        self.assertIsNone(extract_eml(attached).code)


if __name__ == "__main__":
    unittest.main()
