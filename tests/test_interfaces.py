"""HTTP API, MCP server, mailbox sources, audit and contribute. All values are invented."""

from __future__ import annotations

import io
import json
import mailbox
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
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


class TestHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = make_server("127.0.0.1", 0)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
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
        with mock.patch.dict(os.environ, {"OTPSIEVE_IMAP_URL": "imaps://me@example.com@fastmail"}):
            (tools,) = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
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

    def test_contribute_two_steps(self) -> None:
        path = self.tmp / "m.eml"
        path.write_bytes(eml("Your Example sign-in code",
                             f"Hi Alex, your code is {CODE}. Call 0412 345 678 or visit https://example.net/x?u=alex. "
                             f"Sent to alex@private.example."))
        out = contribute(path.read_bytes(), replace={"Alex": "Sam"})
        text = json.dumps(out)
        for secret in (CODE, "Alex", "alex", "0412", "345 678", "example.net", "private.example"):
            self.assertNotIn(secret, text)
        label = next(k for k, v in out["tokens"].items() if v["shape"] == "999999")
        case = contribute(path.read_bytes(), replace={"Alex": "Sam"}, expect=label, note="test")["case"]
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


if __name__ == "__main__":
    unittest.main()
