"""Public API and CLI."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from otpsieve import Result, extract, extract_eml, parse_eml
from otpsieve.cli import main

EML = (
    b"From: Example <no-reply@example.com>\r\nSubject: Your Example sign-in code\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n"
    b"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
    b"<html><body><p>Enter this code to sign in:</p><p><b>482913</b></p>"
    b'<a href="https://example.com/login?t=1">Sign in</a></body></html>\r\n--b--\r\n'
)


class TestApi(unittest.TestCase):
    def test_extract_plain(self) -> None:
        res = extract("Your sign-in code", "Use 482913 to sign in.")
        self.assertIsInstance(res, Result)
        self.assertEqual(res.code, "482913")
        self.assertTrue(res)
        self.assertTrue(res.auth_context)

    def test_extract_none(self) -> None:
        res = extract("Your order shipped", "Order 482913 is on its way. Track it with ref 7731.")
        self.assertIsNone(res.code)
        self.assertFalse(res)

    def test_eml_html_and_links(self) -> None:
        res = extract_eml(EML, include_links=True)
        self.assertEqual(res.code, "482913")
        self.assertEqual(res.links, ["https://example.com/login?t=1"])
        self.assertEqual(extract_eml(EML).links, [])

    def test_plain_code_skips_html_unless_links_are_missing(self) -> None:
        plain = b"Your sign-in code is 735194."
        raw = EML.replace(b"--b\r\n", b"--b\r\nContent-Type: text/plain\r\n\r\n" + plain + b"\r\n--b\r\n")
        with mock.patch("otpsieve.html_to_text", side_effect=AssertionError("unused HTML")):
            self.assertEqual(extract_eml(raw).code, "735194")
            self.assertEqual(parse_eml(raw)[1], plain.decode())
        res = extract_eml(raw, include_links=True)
        self.assertEqual(res.code, "735194")
        self.assertEqual(res.links, ["https://example.com/login?t=1"])
        self.assertEqual(extract_eml(raw.replace(plain, b"View online.")).code, "482913")

    def test_cli_json_and_raw(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())) / "message.eml"
        tmp.write_bytes(EML)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([str(tmp)]), 0)
        self.assertEqual(json.loads(out.getvalue())["code"], "482913")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([str(tmp), "--raw"]), 0)
        self.assertEqual(out.getvalue().strip(), "482913")

    def test_cli_stdin_text_not_found(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "otpsieve", "--text", "--subject", "Hello"],
            input=b"Lunch on Friday?", capture_output=True, check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIsNone(json.loads(proc.stdout)["code"])


if __name__ == "__main__":
    unittest.main()
