"""A tiny local HTTP API: an email goes in, a code (or no code) comes out. Stateless, logs nothing.

    otpsieve serve [--host 127.0.0.1] [--port 8765]

    POST /extract
      Content-Type: message/rfc822      raw .eml bytes
      Content-Type: application/json    {"subject": "...", "body": "...", "eml": "...", "include_links": false}
    -> 200 {"code": "482913" | null, "raw_code": ..., "confidence": ..., "auth_context": ..., "links": [...]}
    GET /healthz -> 200 {"ok": true}

Set ``OTPSIEVE_TOKEN`` to require ``Authorization: Bearer <token>``. It binds to localhost by
default; put it behind your own TLS proxy before exposing it anywhere else.
"""

from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__, extract, extract_eml

MAX_BYTES = 2 * 1024 * 1024


def handle_json(payload: Any) -> dict[str, Any]:
    """Shared by HTTP and MCP: ``{"eml"}`` or ``{"subject", "body"}`` -> result dict."""
    if not isinstance(payload, dict):
        raise ValueError("expected a JSON object")
    links = bool(payload.get("include_links", False))
    if payload.get("eml"):
        return extract_eml(str(payload["eml"]), include_links=links).to_dict()
    subject, body = payload.get("subject", ""), payload.get("body", "")
    if not isinstance(subject, str) or not isinstance(body, str):
        raise ValueError("subject and body must be strings")
    if not subject and not body:
        raise ValueError("give eml, or subject and/or body")
    return extract(subject, body, include_links=links).to_dict()


class _Handler(BaseHTTPRequestHandler):
    server_version = f"otpsieve/{__version__}"
    timeout = 15  # seconds per socket read: a client that stalls mid-body is dropped

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - never log requests (they carry codes)
        return

    def _send(self, status: int, obj: dict[str, Any]) -> None:
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self) -> bool:
        token = os.environ.get("OTPSIEVE_TOKEN")
        if not token:
            return True
        given = self.headers.get("Authorization", "")
        return hmac.compare_digest(given.encode(), f"Bearer {token}".encode())

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(200, {"ok": True, "version": __version__})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/extract":
            self._send(404, {"error": "not found"})
            return
        if not self._authorised():
            self._send(401, {"error": "unauthorised"})
            return
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            self._send(411, {"error": "send a Content-Length; chunked bodies are not supported"})
            return
        try:
            length = int(self.headers["Content-Length"])
        except (KeyError, TypeError, ValueError):
            self._send(411, {"error": "Content-Length required"})
            return
        if length < 0:
            self._send(400, {"error": "bad Content-Length"})
            return
        if length > MAX_BYTES:
            self._send(413, {"error": f"body must be 0..{MAX_BYTES} bytes"})
            return
        data = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        try:
            if ctype in ("message/rfc822", "application/octet-stream", "text/plain"):
                result = extract_eml(data).to_dict()
            else:
                result = handle_json(json.loads(data or b"{}"))
        except RecursionError:
            self._send(400, {"error": "input nested too deeply"})
            return
        except (ValueError, UnicodeDecodeError) as exc:
            self._send(400, {"error": "invalid JSON" if isinstance(exc, json.JSONDecodeError) else str(exc)[:200]})
            return
        self._send(200, result)


class _Server(ThreadingHTTPServer):
    daemon_threads = True  # stalled clients never block shutdown

    def handle_error(self, request: Any, client_address: Any) -> None:
        return  # a dropped connection is not worth a traceback (and must not log request data)


def make_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return _Server((host, port), _Handler)


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    httpd = make_server(host, port)
    print(f"otpsieve {__version__} listening on http://{host}:{httpd.server_port}  (POST /extract)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
