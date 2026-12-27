"""MCP server over stdio (JSON-RPC 2.0, one message per line). No dependencies.

    otpsieve mcp

Tools:
- ``extract_code``: an email in (``eml``, or ``subject`` + ``body``), the code or null out.
- ``latest_code``: only when both ``OTPSIEVE_IMAP_URL`` and ``OTPSIEVE_IMAP_PASSWORD`` are set. Waits
  for the newest code in that mailbox, optionally from one sender.

Client config (Claude Code): ``claude mcp add otpsieve -- otpsieve mcp``
"""

from __future__ import annotations

import json
import os
import sys
from typing import IO, Any

from . import __version__
from ._payload import handle_json

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "code": {"type": ["string", "null"], "description": "the code to type, or null"},
        "raw_code": {"type": ["string", "null"]},
        "confidence": {"type": ["string", "null"], "enum": ["high", "med", "low", None]},
        "auth_context": {"type": "boolean", "description": "the mail reads like sign-in/verification mail"},
        "links": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["code", "auth_context"],
}

EXTRACT_TOOL: dict[str, Any] = {
    "name": "extract_code",
    "title": "Extract one-time code from an email",
    "description": (
        "Return the one-time code (OTP, 2FA, verification or sign-in code) in an email, or null. "
        "Pass the raw message as `eml`, or its `subject` and `body` (plain text or HTML). Deterministic; "
        "prefers null to a wrong code."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "eml": {"type": "string", "description": "raw RFC 822 message"},
            "subject": {"type": "string"},
            "body": {"type": "string", "description": "plain text or HTML body"},
            "include_links": {"type": "boolean", "description": "also return verified https sign-in links"},
        },
    },
    "outputSchema": RESULT_SCHEMA,
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}

LATEST_TOOL: dict[str, Any] = {
    "name": "latest_code",
    "title": "Wait for the newest one-time code in the configured mailbox",
    "description": (
        "Look at mail received in the last `since_seconds` (default 300) and return the newest code. "
        "With `wait_seconds`, keep polling until one arrives. `sender` limits to a From domain such as "
        "github.com. Trigger the email first, then call this."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "since_seconds": {"type": "integer", "minimum": 1, "maximum": 86400},
            "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 600},
            "sender": {"type": "string"},
            "include_links": {"type": "boolean"},
        },
    },
    "annotations": {"readOnlyHint": True, "openWorldHint": True},
}


MAX_LINE = 4 * 1024 * 1024


def _imap_configured() -> bool:
    return bool(os.environ.get("OTPSIEVE_IMAP_URL") and os.environ.get("OTPSIEVE_IMAP_PASSWORD"))


def _tools() -> list[dict[str, Any]]:
    return [EXTRACT_TOOL, LATEST_TOOL] if _imap_configured() else [EXTRACT_TOOL]


def _int(args: dict[str, Any], key: str, default: int, low: int, high: int) -> int:
    value = args.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key} must be a number")
    return max(low, min(high, int(value)))


def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "extract_code":
        return handle_json(args)
    if name == "latest_code" and _imap_configured():
        from .mailbox import latest_code

        sender = args.get("sender")
        if sender is not None and not isinstance(sender, str):
            raise ValueError("sender must be a string")
        return latest_code(
            os.environ["OTPSIEVE_IMAP_URL"],
            since=_int(args, "since_seconds", 300, 1, 86400),
            wait=_int(args, "wait_seconds", 0, 0, 600),
            sender=sender or None,
            include_links=bool(args.get("include_links", False)),
        )
    raise KeyError(name)


def handle(req: dict[str, Any]) -> dict[str, Any] | None:
    """One JSON-RPC request -> response (None for notifications)."""
    rid = req.get("id")
    method = req.get("method")
    if rid is None:
        if not isinstance(method, str):  # neither a request nor a notification
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        return None  # notification (initialized, cancelled, ...)

    def ok(result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}

    params = req.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return err(-32602, "params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        return ok({
            "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "otpsieve", "version": __version__},
            "instructions": "Use extract_code on an email to get its one-time code (or null).",
        })
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": _tools()})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if not isinstance(args, dict):
            return err(-32602, "arguments must be an object")
        try:
            result = _call(str(name), args)
        except KeyError:
            return err(-32602, f"unknown tool {name!r}")
        except Exception as exc:  # noqa: BLE001 - bad input or mailbox trouble is a tool error, never a crash
            # The type only: a message could echo mail content or a server reply.
            return ok({"content": [{"type": "text", "text": f"error: {_describe(exc)}"}], "isError": True})
        return ok({"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result,
                   "isError": False})
    return err(-32601, f"method not found: {method}")


def _describe(exc: Exception) -> str:
    if isinstance(exc, ValueError):  # our own input checks: safe and useful to show
        return str(exc)[:200]
    return type(exc).__name__


def run(stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> None:
    inp, out = stdin or sys.stdin, stdout or sys.stdout
    for line in inp:
        line = line.strip()
        if not line:
            continue
        resp: dict[str, Any] | None
        if len(line) > MAX_LINE:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "request too large"}}
        else:
            try:
                req = json.loads(line)
            except (ValueError, RecursionError):
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            else:
                try:
                    resp = handle(req) if isinstance(req, dict) else {
                        "jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
                except Exception as exc:  # noqa: BLE001 - one bad request must not end the session
                    resp = {"jsonrpc": "2.0", "id": req.get("id") if isinstance(req, dict) else None,
                            "error": {"code": -32603, "message": type(exc).__name__}}
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()
