"""JSON request handling for HTTP and MCP."""

from __future__ import annotations

from typing import Any

from . import extract, extract_eml


def handle_json(payload: Any) -> dict[str, Any]:
    """Accept a raw message or its subject and body."""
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
