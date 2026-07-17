from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, TextIO

from mcp_firewall.audit import AuditLog
from mcp_firewall.engine import Firewall
from mcp_firewall.models import RequestError

Upstream = Callable[[dict[str, Any]], dict[str, Any]]


def _error(request_id: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def proxy_stream(
    firewall: Firewall,
    source: TextIO,
    sink: TextIO,
    upstream: Upstream,
    audit: AuditLog | None = None,
) -> None:
    for line in source:
        try:
            payload: Any = json.loads(line)
        except json.JSONDecodeError as exc:
            response = _error(None, -32700, f"parse error: {exc.msg}")
        else:
            if not isinstance(payload, dict):
                response = _error(None, -32600, "request must be a JSON object")
            else:
                try:
                    decision = firewall.inspect(payload)
                except RequestError as exc:
                    response = _error(payload.get("id"), -32600, str(exc))
                else:
                    if audit is not None:
                        audit.append(decision)
                    if decision.action == "allow":
                        response = upstream(payload)
                    elif decision.action == "approval":
                        response = _error(payload.get("id"), -32002, "; ".join(decision.reasons))
                    else:
                        response = _error(payload.get("id"), -32001, "; ".join(decision.reasons))
        sink.write(json.dumps(response, sort_keys=True) + "\n")
        sink.flush()

