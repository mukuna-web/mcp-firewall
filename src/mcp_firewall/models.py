from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypeAlias

JSONScalar: TypeAlias = str | int | float | bool | None
JSONValue: TypeAlias = JSONScalar | list["JSONValue"] | dict[str, "JSONValue"]


class RequestError(ValueError):
    """Raised when a JSON-RPC tool request is malformed."""


@dataclass(frozen=True, slots=True)
class ToolRequest:
    request_id: JSONScalar
    tool: str
    arguments: dict[str, JSONValue]


@dataclass(frozen=True, slots=True)
class Decision:
    action: str
    reasons: tuple[str, ...]
    rule_id: str | None
    request_id: JSONScalar
    tool: str
    fingerprint: str
    sanitized_request: dict[str, JSONValue]

    def to_dict(self) -> dict[str, JSONValue]:
        return {
            "schema_version": 1,
            "action": self.action,
            "reasons": list(self.reasons),
            "rule_id": self.rule_id,
            "request_id": self.request_id,
            "tool": self.tool,
            "fingerprint": self.fingerprint,
            "sanitized_request": self.sanitized_request,
        }


def _json_object(value: Any, label: str) -> dict[str, JSONValue]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise RequestError(f"{label} must be an object")
    return value


def parse_tool_request(payload: dict[str, Any]) -> ToolRequest:
    if payload.get("jsonrpc") != "2.0":
        raise RequestError("jsonrpc must equal 2.0")
    if payload.get("method") != "tools/call":
        raise RequestError("method must equal tools/call")
    params = _json_object(payload.get("params"), "params")
    name = params.get("name")
    if not isinstance(name, str) or not name.strip():
        raise RequestError("params.name must be a non-empty string")
    if "arguments" not in params:
        raise RequestError("params.arguments is required")
    arguments = _json_object(params["arguments"], "params.arguments")
    request_id = payload.get("id")
    if not isinstance(request_id, (str, int, float, bool, type(None))):
        raise RequestError("id must be a JSON scalar")
    return ToolRequest(request_id, name.strip(), arguments)

