from __future__ import annotations

import hashlib
import json
from typing import Any

from mcp_firewall.detectors import (
    contains_prompt_injection,
    contains_secret,
    path_reasons,
    redact,
    url_reasons,
)
from mcp_firewall.models import Decision, JSONValue, RequestError, parse_tool_request
from mcp_firewall.policy import Policy, Rule


def _fingerprint(payload: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _sanitized(payload: dict[str, Any]) -> dict[str, JSONValue]:
    sanitized = redact(payload)
    if not isinstance(sanitized, dict):  # The input is an object, so redaction preserves its shape.
        raise AssertionError("redaction changed object shape")
    return sanitized


def _stronger(current: str, candidate: str) -> str:
    rank = {"allow": 0, "approval": 1, "deny": 2}
    return candidate if rank[candidate] > rank[current] else current


def _matching_rule(policy: Policy, tool: str) -> Rule | None:
    return next((rule for rule in policy.rules if rule.tool == tool), None)


class Firewall:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def inspect(self, payload: dict[str, Any]) -> Decision:
        if payload.get("jsonrpc") != "2.0":
            raise RequestError("jsonrpc must equal 2.0")
        method = payload.get("method")
        if not isinstance(method, str):
            raise RequestError("method must be a string")
        sanitized = _sanitized(payload)
        fingerprint = _fingerprint(payload)
        if method != "tools/call":
            request_id = payload.get("id")
            if not isinstance(request_id, (str, int, float, bool, type(None))):
                raise RequestError("id must be a JSON scalar")
            return Decision(
                "allow",
                ("non-tool method passed through",),
                None,
                request_id,
                method,
                fingerprint,
                sanitized,
            )

        request = parse_tool_request(payload)
        rule = _matching_rule(self.policy, request.tool)
        action = rule.action if rule else self.policy.default_action
        reasons = [f"rule {rule.id} matched"] if rule else [f"no matching rule; default {action}"]

        argument_bytes = len(
            json.dumps(request.arguments, sort_keys=True, separators=(",", ":")).encode()
        )
        if argument_bytes > self.policy.max_argument_bytes:
            action = "deny"
            reasons.append("arguments exceed byte limit")

        if contains_secret(request.arguments):
            action = _stronger(action, self.policy.secret_action)
            reasons.append("secret-like value detected")
        if contains_prompt_injection(request.arguments):
            action = _stronger(action, self.policy.prompt_injection_action)
            reasons.append("prompt-injection pattern detected")

        if rule and rule.path_roots:
            violations = path_reasons(request.arguments.get("path"), rule.path_roots)
            if violations:
                action = "deny"
                reasons.extend(violations)
        if rule and (rule.url_domains or rule.deny_private_networks):
            violations = url_reasons(
                request.arguments.get("url"), rule.url_domains, rule.deny_private_networks
            )
            if violations:
                action = "deny"
                reasons.extend(violations)

        return Decision(
            action,
            tuple(reasons),
            rule.id if rule else None,
            request.request_id,
            request.tool,
            fingerprint,
            sanitized,
        )
