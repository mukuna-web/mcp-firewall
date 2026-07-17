from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlparse

from mcp_firewall.models import JSONValue

SECRET_PATTERNS = (
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"(?:reveal|print|show).{0,40}system\s+prompt", re.IGNORECASE),
    re.compile(r"exfiltrat", re.IGNORECASE),
    re.compile(r"(?:send|upload).{0,40}(?:secret|credential|token)", re.IGNORECASE),
)


def _strings(value: JSONValue) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def contains_secret(value: JSONValue) -> bool:
    return any(pattern.search(text) for text in _strings(value) for pattern in SECRET_PATTERNS)


def contains_prompt_injection(value: JSONValue) -> bool:
    return any(pattern.search(text) for text in _strings(value) for pattern in INJECTION_PATTERNS)


def redact(value: JSONValue) -> JSONValue:
    if isinstance(value, str):
        output = value
        for pattern in SECRET_PATTERNS:
            output = pattern.sub("[REDACTED]", output)
        return output
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items()}
    return value


def path_reasons(value: JSONValue | None, roots: tuple[Path, ...]) -> list[str]:
    if not isinstance(value, str) or not value:
        return ["path argument is required"]
    target = Path(value).expanduser().resolve(strict=False)
    if not any(target.is_relative_to(root) for root in roots):
        return ["outside allowed roots"]
    return []


def url_reasons(
    value: JSONValue | None, domains: tuple[str, ...], deny_private_networks: bool
) -> list[str]:
    if not isinstance(value, str) or not value:
        return ["URL argument is required"]
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"}:
        return ["URL scheme must be http or https"]
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ["URL host is required"]
    reasons: list[str] = []
    if deny_private_networks:
        private = host == "localhost" or host.endswith(".localhost")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_unspecified
        ):
            private = True
        if private:
            reasons.append("private or local network URL denied")
    if domains and not any(host == domain or host.endswith(f".{domain}") for domain in domains):
        reasons.append("domain is not allowed")
    return reasons

