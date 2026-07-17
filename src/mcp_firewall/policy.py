from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ACTIONS = frozenset({"allow", "deny", "approval"})


class PolicyError(ValueError):
    """Raised when a policy file is invalid."""


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    tool: str
    action: str
    path_roots: tuple[Path, ...]
    url_domains: tuple[str, ...]
    deny_private_networks: bool


@dataclass(frozen=True, slots=True)
class Policy:
    name: str
    default_action: str
    max_argument_bytes: int
    secret_action: str
    prompt_injection_action: str
    rules: tuple[Rule, ...]


def _table(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(f"{label} must be a table")
    return value


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{label} must be a non-empty string")
    return value.strip()


def _action(value: Any, label: str) -> str:
    action = _string(value, label).lower()
    if action not in ACTIONS:
        descriptor = "default action" if label == "policy.default_action" else "action"
        raise PolicyError(f"invalid {descriptor}: {action}")
    return action


def _strings(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise PolicyError(f"{label} must be an array of non-empty strings")
    return tuple(item.strip() for item in value)


def load_policy(path: Path) -> Policy:
    try:
        payload = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"invalid TOML in {path}: {exc}") from exc

    header = _table(payload.get("policy"), "policy")
    name = _string(header.get("name"), "policy.name")
    default_action = _action(header.get("default_action", "deny"), "policy.default_action")
    max_bytes = header.get("max_argument_bytes", 16384)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise PolicyError("policy.max_argument_bytes must be positive")
    secret_action = _action(header.get("secret_action", "deny"), "policy.secret_action")
    injection_action = _action(
        header.get("prompt_injection_action", "deny"), "policy.prompt_injection_action"
    )

    raw_rules = payload.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("rules must be an array of tables")
    rules: list[Rule] = []
    seen: set[str] = set()
    for index, raw_rule in enumerate(raw_rules):
        rule = _table(raw_rule, f"rules[{index}]")
        rule_id = _string(rule.get("id"), f"rules[{index}].id")
        if rule_id in seen:
            raise PolicyError(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)
        roots = _strings(rule.get("path_roots", []), f"rules[{index}].path_roots") if "path_roots" in rule else ()
        domains = _strings(rule.get("url_domains", []), f"rules[{index}].url_domains") if "url_domains" in rule else ()
        deny_private = rule.get("deny_private_networks", False)
        if not isinstance(deny_private, bool):
            raise PolicyError(f"rules[{index}].deny_private_networks must be boolean")
        rules.append(
            Rule(
                rule_id,
                _string(rule.get("tool"), f"rules[{index}].tool"),
                _action(rule.get("action"), f"rules[{index}].action"),
                tuple((path.parent / root).resolve() for root in roots),
                tuple(domain.lower().rstrip(".") for domain in domains),
                deny_private,
            )
        )
    return Policy(name, default_action, max_bytes, secret_action, injection_action, tuple(rules))

