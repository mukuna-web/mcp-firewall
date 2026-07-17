from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcp_firewall.models import Decision

GENESIS_HASH = "0" * 64


def _digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def load_audit(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def verify_audit(path: Path) -> bool:
    previous = GENESIS_HASH
    try:
        events = load_audit(path)
    except (OSError, json.JSONDecodeError):
        return False
    for event in events:
        payload = dict(event)
        claimed = payload.pop("event_hash", None)
        if payload.get("previous_hash") != previous or claimed != _digest(payload):
            return False
        if not isinstance(claimed, str):
            return False
        previous = claimed
    return True


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path

    def append(self, decision: Decision) -> None:
        events = load_audit(self.path)
        if events and not verify_audit(self.path):
            raise ValueError("refusing to append to invalid audit chain")
        previous = events[-1]["event_hash"] if events else GENESIS_HASH
        payload: dict[str, Any] = decision.to_dict()
        payload["sequence"] = len(events)
        payload["previous_hash"] = previous
        payload["event_hash"] = _digest(payload)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")

