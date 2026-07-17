from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_firewall.audit import AuditLog
from mcp_firewall.engine import Firewall
from mcp_firewall.models import Decision, RequestError
from mcp_firewall.policy import Policy


def scan_requests(
    policy: Policy,
    input_path: Path,
    decisions_path: Path,
    audit_path: Path,
) -> list[Decision]:
    firewall = Firewall(policy)
    decisions: list[Decision] = []
    decisions_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    decisions_path.write_text("", encoding="utf-8")
    audit_path.write_text("", encoding="utf-8")
    audit = AuditLog(audit_path)
    with input_path.open(encoding="utf-8") as source, decisions_path.open(
        "a", encoding="utf-8"
    ) as sink:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            payload: Any = json.loads(line)
            if not isinstance(payload, dict):
                raise RequestError(f"line {line_number} must contain a JSON object")
            decision = firewall.inspect(payload)
            decisions.append(decision)
            audit.append(decision)
            sink.write(json.dumps(decision.to_dict(), sort_keys=True) + "\n")
    return decisions

