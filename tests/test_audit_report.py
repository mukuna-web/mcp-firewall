from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from mcp_firewall.audit import AuditLog, load_audit, verify_audit
from mcp_firewall.batch import scan_requests
from mcp_firewall.engine import Firewall
from mcp_firewall.models import Decision
from mcp_firewall.policy import load_policy
from mcp_firewall.report import write_report
from tests.helpers import request, write_policy, write_requests


def test_audit_log_is_hash_chained_and_redacted(tmp_path: Path) -> None:
    firewall = Firewall(load_policy(write_policy(tmp_path)))
    secret = "sk-" + "proj-" + "B" * 24
    payload = request(
        "read_file",
        {"path": str(tmp_path / "workspace" / "note.txt"), "token": secret},
    )
    decision = firewall.inspect(payload)
    audit_path = tmp_path / "audit.jsonl"

    AuditLog(audit_path).append(decision)
    events = load_audit(audit_path)

    assert verify_audit(audit_path) is True
    assert secret not in json.dumps(events)
    assert events[0]["event_hash"]


def test_audit_verification_detects_tampering(tmp_path: Path) -> None:
    firewall = Firewall(load_policy(write_policy(tmp_path)))
    decision = firewall.inspect(request("run_command", {"command": "git status"}))
    path = tmp_path / "audit.jsonl"
    AuditLog(path).append(decision)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["action"] = "allow"
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    assert verify_audit(path) is False


def test_batch_scan_writes_decisions_audit_and_report(tmp_path: Path) -> None:
    policy = load_policy(write_policy(tmp_path))
    requests_path = write_requests(
        tmp_path / "requests.jsonl",
        [
            request("read_file", {"path": str(tmp_path / "workspace" / "README.md")}, 1),
            request("run_command", {"command": "git status"}, 2),
            request("fetch_url", {"url": "http://127.0.0.1/admin"}, 3),
        ],
    )
    decisions_path = tmp_path / "decisions.jsonl"
    audit_path = tmp_path / "audit.jsonl"

    decisions = scan_requests(policy, requests_path, decisions_path, audit_path)
    json_path = write_report(decisions, tmp_path / "report.html")
    report = json.loads(json_path.read_text(encoding="utf-8"))

    assert [item.action for item in decisions] == ["allow", "approval", "deny"]
    assert decisions_path.is_file()
    assert verify_audit(audit_path) is True
    assert report["summary"] == {"allow": 1, "approval": 1, "deny": 1}
    assert "MCP Firewall" in (tmp_path / "report.html").read_text(encoding="utf-8")
    csv_text = (tmp_path / "report.csv").read_text(encoding="utf-8")
    assert csv_text.splitlines()[0] == "request_id,tool,action,rule_id,reasons"
    assert "token" not in csv_text
    assert "sk-proj" not in csv_text


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@"])
def test_report_csv_neutralizes_formula_leading_text(tmp_path: Path, prefix: str) -> None:
    decision = Decision(
        action="deny",
        reasons=(f"{prefix}reason",),
        rule_id=f"{prefix}rule",
        request_id=f"{prefix}request",
        tool=f"{prefix}tool",
        fingerprint="abc123",
        sanitized_request={},
    )

    write_report([decision], tmp_path / "report.html")

    with (tmp_path / "report.csv").open(encoding="utf-8", newline="") as handle:
        row = next(csv.DictReader(handle))
    assert row["request_id"] == f"'{prefix}request"
    assert row["tool"] == f"'{prefix}tool"
    assert row["rule_id"] == f"'{prefix}rule"
    assert row["reasons"] == f"'{prefix}reason"
