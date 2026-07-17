from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_firewall.cli import main
from tests.helpers import request, write_policy, write_requests


def test_direct_cli_covers_policy_to_audit_workflow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = write_policy(tmp_path)
    audit = tmp_path / "inspect-audit.jsonl"
    payload = json.dumps(request("run_command", {"command": "git status"}))

    assert main(["validate-policy", str(policy)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "valid"

    assert main(["inspect", "--policy", str(policy), "--request", payload, "--audit", str(audit)]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "approval"

    requests_path = write_requests(
        tmp_path / "requests.jsonl",
        [request("read_file", {"path": str(tmp_path / "workspace" / "README.md")})],
    )
    output = tmp_path / "output"
    assert main(["scan", "--policy", str(policy), "--input", str(requests_path), "--output", str(output)]) == 0
    assert json.loads(capsys.readouterr().out)["decisions"] == 1

    assert main(["verify-audit", str(output / "audit.jsonl")]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_direct_cli_returns_one_for_tampered_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    audit = tmp_path / "audit.jsonl"
    audit.write_text('{"event_hash":"wrong","previous_hash":"wrong"}\n', encoding="utf-8")

    assert main(["verify-audit", str(audit)]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False


@pytest.mark.parametrize(
    "arguments",
    [
        ["inspect", "--policy", "missing.toml", "--request", "not-json"],
        ["validate-policy", "missing.toml"],
    ],
)
def test_direct_cli_reports_input_errors(
    capsys: pytest.CaptureFixture[str], arguments: list[str]
) -> None:
    assert main(arguments) == 2
    assert "error:" in capsys.readouterr().err

