from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tests.helpers import request, write_policy, write_requests

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "mcp_firewall", *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def test_validate_and_inspect_commands(tmp_path: Path) -> None:
    policy = write_policy(tmp_path)
    payload = json.dumps(request("run_command", {"command": "git status"}))

    validated = run_cli("validate-policy", str(policy))
    inspected = run_cli("inspect", "--policy", str(policy), "--request", payload)

    assert validated.returncode == 0
    assert json.loads(validated.stdout)["status"] == "valid"
    assert inspected.returncode == 0
    assert json.loads(inspected.stdout)["action"] == "approval"


def test_scan_and_verify_audit_commands(tmp_path: Path) -> None:
    policy = write_policy(tmp_path)
    requests_path = write_requests(
        tmp_path / "requests.jsonl",
        [request("read_file", {"path": str(tmp_path / "workspace" / "README.md")})],
    )
    output = tmp_path / "output"

    scanned = run_cli(
        "scan", "--policy", str(policy), "--input", str(requests_path), "--output", str(output)
    )
    verified = run_cli("verify-audit", str(output / "audit.jsonl"))

    assert scanned.returncode == 0
    result = json.loads(scanned.stdout)
    assert Path(result["report"]).is_file()
    assert verified.returncode == 0
    assert json.loads(verified.stdout)["valid"] is True


def test_invalid_policy_returns_nonzero(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[policy\n", encoding="utf-8")

    completed = run_cli("validate-policy", str(bad))

    assert completed.returncode == 2
    assert "invalid TOML" in completed.stderr

