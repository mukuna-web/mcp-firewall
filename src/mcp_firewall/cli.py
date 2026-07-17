from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from mcp_firewall.audit import AuditLog, load_audit, verify_audit
from mcp_firewall.batch import scan_requests
from mcp_firewall.engine import Firewall
from mcp_firewall.models import RequestError
from mcp_firewall.policy import PolicyError, load_policy
from mcp_firewall.report import write_report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-firewall")
    commands = parser.add_subparsers(dest="command", required=True)

    validate = commands.add_parser("validate-policy", help="validate a TOML policy")
    validate.add_argument("policy", type=Path)

    inspect = commands.add_parser("inspect", help="inspect one JSON-RPC request")
    inspect.add_argument("--policy", type=Path, required=True)
    inspect.add_argument("--request", required=True)
    inspect.add_argument("--audit", type=Path)

    scan = commands.add_parser("scan", help="scan a JSONL request fixture")
    scan.add_argument("--policy", type=Path, required=True)
    scan.add_argument("--input", type=Path, required=True)
    scan.add_argument("--output", type=Path, required=True)

    verify = commands.add_parser("verify-audit", help="verify an audit hash chain")
    verify.add_argument("audit", type=Path)
    return parser


def _print(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "validate-policy":
            policy = load_policy(args.policy)
            _print({"status": "valid", "name": policy.name, "rules": len(policy.rules)})
            return 0
        if args.command == "inspect":
            payload: Any = json.loads(args.request)
            if not isinstance(payload, dict):
                raise RequestError("request must be a JSON object")
            decision = Firewall(load_policy(args.policy)).inspect(payload)
            if args.audit:
                AuditLog(args.audit).append(decision)
            _print(decision.to_dict())
            return 0
        if args.command == "scan":
            policy = load_policy(args.policy)
            decisions_path = args.output / "decisions.jsonl"
            audit_path = args.output / "audit.jsonl"
            decisions = scan_requests(policy, args.input, decisions_path, audit_path)
            report = args.output / "firewall-report.html"
            write_report(decisions, report)
            _print(
                {
                    "decisions": len(decisions),
                    "report": str(report.resolve()),
                    "audit": str(audit_path.resolve()),
                }
            )
            return 0
        if args.command == "verify-audit":
            valid = verify_audit(args.audit)
            _print({"valid": valid, "events": len(load_audit(args.audit))})
            return 0 if valid else 1
    except (OSError, PolicyError, RequestError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2

