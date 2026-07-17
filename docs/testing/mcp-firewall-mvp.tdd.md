# MCP Firewall MVP — TDD Evidence

## Source and journeys

There was no source plan file; journeys were derived during this TDD run.

1. A security engineer can define default-deny MCP tool policies in TOML.
2. An agent request is allowed, denied, or paused for approval before reaching a tool.
3. Paths, URLs, injected instructions, oversized arguments, and secret-like values are constrained.
4. A reviewer can verify a redacted, tamper-evident audit trail and portable report.

## RED evidence

Tests were created before production modules and executed with:

```text
/opt/homebrew/Caskroom/miniconda/base/bin/python3 -m pytest -q
```

Result: collection failed with four `ModuleNotFoundError` errors for the missing `mcp_firewall`
package. The test files compiled; the absent policy implementation was the intended compile-time
RED signal.

## GREEN and final evidence

The first minimal implementation produced:

```text
31 passed in 7.03s
```

Direct CLI coverage and release verification then produced:

```text
35 passed in 0.39s
Total branch coverage: 88.79%
Ruff: All checks passed
Ruff security rules: All checks passed
mypy --strict: Success; 11 source files checked
Secret-pattern scan: PASS
pip-audit: No known vulnerabilities found
Build: wheel and source distribution created successfully
Clean-wheel smoke test: 8 decisions, HTML report, and valid audit chain generated
```

## Guarantee index

| Guarantee | Evidence | Type | Result |
|---|---|---|---|
| Invalid and duplicate policy rules are rejected | `tests/test_policy.py` | unit | PASS |
| Unknown tools are denied and sensitive tools require approval | `tests/test_engine.py` | integration | PASS |
| Traversal, private networks, metadata URLs, and unapproved domains are denied | `tests/test_engine.py` | security | PASS |
| Nested prompt injection and credential-like values are denied and redacted | `tests/test_engine.py` | security | PASS |
| Audit mutation is detected | `tests/test_audit_report.py` | security | PASS |
| The stream proxy forwards only allowed calls and returns JSON-RPC errors otherwise | `tests/test_proxy.py` | integration | PASS |
| Installed CLI scans fixtures, reports decisions, and verifies audits | `tests/test_cli.py`, `tests/test_cli_e2e.py` | E2E | PASS |

## Known boundary

This is application-layer enforcement, not an OS sandbox. Production transports must add DNS
resolution-time private-IP checks, process/network isolation, concurrent MCP message handling,
authenticated approval identities, and durable external audit storage.

