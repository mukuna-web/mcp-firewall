# MCP Firewall

MCP Firewall is a zero-trust policy engine for Model Context Protocol JSON-RPC tool calls. It
places a deterministic authorization decision between an agent and its tools: **allow**,
**deny**, or **approval required**. Every decision is redacted, fingerprinted, and written to a
SHA-256 hash-chained audit log.

The repository focuses on the dangerous part of agent infrastructure that chatbot demos often
skip: constraining paths, network targets, tool scopes, injected instructions, and secrets before
a tool receives the request.

## What it demonstrates

- Default-deny TOML policies and per-tool allow/approval rules.
- Filesystem root confinement and traversal protection.
- URL-domain restrictions plus loopback, private, link-local, and metadata-address blocking.
- Prompt-injection pattern detection in nested arguments.
- Credential-pattern detection and redaction from decision evidence.
- JSON-RPC error responses for denied and approval-gated calls.
- Tamper-evident, hash-chained JSONL audit logs.
- Batch adversarial fixtures and a portable static HTML report.
- Unit, integration, stream-proxy, and CLI E2E tests with an 80% coverage floor.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

make demo
open demo/firewall-report.html
```

[Open the generated sample report](docs/demo-report.html).

The demo is entirely local and uses synthetic JSON-RPC requests. It needs no API key, MCP server,
or network connection.

## Commands

```bash
# Validate a policy
mcp-firewall validate-policy policies/demo.toml

# Inspect one tool call
mcp-firewall inspect \
  --policy policies/demo.toml \
  --request '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"git status"}}}'

# Scan an adversarial JSONL fixture and generate decisions, audit, and HTML
mcp-firewall scan \
  --policy policies/demo.toml \
  --input fixtures/demo-requests.jsonl \
  --output demo

# Prove the audit chain has not been altered
mcp-firewall verify-audit demo/audit.jsonl
```

## Architecture

```mermaid
flowchart LR
  A["Agent JSON-RPC request"] --> P["Parser and size limit"]
  P --> D["Secret and injection detectors"]
  D --> R["Tool policy match"]
  R --> C["Path and URL constraints"]
  C --> G{"Decision"}
  G -->|"allow"| T["Upstream tool"]
  G -->|"approval"| H["Human or policy authority"]
  G -->|"deny"| X["JSON-RPC error"]
  G --> E["Redacted hash-chained audit"]
```

`mcp_firewall.proxy.proxy_stream` is a transport-neutral stream gateway core: allowed requests are
forwarded through a caller-supplied upstream function, while denied and approval-gated requests
receive MCP-compatible JSON-RPC errors. A production transport adapter should own process/network
lifecycle and approval identity rather than accepting arbitrary subprocess commands from policy.

## Policy example

```toml
[policy]
name = "repo-assistant"
default_action = "deny"
max_argument_bytes = 16384
secret_action = "deny"
prompt_injection_action = "deny"

[[rules]]
id = "repo-read"
tool = "read_file"
action = "allow"
path_roots = ["../workspace"]

[[rules]]
id = "github-api"
tool = "fetch_url"
action = "allow"
url_domains = ["api.github.com"]
deny_private_networks = true

[[rules]]
id = "shell-review"
tool = "run_command"
action = "approval"
```

Policy paths are resolved relative to the policy file. Domain matching allows the exact domain and
its subdomains. An approval decision pauses execution; it never silently becomes an allow.

## Generated evidence

```text
demo/
├── decisions.jsonl       # sanitized policy decisions
├── audit.jsonl           # append-only hash chain
├── firewall-report.csv   # allowlisted decision evidence
├── firewall-report.json  # machine-readable summary
└── firewall-report.html  # portable dashboard
```

## Project layout

```text
mcp-firewall/
├── policies/             # example zero-trust policy
├── fixtures/             # synthetic benign and adversarial calls
├── src/mcp_firewall/     # engine, detectors, proxy, audit, report, CLI
├── tests/                # unit, integration, proxy, and CLI E2E tests
├── docs/                 # sample report and TDD evidence
├── Dockerfile
├── Makefile
└── pyproject.toml
```

## Security boundaries and limitations

- This is an application-layer policy engine, not an OS sandbox. Run upstream tools with separate
  filesystem, process, and network isolation.
- Hostname checks do not resolve DNS. A production connector must validate the actual resolved IP
  at connection time and defend against DNS rebinding.
- Prompt-injection detection is defense in depth, not a semantic proof that content is safe.
- The stream core models request/response JSONL. Production MCP transports may require concurrent
  requests, notifications, cancellation, streaming, and transport-specific backpressure.
- Audit integrity detects changes after creation; external signing or durable remote storage is
  needed to defend against deletion or full-log replacement.

## Responsible operations

The scan is local and reports are explainable: every row names the matched rule and reasons. The
HTML dashboard has an expandable evidence table and print styling for browser Print/PDF; the CSV
contains only request ID, tool, action, rule, and redacted reasons. Malformed or incomplete tool
requests are rejected and unknown tools are default-denied—this is the execution-safe equivalent
of abstention. Approval decisions pause execution for a human authority.

- [Privacy and local analysis](PRIVACY.md)
- [Operator training](docs/OPERATOR_TRAINING.md)
- [Deployment runbook](docs/DEPLOYMENT_RUNBOOK.md)
- [Counterfactual and fairness checks](docs/FAIRNESS_AND_COUNTERFACTUALS.md)
- [Operational metrics](docs/METRICS.md)

## License

MIT.
