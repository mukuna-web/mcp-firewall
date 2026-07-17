from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_policy(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "workspace").mkdir(exist_ok=True)
    path = directory / "policy.toml"
    path.write_text(
        '''[policy]
name = "demo-zero-trust"
default_action = "deny"
max_argument_bytes = 4096
secret_action = "deny"
prompt_injection_action = "deny"

[[rules]]
id = "safe-read"
tool = "read_file"
action = "allow"
path_roots = ["workspace"]

[[rules]]
id = "github-fetch"
tool = "fetch_url"
action = "allow"
url_domains = ["api.github.com"]
deny_private_networks = true

[[rules]]
id = "approved-shell"
tool = "run_command"
action = "approval"
''',
        encoding="utf-8",
    )
    return path


def request(tool: str, arguments: dict[str, Any], request_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def write_requests(path: Path, requests: list[dict[str, Any]]) -> Path:
    path.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in requests),
        encoding="utf-8",
    )
    return path

