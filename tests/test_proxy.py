from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from mcp_firewall.engine import Firewall
from mcp_firewall.policy import load_policy
from mcp_firewall.proxy import proxy_stream
from tests.helpers import request, write_policy


def test_proxy_forwards_allowed_and_blocks_denied_requests(tmp_path: Path) -> None:
    firewall = Firewall(load_policy(write_policy(tmp_path)))
    allowed = request("read_file", {"path": str(tmp_path / "workspace" / "README.md")}, 1)
    denied = request("fetch_url", {"url": "http://127.0.0.1/private"}, 2)
    source = io.StringIO(json.dumps(allowed) + "\n" + json.dumps(denied) + "\n")
    sink = io.StringIO()
    forwarded: list[dict[str, Any]] = []

    def upstream(payload: dict[str, Any]) -> dict[str, Any]:
        forwarded.append(payload)
        return {"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}}

    proxy_stream(firewall, source, sink, upstream)
    responses = [json.loads(line) for line in sink.getvalue().splitlines()]

    assert forwarded == [allowed]
    assert responses[0]["result"] == {"ok": True}
    assert responses[1]["error"]["code"] == -32001


def test_proxy_returns_approval_and_parse_errors(tmp_path: Path) -> None:
    firewall = Firewall(load_policy(write_policy(tmp_path)))
    approval = request("run_command", {"command": "git status"}, 4)
    source = io.StringIO("not-json\n" + json.dumps(approval) + "\n")
    sink = io.StringIO()

    proxy_stream(firewall, source, sink, lambda payload: payload)
    responses = [json.loads(line) for line in sink.getvalue().splitlines()]

    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["error"]["code"] == -32002

