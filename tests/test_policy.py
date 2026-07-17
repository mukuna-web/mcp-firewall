from __future__ import annotations

from pathlib import Path

import pytest

from mcp_firewall.policy import PolicyError, load_policy
from tests.helpers import write_policy


def test_loads_typed_policy_and_resolves_roots(tmp_path: Path) -> None:
    policy = load_policy(write_policy(tmp_path))

    assert policy.name == "demo-zero-trust"
    assert policy.default_action == "deny"
    assert policy.rules[0].tool == "read_file"
    assert policy.rules[0].path_roots == ((tmp_path / "workspace").resolve(),)


@pytest.mark.parametrize(
    ("fragment", "replacement", "message"),
    [
        ('default_action = "deny"', 'default_action = "maybe"', "invalid default action"),
        ('max_argument_bytes = 4096', "max_argument_bytes = 0", "must be positive"),
        ('action = "allow"', 'action = "launch"', "invalid action"),
    ],
)
def test_rejects_invalid_policy_values(
    tmp_path: Path, fragment: str, replacement: str, message: str
) -> None:
    path = write_policy(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").replace(fragment, replacement, 1))

    with pytest.raises(PolicyError, match=message):
        load_policy(path)


def test_rejects_duplicate_rule_ids(tmp_path: Path) -> None:
    path = write_policy(tmp_path)
    content = path.read_text(encoding="utf-8").replace('id = "github-fetch"', 'id = "safe-read"')
    path.write_text(content, encoding="utf-8")

    with pytest.raises(PolicyError, match="duplicate rule id"):
        load_policy(path)


def test_rejects_invalid_toml(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text("[policy\n", encoding="utf-8")

    with pytest.raises(PolicyError, match="invalid TOML"):
        load_policy(path)

