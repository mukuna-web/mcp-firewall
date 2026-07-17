"""Zero-trust policy enforcement for MCP JSON-RPC tool calls."""

from mcp_firewall.engine import Firewall
from mcp_firewall.policy import PolicyError, load_policy

__all__ = ["Firewall", "PolicyError", "load_policy"]
__version__ = "0.1.0"

