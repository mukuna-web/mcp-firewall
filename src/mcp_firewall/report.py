from __future__ import annotations

import csv
import html
import json
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from mcp_firewall.models import Decision

_SPREADSHEET_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_cell(value: object) -> object:
    if isinstance(value, str) and value.startswith(_SPREADSHEET_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def write_report(decisions: Sequence[Decision], output: Path) -> Path:
    counts = Counter(decision.action for decision in decisions)
    summary = {action: counts.get(action, 0) for action in ("allow", "approval", "deny")}
    payload = {
        "schema_version": 1,
        "summary": summary,
        "decisions": [decision.to_dict() for decision in decisions],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    json_path = output.with_suffix(".json")
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    csv_path = output.with_suffix(".csv")
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("request_id", "tool", "action", "rule_id", "reasons"))
        writer.writerows(
            tuple(
                _csv_cell(value)
                for value in (
                    decision.request_id,
                    decision.tool,
                    decision.action,
                    decision.rule_id or "default",
                    "; ".join(decision.reasons),
                )
            )
            for decision in decisions
        )
    cards = "".join(
        f'<article class="{action}"><strong>{count}</strong><span>{action}</span></article>'
        for action, count in summary.items()
    )
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item.request_id))}</td>"
        f"<td><code>{html.escape(item.tool)}</code></td>"
        f"<td><span class=\"pill {item.action}\">{item.action.upper()}</span></td>"
        f"<td>{html.escape(item.rule_id or 'default')}</td>"
        f"<td>{html.escape('; '.join(item.reasons))}</td>"
        "</tr>"
        for item in decisions
    )
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>MCP Firewall</title><style>
:root {{ color-scheme:dark; font-family:Inter,ui-sans-serif,system-ui; background:#08110f; color:#e5f5ef }}
body {{ max-width:1100px; margin:auto; padding:48px 24px }} h1 {{ font-size:clamp(2rem,7vw,4.5rem); margin:.2em 0 }}
.eyebrow {{ color:#59d2a9; letter-spacing:.16em; text-transform:uppercase }} .cards {{ display:grid; grid-template-columns:repeat(3,1fr); gap:14px; margin:30px 0 }}
article {{ display:flex; flex-direction:column; padding:22px; border:1px solid #29443c; border-radius:16px; background:#10201b }} article strong {{ font-size:2.8rem }}
article.allow {{ border-color:#26785c }} article.approval {{ border-color:#8b6b23 }} article.deny {{ border-color:#873946 }}
.scroll {{ overflow:auto; border:1px solid #29443c; border-radius:14px }} table {{ width:100%; border-collapse:collapse; background:#0c1915 }} th,td {{ padding:12px; text-align:left; border-bottom:1px solid #29443c }}
.pill {{ padding:4px 9px; border-radius:999px; font-weight:700 }} .pill.allow {{ color:#75e4ba; background:#163f32 }} .pill.approval {{ color:#ffd87a; background:#4b3b17 }} .pill.deny {{ color:#ff9faa; background:#4b2028 }}
footer {{ color:#8da79e; margin-top:28px }} @media(max-width:620px) {{ .cards {{ grid-template-columns:1fr }} }}
summary {{ cursor:pointer; color:#59d2a9; margin:12px 0 }} @media print {{ :root {{ color-scheme:light }} body {{ padding:0 }} }}
</style></head><body><p class="eyebrow">Zero-trust tool policy</p><h1>MCP Firewall</h1>
<p>Policy decisions for MCP JSON-RPC tool calls, with redacted tamper-evident evidence.</p>
<section class="cards">{cards}</section><details open><summary>Decision evidence</summary><div class="scroll"><table><thead><tr><th>ID</th><th>Tool</th><th>Action</th><th>Rule</th><th>Reason</th></tr></thead><tbody>{rows}</tbody></table></div></details>
<footer>Approval means execution is paused until an external human or policy authority approves it.</footer></body></html>"""
    output.write_text(document, encoding="utf-8")
    return json_path
