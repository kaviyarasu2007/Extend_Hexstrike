"""
HexStrike Security Assessment Report Generator.
Generates fully HTML-escaped executive Markdown and HTML reports from session scan history.
"""

from __future__ import annotations

from datetime import datetime
from html import escape as html_escape
from typing import Any, Dict, List

from src.output_compactor import (
    compact_text,
    parse_gobuster_output,
    parse_nuclei_output,
    parse_nmap_output,
    parse_web_discovery_output,
)

__all__ = [
    "parse_nmap_output",
    "parse_gobuster_output",
    "parse_nuclei_output",
    "parse_web_discovery_output",
    "generate_markdown_report",
    "generate_html_report",
]


def _safe_color(color: str) -> str:
    """Restrict theme_color to safe hex color syntax."""
    c = (color or "").strip()
    if len(c) in {4, 7} and c.startswith("#") and all(ch in "0123456789abcdefABCDEF" for ch in c[1:]):
        return c
    return "#ef4444"


def generate_markdown_report(history: List[Dict[str, Any]], session_metadata: Dict[str, Any]) -> str:
    """Generate a clean, token-efficient executive Markdown report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_saved_tokens = sum(h.get("tokens_saved", 0) for h in history)

    md = [
        "# HexStrike AI — Security Assessment & Recon Report",
        f"**Generated:** `{timestamp}` | **Control Center:** `v7.0` | **Core:** `HexStrike AI v6.0`\n",
        "---",
        "## Executive Summary",
        f"- **Total Tool Executions:** `{len(history)}`",
        f"- **Assessment Target Node:** `{session_metadata.get('target_node', '127.0.0.1:8888')}`",
        f"- **Runtime Mode:** `{session_metadata.get('runtime', 'native')}`",
        f"- **Health Status:** `{session_metadata.get('overall_status', 'Active')}` (Score: `{session_metadata.get('health_score', 0)}/100`)",
        f"- **Active Worker Pool:** `{session_metadata.get('active_workers', 0)}` workers",
        f"- **Estimated Tokens Saved (Compaction):** `{total_saved_tokens}`\n",
        "---",
        "## Scan Execution Summary",
    ]

    if history:
        md.append("| Timestamp | Tool | Target | Exit | Duration | Cached |")
        md.append("| :--- | :--- | :--- | :---: | :---: | :---: |")
        for h in history:
            cached_str = "Yes" if h.get("cached") else "No"
            code = h.get("exit_code", 0)
            badge = f"OK ({code})" if code == 0 else f"ERR ({code})"
            md.append(
                f"| `{h.get('timestamp', '')}` | `{h.get('tool', '')}` | `{h.get('target', '')}` "
                f"| {badge} | `{h.get('duration', 0)}s` | {cached_str} |"
            )
    else:
        md.append("_No scan records captured in this session._")

    md.append("\n---\n## Detailed Output Logs")
    for idx, h in enumerate(history, start=1):
        md.append(f"### #{idx}: {str(h.get('tool', 'tool')).upper()} on `{h.get('target', 'target')}`")
        md.append(
            f"- **Time:** `{h.get('timestamp', '')}` | **Duration:** `{h.get('duration', 0)}s` "
            f"| **Exit Code:** `{h.get('exit_code', 0)}`"
        )
        compacted, _ = compact_text(h.get("output", ""), max_chars=4000)
        if compacted:
            md.append("```text")
            md.append(compacted)
            md.append("```\n")
        else:
            md.append("_No output recorded._\n")

    md.extend([
        "---",
        "## Remediation Recommendations",
        "1. **Attack Surface Minimization:** Review open ports and disable unnecessary or unauthenticated admin services.",
        "2. **Vulnerability Validation:** Cross-check discovered versions against HexStrike's CVE Intelligence endpoints.",
        "3. **Scope & Network Controls:** Keep internal management APIs bound to localhost (`127.0.0.1`) or restricted subnets.",
    ])
    return "\n".join(md)


def generate_html_report(
    history: List[Dict[str, Any]],
    session_metadata: Dict[str, Any],
    theme_color: str = "#ef4444",
) -> str:
    """Generate a self-contained, fully HTML-escaped styled assessment report."""
    timestamp = html_escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    accent = _safe_color(theme_color)

    rows_html: List[str] = []
    details_html: List[str] = []

    for idx, h in enumerate(history, start=1):
        ts = html_escape(str(h.get("timestamp", "")))
        tool = html_escape(str(h.get("tool", "tool")))
        target = html_escape(str(h.get("target", "")))
        dur = html_escape(str(h.get("duration", 0)))
        exit_code = h.get("exit_code", 0)
        exit_str = html_escape(str(exit_code))
        status_badge = (
            '<span class="ok">0 (OK)</span>'
            if exit_code == 0
            else f'<span class="err">{exit_str} (ERR)</span>'
        )
        cached_badge = '<span class="cached">YES</span>' if h.get("cached") else '<span class="muted">NO</span>'

        rows_html.append(
            f"<tr>"
            f"<td class='mono'>{ts}</td>"
            f"<td><b style='color:{accent};'>{tool}</b></td>"
            f"<td class='mono'>{target}</td>"
            f"<td>{status_badge}</td>"
            f"<td>{dur}s</td>"
            f"<td>{cached_badge}</td>"
            f"</tr>"
        )

        compacted, _ = compact_text(str(h.get("output", "No output captured.")), max_chars=4000)
        escaped_out = html_escape(compacted)
        details_html.append(
            f"<div class='card detail-card'>"
            f"<h3>#{idx}: {tool.upper()} &bull; {target}</h3>"
            f"<p class='meta'>Time: {ts} | Duration: {dur}s | Exit Code: {exit_str}</p>"
            f"<pre class='terminal'>{escaped_out}</pre>"
            f"</div>"
        )

    health_score = html_escape(str(session_metadata.get("health_score", 0)))
    active_workers = html_escape(str(session_metadata.get("active_workers", 0)))
    mem_pct = html_escape(str(session_metadata.get("memory_percent", 0)))
    runtime = html_escape(str(session_metadata.get("runtime", "native")).upper())

    table_body = "".join(rows_html) if rows_html else '<tr><td colspan="6" class="empty">No scans recorded</td></tr>'
    details_body = "".join(details_html) if details_html else '<p class="empty">No module logs available.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HexStrike AI Security Report</title>
    <style>
        body {{ background:#050811; color:#f3f4f6; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; margin:0; padding:40px; }}
        .container {{ max-width:1120px; margin:0 auto; }}
        .header {{ border-bottom:2px solid {accent}; padding-bottom:18px; display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap; }}
        h1 {{ margin:0; font-size:1.9rem; color:#fff; }}
        h2 {{ color:{accent}; margin-top:32px; font-size:1.25rem; letter-spacing:0.03em; }}
        .badge {{ background:rgba(239,68,68,0.14); color:{accent}; border:1px solid {accent}; padding:5px 12px; border-radius:999px; font-size:0.75rem; font-weight:700; letter-spacing:0.05em; }}
        .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin:24px 0; }}
        .card {{ background:#0f172a; border:1px solid #1e293b; border-radius:12px; padding:18px; }}
        .detail-card {{ margin-top:16px; }}
        .card-val {{ font-size:1.75rem; font-weight:800; margin-top:6px; color:#38bdf8; }}
        .card-lbl {{ font-size:0.75rem; color:#94a3b8; text-transform:uppercase; letter-spacing:0.06em; }}
        .meta {{ color:#94a3b8; font-size:0.84rem; margin:6px 0 12px; }}
        .mono {{ font-family:'JetBrains Mono',Consolas,monospace; font-size:0.85rem; }}
        table {{ width:100%; border-collapse:collapse; margin-top:12px; background:#0f172a; border-radius:10px; overflow:hidden; border:1px solid #1e293b; }}
        th, td {{ padding:12px 14px; text-align:left; border-bottom:1px solid #1e293b; }}
        th {{ background:#111827; color:#cbd5e1; font-size:0.78rem; text-transform:uppercase; letter-spacing:0.05em; }}
        .ok {{ color:#10b981; font-weight:700; }}
        .err {{ color:#ef4444; font-weight:700; }}
        .cached {{ color:#38bdf8; font-weight:700; }}
        .muted {{ color:#64748b; }}
        .empty {{ text-align:center; color:#64748b; padding:24px; }}
        pre.terminal {{ background:#020617; border:1px solid #334155; padding:14px; border-radius:8px; color:#34d399; font-family:'JetBrains Mono',Consolas,monospace; font-size:0.82rem; white-space:pre-wrap; overflow-x:auto; }}
        @media print {{ body {{ background:#fff; color:#111; padding:16px; }} .card {{ background:#fafafa; border-color:#ccc; }} pre.terminal {{ background:#f5f5f5; color:#111; }} }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>HexStrike AI Security Assessment</h1>
                <p class="meta">Generated {timestamp} &bull; Control Center v7.0 &bull; Runtime: {runtime}</p>
            </div>
            <span class="badge">OFFENSIVE RECON REPORT</span>
        </div>
        <div class="grid">
            <div class="card"><div class="card-lbl">Health Score</div><div class="card-val" style="color:#10b981;">{health_score}/100</div></div>
            <div class="card"><div class="card-lbl">Total Scans</div><div class="card-val">{len(history)}</div></div>
            <div class="card"><div class="card-lbl">Active Workers</div><div class="card-val">{active_workers}</div></div>
            <div class="card"><div class="card-lbl">System Memory</div><div class="card-val" style="color:#a855f7;">{mem_pct}%</div></div>
        </div>
        <h2>Execution History</h2>
        <table>
            <thead><tr><th>Time</th><th>Tool</th><th>Target</th><th>Status</th><th>Duration</th><th>Cached</th></tr></thead>
            <tbody>{table_body}</tbody>
        </table>
        <h2>Detailed Module Logs</h2>
        {details_body}
    </div>
</body>
</html>"""
