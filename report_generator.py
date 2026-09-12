"""
HexStrike Security Assessment Report Generator & Tool Output Parsers
Generates executive-level Markdown and HTML reports from session scan history.
"""

import re
import json
from html import escape as html_escape
from datetime import datetime
from typing import List, Dict, Any, Optional
import pandas as pd


def parse_nmap_output(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Nmap tabular stdout into structured rows."""
    results = []
    # Pattern: 80/tcp open http Apache httpd 2.4.41 (also handles open|filtered)
    pattern = re.compile(r"^(\d+)/([a-zA-Z0-9]+)\s+([a-zA-Z0-9_|/-]+)\s+([^\s]+)(?:\s+(.*))?$", re.MULTILINE)
    for match in pattern.finditer(raw_text):
        port, protocol, state, service, version = match.groups()
        results.append({
            "Port": port,
            "Protocol": protocol.upper(),
            "State": state,
            "Service": service,
            "Version / Details": (version or "").strip()
        })
    return results


def parse_gobuster_output(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Gobuster stdout into paths and status codes."""
    results = []
    # Pattern: /admin (Status: 301) [Size: 178] [--> /admin/]
    pattern = re.compile(r"^(/[\S]*)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?", re.MULTILINE)
    for match in pattern.finditer(raw_text):
        path, status, size = match.groups()
        results.append({
            "Path": path,
            "Status": int(status),
            "Size": size or "-"
        })
    return results


def parse_nuclei_output(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Nuclei stdout into findings."""
    results = []
    # Pattern: [cve-2021-xxxx] [http] [critical] https://target.com
    pattern = re.compile(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)", re.MULTILINE)
    for match in pattern.finditer(raw_text):
        template_id, protocol, severity, url = match.groups()
        results.append({
            "Finding / Template": template_id,
            "Protocol": protocol.upper(),
            "Severity": severity.upper(),
            "URL / Target": url
        })
    return results


def generate_markdown_report(history: List[Dict[str, Any]], session_metadata: Dict[str, Any]) -> str:
    """Generate a clean, professional Markdown report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md = []
    md.append(f"# 🛡️ HexStrike AI - Security Assessment & Recon Report")
    md.append(f"**Generated:** `{timestamp}` | **Engine:** `HexStrike AI Core v6.0`\n")
    md.append("---")
    md.append("## 📌 Executive Summary")
    md.append(f"- **Total Tool Executions:** `{len(history)}`")
    md.append(f"- **Assessment Target Node:** `{session_metadata.get('target_node', 'localhost:8888')}`")
    md.append(f"- **Health Status:** `{session_metadata.get('overall_status', 'Active')}` (Score: `{session_metadata.get('health_score', 90)}/100`)")
    md.append(f"- **Active Worker Pool:** `{session_metadata.get('active_workers', 4)}` workers\n")

    md.append("---")
    md.append("## 📊 Scan Execution Summary Table")
    if history:
        md.append("| Timestamp | Tool | Target | Exit Code | Duration (s) | Cached |")
        md.append("| :--- | :--- | :--- | :---: | :---: | :---: |")
        for h in history:
            cached_str = "✅ Yes" if h.get("cached") else "No"
            status_emoji = "🟢" if h.get("exit_code") == 0 else "🔴"
            md.append(f"| {h.get('timestamp')} | `{h.get('tool')}` | `{h.get('target')}` | {status_emoji} `{h.get('exit_code')}` | `{h.get('duration')}s` | {cached_str} |")
    else:
        md.append("_No scan records registered in this session._")

    md.append("\n---")
    md.append("## 🔍 Detailed Output Logs")
    for idx, h in enumerate(history, start=1):
        md.append(f"### #{idx}: {h.get('tool', 'tool').upper()} on `{h.get('target', 'target')}`")
        md.append(f"- **Executed At:** `{h.get('timestamp')}`")
        md.append(f"- **Duration:** `{h.get('duration')}s` | **Return Code:** `{h.get('exit_code')}`")
        raw_out = h.get("output", "").strip()
        if raw_out:
            md.append("```text")
            md.append(raw_out[:4000])  # limit length in report
            if len(raw_out) > 4000:
                md.append("\n[... Output Truncated ...]")
            md.append("```\n")
        else:
            md.append("_No raw terminal output recorded._\n")

    md.append("\n---")
    md.append("## 🛡️ Remediation & Strategic Recommendations")
    md.append("1. **Continuous Surface Monitoring**: Regularly review listening ports and disable unauthenticated administrative interfaces.")
    md.append("2. **Automated Vulnerability Validation**: Cross-reference newly detected services with HexStrike's CVE Intelligence feeds.")
    md.append("3. **Access Controls**: Restrict internal API endpoints to localhost or private network subnets.")

    return "\n".join(md)


def generate_html_report(history: List[Dict[str, Any]], session_metadata: Dict[str, Any], theme_color: str = "#ef4444") -> str:
    """Generate a self-contained styled HTML report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build history rows
    rows_html = []
    for h in history:
        status_badge = '<span style="color:#10b981;font-weight:bold;">0 (SUCCESS)</span>' if h.get("exit_code") == 0 else f'<span style="color:#ef4444;font-weight:bold;">{h.get("exit_code")} (ERROR)</span>'
        cached_badge = '<span style="color:#38bdf8;">YES</span>' if h.get("cached") else '<span style="color:#64748b;">NO</span>'
        rows_html.append(f"""
        <tr>
            <td style="font-family:monospace;">{h.get("timestamp")}</td>
            <td><b style="color:{theme_color};">{h.get("tool")}</b></td>
            <td style="font-family:monospace;">{h.get("target")}</td>
            <td>{status_badge}</td>
            <td>{h.get("duration")}s</td>
            <td>{cached_badge}</td>
        </tr>
        """)

    details_html = []
    for idx, h in enumerate(history, start=1):
        raw_out = h.get("output", "No output captured.")
        escaped_out = html_escape(raw_out[:4000])
        details_html.append(f"""
        <div class="card" style="margin-top:16px;">
            <h3>#{idx}: {h.get("tool", "TOOL").upper()} &bull; {h.get("target")}</h3>
            <p style="color:#94a3b8;font-size:0.85rem;">Time: {h.get("timestamp")} | Duration: {h.get("duration")}s | Exit Code: {h.get("exit_code")}</p>
            <pre class="terminal">{escaped_out}</pre>
        </div>
        """)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HexStrike AI Security Report</title>
    <style>
        body {{
            background-color: #030712;
            color: #f3f4f6;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            margin: 0;
            padding: 40px;
        }}
        .container {{ max-width: 1100px; margin: 0 auto; }}
        .header {{
            border-bottom: 2px solid {theme_color};
            padding-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        h1 {{ margin: 0; font-size: 2rem; color: #fff; }}
        h2 {{ color: {theme_color}; margin-top: 30px; }}
        .badge {{
            background: rgba(239, 68, 68, 0.2);
            color: {theme_color};
            border: 1px solid {theme_color};
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.8rem;
            font-weight: bold;
        }}
        .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin: 24px 0; }}
        .card {{
            background: #111827;
            border: 1px solid #1f2937;
            border-radius: 10px;
            padding: 16px;
        }}
        .card-val {{ font-size: 1.8rem; font-weight: bold; margin: 6px 0; color: #38bdf8; }}
        .card-lbl {{ font-size: 0.8rem; color: #9ca3af; text-transform: uppercase; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 16px;
            background: #111827;
            border-radius: 8px;
            overflow: hidden;
        }}
        th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #1f2937; }}
        th {{ background: #1f2937; color: #cbd5e1; font-size: 0.85rem; text-transform: uppercase; }}
        pre.terminal {{
            background: #000;
            border: 1px solid #374151;
            padding: 14px;
            border-radius: 6px;
            color: #10b981;
            font-family: monospace;
            font-size: 0.85rem;
            white-space: pre-wrap;
            overflow-x: auto;
        }}
        @media print {{
            body {{ background: #fff; color: #000; padding: 10px; }}
            .card {{ border: 1px solid #ccc; background: #fafafa; }}
            pre.terminal {{ background: #f4f4f4; color: #111; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>⚡ HexStrike AI Security Assessment</h1>
                <p style="color:#94a3b8;margin:6px 0 0 0;">Generated on {timestamp} &bull; Engine v6.0</p>
            </div>
            <div>
                <span class="badge">OFFENSIVE RECON REPORT</span>
            </div>
        </div>

        <div class="grid">
            <div class="card">
                <div class="card-lbl">Health Score</div>
                <div class="card-val" style="color:#10b981;">{session_metadata.get("health_score", 90)}/100</div>
            </div>
            <div class="card">
                <div class="card-lbl">Total Scans</div>
                <div class="card-val">{len(history)}</div>
            </div>
            <div class="card">
                <div class="card-lbl">Active Workers</div>
                <div class="card-val">{session_metadata.get("active_workers", 4)}</div>
            </div>
            <div class="card">
                <div class="card-lbl">System Memory</div>
                <div class="card-val" style="color:#a855f7;">{session_metadata.get("memory_percent", 15)}%</div>
            </div>
        </div>

        <h2>Execution History</h2>
        <table>
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Tool</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Duration</th>
                    <th>Cached</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows_html) if rows_html else '<tr><td colspan="6" style="text-align:center;color:#64748b;">No scans recorded</td></tr>'}
            </tbody>
        </table>

        <h2>Detailed Module Logs</h2>
        {''.join(details_html) if details_html else '<p style="color:#64748b;">No module logs available.</p>'}
    </div>
</body>
</html>"""
    return html_content
