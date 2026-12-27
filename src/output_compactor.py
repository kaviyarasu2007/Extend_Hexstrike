"""
Token-Efficient Output Compactor & Multi-Tool Parsers.
Strips ANSI noise, deduplicates repetitive lines, parses tool output into compact
structured records, and estimates token savings for LLM / MCP workflows.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
MULTI_BLANK_RE = re.compile(r"\n{3,}")

# Tool-specific regexes
NMAP_PORT_RE = re.compile(
    r"^(\d+)/([a-zA-Z0-9]+)\s+([a-zA-Z0-9_|/-]+)\s+([^\s]+)(?:\s+(.*))?$",
    re.MULTILINE,
)
GOBUSTER_RE = re.compile(
    r"^(/[\S]*)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?",
    re.MULTILINE,
)
FFUF_RE = re.compile(
    r"^(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+)(?:,\s*Words:\s*(\d+))?",
    re.MULTILINE,
)
DIRB_RE = re.compile(
    r"^\+\s+(https?://\S+)\s+\(CODE:(\d+)\|SIZE:(\d+)\)",
    re.MULTILINE,
)
NUCLEI_RE = re.compile(
    r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)",
    re.MULTILINE,
)
HTTPX_RE = re.compile(
    r"^(https?://\S+)(?:\s+\[(\d{3})\])?(?:\s+\[([^\]]*)\])?",
    re.MULTILINE,
)
SUBDOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$",
    re.MULTILINE,
)


def estimate_tokens(text: str) -> int:
    """Fast heuristic token estimate (~4 chars/token for English/CLI output)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def strip_ansi(text: str) -> str:
    """Remove terminal color/cursor ANSI escape sequences."""
    return ANSI_ESCAPE_RE.sub("", text or "")


def compact_text(
    raw_text: str,
    max_chars: int = 4000,
    dedupe_lines: bool = True,
) -> Tuple[str, Dict[str, Any]]:
    """
    Compact verbose terminal output without losing signal.
    Returns (compacted_text, stats_dict).
    """
    original = raw_text or ""
    cleaned = strip_ansi(original).replace("\r\n", "\n").replace("\r", "\n")

    lines = cleaned.split("\n")
    if dedupe_lines:
        deduped: List[str] = []
        seen_prev = None
        repeat_count = 0
        for line in lines:
            stripped = line.rstrip()
            if stripped == seen_prev and stripped != "":
                repeat_count += 1
                continue
            if repeat_count > 0:
                deduped.append(f"  [... repeated {repeat_count} more times ...]")
                repeat_count = 0
            deduped.append(stripped)
            seen_prev = stripped
        if repeat_count > 0:
            deduped.append(f"  [... repeated {repeat_count} more times ...]")
        cleaned = "\n".join(deduped)

    cleaned = MULTI_BLANK_RE.sub("\n\n", cleaned).strip()

    truncated = False
    if len(cleaned) > max_chars:
        head_budget = int(max_chars * 0.65)
        tail_budget = max_chars - head_budget - 80
        omitted = len(cleaned) - head_budget - max(0, tail_budget)
        cleaned = (
            cleaned[:head_budget].rstrip()
            + f"\n\n[... {omitted} chars omitted for token efficiency ...]\n\n"
            + (cleaned[-tail_budget:].lstrip() if tail_budget > 0 else "")
        )
        truncated = True

    orig_tokens = estimate_tokens(original)
    comp_tokens = estimate_tokens(cleaned)
    saved_pct = round((1 - (comp_tokens / orig_tokens)) * 100, 1) if orig_tokens > 0 else 0.0

    stats = {
        "original_chars": len(original),
        "compact_chars": len(cleaned),
        "original_tokens_est": orig_tokens,
        "compact_tokens_est": comp_tokens,
        "saved_percent": max(0.0, saved_pct),
        "truncated": truncated,
    }
    return cleaned, stats


def parse_nmap_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in NMAP_PORT_RE.finditer(strip_ansi(raw_text)):
        port, protocol, state, service, version = match.groups()
        results.append({
            "Port": int(port),
            "Protocol": protocol.upper(),
            "State": state,
            "Service": service,
            "Version / Details": (version or "").strip(),
        })
    return results


def parse_gobuster_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in GOBUSTER_RE.finditer(strip_ansi(raw_text)):
        path, status, size = match.groups()
        results.append({"Source": "gobuster", "Path": path, "Status": int(status), "Size": size or "-"})
    return results


def parse_ffuf_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in FFUF_RE.finditer(strip_ansi(raw_text)):
        path, status, size, _words = match.groups()
        results.append({"Source": "ffuf", "Path": path, "Status": int(status), "Size": size or "-"})
    return results


def parse_dirb_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in DIRB_RE.finditer(strip_ansi(raw_text)):
        url, status, size = match.groups()
        results.append({"Source": "dirb", "Path": url, "Status": int(status), "Size": size or "-"})
    return results


def parse_web_discovery_output(tool_name: str, raw_text: str) -> List[Dict[str, Any]]:
    """Unified parser for gobuster, ffuf, dirb, feroxbuster, and dirsearch."""
    t = (tool_name or "").lower()
    if "ffuf" in t:
        return parse_ffuf_output(raw_text) or parse_gobuster_output(raw_text)
    if "dirb" in t:
        return parse_dirb_output(raw_text) or parse_gobuster_output(raw_text)
    return parse_gobuster_output(raw_text) or parse_ffuf_output(raw_text) or parse_dirb_output(raw_text)


def parse_nuclei_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in NUCLEI_RE.finditer(strip_ansi(raw_text)):
        template_id, protocol, severity, url = match.groups()
        results.append({
            "Finding / Template": template_id,
            "Protocol": protocol.upper(),
            "Severity": severity.upper(),
            "URL / Target": url,
        })
    return results


def parse_subdomains(raw_text: str) -> List[Dict[str, Any]]:
    seen = set()
    results = []
    for match in SUBDOMAIN_RE.finditer(strip_ansi(raw_text)):
        host = match.group(0).lower()
        if host not in seen:
            seen.add(host)
            results.append({"Subdomain": host})
    return results


def parse_httpx_output(raw_text: str) -> List[Dict[str, Any]]:
    results = []
    for match in HTTPX_RE.finditer(strip_ansi(raw_text)):
        url, status, extra = match.groups()
        results.append({
            "URL": url,
            "Status": int(status) if status else "-",
            "Details": (extra or "").strip(),
        })
    return results


def summarize_tool_output(tool_name: str, raw_text: str, max_chars: int = 2500) -> Dict[str, Any]:
    """
    Return a structured, token-efficient summary for any security tool output.
    Automatically selects the best parser and falls back to compacted text.
    """
    t = (tool_name or "").lower()
    compacted, stats = compact_text(raw_text, max_chars=max_chars)
    summary: Dict[str, Any] = {"tool": t, "stats": stats}

    findings: List[Dict[str, Any]] = []
    if "nmap" in t or "rustscan" in t or "masscan" in t:
        findings = parse_nmap_output(raw_text)
        summary["kind"] = "open_ports"
    elif t in {"gobuster", "ffuf", "dirb", "feroxbuster", "dirsearch"}:
        findings = parse_web_discovery_output(t, raw_text)
        summary["kind"] = "endpoints"
    elif "nuclei" in t:
        findings = parse_nuclei_output(raw_text)
        summary["kind"] = "vulnerabilities"
    elif t in {"subfinder", "amass"}:
        findings = parse_subdomains(raw_text)
        summary["kind"] = "subdomains"
    elif "httpx" in t:
        findings = parse_httpx_output(raw_text)
        summary["kind"] = "http_probes"

    if findings:
        summary["findings_count"] = len(findings)
        summary["findings"] = findings[:100]
        if len(findings) > 100:
            summary["findings_truncated"] = len(findings) - 100
    else:
        summary["kind"] = "raw_compact"
        summary["output"] = compacted

    return summary
