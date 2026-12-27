"""Unit tests for token-efficient output compaction, parsers, registry, and HTML escaping."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.output_compactor import (
    compact_text,
    parse_dirb_output,
    parse_ffuf_output,
    parse_nmap_output,
    parse_nuclei_output,
    parse_subdomains,
    parse_web_discovery_output,
    summarize_tool_output,
)
from src.report_generator import generate_html_report
from src.tool_registry import TOOL_METADATA, describe_tool, load_full_catalog, search_catalog


def run_tests() -> None:
    print("[*] Running Compactor, Registry & Security Escaping Tests")

    # 1. ANSI stripping & line deduplication
    noisy = "\x1b[32mINFO scanning\x1b[0m\n" + ("same noisy line\n" * 20) + "done"
    comp, stats = compact_text(noisy, max_chars=500)
    assert "\x1b[" not in comp
    assert "repeated" in comp
    assert stats["saved_percent"] > 0

    # 2. Multi-tool parsers
    assert len(parse_nmap_output("80/tcp open http Apache 2.4\n443/tcp open https nginx")) == 2
    assert len(parse_ffuf_output("admin [Status: 301, Size: 178, Words: 10]")) == 1
    assert len(parse_dirb_output("+ http://example.com/admin (CODE:200|SIZE:512)")) == 1
    assert len(parse_web_discovery_output("ffuf", "login [Status: 200, Size: 1024, Words: 55]")) == 1
    assert len(parse_nuclei_output("[cve-2023-0001] [http] [critical] https://example.com")) == 1
    assert len(parse_subdomains("api.example.com\napi.example.com\ndev.example.com")) == 2

    # 3. Summarizer
    summary = summarize_tool_output("nmap", "22/tcp open ssh OpenSSH 9.6")
    assert summary["kind"] == "open_ports" and summary["findings_count"] == 1

    # 4. Catalog & registry
    catalog = load_full_catalog()
    assert len(catalog) >= len(TOOL_METADATA)
    assert len(search_catalog("nmap")) >= 1
    assert describe_tool("nmap") is not None

    # 5. HTML report escaping (no XSS)
    xss_hist = [{
        "timestamp": "12:00:00",
        "tool": "<script>alert(1)</script>",
        "target": "<img src=x onerror=alert(2)>",
        "exit_code": 0,
        "duration": 1.2,
        "cached": False,
        "output": "<b>raw</b>",
    }]
    html = generate_html_report(xss_hist, {"health_score": 95}, theme_color="red;background:url(x)")
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "#ef4444" in html  # invalid theme color sanitized

    print("[PASS] All compactor, registry, and escaping tests passed!")


if __name__ == "__main__":
    run_tests()
