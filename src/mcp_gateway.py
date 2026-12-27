"""
HexStrike Lite MCP Gateway (Token-Efficient).
Replaces the 151-tool / 218KB schema dump of raw hexstrike_mcp.py with 7 compact meta-tools
offering lazy discovery, scope enforcement, and compacted structured outputs (~90%+ fewer tokens).

Run:
    python -m src.mcp_gateway --server http://127.0.0.1:8888
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, Optional

# Ensure project root is importable when launched directly by MCP clients
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.api_client import HexStrikeAPIClient
from src.config import get_config
from src.output_compactor import summarize_tool_output
from src.tool_registry import describe_tool, format_smart_payload, search_catalog
from src.workspace_manager import WorkspaceManager


def build_mcp_server(server_url: str):
    """Construct the FastMCP server exposing 7 token-efficient meta-tools."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "FastMCP is required to run the MCP gateway. Install with: pip install fastmcp"
        ) from exc

    cfg = get_config()
    mcp = FastMCP("hexstrike-lite")
    client = HexStrikeAPIClient(base_url=server_url)
    workspace = WorkspaceManager()

    @mcp.tool()
    def hexstrike_status() -> Dict[str, Any]:
        """Get compact HexStrike server health, worker pool, and cache metrics."""
        res = client.get_health_check(use_cache=True)
        if not res.get("success"):
            return {"online": False, "error": res.get("error", "Offline")}
        hr = (res.get("data") or {}).get("health_report", {})
        stats = hr.get("system_stats", {})
        return {
            "online": True,
            "status": hr.get("overall_status", "ok"),
            "health_score": hr.get("health_score", 0),
            "workers": stats.get("process_pool", {}).get("active_workers", 0),
            "cpu_pct": stats.get("resource_usage", {}).get("cpu_percent", 0),
            "mem_pct": stats.get("resource_usage", {}).get("memory_percent", 0),
            "cache_hit_rate": stats.get("cache", {}).get("hit_rate", 0),
        }

    @mcp.tool()
    def hexstrike_search_tools(query: str = "", limit: int = 15) -> Dict[str, Any]:
        """Search all 90 HexStrike security tool endpoints lazily by keyword."""
        matches = search_catalog(query=query, limit=max(1, min(limit, 50)))
        return {"count": len(matches), "tools": matches}

    @mcp.tool()
    def hexstrike_describe_tool(tool_name: str) -> Dict[str, Any]:
        """Get parameter names and metadata for a single HexStrike tool."""
        info = describe_tool(tool_name)
        return info or {"error": f"Tool '{tool_name}' not found in catalog."}

    @mcp.tool()
    def hexstrike_scope_check(target: str, strict: bool = False) -> Dict[str, Any]:
        """Verify whether a target IP, CIDR, URL, or domain is permitted by scope rules."""
        return workspace.validate_scope_detailed(target, strict_in_scope=strict or cfg.strict_scope)

    @mcp.tool()
    def hexstrike_run_tool(
        tool_name: str,
        target: str,
        params: Optional[Dict[str, Any]] = None,
        max_chars: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Run any HexStrike tool with scope checking and token-efficient output compaction."""
        verdict = workspace.validate_scope_detailed(target, strict_in_scope=cfg.strict_scope)
        if not verdict["is_permitted"]:
            return {"success": False, "blocked_by_scope": True, "reason": verdict["reason"]}

        payload = format_smart_payload(tool_name, target, extra_params=params)
        resp = client.run_tool(tool_name, payload, timeout=90.0)
        if not resp.get("success"):
            return {"success": False, "error": resp.get("error")}

        data = resp.get("data", {})
        raw_out = ""
        exit_code = 0
        if isinstance(data, dict):
            raw_out = (data.get("stdout") or data.get("stderr") or data.get("output") or "").strip()
            exit_code = data.get("return_code", data.get("exit_code", 0))
        else:
            raw_out = str(data)

        summary = summarize_tool_output(tool_name, raw_out, max_chars=max_chars or cfg.max_output_chars)
        return {"success": True, "exit_code": exit_code, **summary}

    @mcp.tool()
    def hexstrike_smart_scan(target: str, objective: str = "comprehensive", max_tools: int = 4) -> Dict[str, Any]:
        """Run HexStrike AI autonomous smart-scan with scope guard."""
        verdict = workspace.validate_scope_detailed(target, strict_in_scope=cfg.strict_scope)
        if not verdict["is_permitted"]:
            return {"success": False, "blocked_by_scope": True, "reason": verdict["reason"]}
        return client.run_smart_scan(target, objective=objective, max_tools=max(1, min(max_tools, 8)))

    @mcp.tool()
    def hexstrike_async_task(action: str, value: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Submit or poll an async task (action: 'submit' with command, or 'status' with task_id)."""
        act = action.strip().lower()
        if act == "status":
            return client.get_task_result(value)
        if act == "submit":
            return client.execute_command_async(value, context=context)
        return {"success": False, "error": "action must be 'submit' or 'status'"}

    return mcp


def main() -> None:
    cfg = get_config()
    parser = argparse.ArgumentParser(description="HexStrike Lite Token-Efficient MCP Gateway")
    parser.add_argument("--server", default=cfg.base_url, help="HexStrike API Server URL")
    args = parser.parse_args()
    server = build_mcp_server(args.server)
    server.run()


if __name__ == "__main__":
    main()
