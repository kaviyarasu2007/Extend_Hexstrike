"""
HexStrike AI REST API Client
Provides structured access to HexStrike's 150+ automated offensive modules & telemetry
"""

import requests
from typing import Dict, Any, Optional, List


class HexStrikeAPIClient:
    def __init__(self, base_url: str = "http://localhost:8888", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            resp = requests.get(url, params=params, timeout=timeout or self.timeout)
            is_ok = (resp.status_code == 200)
            if resp.headers.get("content-type", "").startswith("application/json"):
                data = resp.json()
                err_text = None if is_ok else (data.get("error") or data.get("message") or f"HTTP {resp.status_code}")
                return {"success": is_ok, "status_code": resp.status_code, "data": data, "error": err_text}
            err_text = None if is_ok else f"HTTP {resp.status_code}: {resp.text[:300]}"
            return {"success": is_ok, "status_code": resp.status_code, "data": resp.text, "error": err_text}
        except requests.exceptions.ConnectionError:
            return {"success": False, "error": "Connection refused. Is HexStrike server running?"}
        except requests.exceptions.Timeout:
            return {"success": False, "error": "Request timed out"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _post(self, path: str, json_data: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            resp = requests.post(url, json=json_data or {}, timeout=timeout or self.timeout)
            is_ok = (resp.status_code == 200)
            if resp.headers.get("content-type", "").startswith("application/json"):
                data = resp.json()
                err_text = None if is_ok else (data.get("error") or data.get("message") or f"HTTP {resp.status_code}")
                return {"success": is_ok, "status_code": resp.status_code, "data": data, "error": err_text}
            err_text = None if is_ok else f"HTTP {resp.status_code}: {resp.text[:300]}"
            return {"success": is_ok, "status_code": resp.status_code, "data": resp.text, "error": err_text}
        except requests.exceptions.ConnectionError:
            return {"success": False, "error": "Connection refused. Is HexStrike server running?"}
        except requests.exceptions.Timeout:
            return {"success": False, "error": "Request timed out"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    # --- System & Process Health ---
    def get_health_check(self) -> Dict[str, Any]:
        return self._get("/api/process/health-check", timeout=5.0)

    def get_pool_stats(self) -> Dict[str, Any]:
        return self._get("/api/process/pool-stats", timeout=5.0)

    def get_resource_usage(self) -> Dict[str, Any]:
        return self._get("/api/process/resource-usage", timeout=5.0)

    def get_performance_dashboard(self) -> Dict[str, Any]:
        return self._get("/api/process/performance-dashboard", timeout=5.0)

    def get_cache_stats(self) -> Dict[str, Any]:
        return self._get("/api/process/cache-stats", timeout=5.0)

    def clear_cache(self) -> Dict[str, Any]:
        return self._post("/api/process/clear-cache", timeout=5.0)

    def scale_pool(self, workers: int) -> Dict[str, Any]:
        return self._post("/api/process/scale-pool", json_data={"workers": workers}, timeout=5.0)

    def set_auto_scaling(self, enabled: bool) -> Dict[str, Any]:
        return self._post("/api/process/auto-scaling", json_data={"enabled": enabled}, timeout=5.0)

    def terminate_gracefully(self, pid: int) -> Dict[str, Any]:
        return self._post(f"/api/process/terminate-gracefully/{pid}", timeout=5.0)

    # --- Asynchronous Task Management ---
    def execute_command_async(self, command: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Submit a command to run asynchronously in the worker pool."""
        return self._post(
            "/api/process/execute-async",
            json_data={"command": command, "context": context or {}},
            timeout=10.0
        )

    def get_task_result(self, task_id: str) -> Dict[str, Any]:
        """Poll the execution status and output of an async task."""
        return self._get(f"/api/process/get-task-result/{task_id}", timeout=5.0)

    # --- Error Intelligence ---
    def get_error_statistics(self) -> Dict[str, Any]:
        return self._get("/api/error-handling/statistics", timeout=5.0)

    def get_fallback_chains(self) -> Dict[str, Any]:
        return self._get("/api/error-handling/fallback-chains", timeout=5.0)

    def get_alternative_tools(self, tool_name: str) -> Dict[str, Any]:
        return self._get(f"/api/error-handling/alternative-tools", params={"tool_name": tool_name}, timeout=5.0)

    # --- Security Tools Execution ---
    def run_tool(self, tool_name: str, payload: Dict[str, Any], timeout: float = 60.0) -> Dict[str, Any]:
        """Execute any tool: nmap, gobuster, nuclei, sqlmap, etc."""
        endpoint = f"/api/tools/{tool_name.lower().strip()}"
        return self._post(endpoint, json_data=payload, timeout=timeout)

    # --- AI & Automated Intelligence ---
    def run_smart_scan(self, target: str, objective: str = "comprehensive", max_tools: int = 5, timeout: float = 90.0) -> Dict[str, Any]:
        return self._post(
            "/api/intelligence/smart-scan",
            json_data={"target": target, "objective": objective, "max_tools": max_tools},
            timeout=timeout
        )

    def detect_technologies(self, target: str, timeout: float = 40.0) -> Dict[str, Any]:
        return self._post(
            "/api/intelligence/technology-detection",
            json_data={"target": target},
            timeout=timeout
        )

    def suggest_ctf_tools(self, challenge_type: str = "web", timeout: float = 10.0) -> Dict[str, Any]:
        return self._post(
            "/api/ctf/suggest-tools",
            json_data={"challenge_type": challenge_type},
            timeout=timeout
        )
