"""
HexStrike AI REST API Client (Token-Efficient & Keep-Alive Optimized).
Uses persistent HTTP Session pooling and short-lived TTL caching for telemetry GETs.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional, Tuple

import requests

from src.config import get_config


class HexStrikeAPIClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        cache_ttl: Optional[int] = None,
    ):
        cfg = get_config()
        self.base_url = (base_url or cfg.base_url).rstrip("/")
        self.timeout = timeout
        self.cache_ttl = cfg.api_cache_ttl if cache_ttl is None else max(0, cache_ttl)
        self._session = requests.Session()
        self._cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._session.close()

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def _get(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        use_cache: bool = False,
    ) -> Dict[str, Any]:
        cache_key = f"{path}|{sorted((params or {}).items())}"
        if use_cache and self.cache_ttl > 0:
            with self._lock:
                entry = self._cache.get(cache_key)
                if entry and (time.monotonic() - entry[0]) < self.cache_ttl:
                    return entry[1]

        url = f"{self.base_url}{path}"
        try:
            resp = self._session.get(url, params=params, timeout=timeout or self.timeout)
            result = self._normalize_response(resp)
        except requests.exceptions.ConnectionError:
            result = {"success": False, "error": "Connection refused. Is HexStrike server running?"}
        except requests.exceptions.Timeout:
            result = {"success": False, "error": "Request timed out"}
        except Exception as exc:
            result = {"success": False, "error": str(exc)}

        if use_cache and self.cache_ttl > 0 and result.get("success"):
            with self._lock:
                self._cache[cache_key] = (time.monotonic(), result)
        return result

    def _post(
        self,
        path: str,
        json_data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            resp = self._session.post(url, json=json_data or {}, timeout=timeout or self.timeout)
            return self._normalize_response(resp)
        except requests.exceptions.ConnectionError:
            return {"success": False, "error": "Connection refused. Is HexStrike server running?"}
        except requests.exceptions.Timeout:
            return {"success": False, "error": "Request timed out"}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    @staticmethod
    def _normalize_response(resp: requests.Response) -> Dict[str, Any]:
        is_ok = 200 <= resp.status_code < 300
        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            try:
                data = resp.json()
            except ValueError:
                data = resp.text
                err = None if is_ok else f"HTTP {resp.status_code}: Invalid JSON"
                return {"success": is_ok, "status_code": resp.status_code, "data": data, "error": err}
            err_text = None
            if not is_ok:
                err_text = (
                    (data.get("error") or data.get("message"))
                    if isinstance(data, dict)
                    else f"HTTP {resp.status_code}"
                ) or f"HTTP {resp.status_code}"
            return {"success": is_ok, "status_code": resp.status_code, "data": data, "error": err_text}

        err_text = None if is_ok else f"HTTP {resp.status_code}: {resp.text[:300]}"
        return {"success": is_ok, "status_code": resp.status_code, "data": resp.text, "error": err_text}

    # --- System & Process Health ---
    def get_basic_health(self) -> Dict[str, Any]:
        return self._get("/health", timeout=4.0, use_cache=True)

    def get_health_check(self, use_cache: bool = False) -> Dict[str, Any]:
        return self._get("/api/process/health-check", timeout=5.0, use_cache=use_cache)

    def get_pool_stats(self) -> Dict[str, Any]:
        return self._get("/api/process/pool-stats", timeout=5.0, use_cache=True)

    def get_resource_usage(self) -> Dict[str, Any]:
        return self._get("/api/process/resource-usage", timeout=5.0, use_cache=True)

    def get_performance_dashboard(self) -> Dict[str, Any]:
        return self._get("/api/process/performance-dashboard", timeout=5.0, use_cache=True)

    def get_cache_stats(self) -> Dict[str, Any]:
        return self._get("/api/process/cache-stats", timeout=5.0, use_cache=True)

    def clear_cache(self) -> Dict[str, Any]:
        self.invalidate_cache()
        return self._post("/api/process/clear-cache", timeout=5.0)

    def scale_pool(self, workers: int) -> Dict[str, Any]:
        self.invalidate_cache()
        return self._post("/api/process/scale-pool", json_data={"workers": int(workers)}, timeout=5.0)

    def set_auto_scaling(self, enabled: bool) -> Dict[str, Any]:
        self.invalidate_cache()
        return self._post("/api/process/auto-scaling", json_data={"enabled": bool(enabled)}, timeout=5.0)

    def terminate_gracefully(self, pid: int) -> Dict[str, Any]:
        return self._post(f"/api/process/terminate-gracefully/{int(pid)}", timeout=5.0)

    def list_processes(self) -> Dict[str, Any]:
        return self._get("/api/processes/list", timeout=5.0)

    # --- Asynchronous Task Management ---
    def execute_command_async(self, command: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._post(
            "/api/process/execute-async",
            json_data={"command": command, "context": context or {}},
            timeout=10.0,
        )

    def get_task_result(self, task_id: str) -> Dict[str, Any]:
        return self._get(f"/api/process/get-task-result/{task_id}", timeout=5.0)

    # --- Error Intelligence ---
    def get_error_statistics(self) -> Dict[str, Any]:
        return self._get("/api/error-handling/statistics", timeout=5.0, use_cache=True)

    def get_fallback_chains(self) -> Dict[str, Any]:
        return self._get("/api/error-handling/fallback-chains", timeout=5.0, use_cache=True)

    def get_alternative_tools(self, tool_name: str) -> Dict[str, Any]:
        return self._get(
            "/api/error-handling/alternative-tools",
            params={"tool_name": tool_name},
            timeout=5.0,
            use_cache=True,
        )

    # --- Security Tools Execution ---
    def run_tool(self, tool_name: str, payload: Dict[str, Any], timeout: float = 60.0) -> Dict[str, Any]:
        endpoint = f"/api/tools/{tool_name.lower().strip()}"
        return self._post(endpoint, json_data=payload, timeout=timeout)

    # --- AI & Automated Intelligence ---
    def analyze_target(self, target: str, analysis_type: str = "comprehensive", timeout: float = 45.0) -> Dict[str, Any]:
        return self._post(
            "/api/intelligence/analyze-target",
            json_data={"target": target, "analysis_type": analysis_type},
            timeout=timeout,
        )

    def run_smart_scan(
        self,
        target: str,
        objective: str = "comprehensive",
        max_tools: int = 5,
        timeout: float = 90.0,
    ) -> Dict[str, Any]:
        return self._post(
            "/api/intelligence/smart-scan",
            json_data={"target": target, "objective": objective, "max_tools": max_tools},
            timeout=timeout,
        )

    def detect_technologies(self, target: str, timeout: float = 40.0) -> Dict[str, Any]:
        return self._post(
            "/api/intelligence/technology-detection",
            json_data={"target": target},
            timeout=timeout,
        )

    def suggest_ctf_tools(self, challenge_type: str = "web", timeout: float = 10.0) -> Dict[str, Any]:
        return self._post(
            "/api/ctf/suggest-tools",
            json_data={"challenge_type": challenge_type},
            timeout=timeout,
        )

    def query_cve_monitor(self, payload: Dict[str, Any], timeout: float = 30.0) -> Dict[str, Any]:
        return self._post("/api/vuln-intel/cve-monitor", json_data=payload, timeout=timeout)
