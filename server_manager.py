"""
HexStrike Server Manager
Handles cross-platform lifecycle management (Windows via WSL bridge & Native Linux)
"""

import os
import sys
import time
import json
import shutil
import platform
import subprocess
import requests
from typing import Dict, Any, Tuple, Optional, List

IS_WINDOWS = platform.system().lower() == "windows"
DEFAULT_WSL_DISTRO = "kali-linux"
DEFAULT_WSL_USER = "unknown"
DEFAULT_SERVER_DIR_WSL = "/home/unknown/hexstrike-ai"
DEFAULT_LOG_FILE_WSL = "/home/unknown/hexstrike-ai/hexstrike.log"
DEFAULT_SERVER_SCRIPT = "hexstrike_server.py"
TMUX_SESSION_NAME = "hexstrike-server"
DEFAULT_BASE_URL = "http://localhost:8888"


class ServerManager:
    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        wsl_distro: str = DEFAULT_WSL_DISTRO,
        wsl_user: str = DEFAULT_WSL_USER,
        server_dir_wsl: str = DEFAULT_SERVER_DIR_WSL,
    ):
        self.base_url = base_url.rstrip("/")
        self.wsl_distro = wsl_distro
        self.wsl_user = wsl_user
        self.server_dir_wsl = server_dir_wsl
        self.is_windows = IS_WINDOWS

    def run_cmd(self, bash_cmd: str, timeout: int = 10) -> Tuple[int, str, str]:
        """Execute a shell command inside WSL (if on Windows) or natively on Linux."""
        if self.is_windows:
            cmd = ["wsl.exe", "-d", self.wsl_distro, "-u", self.wsl_user, "--", "bash", "-c", bash_cmd]
        else:
            cmd = ["bash", "-c", bash_cmd]

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                encoding="utf-8",
                errors="replace"
            )
            return res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            return -1, "", "Command timed out"
        except Exception as e:
            return -1, "", str(e)

    def get_installed_tools(self, tool_list: List[str]) -> Dict[str, bool]:
        """Detect which security tools are installed on the host/WSL system."""
        escaped_tools = json.dumps(tool_list)
        script = f'python3 -c "import shutil, json; tools = {escaped_tools}; print(json.dumps({{t: bool(shutil.which(t)) for t in tools}}))"'
        code, stdout, _ = self.run_cmd(script, timeout=8)
        if code == 0 and stdout.strip():
            try:
                return json.loads(stdout.strip())
            except Exception:
                pass
        return {t: True for t in tool_list}

    def is_server_alive(self, timeout: float = 2.5) -> Tuple[bool, Optional[Dict[str, Any]], float]:
        """
        Ping health check endpoint.
        Returns (is_alive, health_data_or_none, response_time_ms)
        """
        start = time.time()
        try:
            resp = requests.get(f"{self.base_url}/api/process/health-check", timeout=timeout)
            duration_ms = (time.time() - start) * 1000
            if resp.status_code == 200:
                return True, resp.json(), round(duration_ms, 1)
            # Some servers expose /health as fallback
            if resp.status_code == 404:
                fb_resp = requests.get(f"{self.base_url}/health", timeout=timeout)
                if fb_resp.status_code == 200:
                    return True, {"overall_status": "online"}, round((time.time() - start) * 1000, 1)
            return False, None, round(duration_ms, 1)
        except Exception:
            return False, None, round((time.time() - start) * 1000, 1)

    def get_server_processes(self) -> List[Dict[str, Any]]:
        """Find PIDs and info for hexstrike_server.py and hexstrike_mcp.py."""
        script = (
            "ps -eo pid,ppid,etime,%cpu,%mem,cmd | "
            "grep -E 'hexstrike_server\\.py|hexstrike_mcp\\.py' | grep -v grep"
        )
        code, stdout, _ = self.run_cmd(script, timeout=5)
        processes = []
        if code == 0 and stdout.strip():
            for line in stdout.strip().split("\n"):
                parts = line.split(None, 5)
                if len(parts) >= 6:
                    processes.append({
                        "pid": parts[0],
                        "ppid": parts[1],
                        "elapsed": parts[2],
                        "cpu": parts[3],
                        "mem": parts[4],
                        "command": parts[5],
                    })
        return processes

    def is_tmux_running(self) -> bool:
        """Check if tmux session for hexstrike-server exists."""
        code, _, _ = self.run_cmd(f"tmux has-session -t {TMUX_SESSION_NAME} 2>/dev/null", timeout=3)
        return code == 0

    def _get_python_bin(self) -> str:
        """Find the optimal python binary inside server dir (venv preferred, then system)."""
        venv_py = f"{self.server_dir_wsl}/hexstrike-env/bin/python3"
        code, _, _ = self.run_cmd(f"[ -x {venv_py} ]", timeout=3)
        if code == 0:
            return venv_py
        return "python3"

    def start_server(self, port: int = 8888) -> Tuple[bool, str]:
        """Start the HexStrike server inside tmux session or background daemon."""
        alive, _, _ = self.is_server_alive(timeout=1.0)
        if alive:
            return True, "Server is already running and responding to requests."

        # Ensure port and previous sessions are completely clean
        cleanup_cmd = (
            f"tmux kill-session -t {TMUX_SESSION_NAME} 2>/dev/null || true; "
            f"fuser -k {port}/tcp 2>/dev/null || true; "
            f"pkill -f '{DEFAULT_SERVER_SCRIPT}' 2>/dev/null || true"
        )
        self.run_cmd(cleanup_cmd, timeout=5)
        time.sleep(0.5)

        # Resolve python binary
        py_bin = self._get_python_bin()

        # Primary launch strategy: Tmux session
        start_cmd = (
            f"tmux new-session -d -s {TMUX_SESSION_NAME} "
            f"'cd {self.server_dir_wsl} && {py_bin} {DEFAULT_SERVER_SCRIPT} --port {port}'"
        )
        code, stdout, stderr = self.run_cmd(start_cmd, timeout=8)

        # Fallback if tmux fails: nohup background execution
        if code != 0:
            fallback_cmd = (
                f"cd {self.server_dir_wsl} && "
                f"nohup {py_bin} {DEFAULT_SERVER_SCRIPT} --port {port} >> {DEFAULT_LOG_FILE_WSL} 2>&1 &"
            )
            fb_code, fb_out, fb_err = self.run_cmd(fallback_cmd, timeout=6)
            if fb_code != 0:
                return False, f"Failed to launch server (tmux & nohup): {stderr or fb_err or fb_out}"

        # Poll for readiness (up to 12 seconds)
        for _ in range(12):
            time.sleep(1)
            alive, _, _ = self.is_server_alive(timeout=1.2)
            if alive:
                return True, "HexStrike Server started successfully!"

        # If not alive yet, inspect running processes and capture error diagnostics
        procs = self.get_server_processes()
        if procs:
            time.sleep(2)
            alive, _, _ = self.is_server_alive(timeout=1.5)
            if alive:
                return True, "HexStrike Server started successfully!"
            return True, f"Server process is initializing (PID: {procs[0]['pid']})..."

        # Capture recent error diagnostics to assist the operator
        diag = self.get_tmux_pane_logs(lines=10) or self.get_recent_logs(lines=8)
        return False, f"Server did not respond on port {port}. Diagnostics:\n{diag}"

    def stop_server(self, port: int = 8888) -> Tuple[bool, str]:
        """Stop server gracefully via tmux and process termination."""
        # 1. Kill tmux session
        self.run_cmd(f"tmux kill-session -t {TMUX_SESSION_NAME} 2>/dev/null || true", timeout=4)

        # 2. Terminate server and bound port listeners
        stop_cmd = (
            f"pkill -f '{DEFAULT_SERVER_SCRIPT}' 2>/dev/null || true; "
            f"fuser -k {port}/tcp 2>/dev/null || true"
        )
        self.run_cmd(stop_cmd, timeout=5)

        # 3. Verify stopped
        for _ in range(5):
            time.sleep(0.5)
            alive, _, _ = self.is_server_alive(timeout=0.6)
            if not alive:
                return True, "HexStrike Server stopped successfully."

        # 4. Force kill if still responding
        force_cmd = (
            f"pkill -9 -f '{DEFAULT_SERVER_SCRIPT}' 2>/dev/null || true; "
            f"fuser -k -9 {port}/tcp 2>/dev/null || true"
        )
        self.run_cmd(force_cmd, timeout=4)
        time.sleep(0.5)

        alive, _, _ = self.is_server_alive(timeout=0.6)
        if not alive:
            return True, "HexStrike Server force-terminated."
        return False, "Warning: Server process or port listener is still active."

    def restart_server(self, port: int = 8888) -> Tuple[bool, str]:
        """Restart HexStrike server cleanly."""
        self.stop_server(port=port)
        time.sleep(1.0)
        return self.start_server(port=port)

    def get_recent_logs(self, lines: int = 60, filter_term: str = "") -> str:
        """Fetch latest lines from hexstrike.log."""
        if filter_term:
            escaped_term = filter_term.replace("'", "'\\''")
            cmd = f"tail -n 500 {DEFAULT_LOG_FILE_WSL} | grep -i '{escaped_term}' | tail -n {lines}"
        else:
            cmd = f"tail -n {lines} {DEFAULT_LOG_FILE_WSL}"
        
        code, stdout, stderr = self.run_cmd(cmd, timeout=5)
        if code == 0 and stdout:
            return stdout
        if "No such file" in (stderr or stdout):
            return "Log file not yet created. Start the server to generate logs."
        return stderr or stdout or "No log output available."

    def get_tmux_pane_logs(self, lines: int = 40) -> str:
        """Capture stdout directly from tmux pane (useful for color/ASCII banner)."""
        cmd = f"tmux capture-pane -pt {TMUX_SESSION_NAME}:0 -S -{lines} 2>/dev/null"
        code, stdout, _ = self.run_cmd(cmd, timeout=4)
        if code == 0 and stdout.strip():
            return stdout
        return ""
