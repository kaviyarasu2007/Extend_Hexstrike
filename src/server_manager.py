"""
HexStrike Cross-Platform Server Manager.
Native Windows first (no WSL required), with optional WSL and native Linux support.
Uses psutil for reliable process discovery, lifecycle control, and log streaming.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

try:
    import psutil
except ImportError:  # pragma: no cover - optional fallback
    psutil = None

from src.config import AppConfig, get_config

TMUX_SESSION_NAME = "hexstrike-server"
DEFAULT_SERVER_SCRIPT = "hexstrike_server.py"

# Backwards-compatible defaults derived from unified config
_CFG = get_config()
DEFAULT_BASE_URL = _CFG.base_url
DEFAULT_WSL_DISTRO = _CFG.wsl_distro


class ServerManager:
    def __init__(
        self,
        base_url: Optional[str] = None,
        runtime: Optional[str] = None,
        config: Optional[AppConfig] = None,
    ):
        self.cfg = config or get_config()
        self.base_url = (base_url or self.cfg.base_url).rstrip("/")
        self.runtime = (runtime or self.cfg.runtime).lower()
        self.is_windows = self.cfg.is_windows
        self.wsl_distro = self.cfg.wsl_distro
        self.wsl_user = self.cfg.wsl_user
        self.server_dir_wsl = self.cfg.server_dir_wsl
        self.server_script = self.cfg.server_script
        self.log_file = self.cfg.log_file
        self._session = requests.Session()
        self._managed_proc: Optional[subprocess.Popen] = None

    @property
    def is_wsl_mode(self) -> bool:
        return self.is_windows and self.runtime == "wsl"

    @property
    def wsl_log_file(self) -> str:
        return f"{self.server_dir_wsl.rstrip('/')}/hexstrike.log"

    def _wsl_prefix(self) -> List[str]:
        cmd = ["wsl.exe", "-d", self.wsl_distro]
        if self.wsl_user:
            cmd.extend(["-u", self.wsl_user])
        cmd.append("--")
        return cmd

    def _resolve_python(self) -> str:
        """Pick the best Python executable for launching the local HexStrike server."""
        candidates = [
            self.server_script.parent / ".venv" / ("Scripts/python.exe" if self.is_windows else "bin/python3"),
            self.server_script.parent / "hexstrike-env" / ("Scripts/python.exe" if self.is_windows else "bin/python3"),
            Path(sys.executable),
        ]
        for cand in candidates:
            if cand.is_file():
                return str(cand)
        return sys.executable or "python"

    def run_cmd(self, shell_cmd: str, timeout: int = 10) -> Tuple[int, str, str]:
        """Execute a diagnostic command in the active runtime (native shell or WSL bash)."""
        if self.is_wsl_mode:
            cmd: Any = self._wsl_prefix() + ["bash", "-c", shell_cmd]
            use_shell = False
        elif self.is_windows:
            cmd = ["powershell", "-NoProfile", "-Command", shell_cmd]
            use_shell = False
        else:
            cmd = ["bash", "-c", shell_cmd]
            use_shell = False

        try:
            res = subprocess.run(
                cmd,
                shell=use_shell,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                encoding="utf-8",
                errors="replace",
            )
            return res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            return -1, "", "Command timed out"
        except Exception as exc:
            return -1, "", str(exc)

    def get_installed_tools(self, tool_list: List[str]) -> Dict[str, bool]:
        """
        Honestly detect which security tool binaries are installed.
        Never fakes availability as True on failure.
        """
        if not self.is_wsl_mode:
            return {t: bool(shutil.which(t)) for t in tool_list}

        escaped_tools = json.dumps(tool_list)
        script = (
            f"python3 -c 'import shutil, json; "
            f"tools = {escaped_tools}; "
            f"print(json.dumps({{t: bool(shutil.which(t)) for t in tools}}))'"
        )
        code, stdout, _ = self.run_cmd(script, timeout=8)
        if code == 0 and stdout.strip():
            try:
                parsed = json.loads(stdout.strip())
                if isinstance(parsed, dict):
                    return {t: bool(parsed.get(t, False)) for t in tool_list}
            except json.JSONDecodeError:
                pass
        return {t: False for t in tool_list}

    def is_server_alive(self, timeout: float = 2.0) -> Tuple[bool, Optional[Dict[str, Any]], float]:
        """Ping server health endpoint and return (alive, payload, latency_ms)."""
        start = time.perf_counter()
        try:
            resp = self._session.get(f"{self.base_url}/api/process/health-check", timeout=timeout)
            duration_ms = round((time.perf_counter() - start) * 1000, 1)
            if resp.status_code == 200:
                return True, resp.json(), duration_ms
            if resp.status_code == 404:
                fb = self._session.get(f"{self.base_url}/health", timeout=timeout)
                if fb.status_code == 200:
                    return True, {"health_report": {"overall_status": "online", "health_score": 100}}, round((time.perf_counter() - start) * 1000, 1)
            return False, None, duration_ms
        except Exception:
            return False, None, round((time.perf_counter() - start) * 1000, 1)

    def get_server_processes(self) -> List[Dict[str, Any]]:
        """Discover running hexstrike_server.py / hexstrike_mcp.py / mcp_gateway.py processes."""
        if not self.is_wsl_mode and psutil is not None:
            procs: List[Dict[str, Any]] = []
            markers = ("hexstrike_server.py", "hexstrike_mcp.py", "mcp_gateway.py")
            for proc in psutil.process_iter(["pid", "ppid", "create_time", "cpu_percent", "memory_percent", "cmdline"]):
                try:
                    cmdline_list = proc.info.get("cmdline") or []
                    cmdline = " ".join(cmdline_list)
                    if any(m in cmdline for m in markers):
                        elapsed_s = max(0, int(time.time() - (proc.info.get("create_time") or time.time())))
                        mins, secs = divmod(elapsed_s, 60)
                        hrs, mins = divmod(mins, 60)
                        procs.append({
                            "pid": str(proc.info["pid"]),
                            "ppid": str(proc.info.get("ppid", "")),
                            "elapsed": f"{hrs:02d}:{mins:02d}:{secs:02d}",
                            "cpu": f"{proc.info.get('cpu_percent', 0.0):.1f}",
                            "mem": f"{proc.info.get('memory_percent', 0.0):.1f}",
                            "command": cmdline[:220],
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            return procs

        # WSL or no-psutil Unix fallback
        script = (
            "ps -eo pid,ppid,etime,%cpu,%mem,cmd | "
            "grep -E 'hexstrike_server\\.py|hexstrike_mcp\\.py|mcp_gateway\\.py' | grep -v grep"
        )
        code, stdout, _ = self.run_cmd(script, timeout=5)
        processes: List[Dict[str, Any]] = []
        if code == 0 and stdout.strip():
            for line in stdout.strip().splitlines():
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

    def start_server(self, port: Optional[int] = None) -> Tuple[bool, str]:
        """Start HexStrike server natively (Windows/Linux) or in WSL tmux."""
        target_port = int(port or self.cfg.port)
        alive, _, _ = self.is_server_alive(timeout=1.0)
        if alive:
            return True, "Server is already running and responding to requests."

        if self.is_wsl_mode:
            return self._start_wsl(target_port)
        return self._start_native(target_port)

    def _start_native(self, port: int) -> Tuple[bool, str]:
        if not self.server_script.is_file():
            return False, f"Server script not found: {self.server_script}"

        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        py_bin = self._resolve_python()
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["HEXSTRIKE_PORT"] = str(port)
        env["HEXSTRIKE_HOST"] = self.cfg.host

        creationflags = 0
        start_new_session = False
        if self.is_windows:
            creationflags = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
            )
        else:
            start_new_session = True

        try:
            log_fh = open(self.log_file, "a", encoding="utf-8", errors="replace")
            self._managed_proc = subprocess.Popen(
                [py_bin, str(self.server_script), "--port", str(port)],
                cwd=str(self.server_script.parent),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
                start_new_session=start_new_session,
            )
        except Exception as exc:
            return False, f"Failed to start native HexStrike server: {exc}"

        for _ in range(15):
            time.sleep(0.8)
            alive, _, _ = self.is_server_alive(timeout=1.0)
            if alive:
                return True, f"HexStrike Server started natively on port {port} (PID: {self._managed_proc.pid})."

        if self._managed_proc.poll() is None:
            return True, f"Server process is still initializing (PID: {self._managed_proc.pid}). Check Logs tab."

        diag = self.get_recent_logs(lines=15)
        return False, f"Server exited with code {self._managed_proc.returncode}. Diagnostics:\n{diag}"

    def _start_wsl(self, port: int) -> Tuple[bool, str]:
        q_dir = shlex.quote(self.server_dir_wsl)
        q_log = shlex.quote(self.wsl_log_file)
        cleanup = (
            f"tmux kill-session -t {TMUX_SESSION_NAME} 2>/dev/null || true; "
            f"fuser -k {port}/tcp 2>/dev/null || true; "
            f"pkill -f '{DEFAULT_SERVER_SCRIPT}' 2>/dev/null || true"
        )
        self.run_cmd(cleanup, timeout=5)
        time.sleep(0.5)

        venv_py = f"{self.server_dir_wsl.rstrip('/')}/hexstrike-env/bin/python3"
        code, _, _ = self.run_cmd(f"[ -x {shlex.quote(venv_py)} ]", timeout=3)
        py_bin = shlex.quote(venv_py) if code == 0 else "python3"

        start_cmd = (
            f"tmux new-session -d -s {TMUX_SESSION_NAME} "
            f"'cd {q_dir} && {py_bin} {DEFAULT_SERVER_SCRIPT} --port {port} >> {q_log} 2>&1'"
        )
        code, stdout, stderr = self.run_cmd(start_cmd, timeout=8)
        if code != 0:
            fb_cmd = f"cd {q_dir} && nohup {py_bin} {DEFAULT_SERVER_SCRIPT} --port {port} >> {q_log} 2>&1 &"
            fb_code, fb_out, fb_err = self.run_cmd(fb_cmd, timeout=6)
            if fb_code != 0:
                return False, f"Failed to launch WSL server: {stderr or fb_err or fb_out}"

        for _ in range(12):
            time.sleep(1.0)
            alive, _, _ = self.is_server_alive(timeout=1.2)
            if alive:
                return True, f"HexStrike Server started in WSL on port {port}!"

        diag = self.get_tmux_pane_logs(lines=10) or self.get_recent_logs(lines=10)
        return False, f"WSL server did not respond on port {port}. Diagnostics:\n{diag}"

    def stop_server(self, port: Optional[int] = None) -> Tuple[bool, str]:
        """Stop HexStrike server gracefully (native psutil or WSL tmux/pkill)."""
        target_port = int(port or self.cfg.port)
        if self.is_wsl_mode:
            self.run_cmd(f"tmux kill-session -t {TMUX_SESSION_NAME} 2>/dev/null || true", timeout=4)
            self.run_cmd(
                f"pkill -f '{DEFAULT_SERVER_SCRIPT}' 2>/dev/null || true; fuser -k {target_port}/tcp 2>/dev/null || true",
                timeout=5,
            )
            for _ in range(6):
                time.sleep(0.5)
                if not self.is_server_alive(timeout=0.5)[0]:
                    return True, "HexStrike WSL Server stopped."
            return False, "Warning: WSL server process may still be running."

        # Native stop
        stopped = 0
        if self._managed_proc and self._managed_proc.poll() is None:
            try:
                self._managed_proc.terminate()
                self._managed_proc.wait(timeout=4)
                stopped += 1
            except Exception:
                self._managed_proc.kill()
                stopped += 1

        if psutil is not None:
            for proc_info in self.get_server_processes():
                if "hexstrike_server.py" not in proc_info.get("command", ""):
                    continue
                try:
                    p = psutil.Process(int(proc_info["pid"]))
                    p.terminate()
                    p.wait(timeout=3)
                    stopped += 1
                except psutil.TimeoutExpired:
                    try:
                        p.kill()
                        stopped += 1
                    except Exception:
                        pass
                except Exception:
                    pass

        for _ in range(5):
            if not self.is_server_alive(timeout=0.5)[0]:
                return True, f"HexStrike Server stopped cleanly ({stopped} process(es) terminated)."
            time.sleep(0.4)
        return False, "Warning: Server still responding on configured port."

    def restart_server(self, port: Optional[int] = None) -> Tuple[bool, str]:
        self.stop_server(port=port)
        time.sleep(0.8)
        return self.start_server(port=port)

    def get_recent_logs(self, lines: int = 80, filter_term: str = "") -> str:
        """Read recent log lines cross-platform (UTF-8 safe)."""
        if self.is_wsl_mode:
            q_log = shlex.quote(self.wsl_log_file)
            if filter_term:
                q_term = shlex.quote(filter_term)
                cmd = f"tail -n 500 {q_log} | grep -i {q_term} | tail -n {int(lines)}"
            else:
                cmd = f"tail -n {int(lines)} {q_log}"
            code, stdout, stderr = self.run_cmd(cmd, timeout=5)
            if code == 0 and stdout:
                return stdout
            return stderr or stdout or "Log file not yet created."

        # Check both dashboard log path and server-local hexstrike.log
        candidates = [self.log_file, self.server_script.parent / "hexstrike.log"]
        existing = [p for p in candidates if p.is_file()]
        if not existing:
            return "Log file not yet created. Start the server to generate logs."

        newest = max(existing, key=lambda p: p.stat().st_mtime)
        try:
            all_lines = newest.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return f"Unable to read log file: {exc}"

        if filter_term:
            ft = filter_term.lower()
            all_lines = [ln for ln in all_lines if ft in ln.lower()]
        return "\n".join(all_lines[-int(lines):]) or "No matching log lines."

    def get_tmux_pane_logs(self, lines: int = 40) -> str:
        if not self.is_wsl_mode:
            return self.get_recent_logs(lines=lines)
        code, stdout, _ = self.run_cmd(
            f"tmux capture-pane -pt {TMUX_SESSION_NAME}:0 -S -{int(lines)} 2>/dev/null",
            timeout=4,
        )
        return stdout if (code == 0 and stdout.strip()) else ""
