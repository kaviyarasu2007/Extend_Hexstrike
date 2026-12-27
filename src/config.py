"""
Unified Configuration & Environment Loader for HexStrike Control Center.
Supports native Windows, WSL, and native Linux with zero hardcoded user paths.
"""

from __future__ import annotations

import os
import platform
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
ASSETS_DIR = PROJECT_ROOT / "assets"
CONFIG_DIR = PROJECT_ROOT / "config"
TRUE_HEXSTRIKE_DIR = PROJECT_ROOT / "hexstrike-ai-master"


def _load_dotenv(env_path: Path) -> None:
    """Lightweight .env loader (no external dependency required)."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


_load_dotenv(PROJECT_ROOT / ".env")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def detect_default_runtime() -> str:
    """
    Determine the best runtime backend:
    - 'native': Run local hexstrike_server.py directly on Windows/Linux/macOS.
    - 'wsl': Bridge into WSL distro on Windows (only when explicitly requested or available).
    """
    configured = os.environ.get("HEXSTRIKE_RUNTIME", "auto").strip().lower()
    if configured in {"native", "wsl", "linux"}:
        return "native" if configured == "linux" else configured

    # Auto mode: prefer native whenever local hexstrike_server.py exists.
    server_candidate = TRUE_HEXSTRIKE_DIR / "hexstrike_server.py"
    if server_candidate.is_file():
        return "native"

    if platform.system().lower() == "windows" and shutil.which("wsl.exe"):
        return "wsl"
    return "native"


@dataclass(frozen=True)
class AppConfig:
    host: str
    port: int
    base_url: str
    runtime: str
    is_windows: bool
    server_script: Path
    log_file: Path
    targets_file: Path
    catalog_file: Path
    wordlist_dir: Path
    wsl_distro: str
    wsl_user: str
    server_dir_wsl: str
    strict_scope: bool
    enable_shell_console: bool
    max_output_chars: int
    api_cache_ttl: int


def get_config() -> AppConfig:
    """Build current runtime configuration from environment variables and defaults."""
    is_windows = platform.system().lower() == "windows"
    host = os.environ.get("HEXSTRIKE_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = _env_int("HEXSTRIKE_PORT", 8888)
    base_url = (os.environ.get("HEXSTRIKE_URL") or f"http://{host}:{port}").rstrip("/")
    runtime = detect_default_runtime()

    env_server = os.environ.get("HEXSTRIKE_SERVER_PATH", "").strip()
    if env_server:
        server_script = Path(env_server).expanduser()
        if not server_script.is_absolute():
            server_script = PROJECT_ROOT / server_script
    else:
        server_script = TRUE_HEXSTRIKE_DIR / "hexstrike_server.py"

    default_log = DATA_DIR / "hexstrike.log"
    if is_windows:
        default_wl = DATA_DIR / "wordlists"
    else:
        default_wl = Path("/usr/share/wordlists")

    env_wl = os.environ.get("HEXSTRIKE_WORDLIST_DIR", "").strip()
    wordlist_dir = Path(env_wl).expanduser() if env_wl else default_wl

    return AppConfig(
        host=host,
        port=port,
        base_url=base_url,
        runtime=runtime,
        is_windows=is_windows,
        server_script=server_script,
        log_file=default_log,
        targets_file=DATA_DIR / "targets.json",
        catalog_file=DATA_DIR / "tools_catalog.json",
        wordlist_dir=wordlist_dir,
        wsl_distro=os.environ.get("HEXSTRIKE_WSL_DISTRO", "kali-linux").strip(),
        wsl_user=os.environ.get("HEXSTRIKE_WSL_USER", "").strip(),
        server_dir_wsl=os.environ.get("HEXSTRIKE_SERVER_DIR_WSL", "~/hexstrike-ai").strip(),
        strict_scope=_env_bool("HEXSTRIKE_STRICT_SCOPE", False),
        enable_shell_console=_env_bool("HEXSTRIKE_ENABLE_SHELL_CONSOLE", False),
        max_output_chars=max(500, _env_int("HEXSTRIKE_MAX_OUTPUT_CHARS", 4000)),
        api_cache_ttl=max(1, _env_int("HEXSTRIKE_API_CACHE_TTL", 15)),
    )


def get_temp_dir(subdir: str = "hexstrike") -> Path:
    """Cross-platform writable temporary directory."""
    path = Path(tempfile.gettempdir()) / subdir
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_default_wordlist(filename: str = "common.txt", cfg: Optional[AppConfig] = None) -> str:
    """Return the best available wordlist path for the current OS."""
    c = cfg or get_config()
    candidates = [
        c.wordlist_dir / "dirb" / filename,
        c.wordlist_dir / filename,
        Path("/usr/share/wordlists/dirb") / filename,
        Path("/usr/share/seclists/Discovery/Web-Content") / filename,
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return str(candidates[0])
