"""
Idempotent Native Windows Compatibility Patcher for hexstrike-ai-master/hexstrike_server.py.

Applies minimal, surgical cross-platform patches without changing any API route:
1. UTF-8 safe logging (prevents cp1252 UnicodeEncodeError on Windows consoles/files).
2. Optional lazy guards for heavy imports (selenium, mitmproxy) so core API starts cleanly.
3. Cross-platform ProcessManager pause/resume via psutil.suspend()/resume() (no SIGSTOP/SIGCONT).
4. Cross-platform tool discovery in /health via shutil.which() (no external `which` binary).
5. stdin=subprocess.DEVNULL on Popen calls (prevents child CLI hangs on Windows).
6. Cross-platform tempdir defaults replacing /tmp/hexstrike_envs and /tmp/hexstrike_files.
7. Guards Unix-only `nice -n 10` prefix behind os.name != 'nt'.
8. Fixes httpx (-u vs -l) and wfuzz (/FUZZ safeguard).

Usage:
    python scripts/patch_hexstrike_windows.py
"""

from __future__ import annotations

import shutil
from pathlib import Path

SERVER_FILE = Path(__file__).resolve().parent.parent / "hexstrike-ai-master" / "hexstrike_server.py"
BACKUP_FILE = SERVER_FILE.with_suffix(".py.orig")

PATCHES = [
    # 1. UTF-8 safe stdout/stderr & FileHandler
    (
        "            logging.FileHandler('hexstrike.log')",
        "            logging.FileHandler('hexstrike.log', encoding='utf-8')",
        "UTF-8 log FileHandler",
    ),
    (
        "# Configure logging with fallback for permission issues\ntry:",
        "# Ensure UTF-8 console output on Windows to prevent cp1252 emoji crashes\n"
        "for _stream_name in ('stdout', 'stderr'):\n"
        "    _stream = getattr(sys, _stream_name, None)\n"
        "    if hasattr(_stream, 'reconfigure'):\n"
        "        try:\n"
        "            _stream.reconfigure(encoding='utf-8', errors='replace')\n"
        "        except Exception:\n"
        "            pass\n\n"
        "# Configure logging with fallback for permission issues\ntry:",
        "UTF-8 console reconfigure",
    ),
    # 2. Optional heavy imports (selenium, mitmproxy)
    (
        "import selenium\n"
        "from selenium import webdriver\n"
        "from selenium.webdriver.chrome.options import Options\n"
        "from selenium.webdriver.common.by import By\n"
        "from selenium.webdriver.support.ui import WebDriverWait\n"
        "from selenium.webdriver.support import expected_conditions as EC\n"
        "from selenium.common.exceptions import TimeoutException, WebDriverException\n"
        "import mitmproxy\n"
        "from mitmproxy import http as mitmhttp\n"
        "from mitmproxy.tools.dump import DumpMaster\n"
        "from mitmproxy.options import Options as MitmOptions",
        "try:\n"
        "    import selenium\n"
        "    from selenium import webdriver\n"
        "    from selenium.webdriver.chrome.options import Options\n"
        "    from selenium.webdriver.common.by import By\n"
        "    from selenium.webdriver.support.ui import WebDriverWait\n"
        "    from selenium.webdriver.support import expected_conditions as EC\n"
        "    from selenium.common.exceptions import TimeoutException, WebDriverException\n"
        "    SELENIUM_AVAILABLE = True\n"
        "except ImportError:\n"
        "    selenium = webdriver = Options = By = WebDriverWait = EC = None\n"
        "    TimeoutException = WebDriverException = Exception\n"
        "    SELENIUM_AVAILABLE = False\n"
        "try:\n"
        "    import mitmproxy\n"
        "    from mitmproxy import http as mitmhttp\n"
        "    from mitmproxy.tools.dump import DumpMaster\n"
        "    from mitmproxy.options import Options as MitmOptions\n"
        "    MITMPROXY_AVAILABLE = True\n"
        "except ImportError:\n"
        "    mitmproxy = mitmhttp = DumpMaster = MitmOptions = None\n"
        "    MITMPROXY_AVAILABLE = False",
        "Optional selenium/mitmproxy imports",
    ),
    # 3. Guard Unix-only nice prefix
    (
        "                if not command.startswith(\"nice\"):\n"
        "                    command = f\"nice -n 10 {command}\"",
        "                if os.name != 'nt' and not command.startswith(\"nice\"):\n"
        "                    command = f\"nice -n 10 {command}\"",
        "Guard Unix nice command",
    ),
    # 4. stdin=subprocess.DEVNULL in EnhancedProcessManager
    (
        "            process = subprocess.Popen(\n"
        "                command,\n"
        "                shell=True,\n"
        "                stdout=subprocess.PIPE,",
        "            process = subprocess.Popen(\n"
        "                command,\n"
        "                shell=True,\n"
        "                stdin=subprocess.DEVNULL,\n"
        "                stdout=subprocess.PIPE,",
        "EnhancedProcessManager stdin=DEVNULL",
    ),
    # 5. Cross-platform pause/resume (psutil instead of SIGSTOP/SIGCONT)
    (
        "                        os.kill(pid, signal.SIGSTOP)",
        "                        if os.name == 'nt':\n"
        "                            psutil.Process(pid).suspend()\n"
        "                        else:\n"
        "                            os.kill(pid, signal.SIGSTOP)",
        "Cross-platform pause_process",
    ),
    (
        "                        os.kill(pid, signal.SIGCONT)",
        "                        if os.name == 'nt':\n"
        "                            psutil.Process(pid).resume()\n"
        "                        else:\n"
        "                            os.kill(pid, signal.SIGCONT)",
        "Cross-platform resume_process",
    ),
    # 6. Cross-platform tempdir defaults
    (
        "import shutil",
        "import shutil\nimport tempfile",
        "Import tempfile",
    ),
    (
        'def __init__(self, base_dir: str = "/tmp/hexstrike_envs"):',
        'def __init__(self, base_dir: str = os.path.join(tempfile.gettempdir(), "hexstrike_envs")):',
        "Cross-platform PythonEnvironmentManager temp dir",
    ),
    (
        'def __init__(self, base_dir: str = "/tmp/hexstrike_files"):',
        'def __init__(self, base_dir: str = os.path.join(tempfile.gettempdir(), "hexstrike_files")):',
        "Cross-platform FileOperationsManager temp dir",
    ),
    # 7. stdin=subprocess.DEVNULL in EnhancedCommandExecutor
    (
        "            self.process = subprocess.Popen(\n"
        "                self.command,\n"
        "                shell=True,\n"
        "                stdout=subprocess.PIPE,",
        "            self.process = subprocess.Popen(\n"
        "                self.command,\n"
        "                shell=True,\n"
        "                stdin=subprocess.DEVNULL,\n"
        "                stdout=subprocess.PIPE,",
        "EnhancedCommandExecutor stdin=DEVNULL",
    ),
    # 8. Fast cross-platform shutil.which() in /health
    (
        '            result = execute_command(f"which {tool}", use_cache=True)\n'
        '            tools_status[tool] = result["success"]',
        "            tools_status[tool] = bool(shutil.which(tool))",
        "Cross-platform shutil.which in /health",
    ),
    # 9. wfuzz /FUZZ safeguard
    (
        "        command = f\"wfuzz -w {wordlist} '{url}'\"",
        "        if 'FUZZ' not in url:\n"
        "            url = f\"{url.rstrip('/')}/FUZZ\"\n"
        "        command = f\"wfuzz -w {wordlist} '{url}'\"",
        "wfuzz /FUZZ safeguard",
    ),
    # 10. httpx -l vs -u fix
    (
        '        command = f"httpx -l {target} -t {threads}"',
        '        if os.path.isfile(target):\n'
        '            command = f"httpx -l {target} -t {threads}"\n'
        '        else:\n'
        '            command = f"httpx -u {target} -t {threads}"',
        "httpx file-vs-url safeguard",
    ),
]


def main() -> None:
    if not SERVER_FILE.is_file():
        raise FileNotFoundError(f"Server file not found: {SERVER_FILE}")

    if not BACKUP_FILE.is_file():
        shutil.copy2(SERVER_FILE, BACKUP_FILE)
        print(f"Backup created: {BACKUP_FILE.name}")

    content = SERVER_FILE.read_text(encoding="utf-8")
    applied = 0
    for old, new, label in PATCHES:
        if new in content:
            print(f"[SKIP] {label} (already applied)")
            continue
        if old in content:
            content = content.replace(old, new, 1)
            applied += 1
            print(f"[OK]   {label}")
        else:
            print(f"[WARN] {label} (pattern not found)")

    if applied:
        SERVER_FILE.write_text(content, encoding="utf-8")
    print(f"Done. Applied {applied} patch(es).")


if __name__ == "__main__":
    main()
