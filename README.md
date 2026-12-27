# HexStrike AI Control Center v7.0

A clean, **native-Windows-first**, **token-efficient** command center and Lite MCP gateway for the bundled **HexStrike AI v6.0** server ([`hexstrike-ai-master/`](hexstrike-ai-master/)).

---

## Highlights

- **Native Windows Ready (No WSL Required):**
  - `src/server_manager.py` launches `hexstrike-ai-master/hexstrike_server.py` directly on Windows (with optional WSL/Linux mode via `.env` or sidebar).
  - `scripts/patch_hexstrike_windows.py` applies surgical, idempotent compatibility fixes to `hexstrike_server.py` (UTF-8 logging, optional `selenium`/`mitmproxy` imports, `psutil` suspend/resume instead of `SIGSTOP`/`SIGCONT`, `shutil.which()` instead of `which`, `tempfile.gettempdir()`, `stdin=subprocess.DEVNULL`, `httpx`/`wfuzz` safeguards). Original backed up as `hexstrike_server.py.orig`.
- **Token-Efficient Architecture (90%+ Schema Overhead Reduction):**
  - Raw `hexstrike_mcp.py` exposes **151 `@mcp.tool` definitions** (~218 KB).
  - **`src/mcp_gateway.py`** exposes just **7 meta-tools** (`hexstrike_status`, `hexstrike_search_tools`, `hexstrike_describe_tool`, `hexstrike_scope_check`, `hexstrike_run_tool`, `hexstrike_smart_scan`, `hexstrike_async_task`) backed by the compact **`data/tools_catalog.json`** (all 90 `/api/tools/*` endpoints).
  - **`src/output_compactor.py`** strips ANSI noise, deduplicates repeated lines, parses `nmap`/`gobuster`/`ffuf`/`dirb`/`nuclei`/`subfinder`/`httpx` outputs into structured tables, and tracks estimated token savings.
- **Canva-Enhanced Dark UI:**
  - Custom hero banner (`assets/hero-banner.png`) and emblem (`assets/hexstrike-emblem.png`) generated with Canva, integrated into a glassmorphic multi-theme Streamlit interface with non-blocking `@st.fragment` polling.
- **Hardened Security & Scope Guard:**
  - Full `html.escape()` on all rendered terminal outputs, logs, workspace cards, and HTML reports.
  - Scope validation enforced on Tool Launcher, AI Smart Scan, Technology Detector, and Lite MCP Gateway (optional **Strict In-Scope Whitelist** mode).
  - Arbitrary shell diagnostic console disabled by default (`HEXSTRIKE_ENABLE_SHELL_CONSOLE=0`).

---

## Project Structure

```text
Extend_Hexstrike/
├── app.py                     # Streamlit Control Center v7.0
├── assets/                    # Canva hero banner, emblem & HexStrike logo
├── data/
│   ├── targets.json           # Target & scope workspace portfolio
│   └── tools_catalog.json     # Compact 90-endpoint catalog for lazy discovery
├── src/
│   ├── config.py              # Unified .env & cross-platform path loader
│   ├── api_client.py          # Keep-Alive requests.Session + TTL cache
│   ├── server_manager.py      # Native Windows / WSL / Linux lifecycle manager
│   ├── tool_registry.py       # 35 curated modules + 90-endpoint search
│   ├── workspace_manager.py   # CIDR/wildcard/IMDS scope engine & atomic JSON
│   ├── output_compactor.py    # ANSI strip, dedupe, parsers & token estimator
│   ├── report_generator.py    # Fully escaped Markdown & HTML reports
│   └── mcp_gateway.py         # Token-efficient 7-tool FastMCP gateway
├── scripts/
│   ├── patch_hexstrike_windows.py
│   └── archive_audits/        # Archived legacy audit & one-off scripts
├── tests/
│   ├── test_workspace_suite.py
│   ├── test_compactor_and_registry.py
│   ├── test_tool_suite.py
│   └── test_web_tools.py
└── hexstrike-ai-master/       # True HexStrike AI v6.0 (deduplicated & patched)
```

---

## Quick Start (Native Windows)

1. Install Python 3.10+ (with **Add python.exe to PATH** enabled).
2. Create a virtual environment and install dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\activate
   pip install -r requirements.txt
   ```
3. Optional: copy `.env.example` to `.env` to customize ports, runtime (`native` vs `wsl`), strict scope, or token limits.
4. Launch the dashboard:
   ```powershell
   .\run.bat
   ```
   Open `http://localhost:8501` and click **Start** in the sidebar to boot HexStrike natively.

### Token-Efficient Lite MCP Client Config

```json
{
  "mcpServers": {
    "hexstrike-lite": {
      "command": "python",
      "args": ["src/mcp_gateway.py", "--server", "http://127.0.0.1:8888"],
      "timeout": 180
    }
  }
}
```

### Run Tests

```powershell
python tests/test_workspace_suite.py
python tests/test_compactor_and_registry.py
```
