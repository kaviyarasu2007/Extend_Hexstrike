"""
HexStrike AI Control Center v7.0
Clean, native-Windows-first, token-efficient Streamlit command center for HexStrike AI v6.0.
"""

from __future__ import annotations

import base64
import json
import shlex
import time
from datetime import datetime
from html import escape as html_escape
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from src.api_client import HexStrikeAPIClient
from src.config import ASSETS_DIR, PROJECT_ROOT, get_config, resolve_default_wordlist
from src.output_compactor import (
    compact_text,
    parse_httpx_output,
    parse_nmap_output,
    parse_nuclei_output,
    parse_subdomains,
    parse_web_discovery_output,
)
from src.report_generator import generate_html_report, generate_markdown_report
from src.server_manager import ServerManager
from src.tool_registry import (
    TOOL_CATEGORIES,
    TOOL_METADATA,
    describe_tool,
    format_smart_payload,
    load_full_catalog,
    search_catalog,
)
from src.workspace_manager import WorkspaceManager

# ============================================================================
# PAGE CONFIGURATION & ASSET HELPERS
# ============================================================================
CFG = get_config()
EMBLEM_PATH = ASSETS_DIR / "hexstrike-emblem.png"
FALLBACK_LOGO_PATH = ASSETS_DIR / "hexstrike-logo.png"
BANNER_PATH = ASSETS_DIR / "hero-banner.png"


def _load_b64_image(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return ""


PAGE_ICON = str(EMBLEM_PATH) if EMBLEM_PATH.is_file() else (str(FALLBACK_LOGO_PATH) if FALLBACK_LOGO_PATH.is_file() else "⚡")

st.set_page_config(
    page_title="HexStrike AI Control Center",
    page_icon=PAGE_ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)

# ============================================================================
# THEME ENGINE
# ============================================================================
THEMES: Dict[str, Dict[str, str]] = {
    "Obsidian Crimson (Canva)": {
        "accent": "#ef4444",
        "accent_alt": "#38bdf8",
        "accent_dark": "#991b1b",
        "bg": "radial-gradient(circle at 85% 10%, #1c0b10 0%, #070b14 52%, #03050a 100%)",
        "border": "rgba(239, 68, 68, 0.28)",
        "glow": "rgba(239, 68, 68, 0.20)",
        "fill": "rgba(239, 68, 68, 0.12)",
    },
    "Matrix Emerald": {
        "accent": "#10b981",
        "accent_alt": "#22d3ee",
        "accent_dark": "#047857",
        "bg": "radial-gradient(circle at 85% 10%, #05261a 0%, #040d0a 55%, #010503 100%)",
        "border": "rgba(16, 185, 129, 0.30)",
        "glow": "rgba(16, 185, 129, 0.18)",
        "fill": "rgba(16, 185, 129, 0.12)",
    },
    "Midnight Cyan": {
        "accent": "#38bdf8",
        "accent_alt": "#a78bfa",
        "accent_dark": "#0369a1",
        "bg": "radial-gradient(circle at 85% 10%, #08203a 0%, #040d1d 55%, #02060e 100%)",
        "border": "rgba(56, 189, 248, 0.30)",
        "glow": "rgba(56, 189, 248, 0.18)",
        "fill": "rgba(56, 189, 248, 0.12)",
    },
    "Studio Violet": {
        "accent": "#a855f7",
        "accent_alt": "#38bdf8",
        "accent_dark": "#6b21a8",
        "bg": "radial-gradient(circle at 85% 10%, #1d1136 0%, #0b0816 55%, #040308 100%)",
        "border": "rgba(168, 85, 247, 0.30)",
        "glow": "rgba(168, 85, 247, 0.18)",
        "fill": "rgba(168, 85, 247, 0.12)",
    },
}

# ============================================================================
# SESSION STATE INITIALIZATION
# ============================================================================
defaults: Dict[str, Any] = {
    "theme": "Obsidian Crimson (Canva)",
    "sound_alerts": True,
    "compact_output": True,
    "strict_scope": CFG.strict_scope,
    "server_url": CFG.base_url,
    "runtime_mode": CFG.runtime,
    "auto_refresh": "Off",
    "telemetry_history": [],
    "tool_history": [],
    "async_tasks": [],
    "active_target": "127.0.0.1",
}
for _k, _v in defaults.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

theme = THEMES.get(st.session_state.theme, THEMES["Obsidian Crimson (Canva)"])
banner_b64 = _load_b64_image(BANNER_PATH)
emblem_b64 = _load_b64_image(EMBLEM_PATH) or _load_b64_image(FALLBACK_LOGO_PATH)

banner_bg_css = (
    f"linear-gradient(95deg, rgba(5,8,17,0.95) 0%, rgba(5,8,17,0.78) 55%, rgba(5,8,17,0.40) 100%), "
    f"url('data:image/png;base64,{banner_b64}') right center / cover no-repeat"
    if banner_b64
    else "linear-gradient(135deg, rgba(15,23,42,0.95) 0%, rgba(7,11,20,0.92) 100%)"
)

st.markdown(
    f"""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;600;700&display=swap');

        html, body, [class*="css"] {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        }}
        code, pre, .mono {{
            font-family: 'JetBrains Mono', Consolas, monospace !important;
        }}
        .stApp {{
            background: {theme['bg']};
            color: #f3f4f6;
        }}
        section[data-testid="stSidebar"] {{
            background: rgba(6, 10, 20, 0.94);
            border-right: 1px solid rgba(148, 163, 184, 0.14);
        }}
        .hero-shell {{
            background: {banner_bg_css};
            border: 1px solid {theme['border']};
            border-radius: 16px;
            padding: 26px 30px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 20px;
            flex-wrap: wrap;
            box-shadow: 0 18px 42px rgba(0, 0, 0, 0.45);
        }}
        .hero-brand {{
            display: flex;
            align-items: center;
            gap: 18px;
        }}
        .hero-emblem {{
            width: 58px;
            height: 58px;
            border-radius: 14px;
            border: 1px solid {theme['border']};
            box-shadow: 0 0 24px {theme['glow']};
            object-fit: cover;
        }}
        .hero-title {{
            margin: 0;
            font-size: 1.7rem;
            font-weight: 900;
            letter-spacing: -0.02em;
            color: #ffffff;
        }}
        .hero-badge {{
            background: rgba(255, 255, 255, 0.06);
            color: {theme['accent']};
            border: 1px solid {theme['border']};
            font-size: 0.7rem;
            font-weight: 800;
            padding: 3px 9px;
            border-radius: 999px;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}
        .cyber-card {{
            background: rgba(13, 19, 33, 0.80);
            backdrop-filter: blur(14px);
            border: 1px solid rgba(148, 163, 184, 0.16);
            border-radius: 14px;
            padding: 18px 20px;
            box-shadow: 0 10px 28px rgba(0, 0, 0, 0.38);
            transition: border-color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease;
            position: relative;
            overflow: hidden;
        }}
        .cyber-card:hover {{
            border-color: {theme['border']};
            box-shadow: 0 12px 32px {theme['glow']};
            transform: translateY(-2px);
        }}
        .cyber-card::before {{
            content: "";
            position: absolute;
            top: 0; left: 0; width: 3px; height: 100%;
            background: linear-gradient(180deg, {theme['accent']}, {theme['accent_alt']});
        }}
        .kpi-label {{
            font-size: 0.72rem;
            letter-spacing: 0.07em;
            text-transform: uppercase;
            color: #94a3b8;
            font-weight: 700;
        }}
        .kpi-val {{
            font-size: 1.95rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            margin: 5px 0 3px;
            line-height: 1.1;
        }}
        .kpi-sub {{
            font-size: 0.8rem;
            color: #94a3b8;
        }}
        .pill {{
            display: inline-flex;
            align-items: center;
            gap: 7px;
            font-weight: 700;
            font-size: 0.75rem;
            padding: 5px 12px;
            border-radius: 999px;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}
        .pill-online {{
            background: rgba(16, 185, 129, 0.14);
            border: 1px solid #10b981;
            color: #34d399;
        }}
        .pill-offline {{
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid #ef4444;
            color: #f87171;
        }}
        .dot {{
            width: 8px; height: 8px; border-radius: 50%;
            background: currentColor;
            box-shadow: 0 0 10px currentColor;
            animation: pulse 1.6s infinite;
        }}
        @keyframes pulse {{
            0%, 100% {{ opacity: 1; transform: scale(1); }}
            50% {{ opacity: 0.35; transform: scale(1.25); }}
        }}
        .terminal-box {{
            background: #020617;
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 14px 16px;
            color: #34d399;
            font-family: 'JetBrains Mono', Consolas, monospace;
            font-size: 0.84rem;
            line-height: 1.5;
            max-height: 460px;
            overflow-y: auto;
            white-space: pre-wrap;
            word-break: break-word;
        }}
        .tag-chip {{
            display: inline-block;
            background: rgba(148, 163, 184, 0.12);
            color: #cbd5e1;
            font-size: 0.72rem;
            padding: 2px 8px;
            border-radius: 999px;
            margin-right: 5px;
            margin-top: 4px;
        }}
        .stTabs [data-baseweb="tab-list"] {{
            gap: 6px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.14);
            padding-bottom: 4px;
        }}
        .stTabs [data-baseweb="tab"] {{
            border-radius: 8px;
            padding: 8px 14px;
            font-weight: 600;
            font-size: 0.86rem;
        }}
        .stButton > button {{
            border-radius: 9px;
            font-weight: 700;
            transition: transform 0.15s ease, box-shadow 0.15s ease;
        }}
        .stButton > button:hover {{
            transform: translateY(-1px);
            box-shadow: 0 6px 16px {theme['glow']};
        }}
    </style>
    """,
    unsafe_allow_html=True,
)


def play_chime() -> None:
    if not st.session_state.sound_alerts:
        return
    components.html(
        """
        <script>
        try {
            const ctx = new (window.AudioContext || window.webkitAudioContext)();
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = "sine";
            osc.frequency.setValueAtTime(587.33, ctx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.12);
            gain.gain.setValueAtTime(0.10, ctx.currentTime);
            gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.28);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start();
            osc.stop(ctx.currentTime + 0.28);
        } catch(e) {}
        </script>
        """,
        height=0,
        width=0,
    )


def render_terminal(text: str) -> None:
    safe_text = html_escape(text or "No output captured.")
    st.markdown(f'<div class="terminal-box">{safe_text}</div>', unsafe_allow_html=True)


# ============================================================================
# MANAGERS & LIVE PROBE
# ============================================================================
manager = ServerManager(base_url=st.session_state.server_url, runtime=st.session_state.runtime_mode)
client = HexStrikeAPIClient(base_url=st.session_state.server_url)
workspace = WorkspaceManager()
full_catalog = load_full_catalog()

tool_detect_key = f"installed_tools_{st.session_state.runtime_mode}"
if tool_detect_key not in st.session_state:
    all_tool_keys = sorted({*TOOL_METADATA.keys(), *(e.get("tool", "") for e in full_catalog if e.get("tool"))})
    st.session_state[tool_detect_key] = manager.get_installed_tools(all_tool_keys)
installed_tools: Dict[str, bool] = st.session_state[tool_detect_key]

is_alive, health_payload, latency_ms = manager.is_server_alive(timeout=1.5)
procs = manager.get_server_processes()

# Async task polling
has_completed = False
if is_alive and st.session_state.async_tasks:
    for task in st.session_state.async_tasks:
        if task.get("status") in {"submitted", "running"}:
            t_res = client.get_task_result(task["task_id"])
            if t_res.get("success"):
                r_data = (t_res.get("data") or {}).get("result", {})
                new_status = r_data.get("status", task["status"])
                if new_status in {"completed", "failed"}:
                    task["status"] = new_status
                    task["duration"] = round(float(r_data.get("execution_time", 0.0)), 2)
                    inner = r_data.get("result", {})
                    if isinstance(inner, dict):
                        raw_out = inner.get("stdout") or inner.get("stderr") or json.dumps(inner, indent=2)
                        task["exit_code"] = inner.get("return_code", 0)
                    else:
                        raw_out = str(inner)
                        task["exit_code"] = 0
                    comp_out, c_stats = compact_text(raw_out, max_chars=CFG.max_output_chars)
                    task["output"] = comp_out if st.session_state.compact_output else raw_out
                    task["tokens_saved"] = max(0, c_stats["original_tokens_est"] - c_stats["compact_tokens_est"])
                    has_completed = True
                    st.toast(f"Task {task['tool'].upper()} finished ({new_status})", icon="✅")
                    st.session_state.tool_history.append({
                        "timestamp": datetime.now().strftime("%H:%M:%S"),
                        "tool": task["tool"],
                        "target": task["target"],
                        "exit_code": task["exit_code"],
                        "duration": task["duration"],
                        "cached": False,
                        "output": raw_out,
                        "tokens_saved": task["tokens_saved"],
                    })
if has_completed:
    play_chime()

# Extract live telemetry snapshot
health_score = 0
health_status = "Offline"
workers_count = 0
max_workers = 32
mem_pct = 0.0
mem_avail_gb = 0.0
cpu_pct = 0.0
disk_free_gb = 0.0
cache_hit_rate = 0.0
cache_size = 0

if is_alive and isinstance(health_payload, dict) and "health_report" in health_payload:
    hr = health_payload["health_report"]
    health_score = hr.get("health_score", 0)
    health_status = str(hr.get("overall_status", "Active")).title()
    s_stats = hr.get("system_stats", {})
    pp = s_stats.get("process_pool", {})
    workers_count = pp.get("active_workers", 0)
    max_workers = pp.get("max_workers", 32)
    ru = s_stats.get("resource_usage", {})
    mem_pct = float(ru.get("memory_percent", 0.0))
    mem_avail_gb = float(ru.get("memory_available_gb", 0.0))
    cpu_pct = float(ru.get("cpu_percent", 0.0))
    disk_free_gb = float(ru.get("disk_free_gb", 0.0))
    cc = s_stats.get("cache", {})
    cache_hit_rate = float(cc.get("hit_rate", 0.0))
    cache_size = int(cc.get("size", 0))

    rec = {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "cpu_percent": cpu_pct,
        "memory_percent": mem_pct,
        "active_workers": workers_count,
        "health_score": health_score,
    }
    if not st.session_state.telemetry_history or st.session_state.telemetry_history[-1]["timestamp"] != rec["timestamp"]:
        st.session_state.telemetry_history.append(rec)
        if len(st.session_state.telemetry_history) > 40:
            st.session_state.telemetry_history.pop(0)

# ============================================================================
# SIDEBAR
# ============================================================================
with st.sidebar:
    if emblem_b64:
        st.markdown(
            f"<div style='display:flex;align-items:center;gap:12px;margin-bottom:8px;'>"
            f"<img src='data:image/png;base64,{emblem_b64}' style='width:42px;height:42px;border-radius:10px;border:1px solid {theme['border']};'/>"
            f"<div><div style='font-weight:900;font-size:1.05rem;letter-spacing:-0.01em;'>HexStrike AI</div>"
            f"<div style='font-size:0.72rem;color:#94a3b8;'>Control Center v7.0</div></div></div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown("### ⚡ HexStrike AI v7.0")

    pill_cls = "pill-online" if is_alive else "pill-offline"
    pill_txt = f"ONLINE &bull; {latency_ms}ms" if is_alive else "OFFLINE"
    st.markdown(f'<div class="pill {pill_cls}"><span class="dot"></span> {pill_txt}</div>', unsafe_allow_html=True)

    st.markdown("---")
    st.markdown("#### Runtime & Node")
    rt_choice = st.selectbox(
        "Backend Runtime",
        options=["native", "wsl"],
        index=0 if st.session_state.runtime_mode == "native" else 1,
        help="native runs hexstrike-ai-master/hexstrike_server.py directly on Windows/Linux without WSL.",
    )
    if rt_choice != st.session_state.runtime_mode:
        st.session_state.runtime_mode = rt_choice
        st.rerun()

    url_input = st.text_input("Server URL", value=st.session_state.server_url)
    if url_input.strip().rstrip("/") != st.session_state.server_url:
        st.session_state.server_url = url_input.strip().rstrip("/")
        st.rerun()

    c1, c2 = st.columns(2)
    with c1:
        if st.button("▶ Start", type="primary", use_container_width=True, disabled=is_alive):
            with st.spinner("Starting HexStrike server..."):
                ok, msg = manager.start_server()
                (st.success if ok else st.error)(msg)
                time.sleep(0.8)
                st.rerun()
    with c2:
        if st.button("⏹ Stop", use_container_width=True, disabled=not is_alive):
            with st.spinner("Stopping server..."):
                ok, msg = manager.stop_server()
                (st.warning if ok else st.error)(msg)
                time.sleep(0.8)
                st.rerun()

    if st.button("🔄 Restart Server", use_container_width=True):
        with st.spinner("Restarting server..."):
            ok, msg = manager.restart_server()
            (st.success if ok else st.error)(msg)
            time.sleep(0.8)
            st.rerun()

    st.markdown("---")
    st.markdown("#### Safety & Token Mode")
    st.session_state.strict_scope = st.checkbox(
        "Strict In-Scope Whitelist",
        value=st.session_state.strict_scope,
        help="When enabled, blocks every target not explicitly matched by an In-Scope rule.",
    )
    st.session_state.compact_output = st.checkbox(
        "Compact Tool Outputs (Token Saver)",
        value=st.session_state.compact_output,
        help="Strips ANSI noise, deduplicates repetitive lines, and trims excess verbosity.",
    )
    st.session_state.sound_alerts = st.checkbox("Audio Alert on Finish", value=st.session_state.sound_alerts)

    st.markdown("---")
    st.markdown("#### Polling & Theme")
    st.session_state.auto_refresh = st.selectbox(
        "Live Refresh",
        options=["Off", "5s", "10s", "30s"],
        index=["Off", "5s", "10s", "30s"].index(st.session_state.auto_refresh)
        if st.session_state.auto_refresh in {"Off", "5s", "10s", "30s"}
        else 0,
    )
    theme_sel = st.selectbox("Theme", options=list(THEMES.keys()), index=list(THEMES.keys()).index(st.session_state.theme))
    if theme_sel != st.session_state.theme:
        st.session_state.theme = theme_sel
        st.rerun()

    b1, b2 = st.columns(2)
    with b1:
        if st.button("🔁 Refresh", use_container_width=True):
            st.rerun()
    with b2:
        if st.button("🧪 Rescan Bins", use_container_width=True):
            st.session_state.pop(tool_detect_key, None)
            st.rerun()

# ============================================================================
# HERO HEADER (Canva Asset Powered)
# ============================================================================
emblem_img_html = (
    f"<img class='hero-emblem' src='data:image/png;base64,{emblem_b64}' alt='HexStrike'/>"
    if emblem_b64
    else ""
)
st.markdown(
    f"""
    <div class="hero-shell">
        <div class="hero-brand">
            {emblem_img_html}
            <div>
                <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:5px;">
                    <h1 class="hero-title">HEXSTRIKE COMMAND CENTER</h1>
                    <span class="hero-badge">v7.0 &bull; {html_escape(st.session_state.runtime_mode.upper())}</span>
                </div>
                <div style="color:#cbd5e1;font-size:0.9rem;">
                    Native Windows Ready &bull; Token-Efficient Lite MCP (7 Meta-Tools) &bull; {len(full_catalog)} Tool Endpoints
                </div>
            </div>
        </div>
        <div style="text-align:right;">
            <div class="kpi-label">Active Node</div>
            <div class="mono" style="font-size:0.95rem;font-weight:700;color:{theme['accent_alt']};margin:3px 0 6px;">
                {html_escape(st.session_state.server_url)}
            </div>
            <div class="pill {pill_cls}"><span class="dot"></span> {"ACTIVE" if is_alive else "STANDBY"}</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ============================================================================
# TOP KPI STRIP
# ============================================================================
total_saved_tokens = sum(int(h.get("tokens_saved", 0)) for h in st.session_state.tool_history)
ready_count = sum(1 for k in TOOL_METADATA if installed_tools.get(k, False))
k1, k2, k3, k4 = st.columns(4)

with k1:
    hc = "#10b981" if health_score >= 80 else ("#f59e0b" if health_score >= 50 else "#ef4444")
    st.markdown(
        f'<div class="cyber-card"><div class="kpi-label">Health Score</div>'
        f'<div class="kpi-val" style="color:{hc};">{health_score} <span style="font-size:0.95rem;color:#64748b;">/ 100</span></div>'
        f'<div class="kpi-sub">Engine: <b>{html_escape(health_status)}</b></div></div>',
        unsafe_allow_html=True,
    )
with k2:
    running_tasks = sum(1 for t in st.session_state.async_tasks if t.get("status") == "running")
    st.markdown(
        f'<div class="cyber-card"><div class="kpi-label">Workers &amp; Queue</div>'
        f'<div class="kpi-val" style="color:{theme["accent_alt"]};">{workers_count} <span style="font-size:0.95rem;color:#64748b;">/ {max_workers}</span></div>'
        f'<div class="kpi-sub">Async Running: <b>{running_tasks}</b> &bull; Bins Ready: <b>{ready_count}/{len(TOOL_METADATA)}</b></div></div>',
        unsafe_allow_html=True,
    )
with k3:
    st.markdown(
        f'<div class="cyber-card"><div class="kpi-label">System Memory</div>'
        f'<div class="kpi-val" style="color:#a855f7;">{mem_pct:.1f}%</div>'
        f'<div class="kpi-sub">{mem_avail_gb:.2f} GB Free &bull; {disk_free_gb:.1f} GB Disk</div></div>',
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f'<div class="cyber-card"><div class="kpi-label">Cache &amp; Token Savings</div>'
        f'<div class="kpi-val" style="color:#f59e0b;">{cache_hit_rate:.1f}%</div>'
        f'<div class="kpi-sub">{cache_size} Cached &bull; <b>{total_saved_tokens:,}</b> Est. Tokens Saved</div></div>',
        unsafe_allow_html=True,
    )

st.write("")

# ============================================================================
# TABS
# ============================================================================
tabs = st.tabs([
    "📊 Telemetry",
    "🛠️ Tool Launcher",
    "🔎 Catalog (90)",
    "📄 Findings & Reports",
    "🎯 Workspaces",
    "🧠 AI Suite",
    "⚡ Pool & Cache",
    "📜 Logs",
    "💻 Console",
    "🔌 Lite MCP",
])

# --- TAB 1: TELEMETRY ---
with tabs[0]:
    c_chart, c_diag = st.columns([2, 1])
    with c_chart:
        st.subheader("Real-Time Utilization")
        if len(st.session_state.telemetry_history) >= 2:
            df = pd.DataFrame(st.session_state.telemetry_history)
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=df["timestamp"], y=df["cpu_percent"], mode="lines+markers",
                name="CPU (%)", line=dict(color=theme["accent"], width=2.5, shape="spline"),
                fill="tozeroy", fillcolor=theme["fill"],
            ))
            fig.add_trace(go.Scatter(
                x=df["timestamp"], y=df["memory_percent"], mode="lines+markers",
                name="Memory (%)", line=dict(color=theme["accent_alt"], width=2.5, shape="spline"),
                fill="tozeroy", fillcolor="rgba(56,189,248,0.08)",
            ))
            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.45)",
                margin=dict(l=8, r=8, t=12, b=8),
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
                yaxis=dict(range=[0, 100], gridcolor="rgba(255,255,255,0.07)", title="Usage (%)"),
                xaxis=dict(gridcolor="rgba(255,255,255,0.05)"),
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Enable Live Refresh in the sidebar once the server is online to stream live graphs.")

    with c_diag:
        st.subheader("Diagnostics")
        if is_alive and isinstance(health_payload, dict) and "health_report" in health_payload:
            hr = health_payload["health_report"]
            st.write(f"**Status:** `{hr.get('overall_status', 'unknown')}`")
            issues = hr.get("issues", [])
            recs = hr.get("recommendations", [])
            if issues:
                for item in issues:
                    st.warning(str(item))
            else:
                st.success("All core checks healthy.")
            for rec_item in recs:
                st.info(str(rec_item))
        else:
            st.warning("Server offline. Click **Start** in the sidebar to launch HexStrike locally.")

    st.markdown("---")
    st.subheader("Active HexStrike Processes")
    if procs:
        st.dataframe(pd.DataFrame(procs), use_container_width=True, hide_index=True)
    else:
        st.caption("No active hexstrike_server / MCP processes detected.")

# --- TAB 2: TOOL LAUNCHER & ASYNC QUEUE ---
with tabs[1]:
    st.subheader("Security Module Launcher")
    t_left, t_right = st.columns([1, 2])

    with t_left:
        all_label = f"All Curated ({len(TOOL_METADATA)} Modules)"
        cat_filter = st.selectbox("Category", options=[all_label] + list(TOOL_CATEGORIES.keys()))
        selectable = list(TOOL_METADATA.keys()) if cat_filter == all_label else TOOL_CATEGORIES[cat_filter]

        def _fmt_tool(k: str) -> str:
            badge = "🟢" if installed_tools.get(k, False) else "🔴"
            return f"{badge} {TOOL_METADATA[k]['name']} ({k})"

        selected_tool = st.selectbox("Tool Module", options=selectable, format_func=_fmt_tool)
        meta = TOOL_METADATA[selected_tool]
        is_installed = installed_tools.get(selected_tool, False)

        if is_installed:
            st.success(f"Ready: `{meta['binary']}` found in PATH — {meta['desc']}")
        else:
            alts = [a for a in meta.get("alternatives", []) if installed_tools.get(a, False)]
            alt_msg = f" Installed alternatives: {', '.join(alts)}." if alts else ""
            st.error(f"Binary `{meta['binary']}` not found in current {st.session_state.runtime_mode} PATH.{alt_msg}")

        input_type = meta.get("input_type", "host_or_ip")
        if input_type == "domain":
            default_target = "example.com" if st.session_state.active_target == "127.0.0.1" else st.session_state.active_target
            target_label = "Target Domain"
        elif input_type in {"url", "domain_or_url"}:
            default_target = (
                f"http://{st.session_state.active_target}:8501"
                if st.session_state.active_target == "127.0.0.1"
                else st.session_state.active_target
            )
            target_label = "Target URL"
        else:
            default_target = st.session_state.active_target
            target_label = "Target Host / IP"

        target_val = st.text_input(target_label, value=default_target)
        scope_diag = workspace.validate_scope_detailed(target_val, strict_in_scope=st.session_state.strict_scope)
        if not scope_diag["is_permitted"]:
            st.error(f"SCOPE BLOCKED: {scope_diag['reason']}")

        ports_input = scan_type_arg = wordlist_input = nuclei_sev = ""
        if meta.get("needs_ports"):
            pc1, pc2 = st.columns(2)
            with pc1:
                ports_input = st.text_input("Ports", value="8501,8888")
            with pc2:
                if selected_tool == "nmap":
                    scan_type_arg = st.selectbox("Scan Mode", ["-sCV", "-sT", "-sS", "-sU"])

        if selected_tool in {"gobuster", "ffuf", "dirsearch", "feroxbuster", "dirb", "wfuzz"}:
            wordlist_input = st.text_input("Wordlist Path", value=resolve_default_wordlist("common.txt", CFG))

        if selected_tool == "nuclei":
            sevs = st.multiselect("Severity", ["critical", "high", "medium", "low", "info"], default=["critical", "high"])
            nuclei_sev = ",".join(sevs) if sevs else "critical,high"

        extra_flags = st.text_input("Additional Flags", value=meta.get("default_args", ""))
        use_recovery = st.checkbox("Error Recovery & Fallback", value=True)
        run_async = st.checkbox("Run in Background (Async)", value=False)
        exec_btn = st.button(
            "⚡ Execute Tool",
            type="primary",
            use_container_width=True,
            disabled=(not is_alive) or (not is_installed) or (not scope_diag["is_permitted"]),
        )

    with t_right:
        st.markdown("#### Execution Output")
        if exec_btn:
            extra_params = {
                "ports": ports_input,
                "scan_type": scan_type_arg,
                "wordlist": wordlist_input,
                "severity": nuclei_sev,
                "additional_args": extra_flags,
                "use_recovery": use_recovery,
            }
            payload = format_smart_payload(selected_tool, target_val, extra_params)

            if run_async:
                quote = (lambda s: s) if (CFG.is_windows and st.session_state.runtime_mode == "native") else shlex.quote
                cmd_parts = [selected_tool]
                if scan_type_arg:
                    cmd_parts.append(quote(scan_type_arg))
                if ports_input:
                    cmd_parts.extend(["-p", quote(ports_input)])
                if wordlist_input:
                    cmd_parts.extend(["-w", quote(wordlist_input)])
                if nuclei_sev:
                    cmd_parts.extend(["-severity", quote(nuclei_sev)])
                if extra_flags:
                    cmd_parts.append(extra_flags)
                tgt_key = "domain" if input_type == "domain" else ("url" if input_type == "url" else "target")
                cmd_parts.append(quote(str(payload[tgt_key])))
                raw_cmd = " ".join(cmd_parts)

                with st.spinner("Submitting async job..."):
                    sub = client.execute_command_async(raw_cmd, context={"tool": selected_tool, "target": target_val})
                    if sub.get("success"):
                        tid = (sub.get("data") or {}).get("task_id", f"cmd_{int(time.time())}")
                        st.session_state.async_tasks.insert(0, {
                            "task_id": tid,
                            "tool": selected_tool,
                            "target": target_val,
                            "command": raw_cmd,
                            "submitted_at": datetime.now().strftime("%H:%M:%S"),
                            "status": "running",
                            "duration": 0.0,
                            "output": "",
                            "exit_code": None,
                        })
                        st.success(f"Submitted async task `{tid}`.")
                    else:
                        st.error(f"Submission error: {sub.get('error')}")
            else:
                with st.spinner(f"Running {selected_tool.upper()} on {target_val}..."):
                    t0 = time.perf_counter()
                    resp = client.run_tool(selected_tool, payload, timeout=120.0)
                    elapsed = round(time.perf_counter() - t0, 2)
                    if resp.get("success"):
                        data = resp.get("data", {})
                        if isinstance(data, dict):
                            stdout = (data.get("stdout") or "").strip()
                            stderr = (data.get("stderr") or "").strip()
                            exit_code = data.get("return_code", data.get("exit_code", 0))
                            cached = bool(data.get("cached", False))
                            raw_out = (
                                f"{stdout}\n\n--- [STDERR] ---\n{stderr}" if (stdout and stderr)
                                else (stdout or stderr or data.get("output") or json.dumps(data, indent=2))
                            )
                        else:
                            raw_out, exit_code, cached = str(data), 0, False

                        comp_out, c_stats = compact_text(raw_out, max_chars=CFG.max_output_chars)
                        saved_tok = max(0, c_stats["original_tokens_est"] - c_stats["compact_tokens_est"])
                        st.session_state.tool_history.append({
                            "timestamp": datetime.now().strftime("%H:%M:%S"),
                            "tool": selected_tool,
                            "target": target_val,
                            "exit_code": exit_code,
                            "duration": elapsed,
                            "cached": cached,
                            "output": raw_out,
                            "tokens_saved": saved_tok,
                        })
                        play_chime()
                        status_fn = st.success if exit_code == 0 else st.warning
                        status_fn(
                            f"`{selected_tool}` exited `{exit_code}` in `{elapsed}s` "
                            f"| Compacted: {c_stats['saved_percent']}% (~{saved_tok} tokens saved)"
                        )
                        render_terminal(comp_out if st.session_state.compact_output else raw_out)
                    else:
                        st.error(f"Execution error: {resp.get('error')}")
        else:
            st.caption("Select a tool, verify scope, and click **Execute Tool** to run.")

    with st.expander(f"Tool Readiness Matrix ({len(TOOL_METADATA)} Curated Modules)"):
        rows = [
            {
                "Status": "Ready" if installed_tools.get(k, False) else "Missing",
                "Tool": v["name"],
                "Binary": v["binary"],
                "Category": v["category"],
                "Alternatives": ", ".join(v.get("alternatives", [])),
            }
            for k, v in TOOL_METADATA.items()
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.markdown("---")
    st.subheader("Background Task Queue")
    if st.session_state.async_tasks:
        for task in st.session_state.async_tasks:
            st_val = task.get("status", "running")
            icon = "🟢" if st_val == "completed" else ("🟡" if st_val == "running" else "🔴")
            with st.expander(f"{icon} {st_val.upper()} — {task['tool'].upper()} on {task['target']} ({task['task_id']})"):
                st.write(f"**Submitted:** `{task['submitted_at']}` | **Duration:** `{task.get('duration', 0)}s`")
                st.code(task.get("command", ""), language="bash")
                if task.get("output"):
                    render_terminal(task["output"])
                else:
                    st.info("Running in worker pool...")
    else:
        st.caption("No background tasks queued yet.")

# --- TAB 3: LAZY 90-ENDPOINT CATALOG ---
with tabs[2]:
    st.subheader(f"Full HexStrike Endpoint Catalog ({len(full_catalog)} Tools)")
    st.caption("Token-efficient lazy search over every /api/tools/* route exposed by hexstrike_server.py.")
    q_col, lim_col = st.columns([3, 1])
    with q_col:
        cat_q = st.text_input("Search endpoints", placeholder="e.g. sqli, cloud, dns, xss, smb, binary...")
    with lim_col:
        cat_lim = st.number_input("Max Results", min_value=5, max_value=90, value=25, step=5)

    matches = search_catalog(cat_q, limit=int(cat_lim))
    if matches:
        cat_df = pd.DataFrame([
            {
                "Ready": "🟢" if installed_tools.get(m["tool"], False) else "🔴",
                "Tool": m["tool"],
                "Route": m["route"],
                "Category": m["category"],
                "Params": ", ".join(m["params"]) or "-",
            }
            for m in matches
        ])
        st.dataframe(cat_df, use_container_width=True, hide_index=True)

        st.markdown("#### Quick Run Any Endpoint")
        qc1, qc2, qc3 = st.columns([1, 2, 1])
        with qc1:
            q_tool = st.selectbox("Endpoint Tool", options=[m["tool"] for m in matches])
        with qc2:
            q_target = st.text_input("Target", value=st.session_state.active_target, key="cat_quick_target")
        with qc3:
            st.write("")
            st.write("")
            q_run = st.button("Run Endpoint", type="primary", use_container_width=True, disabled=not is_alive)
        info = describe_tool(q_tool)
        if info:
            st.caption(f"Route: `{info['route']}` | Params: `{', '.join(info.get('params', [])) or 'target'}`")
        if q_run:
            verdict = workspace.validate_scope_detailed(q_target, strict_in_scope=st.session_state.strict_scope)
            if not verdict["is_permitted"]:
                st.error(f"SCOPE BLOCKED: {verdict['reason']}")
            else:
                resp = client.run_tool(q_tool, format_smart_payload(q_tool, q_target), timeout=90.0)
                if resp.get("success"):
                    raw_out = json.dumps(resp.get("data"), indent=2) if isinstance(resp.get("data"), dict) else str(resp.get("data"))
                    comp_out, _ = compact_text(raw_out, max_chars=CFG.max_output_chars)
                    render_terminal(comp_out if st.session_state.compact_output else raw_out)
                else:
                    st.error(str(resp.get("error")))
    else:
        st.info("No matching endpoints found.")

# --- TAB 4: FINDINGS & REPORTS ---
with tabs[3]:
    st.subheader("Parsed Security Findings & Executive Reports")
    nmap_f: List[Dict[str, Any]] = []
    web_f: List[Dict[str, Any]] = []
    nuclei_f: List[Dict[str, Any]] = []
    sub_f: List[Dict[str, Any]] = []
    httpx_f: List[Dict[str, Any]] = []

    for entry in st.session_state.tool_history:
        raw = entry.get("output", "")
        t_name = str(entry.get("tool", "")).lower()
        if any(x in t_name for x in ("nmap", "rustscan", "masscan")):
            nmap_f.extend(parse_nmap_output(raw))
        elif t_name in {"gobuster", "ffuf", "dirb", "feroxbuster", "dirsearch"}:
            web_f.extend(parse_web_discovery_output(t_name, raw))
        elif "nuclei" in t_name:
            nuclei_f.extend(parse_nuclei_output(raw))
        elif t_name in {"subfinder", "amass"}:
            sub_f.extend(parse_subdomains(raw))
        elif "httpx" in t_name:
            httpx_f.extend(parse_httpx_output(raw))

    ft = st.tabs(["Open Ports", "Web Endpoints", "Vulnerabilities", "Subdomains", "HTTP Probes"])
    for tab_obj, dataset, empty_msg in [
        (ft[0], nmap_f, "No port scan results yet."),
        (ft[1], web_f, "No web discovery endpoints parsed yet (supports gobuster, ffuf, dirb)."),
        (ft[2], nuclei_f, "No Nuclei findings parsed yet."),
        (ft[3], sub_f, "No subdomains parsed yet."),
        (ft[4], httpx_f, "No HTTPX probes parsed yet."),
    ]:
        with tab_obj:
            if dataset:
                st.dataframe(pd.DataFrame(dataset), use_container_width=True, hide_index=True)
            else:
                st.info(empty_msg)

    st.markdown("---")
    meta_info = {
        "target_node": st.session_state.server_url,
        "runtime": st.session_state.runtime_mode,
        "health_score": health_score,
        "overall_status": health_status,
        "active_workers": workers_count,
        "memory_percent": mem_pct,
    }
    rc1, rc2 = st.columns(2)
    with rc1:
        st.download_button(
            "📥 Download Markdown Report (.md)",
            data=generate_markdown_report(st.session_state.tool_history, meta_info),
            file_name=f"hexstrike_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with rc2:
        st.download_button(
            "🌐 Download HTML Report (.html)",
            data=generate_html_report(st.session_state.tool_history, meta_info, theme_color=theme["accent"]),
            file_name=f"hexstrike_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            mime="text/html",
            use_container_width=True,
        )

# --- TAB 5: TARGET WORKSPACES ---
with tabs[4]:
    st.subheader("Target Workspaces & Scope Guard")
    w_stats = workspace.get_workspace_statistics()
    s1, s2, s3, s4, s5 = st.columns(5)
    s1.metric("Total", w_stats["total_targets"])
    s2.metric("In-Scope", w_stats["in_scope_count"])
    s3.metric("Restricted", w_stats["out_of_scope_count"])
    s4.metric("CIDRs", w_stats["cidr_count"])
    with s5:
        if st.button("🛡️ Add IMDS/Local Presets", use_container_width=True):
            added = workspace.add_safeguard_presets()
            st.toast(f"Added {added} safeguard preset(s).", icon="🛡️")
            st.rerun()

    wl, wr = st.columns([13, 11])
    with wl:
        sf1, sf2, sf3 = st.columns([2, 1, 1])
        q_val = sf1.text_input("Filter", placeholder="Search targets...", label_visibility="collapsed")
        sc_val = sf2.selectbox("Scope", ["All", "In-Scope", "Out-of-Scope (Restricted)"], label_visibility="collapsed")
        tg_val = sf3.selectbox("Tag", ["All Tags"] + w_stats["unique_tags"], label_visibility="collapsed")
        targets = workspace.search_targets(q_val, sc_val, None if tg_val == "All Tags" else tg_val)

        for t in targets:
            is_in = t.get("scope_type") == "In-Scope"
            badge = "🟢 In-Scope" if is_in else "🔴 Restricted"
            safe_name = html_escape(str(t.get("name", "")))
            safe_target = html_escape(str(t.get("target", "")))
            safe_notes = html_escape(str(t.get("notes") or "No notes"))
            safe_ports = html_escape(str(t.get("ports") or "All"))
            tags_html = "".join(f"<span class='tag-chip'>#{html_escape(str(tg))}</span>" for tg in t.get("tags", []))

            st.markdown(
                f"<div class='cyber-card' style='margin-bottom:8px;padding:12px 16px;'>"
                f"<div style='display:flex;justify-content:space-between;align-items:flex-start;gap:12px;'>"
                f"<div><b style='color:{theme['accent']};'>{safe_name}</b> &bull; "
                f"<code style='color:{theme['accent_alt']};'>{safe_target}</code>"
                f"<div style='color:#94a3b8;font-size:0.82rem;margin-top:3px;'>{safe_notes} | Ports: <code>{safe_ports}</code></div>"
                f"<div>{tags_html}</div></div>"
                f"<div style='font-size:0.76rem;font-weight:700;white-space:nowrap;'>{badge}</div></div></div>",
                unsafe_allow_html=True,
            )
            bc1, bc2, bc3, bc4 = st.columns([3, 3, 2, 2])
            if bc1.button("🎯 Use", key=f"use_{t['id']}", use_container_width=True):
                st.session_state.active_target = t["target"]
                st.toast(f"Active target: {t['target']}", icon="🎯")
                st.rerun()
            if bc2.button("Restrict" if is_in else "Allow", key=f"tog_{t['id']}", use_container_width=True):
                workspace.toggle_scope(t["id"])
                st.rerun()
            edit_on = bc3.toggle("Edit", key=f"ed_{t['id']}")
            if bc4.button("Delete", key=f"del_{t['id']}", use_container_width=True):
                workspace.delete_target(t["id"])
                st.rerun()

            if edit_on:
                with st.form(f"edit_form_{t['id']}"):
                    e_name = st.text_input("Name", value=t.get("name", ""))
                    e_target = st.text_input("Target", value=t.get("target", ""))
                    e_scope = st.selectbox("Scope Type", ["In-Scope", "Out-of-Scope (Restricted)"], index=0 if is_in else 1)
                    e_ports = st.text_input("Ports", value=t.get("ports", ""))
                    e_notes = st.text_area("Notes", value=t.get("notes", ""))
                    e_tags = st.text_input("Tags (comma-separated)", value=", ".join(t.get("tags", [])))
                    if st.form_submit_button("Save Changes", type="primary"):
                        workspace.update_target(
                            t["id"], name=e_name, target=e_target, scope_type=e_scope,
                            ports=e_ports, notes=e_notes,
                            tags=[x.strip() for x in e_tags.split(",") if x.strip()],
                        )
                        st.rerun()

    with wr:
        wt = st.tabs(["Add", "Policy Tester", "Bulk Import", "Export"])
        with wt[0]:
            with st.form("add_target"):
                t_name = st.text_input("Name", placeholder="Production API")
                t_target = st.text_input("Host / IP / Domain / CIDR", placeholder="api.example.com")
                t_scope = st.selectbox("Scope", ["In-Scope", "Out-of-Scope (Restricted)"])
                t_ports = st.text_input("Ports", placeholder="80,443")
                t_notes = st.text_area("Notes")
                t_tags = st.text_input("Tags (comma-separated)", placeholder="web,external")
                if st.form_submit_button("Save Target", type="primary", use_container_width=True):
                    if t_name and t_target:
                        workspace.add_target(
                            t_name, t_target, t_scope, t_ports, t_notes,
                            [x.strip() for x in t_tags.split(",") if x.strip()],
                        )
                        st.success("Target added.")
                        st.rerun()
                    else:
                        st.error("Name and Target are required.")
        with wt[1]:
            test_in = st.text_input("Test Target", value="https://payments.example.com/api")
            strict_test = st.checkbox("Strict In-Scope Test", value=st.session_state.strict_scope)
            diag = workspace.validate_scope_detailed(test_in, strict_in_scope=strict_test)
            vc = "#10b981" if diag["is_permitted"] else "#ef4444"
            vt = "PERMISSIBLE" if diag["is_permitted"] else "BLOCKED"
            st.markdown(
                f"<div class='cyber-card'><b style='color:{vc};'>{vt}</b><div style='margin-top:6px;font-size:0.88rem;'>"
                f"{html_escape(diag['reason'])}</div></div>",
                unsafe_allow_html=True,
            )
        with wt[2]:
            b_scope = st.selectbox("Import As", ["In-Scope", "Out-of-Scope (Restricted)"], key="bulk_sc")
            b_tag = st.text_input("Batch Tag", value="imported")
            b_text = st.text_area("Targets (one per line)", height=150)
            if st.button("Import Targets", type="primary", use_container_width=True):
                if b_text.strip():
                    st.success(f"Imported {workspace.import_from_text(b_text, b_scope, [b_tag])} target(s).")
                    st.rerun()
        with wt[3]:
            st.download_button("Download JSON", workspace.export_targets_json(), "hexstrike_targets.json", "application/json", use_container_width=True)
            st.download_button("Download CSV", workspace.export_targets_csv(), "hexstrike_targets.csv", "text/csv", use_container_width=True)

# --- TAB 6: AI SUITE (Scope-Enforced!) ---
with tabs[5]:
    st.subheader("AI Intelligence Suite (Scope-Enforced)")
    a1, a2 = st.columns(2)
    with a1:
        st.markdown("#### AI Smart Scan")
        ai_tgt = st.text_input("Target", value=st.session_state.active_target, key="ai_tgt")
        ai_obj = st.selectbox("Objective", ["comprehensive", "reconnaissance", "web-application", "stealth"])
        ai_max = st.slider("Max Tools", 1, 10, 4)
        ai_diag = workspace.validate_scope_detailed(ai_tgt, strict_in_scope=st.session_state.strict_scope)
        if not ai_diag["is_permitted"]:
            st.error(f"SCOPE BLOCKED: {ai_diag['reason']}")
        if st.button("Launch Smart Scan", type="primary", use_container_width=True, disabled=(not is_alive) or (not ai_diag["is_permitted"])):
            with st.spinner("Running Smart Scan..."):
                res = client.run_smart_scan(ai_tgt, objective=ai_obj, max_tools=ai_max)
                if res.get("success"):
                    play_chime()
                    st.json(res.get("data"))
                else:
                    st.error(str(res.get("error")))

    with a2:
        st.markdown("#### Technology Detection")
        tech_tgt = st.text_input("Web Target", value=f"http://{st.session_state.active_target}", key="tech_tgt")
        tech_diag = workspace.validate_scope_detailed(tech_tgt, strict_in_scope=st.session_state.strict_scope)
        if not tech_diag["is_permitted"]:
            st.error(f"SCOPE BLOCKED: {tech_diag['reason']}")
        if st.button("Detect Technologies", use_container_width=True, disabled=(not is_alive) or (not tech_diag["is_permitted"])):
            with st.spinner("Detecting stack..."):
                res = client.detect_technologies(tech_tgt)
                if res.get("success"):
                    st.json(res.get("data"))
                else:
                    st.error(str(res.get("error")))

        st.markdown("#### CTF Tool Suggester")
        ctf_cat = st.selectbox("Category", ["web", "pwn", "reverse", "forensics", "crypto", "osint"])
        if st.button("Suggest Tools", use_container_width=True, disabled=not is_alive):
            res = client.suggest_ctf_tools(ctf_cat)
            if res.get("success"):
                st.json(res.get("data"))
            else:
                st.error(str(res.get("error")))

# --- TAB 7: WORKER POOL & CACHE ---
with tabs[6]:
    p1, p2 = st.columns(2)
    with p1:
        st.markdown("#### Worker Pool Scaling")
        new_workers = st.slider("Target Workers", 1, 32, max(workers_count, 4))
        if st.button("Apply Scale", type="primary", disabled=not is_alive):
            res = client.scale_pool(new_workers)
            (st.success if res.get("success") else st.error)(f"Scaled to {new_workers}" if res.get("success") else str(res.get("error")))
        auto_sc = st.toggle("Adaptive Auto-Scaling", value=True)
        if st.button("Save Auto-Scaling", disabled=not is_alive):
            res = client.set_auto_scaling(auto_sc)
            (st.success if res.get("success") else st.error)(f"Auto-scaling: {auto_sc}" if res.get("success") else str(res.get("error")))
    with p2:
        st.markdown("#### Command Cache")
        m1, m2 = st.columns(2)
        m1.metric("Cached Entries", cache_size, f"{cache_hit_rate:.1f}% hit")
        m2.metric("API Client TTL", f"{CFG.api_cache_ttl}s")
        if st.button("Flush Server & Client Cache", use_container_width=True, disabled=not is_alive):
            res = client.clear_cache()
            (st.success if res.get("success") else st.error)("Caches cleared." if res.get("success") else str(res.get("error")))

# --- TAB 8: LOGS ---
with tabs[7]:
    lc1, lc2, lc3 = st.columns([1, 1, 2])
    line_cnt = lc1.selectbox("Lines", [40, 80, 150, 300], index=1)
    src_mode = lc2.radio("Source", ["hexstrike.log", "Tmux Pane"] if manager.is_wsl_mode else ["hexstrike.log"], horizontal=True)
    log_filter = lc3.text_input("Filter text", value="")
    log_text = manager.get_recent_logs(line_cnt, log_filter) if src_mode == "hexstrike.log" else manager.get_tmux_pane_logs(line_cnt)
    render_terminal(log_text)
    st.download_button("Download Log Slice", log_text, f"hexstrike_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log", "text/plain")

# --- TAB 9: DIAGNOSTIC CONSOLE (Gated for safety) ---
with tabs[8]:
    st.subheader("Diagnostic Shell Console")
    if not CFG.enable_shell_console:
        st.warning(
            "Disabled by default for safety. Set `HEXSTRIKE_ENABLE_SHELL_CONSOLE=1` in `.env` "
            "if you explicitly need an in-browser shell console."
        )
        unlock_console = st.checkbox("I understand the risks — temporarily unlock console for this session")
    else:
        unlock_console = True

    if unlock_console:
        default_cmd = "Get-Process | Select-Object -First 10 Name,Id,CPU" if (CFG.is_windows and not manager.is_wsl_mode) else "uname -a; free -h"
        shell_in = st.text_input("Command", value=default_cmd)
        if st.button("Run Diagnostic Command", type="primary"):
            code, stdout, stderr = manager.run_cmd(shell_in, timeout=15)
            render_terminal(stdout or stderr or "Command returned no output.")
            (st.success if code == 0 else st.warning)(f"Exit Code: {code}")

# --- TAB 10: LITE MCP CONFIG ---
with tabs[9]:
    st.subheader("Token-Efficient Lite MCP Gateway")
    st.info(
        "**Why Lite MCP?** Raw `hexstrike_mcp.py` registers **151 individual `@mcp.tool` definitions** (~218 KB), "
        "consuming huge prompt context on every turn. `src/mcp_gateway.py` exposes only **7 meta-tools** "
        "with lazy catalog search, scope enforcement, and compacted structured output — cutting schema overhead by **90%+**."
    )

    py_cmd = "python" if CFG.is_windows else "python3"
    lite_cfg = {
        "mcpServers": {
            "hexstrike-lite": {
                "command": py_cmd,
                "args": [
                    str(PROJECT_ROOT / "src" / "mcp_gateway.py"),
                    "--server",
                    st.session_state.server_url,
                ],
                "timeout": 180,
            }
        }
    }
    st.markdown("#### Recommended: Lite MCP Config (Native Windows / Cross-Platform)")
    st.code(json.dumps(lite_cfg, indent=2), language="json")

    orig_cfg = {
        "mcpServers": {
            "hexstrike-full": {
                "command": py_cmd,
                "args": [
                    str(PROJECT_ROOT / "hexstrike-ai-master" / "hexstrike_mcp.py"),
                    "--server",
                    st.session_state.server_url,
                ],
                "timeout": 300,
            }
        }
    }
    with st.expander("Legacy Full MCP Config (151 Tools — Higher Token Cost)"):
        st.code(json.dumps(orig_cfg, indent=2), language="json")

# ============================================================================
# NON-BLOCKING AUTO-REFRESH
# ============================================================================
if st.session_state.auto_refresh != "Off":
    secs = int(st.session_state.auto_refresh.replace("s", ""))

    @st.fragment(run_every=f"{secs}s")
    def _live_tick() -> None:
        st.caption(f"Live polling active ({secs}s) — last sync {datetime.now().strftime('%H:%M:%S')}")

    _live_tick()
