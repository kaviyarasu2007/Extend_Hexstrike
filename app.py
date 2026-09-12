"""
HexStrike AI - Full-Featured Control Center & Live Telemetry Console v6.5
An elite, multi-theme offensive operations command center for HexStrike AI.
"""

import os
import sys
import time
import json
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from datetime import datetime
from typing import Dict, Any, List, Optional

# Local Architecture Modules
from server_manager import ServerManager, DEFAULT_BASE_URL, DEFAULT_WSL_DISTRO
from api_client import HexStrikeAPIClient
from report_generator import (
    parse_nmap_output,
    parse_gobuster_output,
    parse_nuclei_output,
    generate_markdown_report,
    generate_html_report,
)
from workspace_manager import WorkspaceManager
from tool_registry import TOOL_CATEGORIES, TOOL_METADATA, format_smart_payload

# ============================================================================
# PAGE CONFIGURATION
# ============================================================================
st.set_page_config(
    page_title="HexStrike AI Control Center",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================================
# THEME ENGINE & STYLING
# ============================================================================
THEMES = {
    "Blood Red (Default)": {
        "accent": "#ef4444",
        "accent_dark": "#b91c1c",
        "bg_gradient": "radial-gradient(circle at top right, #180909, #0b0f19 55%, #030712 100%)",
        "card_border": "rgba(239, 68, 68, 0.28)",
        "card_hover": "rgba(239, 68, 68, 0.55)",
        "glow": "rgba(239, 68, 68, 0.18)"
    },
    "Matrix Cyberpunk": {
        "accent": "#10b981",
        "accent_dark": "#047857",
        "bg_gradient": "radial-gradient(circle at top right, #052417, #02140d 55%, #010805 100%)",
        "card_border": "rgba(16, 185, 129, 0.32)",
        "card_hover": "rgba(16, 185, 129, 0.65)",
        "glow": "rgba(16, 185, 129, 0.18)"
    },
    "Midnight Cyber Blue": {
        "accent": "#38bdf8",
        "accent_dark": "#0369a1",
        "bg_gradient": "radial-gradient(circle at top right, #08213b, #041021 55%, #020713 100%)",
        "card_border": "rgba(56, 189, 248, 0.32)",
        "card_hover": "rgba(56, 189, 248, 0.65)",
        "glow": "rgba(56, 189, 248, 0.18)"
    },
    "Studio Violet": {
        "accent": "#a855f7",
        "accent_dark": "#7e22ce",
        "bg_gradient": "radial-gradient(circle at top right, #1e1338, #110d21 55%, #06040d 100%)",
        "card_border": "rgba(168, 85, 247, 0.32)",
        "card_hover": "rgba(168, 85, 247, 0.65)",
        "glow": "rgba(168, 85, 247, 0.18)"
    }
}

if "theme" not in st.session_state:
    st.session_state.theme = "Blood Red (Default)"
if "sound_alerts" not in st.session_state:
    st.session_state.sound_alerts = True

cur_theme = THEMES.get(st.session_state.theme, THEMES["Blood Red (Default)"])

# Inject Dynamic CSS based on Theme
st.markdown(f"""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;800&family=Inter:wght@300;400;600;700;900&display=swap');

    html, body, [class*="css"] {{
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }}
    code, pre, .terminal-text {{
        font-family: 'JetBrains Mono', monospace !important;
    }}

    .stApp {{
        background: {cur_theme['bg_gradient']};
        color: #f3f4f6;
    }}

    .cyber-card {{
        background: rgba(17, 24, 39, 0.82);
        backdrop-filter: blur(14px);
        border: 1px solid {cur_theme['card_border']};
        border-radius: 12px;
        padding: 20px;
        box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.5);
        transition: all 0.25s ease;
        position: relative;
        overflow: hidden;
    }}
    .cyber-card:hover {{
        border-color: {cur_theme['card_hover']};
        box-shadow: 0 10px 32px 0 {cur_theme['glow']};
        transform: translateY(-2px);
    }}
    .cyber-card::before {{
        content: "";
        position: absolute;
        top: 0; left: 0; width: 4px; height: 100%;
        background: linear-gradient(180deg, {cur_theme['accent']}, {cur_theme['accent_dark']});
    }}

    .status-pill-online {{
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: rgba(16, 185, 129, 0.15);
        border: 1px solid #10b981;
        color: #34d399;
        font-weight: 700;
        font-size: 0.82rem;
        padding: 5px 12px;
        border-radius: 9999px;
        letter-spacing: 0.05em;
        text-transform: uppercase;
    }}
    .status-pill-offline {{
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: rgba(239, 68, 68, 0.15);
        border: 1px solid #ef4444;
        color: #f87171;
        font-weight: 700;
        font-size: 0.82rem;
        padding: 5px 12px;
        border-radius: 9999px;
        letter-spacing: 0.05em;
        text-transform: uppercase;
    }}
    .pulsing-dot {{
        width: 8px;
        height: 8px;
        background-color: currentColor;
        border-radius: 50%;
        box-shadow: 0 0 10px currentColor;
        animation: pulse 1.5s infinite;
    }}
    @keyframes pulse {{
        0%, 100% {{ opacity: 1; transform: scale(1); }}
        50% {{ opacity: 0.35; transform: scale(1.25); }}
    }}

    .hero-banner {{
        background: linear-gradient(135deg, rgba(255, 255, 255, 0.04) 0%, rgba(15, 23, 42, 0.88) 100%);
        border: 1px solid {cur_theme['card_border']};
        border-radius: 14px;
        padding: 22px 26px;
        margin-bottom: 22px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 16px;
    }}

    .terminal-box {{
        background-color: #020617 !important;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 14px 18px;
        color: {cur_theme['accent']};
        font-size: 0.88rem;
        line-height: 1.5;
        max-height: 480px;
        overflow-y: auto;
        white-space: pre-wrap;
    }}

    .metric-val {{
        font-size: 2.1rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        line-height: 1.1;
        margin: 4px 0;
    }}
    .metric-sub {{
        font-size: 0.82rem;
        color: #9ca3af;
        font-weight: 500;
    }}

    .stButton>button {{
        border-radius: 8px;
        font-weight: 700;
        letter-spacing: 0.02em;
        transition: all 0.2s ease;
    }}
    .stButton>button:hover {{
        transform: translateY(-1px);
        box-shadow: 0 4px 14px {cur_theme['glow']};
    }}
</style>
""", unsafe_allow_html=True)

# Helper function for Web Audio synthesizer notification
def play_chime():
    if st.session_state.sound_alerts:
        components.html("""
        <script>
        try {
            const ctx = new (window.AudioContext || window.webkitAudioContext)();
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = "sine";
            osc.frequency.setValueAtTime(587.33, ctx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.12);
            gain.gain.setValueAtTime(0.12, ctx.currentTime);
            gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.3);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start();
            osc.stop(ctx.currentTime + 0.3);
        } catch(e) {}
        </script>
        """, height=0, width=0)

# ============================================================================
# STATE INITIALIZATION
# ============================================================================
if "server_url" not in st.session_state:
    st.session_state.server_url = DEFAULT_BASE_URL
if "auto_refresh" not in st.session_state:
    st.session_state.auto_refresh = "Off"
if "telemetry_history" not in st.session_state:
    st.session_state.telemetry_history = []
if "tool_history" not in st.session_state:
    st.session_state.tool_history = []
if "async_tasks" not in st.session_state:
    st.session_state.async_tasks = []
if "active_target" not in st.session_state:
    st.session_state.active_target = "127.0.0.1"

# Instantiate Core Managers
manager = ServerManager(base_url=st.session_state.server_url)
client = HexStrikeAPIClient(base_url=st.session_state.server_url)
workspace = WorkspaceManager()

if "installed_tools" not in st.session_state:
    st.session_state.installed_tools = manager.get_installed_tools(list(TOOL_METADATA.keys()))

# Probe live server state
is_alive, health_payload, latency_ms = manager.is_server_alive(timeout=1.5)
procs = manager.get_server_processes()

# ============================================================================
# ASYNC TASK POLLING WORKER (Background Job Updates)
# ============================================================================
has_task_completed = False
if is_alive and st.session_state.async_tasks:
    for task in st.session_state.async_tasks:
        if task.get("status") in ["submitted", "running"]:
            t_res = client.get_task_result(task["task_id"])
            if t_res.get("success"):
                r_data = t_res.get("data", {}).get("result", {})
                new_status = r_data.get("status", task["status"])
                if new_status in ["completed", "failed"]:
                    task["status"] = new_status
                    task["duration"] = round(r_data.get("execution_time", 0.0), 2)
                    task_inner = r_data.get("result", {})
                    if isinstance(task_inner, dict):
                        task["output"] = task_inner.get("stdout") or task_inner.get("stderr") or str(task_inner)
                        task["exit_code"] = task_inner.get("return_code", 0)
                    else:
                        task["output"] = str(task_inner)
                        task["exit_code"] = 0

                    has_task_completed = True
                    st.toast(f"✅ Background task {task['tool'].upper()} finished ({new_status})!", icon="🎯")

                    # Add to session tool history
                    st.session_state.tool_history.append({
                        "timestamp": datetime.now().strftime("%H:%M:%S"),
                        "tool": task["tool"],
                        "target": task["target"],
                        "exit_code": task["exit_code"],
                        "duration": task["duration"],
                        "cached": False,
                        "output": task["output"]
                    })

if has_task_completed:
    play_chime()

# Telemetry History Buffer (Keep last 40 data points)
if is_alive and health_payload and "health_report" in health_payload:
    stats = health_payload["health_report"].get("system_stats", {})
    r_usage = stats.get("resource_usage", {})
    pool = stats.get("process_pool", {})
    cache = stats.get("cache", {})

    record = {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "cpu_percent": r_usage.get("cpu_percent", 0.0),
        "memory_percent": r_usage.get("memory_percent", 0.0),
        "active_workers": pool.get("active_workers", 0),
        "cache_hit_rate": cache.get("hit_rate", 0.0),
        "health_score": health_payload["health_report"].get("health_score", 0),
    }
    if not st.session_state.telemetry_history or st.session_state.telemetry_history[-1]["timestamp"] != record["timestamp"]:
        st.session_state.telemetry_history.append(record)
        if len(st.session_state.telemetry_history) > 40:
            st.session_state.telemetry_history.pop(0)

# ============================================================================
# SIDEBAR CONTROLS & SETTINGS
# ============================================================================
with st.sidebar:
    st.markdown("### ⚡ HexStrike Engine")
    st.caption("Offensive Operations Control Center v6.5")

    # Live Connection Status Pill
    if is_alive:
        st.markdown(
            f"""
            <div class="status-pill-online">
                <span class="pulsing-dot"></span> ONLINE &bull; {latency_ms}ms
            </div>
            """,
            unsafe_allow_html=True
        )
    else:
        st.markdown(
            """
            <div class="status-pill-offline">
                <span class="pulsing-dot"></span> OFFLINE
            </div>
            """,
            unsafe_allow_html=True
        )

    st.markdown("---")

    # Lifecycle Controls
    st.markdown("#### 🎮 Server Lifecycle")
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        if st.button("▶ START", type="primary", use_container_width=True, disabled=is_alive):
            with st.spinner("Starting HexStrike Daemon..."):
                ok, msg = manager.start_server()
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)
                time.sleep(1)
                st.rerun()

    with col_s2:
        if st.button("⏹ STOP", use_container_width=True, disabled=not is_alive):
            with st.spinner("Stopping server..."):
                ok, msg = manager.stop_server()
                st.warning(msg)
                time.sleep(1)
                st.rerun()

    if st.button("🔄 RESTART SERVER", use_container_width=True):
        with st.spinner("Restarting engine..."):
            ok, msg = manager.restart_server()
            if ok:
                st.success(msg)
            else:
                st.error(msg)
            time.sleep(1)
            st.rerun()

    st.markdown("---")

    # Auto Refresh Control
    st.markdown("#### ⏱️ Real-Time Polling")
    refresh_choice = st.selectbox(
        "Polling Frequency",
        options=["Off", "3s", "5s", "10s", "30s"],
        index=["Off", "3s", "5s", "10s", "30s"].index(st.session_state.auto_refresh)
    )
    if refresh_choice != st.session_state.auto_refresh:
        st.session_state.auto_refresh = refresh_choice
        st.rerun()

    if st.button("🔁 Refresh Now", use_container_width=True):
        st.rerun()

    st.markdown("---")

    # Visual Theme Switcher
    st.markdown("#### 🎨 Customization")
    theme_sel = st.selectbox(
        "Theme Palette",
        options=list(THEMES.keys()),
        index=list(THEMES.keys()).index(st.session_state.theme)
    )
    if theme_sel != st.session_state.theme:
        st.session_state.theme = theme_sel
        st.rerun()

    sound_toggle = st.checkbox("Audio Alert on Task Complete", value=st.session_state.sound_alerts)
    if sound_toggle != st.session_state.sound_alerts:
        st.session_state.sound_alerts = sound_toggle

    st.markdown("---")

    # Quick Cache Flush Action
    if st.button("🧹 Clear Server Cache", use_container_width=True, disabled=not is_alive):
        res = client.clear_cache()
        if res.get("success"):
            st.success("Cache cleared!")
        else:
            st.error(f"Failed: {res.get('error')}")

# ============================================================================
# HERO HEADER BANNER
# ============================================================================
st.markdown(
    f"""
    <div class="hero-banner">
        <div>
            <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 6px;">
                <h1 style="margin: 0; font-size: 1.75rem; font-weight: 900; letter-spacing: -0.02em; color: {cur_theme['accent']};">
                    ⚡ HEXSTRIKE COMMAND CENTER
                </h1>
                <span style="background: rgba(255,255,255,0.06); color: {cur_theme['accent']}; border: 1px solid {cur_theme['card_border']}; font-size: 0.72rem; font-weight: 800; padding: 2px 8px; border-radius: 6px;">
                    CORE v6.5
                </span>
            </div>
            <div style="color: #94a3b8; font-size: 0.9rem;">
                Autonomous Offensive Intelligence Engine &bull; Async Tasks &bull; Visual Findings &bull; Target Workspaces
            </div>
        </div>
        <div style="display: flex; align-items: center; gap: 18px;">
            <div style="text-align: right;">
                <div style="font-size: 0.75rem; color: #64748b; text-transform: uppercase; font-weight: 700;">Target Node</div>
                <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.95rem; font-weight: 600; color: #38bdf8;">
                    {st.session_state.server_url}
                </div>
            </div>
            <div>
                {f'<div class="status-pill-online"><span class="pulsing-dot"></span> ACTIVE</div>' if is_alive else '<div class="status-pill-offline"><span class="pulsing-dot"></span> STANDBY</div>'}
            </div>
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

# ============================================================================
# TOP KPI TILES
# ============================================================================
kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4)

health_score = 0
health_status = "Offline"
workers_count = 0
max_workers = 32
mem_usage_pct = 0.0
mem_avail_gb = 0.0
cpu_usage_pct = 0.0
disk_free_gb = 0.0
cache_hit_rate = 0.0
cache_size = 0

if is_alive and health_payload and "health_report" in health_payload:
    hr = health_payload["health_report"]
    health_score = hr.get("health_score", 0)
    health_status = hr.get("overall_status", "Active").title()
    s_stats = hr.get("system_stats", {})
    pp = s_stats.get("process_pool", {})
    workers_count = pp.get("active_workers", 0)
    max_workers = pp.get("max_workers", 32)
    ru = s_stats.get("resource_usage", {})
    mem_usage_pct = ru.get("memory_percent", 0.0)
    mem_avail_gb = ru.get("memory_available_gb", 0.0)
    cpu_usage_pct = ru.get("cpu_percent", 0.0)
    disk_free_gb = ru.get("disk_free_gb", 0.0)
    cc = s_stats.get("cache", {})
    cache_hit_rate = cc.get("hit_rate", 0.0)
    cache_size = cc.get("size", 0)

with kpi_col1:
    h_color = "#10b981" if health_score >= 80 else ("#f59e0b" if health_score >= 50 else "#ef4444")
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="metric-sub">HEALTH SCORE</div>
            <div class="metric-val" style="color: {h_color};">{health_score} <span style="font-size: 1rem; color: #64748b;">/ 100</span></div>
            <div class="metric-sub">Engine: <b>{health_status}</b></div>
        </div>
        """,
        unsafe_allow_html=True
    )

with kpi_col2:
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="metric-sub">ACTIVE WORKERS</div>
            <div class="metric-val" style="color: #38bdf8;">{workers_count} <span style="font-size: 1rem; color: #64748b;">/ {max_workers}</span></div>
            <div class="metric-sub">Tasks: <b>{len([t for t in st.session_state.async_tasks if t.get('status') == 'running'])} Running</b></div>
        </div>
        """,
        unsafe_allow_html=True
    )

with kpi_col3:
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="metric-sub">SYSTEM MEMORY</div>
            <div class="metric-val" style="color: #a855f7;">{mem_usage_pct:.1f}%</div>
            <div class="metric-sub">{mem_avail_gb:.2f} GB RAM Available</div>
        </div>
        """,
        unsafe_allow_html=True
    )

with kpi_col4:
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="metric-sub">COMMAND CACHE</div>
            <div class="metric-val" style="color: #f97316;">{cache_hit_rate:.1f}%</div>
            <div class="metric-sub">{cache_size} Cached &bull; {disk_free_gb:.1f} GB Free</div>
        </div>
        """,
        unsafe_allow_html=True
    )

st.write("")

# ============================================================================
# COMPREHENSIVE TABS SUITE
# ============================================================================
tabs = st.tabs([
    "📊 Telemetry",
    "🛠️ Tool Launcher & Async Tasks",
    "📄 Reports & Visual Findings",
    "🎯 Target Workspaces",
    "🧠 AI Intelligence",
    "⚡ Worker Pool & Cache",
    "📜 Live Terminal Logs",
    "💻 Kali Console",
    "🔌 MCP & Config"
])

# ----------------------------------------------------------------------------
# TAB 1: TELEMETRY & SYSTEM HEALTH
# ----------------------------------------------------------------------------
with tabs[0]:
    col_chart, col_side = st.columns([2, 1])

    with col_chart:
        st.subheader("📈 Real-Time Utilization Trend")
        if len(st.session_state.telemetry_history) >= 2:
            df_hist = pd.DataFrame(st.session_state.telemetry_history)
            fig_trend = go.Figure()

            # CPU Trace
            fig_trend.add_trace(go.Scatter(
                x=df_hist["timestamp"],
                y=df_hist["cpu_percent"],
                mode="lines+markers",
                name="CPU (%)",
                line=dict(color=cur_theme['accent'], width=2.5, shape="spline"),
                fill="tozeroy",
                fillcolor="rgba(239, 68, 68, 0.1)" if cur_theme['accent'] == '#ef4444' else "rgba(16, 185, 129, 0.1)"
            ))

            # Memory Trace
            fig_trend.add_trace(go.Scatter(
                x=df_hist["timestamp"],
                y=df_hist["memory_percent"],
                mode="lines+markers",
                name="Memory (%)",
                line=dict(color="#38bdf8", width=2.5, shape="spline"),
                fill="tozeroy",
                fillcolor="rgba(56, 189, 248, 0.08)"
            ))

            fig_trend.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15, 23, 42, 0.45)",
                margin=dict(l=10, r=10, t=10, b=10),
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
                yaxis=dict(range=[0, 100], gridcolor="rgba(255,255,255,0.08)", title="Usage (%)"),
                xaxis=dict(gridcolor="rgba(255,255,255,0.05)", title="Timeline (Sample)")
            )
            st.plotly_chart(fig_trend, use_container_width=True)
        else:
            st.info("Gathering live telemetry data... Turn on Auto-Refresh in sidebar for live graphs.")

    with col_side:
        st.subheader("🎯 Diagnostics & Insights")
        if is_alive and health_payload and "health_report" in health_payload:
            hr = health_payload["health_report"]
            st.markdown(f"**Overall Health Status:** `{hr.get('overall_status', 'Unknown')}`")
            issues = hr.get("issues", [])
            recommendations = hr.get("recommendations", [])

            if issues:
                st.markdown("**Detected Notices:**")
                for issue in issues:
                    st.warning(f"⚠️ {issue}")
            else:
                st.success("✅ No operational warnings.")

            if recommendations:
                st.markdown("**Optimizer Suggestions:**")
                for rec in recommendations:
                    st.info(f"💡 {rec}")
        else:
            st.warning("HexStrike server is not connected. Start server from sidebar to stream health.")

    st.markdown("---")
    st.subheader("🖥️ Active HexStrike Processes (WSL / Host)")
    if procs:
        st.dataframe(pd.DataFrame(procs), use_container_width=True, hide_index=True)
    else:
        st.info("No active HexStrike core processes running.")

# ----------------------------------------------------------------------------
# TAB 2: TOOL LAUNCHER & ASYNC TASKS
# ----------------------------------------------------------------------------
with tabs[1]:
    st.subheader("🚀 Security Module Launcher & Background Task Queue")

    t_col1, t_col2 = st.columns([1, 2])

    with t_col1:
        # Category Selector
        category_options = ["🔥 All Tools (29 Modules)"] + list(TOOL_CATEGORIES.keys())
        cat_filter = st.selectbox("Tool Domain / Category", options=category_options, index=0)

        if cat_filter == "🔥 All Tools (29 Modules)":
            selectable_tools = list(TOOL_METADATA.keys())
        else:
            selectable_tools = TOOL_CATEGORIES[cat_filter]

        # Tool selector with visual readiness badge
        def format_tool_display(t_key: str) -> str:
            t_meta = TOOL_METADATA.get(t_key, {})
            is_inst = st.session_state.installed_tools.get(t_key, False)
            badge = "🟢" if is_inst else "🔴"
            return f"{badge} {t_meta.get('name', t_key)} ({t_key})"

        selected_tool = st.selectbox(
            "Select Tool Module",
            options=selectable_tools,
            format_func=format_tool_display,
            index=0
        )

        meta = TOOL_METADATA.get(selected_tool, {})
        is_tool_installed = st.session_state.installed_tools.get(selected_tool, False)

        # Tool Capability & Binary Status Card
        if is_tool_installed:
            st.markdown(
                f"""
                <div style="background: rgba(16, 185, 129, 0.08); border-left: 3px solid #10b981; padding: 8px 12px; border-radius: 6px; margin: 8px 0;">
                    <div style="font-size: 0.8rem; color: #34d399; font-weight: bold;">🟢 SYSTEM READY: Binary detected in Kali Linux</div>
                    <div style="font-size: 0.8rem; color: #94a3b8; margin-top: 2px;">{meta.get('desc', '')}</div>
                </div>
                """,
                unsafe_allow_html=True
            )
        else:
            alts = meta.get("alternatives", [])
            installed_alts = [a for a in alts if st.session_state.installed_tools.get(a, False)]
            st.markdown(
                f"""
                <div style="background: rgba(239, 68, 68, 0.1); border-left: 3px solid #ef4444; padding: 8px 12px; border-radius: 6px; margin: 8px 0;">
                    <div style="font-size: 0.8rem; color: #f87171; font-weight: bold;">🔴 BINARY MISSING in Kali Linux</div>
                    <div style="font-size: 0.8rem; color: #94a3b8; margin-top: 2px;">Binary <code>{meta.get('binary', selected_tool)}</code> is not installed in WSL.</div>
                    {f'<div style="font-size: 0.78rem; color: #38bdf8; margin-top: 4px;">💡 Installed Alternatives: <b>{", ".join(installed_alts)}</b></div>' if installed_alts else ''}
                </div>
                """,
                unsafe_allow_html=True
            )

        # Dynamic Target Input Placeholder
        input_type = meta.get("input_type", "host_or_ip")
        if input_type == "domain":
            target_label = "Target Domain (e.g. example.com)"
            default_t = "example.com" if st.session_state.active_target == "127.0.0.1" else st.session_state.active_target
        elif input_type in ["url", "domain_or_url"]:
            target_label = "Target URL / Web Endpoint"
            default_t = f"http://{st.session_state.active_target}:8501" if st.session_state.active_target == "127.0.0.1" else st.session_state.active_target
        else:
            target_label = "Target Host / IP Address"
            default_t = st.session_state.active_target

        target_val = st.text_input(target_label, value=default_t)

        # Scope validation check with intelligent diagnostics
        scope_diag = workspace.validate_scope_detailed(target_val)
        is_scoped = scope_diag["is_permitted"]
        scope_msg = scope_diag["reason"]
        if not is_scoped:
            st.error(f"⚠️ SCOPE WARNING: {scope_msg}")
        elif scope_diag.get("is_cloud_metadata"):
            st.error(f"🚨 CLOUD METADATA RESTRICTION: {scope_msg}")
        elif scope_diag.get("is_private") and scope_diag.get("normalized_host") != "127.0.0.1":
            st.info(f"ℹ️ Target is an internal/private address: `{scope_diag.get('normalized_host')}`")

        # Dynamic parameter controls based on tool category
        ports_input = ""
        scan_type_arg = ""
        wordlist_input = ""
        nuclei_sev = ""
        additional_flags = ""

        if meta.get("needs_ports"):
            p_colA, p_colB = st.columns(2)
            with p_colA:
                ports_input = st.text_input("Target Ports", value="8501,8888")
            with p_colB:
                if selected_tool == "nmap":
                    scan_type = st.selectbox("Scan Mode", ["-sCV (Scripts+Version)", "-sS (SYN Stealth)", "-sT (TCP Connect)", "-sU (UDP Scan)"])
                    scan_type_arg = scan_type.split()[0]
                else:
                    scan_type_arg = ""

        if selected_tool in ["gobuster", "ffuf", "dirsearch", "feroxbuster", "dirb", "wfuzz"]:
            wordlist_input = st.text_input("Wordlist Path", value="/usr/share/wordlists/dirb/common.txt")

        if selected_tool == "nuclei":
            sev_choices = st.multiselect("Severity Filters", ["critical", "high", "medium", "low", "info"], default=["critical", "high"])
            nuclei_sev = ",".join(sev_choices) if sev_choices else "critical,high"

        additional_flags = st.text_input("Additional CLI Flags (Optional)", value=meta.get("default_args", ""))

        use_recovery = st.checkbox("Enable Intelligent Error Recovery & Fallback", value=True)
        run_in_background = st.checkbox("⚡ Run in Background (Async)", value=False)

        exec_btn = st.button(
            "⚡ EXECUTE TOOL",
            type="primary",
            use_container_width=True,
            disabled=not is_alive or (not is_tool_installed)
        )

    with t_col2:
        st.markdown("#### Live Execution Output")

        if exec_btn:
            if not target_val.strip():
                st.error("Please provide a valid target.")
            elif not is_scoped:
                st.error("Execution blocked: Target is restricted by current Out-of-Scope policy.")
            else:
                # Build smart payload with ALL synonyms (target, domain, url, host)
                extra_args = {
                    "ports": ports_input,
                    "scan_type": scan_type_arg,
                    "wordlist": wordlist_input,
                    "severity": nuclei_sev,
                    "additional_args": additional_flags,
                    "use_recovery": use_recovery
                }
                smart_payload = format_smart_payload(selected_tool, target_val, extra_args)

                # Raw command string for CLI / background execution
                cmd_parts = [selected_tool]
                if scan_type_arg:
                    cmd_parts.append(scan_type_arg)
                if ports_input:
                    cmd_parts.extend(["-p", ports_input])
                if wordlist_input:
                    cmd_parts.extend(["-w", wordlist_input])
                if nuclei_sev:
                    cmd_parts.extend(["-severity", nuclei_sev])
                if additional_flags:
                    cmd_parts.append(additional_flags)

                # Append appropriate target format
                if meta.get("input_type") == "domain":
                    cmd_parts.append(smart_payload["domain"])
                elif meta.get("input_type") == "url":
                    cmd_parts.append(smart_payload["url"])
                else:
                    cmd_parts.append(smart_payload["target"])

                raw_command = " ".join(cmd_parts)

                if run_in_background:
                    # Submit Asynchronously
                    with st.spinner("Submitting task to HexStrike worker pool..."):
                        sub_res = client.execute_command_async(raw_command, context={"tool": selected_tool, "target": target_val})
                        if sub_res.get("success"):
                            tid = sub_res.get("data", {}).get("task_id", f"cmd_{int(time.time())}")
                            st.session_state.async_tasks.insert(0, {
                                "task_id": tid,
                                "tool": selected_tool,
                                "target": target_val,
                                "command": raw_command,
                                "submitted_at": datetime.now().strftime("%H:%M:%S"),
                                "status": "running",
                                "duration": 0.0,
                                "output": "",
                                "exit_code": None
                            })
                            st.success(f"🚀 Submitted Async Task: `{tid}`! Track it in the queue below.")
                        else:
                            err = sub_res.get("error") or "Failed to submit async task"
                            st.error(f"Submission Error: {err}")
                else:
                    # Synchronous Tool Execution
                    with st.spinner(f"Running {selected_tool.upper()} against {target_val}..."):
                        start_t = time.time()
                        resp = client.run_tool(selected_tool, smart_payload, timeout=120.0)
                        elapsed = round(time.time() - start_t, 2)

                        if resp.get("success"):
                            data = resp.get("data", {})
                            if isinstance(data, dict):
                                stdout_content = (data.get("stdout") or "").strip()
                                stderr_content = (data.get("stderr") or "").strip()
                                exit_code = data.get("return_code", data.get("exit_code", 0))
                                cached = data.get("cached", False)

                                if stdout_content and stderr_content:
                                    out_text = f"{stdout_content}\n\n--- [STDERR / LOGS] ---\n{stderr_content}"
                                elif stdout_content:
                                    out_text = stdout_content
                                elif stderr_content:
                                    out_text = stderr_content
                                else:
                                    out_text = data.get("output") or json.dumps(data, indent=2)
                            else:
                                out_text = str(data)
                                exit_code = 0
                                cached = False

                            st.session_state.tool_history.append({
                                "timestamp": datetime.now().strftime("%H:%M:%S"),
                                "tool": selected_tool,
                                "target": target_val,
                                "exit_code": exit_code,
                                "duration": elapsed,
                                "cached": cached,
                                "output": out_text
                            })

                            play_chime()
                            if exit_code == 0:
                                st.success(f"✅ Executed `{selected_tool}` in {elapsed}s | Exit Code: 0")
                            else:
                                st.warning(f"⚠️ `{selected_tool}` exited with Code {exit_code} in {elapsed}s")
                            st.markdown(f'<div class="terminal-box">{out_text}</div>', unsafe_allow_html=True)
                        else:
                            raw_err = resp.get("error")
                            data = resp.get("data", {})
                            if isinstance(data, dict) and "error" in data:
                                raw_err = data["error"]
                            elif not raw_err:
                                raw_err = f"HTTP {resp.get('status_code', 'Unknown Error')}"

                            st.error(f"💥 Execution Error: {raw_err}")

                            # Suggest alternative tools
                            alt_resp = client.get_alternative_tools(selected_tool)
                            recommended = []
                            if alt_resp.get("success"):
                                recommended.extend(alt_resp.get("data", {}).get("alternatives", []))
                            if not recommended:
                                recommended = meta.get("alternatives", [])

                            avail_alts = [a for a in recommended if st.session_state.installed_tools.get(a, False)]
                            if avail_alts:
                                st.info(f"💡 Recommended Installed Alternatives: {', '.join(avail_alts)}")

    # Full Tool Capability & Readiness Matrix
    with st.expander(f"📋 View Complete Tool Readiness Matrix (All {len(TOOL_METADATA)} Modules)"):
        matrix_rows = []
        for t_key, t_info in TOOL_METADATA.items():
            is_inst = st.session_state.installed_tools.get(t_key, False)
            matrix_rows.append({
                "Status": "🟢 Ready" if is_inst else "🔴 Missing",
                "Tool": t_info.get("name", t_key),
                "Binary": t_info.get("binary", t_key),
                "Category": t_info.get("category", ""),
                "Purpose": t_info.get("desc", ""),
                "Alternatives": ", ".join(t_info.get("alternatives", []))
            })
        st.dataframe(pd.DataFrame(matrix_rows), use_container_width=True, hide_index=True)

    # Active Background Tasks Section
    st.markdown("---")
    st.subheader("⚡ Background Task Queue")
    if st.session_state.async_tasks:
        for task in st.session_state.async_tasks:
            status = task.get("status", "running")
            badge = "🟢 COMPLETED" if status == "completed" else ("🟡 RUNNING" if status == "running" else "🔴 FAILED")
            with st.expander(f"{badge} &bull; {task['tool'].upper()} on `{task['target']}` (ID: {task['task_id']})"):
                st.markdown(f"**Submitted At:** `{task.get('submitted_at')}` | **Duration:** `{task.get('duration', 0)}s`")
                st.code(task.get("command", ""), language="bash")
                if task.get("output"):
                    st.markdown(f'<div class="terminal-box">{task.get("output")}</div>', unsafe_allow_html=True)
                elif status == "running":
                    st.info("Task is currently executing in worker pool... Will update automatically.")
    else:
        st.caption("No background tasks submitted yet. Check 'Run in Background (Async)' to submit long-running jobs.")

# ----------------------------------------------------------------------------
# TAB 3: REPORTS & VISUAL FINDINGS
# ----------------------------------------------------------------------------
with tabs[2]:
    st.subheader("📄 Security Assessment & Visual Findings")
    st.caption("Parsed findings matrix and 1-click executive reporting.")

    # Parse any Nmap outputs from session
    nmap_findings = []
    gobuster_findings = []
    nuclei_findings = []

    for entry in st.session_state.tool_history:
        raw = entry.get("output", "")
        t_name = entry.get("tool", "")
        if "nmap" in t_name:
            nmap_findings.extend(parse_nmap_output(raw))
        elif t_name in ["gobuster", "dirb", "ffuf"]:
            gobuster_findings.extend(parse_gobuster_output(raw))
        elif "nuclei" in t_name:
            nuclei_findings.extend(parse_nuclei_output(raw))

    # Render Visual Parsed Tables
    f_tab1, f_tab2, f_tab3 = st.tabs(["🌐 Open Ports & Services", "📁 Discovered Endpoints", "🚨 Vulnerability Findings"])

    with f_tab1:
        if nmap_findings:
            st.dataframe(pd.DataFrame(nmap_findings), use_container_width=True, hide_index=True)
        else:
            st.info("No Nmap port scan data recorded in this session yet.")

    with f_tab2:
        if gobuster_findings:
            st.dataframe(pd.DataFrame(gobuster_findings), use_container_width=True, hide_index=True)
        else:
            st.info("No directory brute-force data recorded in this session yet.")

    with f_tab3:
        if nuclei_findings:
            st.dataframe(pd.DataFrame(nuclei_findings), use_container_width=True, hide_index=True)
        else:
            st.info("No Nuclei vulnerability findings recorded in this session yet.")

    st.markdown("---")
    st.subheader("📥 Export Assessment Reports")

    session_info = {
        "target_node": st.session_state.server_url,
        "health_score": health_score,
        "overall_status": health_status,
        "active_workers": workers_count,
        "memory_percent": mem_usage_pct
    }

    rep_col1, rep_col2 = st.columns(2)
    with rep_col1:
        md_report = generate_markdown_report(st.session_state.tool_history, session_info)
        st.download_button(
            label="📥 Download Markdown Report (.md)",
            data=md_report,
            file_name=f"hexstrike_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
            mime="text/markdown",
            use_container_width=True
        )

    with rep_col2:
        html_report = generate_html_report(st.session_state.tool_history, session_info, theme_color=cur_theme["accent"])
        st.download_button(
            label="🌐 Download Standalone HTML Report (.html)",
            data=html_report,
            file_name=f"hexstrike_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            mime="text/html",
            use_container_width=True
        )

# ----------------------------------------------------------------------------
# TAB 4: TARGET WORKSPACES & SCOPE MANAGEMENT
# ----------------------------------------------------------------------------
with tabs[3]:
    st.subheader("🎯 Target Workspaces & Scope Management Console")
    st.caption("Organize target portfolios, define CIDR/domain boundaries, prevent out-of-scope probes, and test scope policies.")

    # 1. High-Level Workspace Statistics
    w_stats = workspace.get_workspace_statistics()
    stat_c1, stat_c2, stat_c3, stat_c4, stat_c5 = st.columns(5)
    with stat_c1:
        st.metric("Total Targets", w_stats["total_targets"])
    with stat_c2:
        st.metric("In-Scope", w_stats["in_scope_count"])
    with stat_c3:
        st.metric("Out-of-Scope Rules", w_stats["out_of_scope_count"])
    with stat_c4:
        st.metric("CIDR Subnets", w_stats["cidr_count"])
    with stat_c5:
        if st.button("🛡️ Add Presets", help="1-Click add Cloud Metadata (IMDS), Loopback, and Link-local out-of-scope safeguards", use_container_width=True):
            added = workspace.add_safeguard_presets()
            st.toast(f"Added {added} essential security safeguard presets!", icon="🛡️")
            st.rerun()

    st.write("")

    w_col1, w_col2 = st.columns([13, 11])

    with w_col1:
        st.markdown("#### 📋 Registered Target Portfolio")

        # Search & Filter Controls
        sf_col1, sf_col2, sf_col3 = st.columns([2, 1, 1])
        with sf_col1:
            search_query = st.text_input("Search targets", placeholder="Filter by name, target, port, note, or tag...", label_visibility="collapsed")
        with sf_col2:
            scope_filter = st.selectbox("Scope Filter", ["All", "In-Scope", "Out-of-Scope (Restricted)"], label_visibility="collapsed")
        with sf_col3:
            tag_options = ["All Tags"] + w_stats["unique_tags"]
            selected_tag = st.selectbox("Tag Filter", tag_options, label_visibility="collapsed")

        tag_query = None if selected_tag == "All Tags" else selected_tag
        filtered_targets = workspace.search_targets(query=search_query, scope_type=scope_filter, tag=tag_query)

        if filtered_targets:
            for t in filtered_targets:
                is_in_scope = t.get("scope_type") == "In-Scope"
                scope_badge = "🟢 In-Scope" if is_in_scope else "🔴 Out-of-Scope (Restricted)"
                border_color = "rgba(16, 185, 129, 0.4)" if is_in_scope else "rgba(239, 68, 68, 0.4)"

                with st.container():
                    tags_html = "".join([f'<span style="background:rgba(255,255,255,0.08);color:#94a3b8;font-size:0.75rem;padding:2px 7px;border-radius:4px;margin-right:5px;">#{tg}</span>' for tg in t.get("tags", [])])
                    st.markdown(f"""
                    <div class="cyber-card" style="margin-bottom: 8px; padding: 12px 16px; border-left: 4px solid {border_color};">
                        <div style="display: flex; justify-content: space-between; align-items: flex-start;">
                            <div>
                                <h4 style="margin: 0; color: {cur_theme['accent']}; font-size: 1rem;">
                                    {t.get('name')} &bull; <code style="color: #38bdf8; font-size: 0.95rem;">{t.get('target')}</code>
                                </h4>
                                <p style="color: #94a3b8; font-size: 0.82rem; margin: 4px 0 6px 0;">
                                    {t.get('notes') or 'No notes provided'} | Ports: <code>{t.get('ports') or 'All'}</code>
                                </p>
                                <div>{tags_html}</div>
                            </div>
                            <div>
                                <span style="font-size: 0.78rem; font-weight: bold;">{scope_badge}</span>
                            </div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    btn_c1, btn_c2, btn_c3, btn_c4 = st.columns([3, 3, 2, 2])
                    with btn_c1:
                        if st.button("🎯 Use Target", key=f"sel_{t['id']}", use_container_width=True):
                            st.session_state.active_target = t['target']
                            st.toast(f"Active target set to: {t['target']}", icon="🎯")
                            st.rerun()
                    with btn_c2:
                        toggle_lbl = "🔴 Restrict" if is_in_scope else "🟢 Allow Scope"
                        if st.button(toggle_lbl, key=f"tog_{t['id']}", use_container_width=True):
                            workspace.toggle_scope(t['id'])
                            st.rerun()
                    with btn_c3:
                        edit_expanded = st.toggle("✏️ Edit", key=f"tog_edit_{t['id']}")
                    with btn_c4:
                        if st.button("🗑️ Delete", key=f"del_{t['id']}", use_container_width=True):
                            workspace.delete_target(t['id'])
                            st.rerun()

                    # Inline Edit Form
                    if edit_expanded:
                        with st.form(key=f"edit_form_{t['id']}"):
                            st.markdown(f"**Edit Target Profile:** `{t.get('name')}`")
                            e_name = st.text_input("Name", value=t.get("name", ""))
                            e_target = st.text_input("Target", value=t.get("target", ""))
                            e_scope = st.selectbox("Scope Type", ["In-Scope", "Out-of-Scope (Restricted)"], index=0 if is_in_scope else 1)
                            e_ports = st.text_input("Ports", value=t.get("ports", ""))
                            e_notes = st.text_area("Notes", value=t.get("notes", ""))
                            e_tags = st.text_input("Tags (comma-separated)", value=", ".join(t.get("tags", [])))

                            if st.form_submit_button("Save Changes", type="primary"):
                                tag_list = [tg.strip() for tg in e_tags.split(",") if tg.strip()]
                                workspace.update_target(
                                    t['id'],
                                    name=e_name,
                                    target=e_target,
                                    scope_type=e_scope,
                                    ports=e_ports,
                                    notes=e_notes,
                                    tags=tag_list
                                )
                                st.success("Target profile updated!")
                                st.rerun()
        else:
            st.info("No targets match your current search / filter criteria.")

    with w_col2:
        target_subtabs = st.tabs(["➕ Add Target", "🧪 Scope Policy Tester", "📥 Bulk Import", "📤 Export"])

        # SUBTAB 1: Add Single Target
        with target_subtabs[0]:
            st.markdown("##### Add New Target Profile")
            with st.form("add_target_form"):
                t_name = st.text_input("Project / Target Name", placeholder="e.g. Production API Gateway")
                t_target = st.text_input("Host / IP / Domain / CIDR", placeholder="e.g. api.client.com or 192.168.1.0/24")
                t_scope = st.selectbox("Scope Type", ["In-Scope", "Out-of-Scope (Restricted)"])
                t_ports = st.text_input("Target Ports", placeholder="e.g. 80,443,8080")
                t_notes = st.text_area("Scope Notes / Restrictions", placeholder="Testing parameters, scope rules...")
                t_tags_raw = st.text_input("Tags (comma-separated)", placeholder="e.g. prod, external, web")

                if st.form_submit_button("Save Target Profile", type="primary", use_container_width=True):
                    if t_name and t_target:
                        tag_arr = [x.strip() for x in t_tags_raw.split(",") if x.strip()]
                        workspace.add_target(t_name, t_target, scope_type=t_scope, ports=t_ports, notes=t_notes, tags=tag_arr)
                        st.success("Target profile saved successfully!")
                        st.rerun()
                    else:
                        st.error("Name and Target fields are required.")

        # SUBTAB 2: Interactive Scope Policy Tester
        with target_subtabs[1]:
            st.markdown("##### 🧪 Interactive Scope Policy Tester")
            st.caption("Verify in real-time whether a specific IP, CIDR, URL, or domain is permissible under current scope policies.")

            test_input = st.text_input("Test Target (Domain, IP, URL, CIDR)", value="https://payments.example.com/api", key="scope_tester_input")
            strict_mode = st.checkbox("Strict In-Scope Only Mode (Must match an In-Scope rule)", value=False)

            if st.button("⚡ Test Scope Verdict", type="primary", use_container_width=True) or test_input:
                diag = workspace.validate_scope_detailed(test_input, strict_in_scope=strict_mode)
                verdict_color = "#10b981" if diag["is_permitted"] else "#ef4444"
                verdict_title = "🟢 PERMISSIBLE (IN-SCOPE)" if diag["is_permitted"] else "🔴 RESTRICTED / BLOCKED"

                st.markdown(f"""
                <div class="cyber-card" style="border-left: 4px solid {verdict_color}; padding: 14px;">
                    <h4 style="margin: 0; color: {verdict_color};">{verdict_title}</h4>
                    <p style="margin: 6px 0 0 0; color: #cbd5e1; font-size: 0.9rem;"><b>Verdict:</b> {diag['reason']}</p>
                </div>
                """, unsafe_allow_html=True)

                st.write("")
                d_c1, d_c2 = st.columns(2)
                with d_c1:
                    st.markdown(f"**Normalized Host:** `{diag.get('normalized_host')}`")
                    st.markdown(f"**Target Type:** `{diag.get('target_type', '').upper()}`")
                    st.markdown(f"**Policy Type:** `{diag.get('policy')}`")
                with d_c2:
                    st.markdown(f"**Private / RFC1918:** `{'Yes' if diag.get('is_private') else 'No'}`")
                    st.markdown(f"**Cloud Metadata (IMDS):** `{'Yes (BLOCKED)' if diag.get('is_cloud_metadata') else 'No'}`")
                    matched_p = diag.get("matched_profile")
                    if matched_p:
                        st.markdown(f"**Matched Rule:** `{matched_p.get('name')}` (`{matched_p.get('target')}`)")

        # SUBTAB 3: Bulk Import
        with target_subtabs[2]:
            st.markdown("##### 📥 Bulk Import Targets")
            st.caption("Paste a line-separated list of IPs, CIDRs, domains, or URLs (e.g. from bug bounty scope or asset discovery).")

            bulk_scope = st.selectbox("Import As", ["In-Scope", "Out-of-Scope (Restricted)"], key="bulk_scope_sel")
            bulk_tag = st.text_input("Default Tag for Imported Batch", value="batch-import")
            bulk_text = st.text_area(
                "Targets List (One per line)",
                height=180,
                placeholder="api.client.com\n192.168.1.0/24\nhttps://staging.internal.net:8443\n10.0.0.5"
            )

            if st.button("🚀 Process & Import Targets", type="primary", use_container_width=True):
                if bulk_text.strip():
                    count = workspace.import_from_text(bulk_text, default_scope=bulk_scope, tags=[bulk_tag])
                    st.success(f"Successfully imported {count} targets into workspace!")
                    st.rerun()
                else:
                    st.error("Please enter at least one target.")

        # SUBTAB 4: Export
        with target_subtabs[3]:
            st.markdown("##### 📤 Export Workspace Portfolio")
            st.caption("Download registered target profiles and scope definitions for reporting, backup, or team sharing.")

            exp_colA, exp_colB = st.columns(2)
            with exp_colA:
                json_data = workspace.export_targets_json()
                st.download_button(
                    label="📥 Download JSON (.json)",
                    data=json_data,
                    file_name=f"hexstrike_targets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json",
                    use_container_width=True
                )
            with exp_colB:
                csv_data = workspace.export_targets_csv()
                st.download_button(
                    label="📥 Download CSV (.csv)",
                    data=csv_data,
                    file_name=f"hexstrike_targets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv",
                    use_container_width=True
                )

# ----------------------------------------------------------------------------
# TAB 5: AI INTELLIGENCE & WORKFLOWS
# ----------------------------------------------------------------------------
with tabs[4]:
    st.subheader("🧠 HexStrike AI Intelligence Suite")

    ai_sub1, ai_sub2 = st.columns(2)
    with ai_sub1:
        st.markdown("### 🎯 AI Smart Scan")
        ai_target = st.text_input("Target Domain or IP", value=st.session_state.active_target, key="ai_target_input")
        ai_objective = st.selectbox("Objective", ["comprehensive", "reconnaissance", "web-application", "stealth"])
        max_tools_sel = st.slider("Max Concurrent Tools", min_value=1, max_value=10, value=4)

        if st.button("🚀 LAUNCH AI SMART SCAN", type="primary", use_container_width=True, disabled=not is_alive):
            with st.spinner("Analyzing target and executing optimal tools..."):
                res = client.run_smart_scan(ai_target, objective=ai_objective, max_tools=max_tools_sel)
                if res.get("success"):
                    play_chime()
                    st.success("Smart Scan completed!")
                    st.json(res.get("data"))
                else:
                    st.error(f"Scan failed: {res.get('error')}")

    with ai_sub2:
        st.markdown("### 🔍 Technology Stack Detector")
        tech_target = st.text_input("Technology Target", value=f"http://{st.session_state.active_target}")
        if st.button("🔎 DETECT TECH & RECOMMENDATIONS", use_container_width=True, disabled=not is_alive):
            with st.spinner("Analyzing target signatures..."):
                res = client.detect_technologies(tech_target)
                if res.get("success"):
                    play_chime()
                    st.success("Technology profile resolved!")
                    st.json(res.get("data"))
                else:
                    st.error(f"Detection failed: {res.get('error')}")

        st.markdown("---")
        st.markdown("### 🚩 CTF Attack Suggester")
        ctf_cat = st.selectbox("Challenge Category", ["web", "pwn", "reverse", "forensics", "crypto", "osint"])
        if st.button("💡 Suggest CTF Attack Vector", use_container_width=True, disabled=not is_alive):
            ctf_res = client.suggest_ctf_tools(ctf_cat)
            if ctf_res.get("success"):
                st.json(ctf_res.get("data"))

# ----------------------------------------------------------------------------
# TAB 6: WORKER POOL & CACHE
# ----------------------------------------------------------------------------
with tabs[5]:
    st.subheader("⚡ Process Pool & Cache Management")
    p_col1, p_col2 = st.columns(2)

    with p_col1:
        st.markdown("### ⚙️ Worker Pool Scaling")
        scale_workers = st.slider("Target Worker Count", min_value=1, max_value=32, value=max(workers_count, 4))
        if st.button("Apply Scale", type="primary", disabled=not is_alive):
            res = client.scale_pool(scale_workers)
            if res.get("success"):
                st.success(f"Scaled pool to {scale_workers} workers.")
                st.rerun()

        auto_scale_toggle = st.toggle("Enable Adaptive Auto-Scaling", value=True)
        if st.button("Update Auto-Scaling", disabled=not is_alive):
            res = client.set_auto_scaling(auto_scale_toggle)
            if res.get("success"):
                st.success(f"Auto-scaling set to {auto_scale_toggle}")

    with p_col2:
        st.markdown("### 🗄️ In-Memory Command Cache")
        c_metric1, c_metric2 = st.columns(2)
        with c_metric1:
            st.metric("Cached Items", value=cache_size, delta=f"{cache_hit_rate:.1f}% hit rate")
        with c_metric2:
            st.metric("Capacity", value="2000 entries")

        if st.button("🧹 Flush Entire Cache Now", use_container_width=True, disabled=not is_alive):
            c_res = client.clear_cache()
            if c_res.get("success"):
                st.success("Cache cleared successfully.")
                st.rerun()

# ----------------------------------------------------------------------------
# TAB 7: LIVE LOGS
# ----------------------------------------------------------------------------
with tabs[6]:
    st.subheader("📜 Live HexStrike System Logs")
    log_ctrl1, log_ctrl2, log_ctrl3 = st.columns([1, 1, 2])
    with log_ctrl1:
        line_count = st.selectbox("Lines to tail", [30, 60, 100, 200, 500], index=1)
    with log_ctrl2:
        view_mode = st.radio("Log Source", ["hexstrike.log", "Tmux Console Banner"], horizontal=True)
    with log_ctrl3:
        search_filter = st.text_input("Grep / Search Filter", value="")

    if view_mode == "hexstrike.log":
        log_content = manager.get_recent_logs(lines=line_count, filter_term=search_filter)
    else:
        log_content = manager.get_tmux_pane_logs(lines=line_count)

    st.markdown(f'<div class="terminal-box">{log_content}</div>', unsafe_allow_html=True)

    st.download_button(
        label="📥 Download Current Log Slice",
        data=log_content,
        file_name=f"hexstrike_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log",
        mime="text/plain"
    )

# ----------------------------------------------------------------------------
# TAB 8: KALI COMMAND CONSOLE (Interactive Web Runner)
# ----------------------------------------------------------------------------
with tabs[7]:
    st.subheader("💻 In-Browser Kali Linux / WSL Console")
    st.caption("Execute administrative and diagnostic commands directly within the WSL Kali Linux environment.")

    cmd_col1, cmd_col2 = st.columns([3, 1])
    with cmd_col1:
        shell_input = st.text_input("Bash Command", value="uname -a; uptime; free -h")
    with cmd_col2:
        st.write("")
        st.write("")
        run_shell_btn = st.button("⚡ Run in Kali", type="primary", use_container_width=True)

    st.markdown("**Quick Diagnostics:**")
    q_c1, q_c2, q_c3, q_c4 = st.columns(4)
    with q_c1:
        if st.button("🛠️ Check Tools", use_container_width=True):
            shell_input = "which nmap gobuster nuclei sqlmap nikto ffuf amass subfinder"
            run_shell_btn = True
    with q_c2:
        if st.button("🌐 Network IP", use_container_width=True):
            shell_input = "ip -br a"
            run_shell_btn = True
    with q_c3:
        if st.button("💾 Disk Usage", use_container_width=True):
            shell_input = "df -h /home"
            run_shell_btn = True
    with q_c4:
        if st.button("📊 Process Tree", use_container_width=True):
            shell_input = "ps -ef | grep -E 'python|hexstrike' | grep -v grep"
            run_shell_btn = True

    if run_shell_btn and shell_input.strip():
        with st.spinner(f"Executing: `{shell_input}`..."):
            code, stdout, stderr = manager.run_cmd(shell_input, timeout=15)
            out = stdout if stdout else stderr
            st.markdown(f'<div class="terminal-box">{out or "Command completed with no output."}</div>', unsafe_allow_html=True)
            if code == 0:
                st.success(f"Exit Code: {code}")
            else:
                st.warning(f"Exit Code: {code}")

# ----------------------------------------------------------------------------
# TAB 9: MCP & CONFIG
# ----------------------------------------------------------------------------
with tabs[8]:
    st.subheader("🔌 Model Context Protocol (MCP) & Configuration")
    mcp_running = any("hexstrike_mcp.py" in p.get("command", "") for p in procs)
    if mcp_running:
        st.success("🟢 HexStrike FastMCP Bridge is Active (PID: " + next(p['pid'] for p in procs if 'hexstrike_mcp' in p['command']) + ")")
    else:
        st.warning("🟡 HexStrike MCP Bridge is not detected in current process tree.")

    st.markdown("#### ⚙️ Client Integration Config")
    mcp_config = {
        "mcpServers": {
            "hexstrike": {
                "command": "wsl.exe",
                "args": [
                    "-d", DEFAULT_WSL_DISTRO,
                    "-u", "unknown",
                    "--",
                    "/usr/bin/python3",
                    "/home/unknown/hexstrike-ai/hexstrike_mcp.py",
                    "--server", "http://localhost:8888"
                ]
            }
        }
    }
    st.code(json.dumps(mcp_config, indent=2), language="json")

# ============================================================================
# AUTO-REFRESH TRIGGER
# ============================================================================
if st.session_state.auto_refresh != "Off":
    interval_sec = int(st.session_state.auto_refresh.replace("s", ""))
    time.sleep(interval_sec)
    st.rerun()
