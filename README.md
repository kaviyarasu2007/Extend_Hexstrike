# ⚡ HexStrike AI - Advanced Command Center & Telemetry Console v6.5

An elite offensive operations management and telemetry dashboard built with **Streamlit**, **Plotly**, and **FastAPI/Flask API Client** for orchestrating the **HexStrike AI Offensive Intelligence Core**.

---

## 🌟 Newly Added Features in v6.5

1. **⚡ Asynchronous Scan Queue & Background Tasks**:
   - Run long-running scans (Nmap, Gobuster, Amass, Nuclei) asynchronously via `/api/process/execute-async`.
   - Dedicated **Background Task Queue** with live status indicators (`RUNNING`, `COMPLETED`, `FAILED`), execution timers, and automatic polling.

2. **📄 Visual Results & Executive Report Generator**:
   - **Automatic Output Parsing**: Automatically parses raw terminal text from Nmap (ports, protocols, services), Gobuster (endpoints, status codes), and Nuclei (vulnerabilities, severities).
   - **1-Click Executive Reports**: Export and download full assessment reports in **Markdown (`.md`)** or standalone, styled **HTML (`.html`)**.

3. **🎯 Target Workspaces & Scope Safeguards**:
   - Define and manage target portfolios saved in `targets.json`.
   - **Out-of-Scope Safeguard**: Prevents accidental scans of restricted domains, internal subnets, or production CIDRs.
   - 1-click **"Use Target"** button to load any saved profile into tools instantly.

4. **💻 In-Browser Kali Linux / WSL Console**:
   - Execute administrative, diagnostic, and shell commands directly inside Kali Linux / WSL without leaving your web browser.
   - One-click quick actions: Tool inventory inspection, system uptime & memory, network interfaces, and process trees.

5. **🎨 Dynamic Theme Engine & Cyber Chimes**:
   - Switch between **Blood Red**, **Matrix Cyberpunk**, **Midnight Cyber Blue**, and **Studio Violet**.
   - Built-in **Web Audio synthesizer** that plays subtle futuristic cyber audio cues and displays toast alerts when background tasks finish.

---

## 🚀 Quick Start

### 1. Launch on Windows
Double-click [run.bat](file:///c:/Users/kavi/Music/Server/run.bat) or run:
```cmd
.\run.bat
```

### 2. Launch on WSL / Linux
Run the shell script inside `~/server`:
```bash
./run.sh
```

Open your browser at:
👉 **`http://localhost:8501`**
