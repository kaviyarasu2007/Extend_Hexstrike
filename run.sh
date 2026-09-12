#!/bin/bash
# HexStrike AI Control Center - Linux/WSL Launcher
echo "======================================================================"
echo "          HexStrike AI - Radiant Offensive Control Center"
echo "======================================================================"

# Determine directory
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

# Activate venv if test or .venv exists
if [ -d "test" ]; then
    source test/bin/activate
elif [ -d ".venv" ]; then
    source .venv/bin/activate
fi

echo "[INFO] Starting Streamlit Dashboard..."
streamlit run app.py --server.port 8501
