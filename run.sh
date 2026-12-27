#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

if [ -d ".venv" ]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
fi

echo "[INFO] Launching HexStrike AI Control Center v7.0 on http://localhost:8501 ..."
python3 -m streamlit run app.py --server.port 8501
