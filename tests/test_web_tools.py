import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.tool_registry import format_smart_payload

BASE_URL = "http://localhost:8888"

# Test web fuzzing & vuln assessment tools
test_cases = [
    ("sqlmap", "http://example.com", {"additional_args": "--level=1 --risk=1"}),
    ("dirb", "http://example.com", {"additional_args": "-S"}),
    ("trivy", "alpine", {"scan_type": "image", "additional_args": "--severity HIGH,CRITICAL"}),
    ("exiftool", "/etc/hosts", {}),
    ("checksec", "/bin/ls", {})
]

for tool, target, extra in test_cases:
    payload = format_smart_payload(tool, target, extra)
    print(f"\n[TESTING] {tool.upper()} -> '{target}'")
    try:
        t0 = time.time()
        r = requests.post(f"{BASE_URL}/api/tools/{tool}", json=payload, timeout=20)
        elapsed = time.time() - t0
        if r.status_code == 200:
            data = r.json()
            ret = data.get("return_code", 0)
            status_str = "SUCCESS" if ret == 0 else f"EXIT CODE {ret}"
            stdout_sample = (data.get("stdout") or "")[:120].replace("\n", " ")
            print(f"  --> {r.status_code} ({status_str}) in {elapsed:.2f}s | {stdout_sample}")
        else:
            print(f"  --> HTTP {r.status_code} | {r.text[:120]}")
    except Exception as e:
        print(f"  --> {e}")
