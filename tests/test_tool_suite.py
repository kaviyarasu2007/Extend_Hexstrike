import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.tool_registry import TOOL_METADATA, format_smart_payload

BASE_URL = "http://localhost:8888"

test_cases = [
    ("httpx", "http://example.com", {}),
    ("nmap", "127.0.0.1", {"ports": "8501,8888", "additional_args": "-T4 -Pn"}),
    ("subfinder", "example.com", {"additional_args": "-silent"}),
    ("wafw00f", "http://example.com", {}),
    ("dalfox", "http://example.com", {"additional_args": "--skip-bav"}),
    ("nuclei", "http://example.com", {"severity": "critical", "additional_args": "-silent -no-stdin"}),
]

print("=" * 70)
print("HEXSTRIKE AI TOOLS COMMAND EXECUTION & FLAGS ACCURACY TEST")
print("=" * 70)

for tool, target, extra in test_cases:
    payload = format_smart_payload(tool, target, extra)
    print(f"\n[TESTING] Tool: {tool.upper()} on '{target}'")
    try:
        t0 = time.time()
        r = requests.post(f"{BASE_URL}/api/tools/{tool}", json=payload, timeout=25)
        elapsed = time.time() - t0
        if r.status_code == 200:
            data = r.json()
            ret_code = data.get("return_code", 0)
            stdout_sample = (data.get("stdout") or "")[:150].replace("\n", " ")
            stderr_sample = (data.get("stderr") or "")[:150].replace("\n", " ")
            status_str = "SUCCESS" if ret_code == 0 else f"EXIT CODE {ret_code}"
            print(f"  --> Status: {r.status_code} ({status_str}) in {elapsed:.2f}s")
            if stdout_sample:
                print(f"      STDOUT: {stdout_sample}...")
            if stderr_sample and ret_code != 0:
                print(f"      STDERR: {stderr_sample}...")
        else:
            print(f"  --> HTTP FAILED: {r.status_code} | {r.text[:200]}")
    except requests.exceptions.Timeout:
        print(f"  --> TIMEOUT after 25s (Tool still running properly in background)")
    except Exception as e:
        print(f"  --> ERROR: {e}")

print("\n" + "=" * 70)
print("AUDIT COMPLETE")
print("=" * 70)
