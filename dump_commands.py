import re

with open("/home/unknown/hexstrike-ai/hexstrike_server.py") as f:
    content = f.read()

registry_tools = [
    "nmap", "rustscan", "masscan",
    "subfinder", "amass", "httpx", "gau", "waybackurls",
    "gobuster", "ffuf", "dirsearch", "feroxbuster", "dirb", "katana", "arjun", "wfuzz",
    "nuclei", "sqlmap", "nikto", "wpscan", "dalfox", "wafw00f",
    "trivy", "prowler", "checkov",
    "hydra", "john", "hashcat", "smbmap"
]

for t in registry_tools:
    pattern = rf'(@app\.route\(["\']/api/tools/{t}["\'].*?def \w+\(\):.*?(?:return jsonify|\n@app\.route))'
    m = re.search(pattern, content, re.DOTALL)
    if m:
        code = m.group(1)
        print(f"==================================================")
        print(f"TOOL: {t.upper()}")
        print(f"==================================================")
        # Print lines that define command or process args
        for l in code.split("\n"):
            if any(k in l for k in ["params.get", "command", "if not ", "return jsonify"]):
                print("  ", l.strip())
        print()
    else:
        print(f"MISSING HANDLER FOR: {t}")
