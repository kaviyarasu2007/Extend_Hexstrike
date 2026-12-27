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
    pattern = rf'(@app\.route\(["\']/api/tools/{t}["\'].*?def \w+\(\):.*?\n\s+return jsonify\(result\))'
    m = re.search(pattern, content, re.DOTALL)
    if m:
        code = m.group(1)
        print(f"==================== {t.upper()} ====================")
        lines = code.split("\n")
        for l in lines:
            # Skip docstrings
            if '"""' in l or (len(l.strip()) > 0 and l.strip().startswith("#")):
                continue
            if any(k in l for k in ["command", "params.get", "if ", "elif ", "else:"]):
                print("  ", l.strip())
        print()
    else:
        print(f"NOT MATCHED: {t}")
