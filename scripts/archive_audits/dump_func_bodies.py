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
    pattern = rf'@app\.route\(["\']/api/tools/{t}["\'].*?\ndef\s+(\w+)\(\):.*?(result\s*=\s*execute_command\(command\)|result\s*=\s*run_command\(command\)|return jsonify)'
    m = re.search(pattern, content, re.DOTALL)
    if m:
        func_body = m.group(0)
        print(f"==================== {t.upper()} ====================")
        for l in func_body.split("\n"):
            if any(k in l for k in ["command", "params.get", "if not", "@app.route", "def "]):
                print("  ", l.strip())
        print()
    else:
        print(f"NOT FOUND: {t}")
