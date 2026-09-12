import json

with open("/mnt/c/Users/kavi/Music/Server/tools_full_audit.json") as f:
    full_audit = json.load(f)

audit_map = {item["tool"]: item for item in full_audit}

# Tools from tool_registry.py
registry_tools = [
    "nmap", "rustscan", "masscan",
    "subfinder", "amass", "httpx", "gau", "waybackurls",
    "gobuster", "ffuf", "dirsearch", "feroxbuster", "dirb", "katana", "arjun", "wfuzz",
    "nuclei", "sqlmap", "nikto", "wpscan", "dalfox", "wafw00f",
    "trivy", "prowler", "checkov",
    "hydra", "john", "hashcat", "smbmap"
]

print(f"{'Tool':<15} | {'Installed':<10} | {'Binary':<15} | {'Server Route':<20} | {'Params'}")
print("-" * 90)

for t in registry_tools:
    info = audit_map.get(t)
    if info:
        param_names = [p[0] for p in info["params"]]
        print(f"{t:<15} | {str(info['installed']):<10} | {info['binary']:<15} | {info['route']:<20} | {', '.join(param_names)}")
    else:
        print(f"{t:<15} | NOT FOUND IN SERVER")
