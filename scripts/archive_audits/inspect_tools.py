with open('/home/unknown/hexstrike-ai/hexstrike_server.py') as f:
    lines = f.readlines()

tools_to_check = ['nmap', 'gobuster', 'nuclei', 'sqlmap', 'nikto', 'ffuf', 'amass', 'subfinder', 'httpx', 'dirsearch', 'feroxbuster', 'dirb', 'katana', 'gau', 'waybackurls', 'wpscan', 'dalfox', 'wafw00f', 'trivy', 'hydra', 'smbmap']

for t in tools_to_check:
    for idx, l in enumerate(lines):
        if f'@app.route("/api/tools/{t}"' in l:
            print(f"=== {t.upper()} (Line {idx+1}) ===")
            for chunk in lines[idx:idx+45]:
                if any(k in chunk for k in ['def ', 'command =', 'command +=', 'params.get']):
                    print("  ", chunk.strip())
            print()
