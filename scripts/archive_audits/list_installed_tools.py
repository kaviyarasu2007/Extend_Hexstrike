import json

with open("/mnt/c/Users/kavi/Music/Server/tools_full_audit.json") as f:
    full_audit = json.load(f)

installed = [t for t in full_audit if t["installed"]]
print(f"Total installed tools: {len(installed)}")
for t in installed:
    p_names = [p[0] for p in t["params"]]
    print(f"- {t['tool']:<16} (bin: {t['binary']:<12}) params: {', '.join(p_names)}")
