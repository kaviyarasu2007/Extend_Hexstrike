import re
import json

with open('/home/unknown/hexstrike-ai/hexstrike_server.py', 'r', encoding='utf-8', errors='ignore') as f:
    content = f.read()

# Pattern matching tool endpoints
matches = re.finditer(r'@app\.route\(["\'](/api/tools/[a-zA-Z0-9_-]+)["\'][^)]*\)\s*def\s+([a-zA-Z0-9_]+)\(\):', content)

results = {}

for m in matches:
    route = m.group(1)
    tool_name = route.replace('/api/tools/', '')
    start_pos = m.start()
    # Find next route or 2500 chars
    chunk = content[start_pos:start_pos+2500]
    next_route = re.search(r'\n@app\.route', chunk[50:])
    if next_route:
        chunk = chunk[:next_route.start() + 50]
    
    # Extract params.get(...)
    params = re.findall(r'params\.get\(["\']([^"\']+)["\'](?:\s*,\s*([^)]+))?\)', chunk)
    
    # Extract command construction
    cmd_lines = [line.strip() for line in chunk.split('\n') if 'command =' in line or 'command +=' in line]
    
    results[tool_name] = {
        "route": route,
        "params": {p[0]: p[1] if p[1] else 'None' for p in params},
        "command_construction": cmd_lines
    }

with open('/mnt/c/Users/kavi/Music/Server/tools_deep_audit.json', 'w', encoding='utf-8') as out:
    json.dump(results, out, indent=2)

print(f"Audited {len(results)} tool endpoints successfully!")
