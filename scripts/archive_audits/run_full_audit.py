import re
import os
import shutil
import json

server_file = "/home/unknown/hexstrike-ai/hexstrike_server.py"

with open(server_file, "r") as f:
    content = f.read()

# Pattern for endpoints
routes = re.split(r'@app\.route\(["\'](/api/tools/[^"\']+)["\']', content)

tools_info = []

for i in range(1, len(routes), 2):
    route = routes[i]
    body = routes[i+1]
    
    # Get function code up to next route or return jsonify
    func_lines = []
    for line in body.split("\n"):
        func_lines.append(line)
        if "return jsonify" in line or "@app.route" in line:
            if "return jsonify" in line:
                func_lines.append(line)
            break
            
    code = "\n".join(func_lines)
    
    # Extract params.get(...)
    params = re.findall(r'params\.get\(["\']([^"\']+)["\'](?:,\s*([^)]+))?\)', code)
    
    # Extract command lines
    cmd_lines = [l.strip() for l in code.split("\n") if "command" in l and ("=" in l or "+=" in l)]
    
    tool_name = route.replace("/api/tools/", "")
    
    # Infer binary name from first command line
    binary = tool_name
    for cl in cmd_lines:
        m = re.search(r'command\s*=\s*f?["\']([a-zA-Z0-9_\-]+)', cl)
        if m:
            binary = m.group(1)
            break
            
    bin_path = shutil.which(binary)
    
    tools_info.append({
        "tool": tool_name,
        "route": route,
        "binary": binary,
        "installed": bool(bin_path),
        "bin_path": bin_path or "",
        "params": params,
        "cmd_construction": cmd_lines
    })

print(f"Total tool endpoints found: {len(tools_info)}")
installed_count = sum(1 for t in tools_info if t["installed"])
print(f"Installed binaries: {installed_count}/{len(tools_info)}")

with open("/mnt/c/Users/kavi/Music/Server/tools_full_audit.json", "w") as out:
    json.dump(tools_info, out, indent=2)

print("Saved to /mnt/c/Users/kavi/Music/Server/tools_full_audit.json")
