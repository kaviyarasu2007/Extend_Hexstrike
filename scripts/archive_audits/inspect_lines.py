with open('/home/unknown/hexstrike-ai/hexstrike_server.py') as f:
    lines = f.readlines()

for idx, l in enumerate(lines):
    if '@app.route("/api/tools/wfuzz"' in l:
        print(f"=== WFUZZ (Line {idx+1}) ===")
        for cl in lines[idx:idx+35]:
            print(cl, end='')
        break

for idx, l in enumerate(lines):
    if 'self.process = subprocess.Popen(' in l:
        print(f"=== POPEN (Line {idx+1}) ===")
        for cl in lines[idx-2:idx+15]:
            print(cl, end='')
        break
