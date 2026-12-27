with open('/home/unknown/hexstrike-ai/hexstrike_server.py') as f:
    lines = f.readlines()

for idx, l in enumerate(lines):
    if 'subprocess.Popen(' in l or 'subprocess.run(' in l or 'subprocess.call(' in l or 'subprocess.check_output(' in l:
        print(f"Line {idx+1}: {l.strip()}")
