import shutil
import os

server_file = "/home/unknown/hexstrike-ai/hexstrike_server.py"
backup_file = "/home/unknown/hexstrike-ai/hexstrike_server.py.bak"

if not os.path.exists(backup_file):
    shutil.copy2(server_file, backup_file)
    print(f"Created backup at {backup_file}")

with open(server_file, "r") as f:
    code = f.read()

# 1. Patch Popen in EnhancedCommandExecutor
old_popen = """            self.process = subprocess.Popen(
                self.command,
                shell=True,
                stdout=subprocess.PIPE,"""

new_popen = """            self.process = subprocess.Popen(
                self.command,
                shell=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,"""

if old_popen in code:
    code = code.replace(old_popen, new_popen)
    print("Patched EnhancedCommandExecutor Popen")
else:
    print("EnhancedCommandExecutor Popen already patched or not found")

# 2. Patch Popen in ProcessManager
old_pm = """            process = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,"""

new_pm = """            process = subprocess.Popen(
                command,
                shell=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,"""

if old_pm in code:
    code = code.replace(old_pm, new_pm)
    print("Patched ProcessManager Popen")
else:
    print("ProcessManager Popen already patched or not found")

# 3. Patch httpx endpoint
old_httpx = """        command = f"httpx -l {target} -t {threads}\""""
new_httpx = """        if os.path.isfile(target):
            command = f"httpx -l {target} -t {threads}"
        else:
            command = f"httpx -u {target} -t {threads}\""""

if old_httpx in code:
    code = code.replace(old_httpx, new_httpx)
    print("Patched httpx endpoint")
else:
    print("httpx endpoint already patched or not found")

# 4. Patch wfuzz endpoint
old_wfuzz = """        command = f"wfuzz -w {wordlist} '{url}'\""""
new_wfuzz = """        if "FUZZ" not in url:
            url = f"{url.rstrip('/')}/FUZZ"
        command = f"wfuzz -w {wordlist} '{url}'\""""

if old_wfuzz in code:
    code = code.replace(old_wfuzz, new_wfuzz)
    print("Patched wfuzz endpoint")
else:
    print("wfuzz endpoint already patched or not found")

with open(server_file, "w") as f:
    f.write(code)

print("Saved changes to hexstrike_server.py")
