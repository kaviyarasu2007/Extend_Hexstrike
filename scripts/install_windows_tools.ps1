<#
.SYNOPSIS
    Native Windows Security Tool Installer for HexStrike AI Control Center v7.0
.DESCRIPTION
    Installs native Windows binaries via winget, ProjectDiscovery/Go recon tools
    via `go install`, Python web tools via pip into the project .venv, and grabs
    the default dirb common.txt wordlist into data\wordlists\dirb\common.txt.
.NOTES
    Only run on systems you own / for authorized security testing.
    Some tools (e.g., Nmap, SQLMap) may trigger Windows Defender PUA warnings.
#>

$ErrorActionPreference = "Continue"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  HexStrike AI v7.0 - Native Windows Security Tools Installer" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Core winget binaries
$WingetPkgs = @(
    @{ Id = "GoLang.Go";           Name = "Go Toolchain" },
    @{ Id = "Insecure.Nmap";       Name = "Nmap" },
    @{ Id = "AquaSecurity.Trivy";  Name = "Trivy" },
    @{ Id = "OliverBetz.ExifTool"; Name = "ExifTool" }
)

if (Get-Command winget -ErrorAction SilentlyContinue) {
    foreach ($pkg in $WingetPkgs) {
        Write-Host "`n[winget] Installing $($pkg.Name) ($($pkg.Id))..." -ForegroundColor Yellow
        winget install --id $pkg.Id --exact --silent --accept-package-agreements --accept-source-agreements
    }
} else {
    Write-Host "[WARN] winget not found. Install App Installer from Microsoft Store." -ForegroundColor Red
}

# Refresh PATH in current PowerShell session
$MachinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$UserPath    = [Environment]::GetEnvironmentVariable("Path", "User")
$env:Path    = "$MachinePath;$UserPath"

$ExtraDirs = @(
    "C:\Program Files\Go\bin",
    "C:\Program Files (x86)\Nmap",
    "C:\Program Files\Nmap",
    "$env:USERPROFILE\go\bin"
)
foreach ($d in $ExtraDirs) {
    if ((Test-Path $d) -and ($env:Path -notlike "*$d*")) {
        $env:Path = "$env:Path;$d"
    }
}

# 2. Go recon & fuzzing suite
$GoTools = @(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "github.com/projectdiscovery/katana/cmd/katana@latest",
    "github.com/OJ/gobuster/v3@latest",
    "github.com/ffuf/ffuf/v2@latest",
    "github.com/hahwul/dalfox/v2@latest",
    "github.com/lc/gau/v2/cmd/gau@latest",
    "github.com/tomnomnom/waybackurls@latest"
)

$GoExe = (Get-Command go -ErrorAction SilentlyContinue).Source
if (-not $GoExe -and (Test-Path "C:\Program Files\Go\bin\go.exe")) {
    $GoExe = "C:\Program Files\Go\bin\go.exe"
}

if ($GoExe) {
    foreach ($mod in $GoTools) {
        Write-Host "`n[go] Installing $mod..." -ForegroundColor Yellow
        & $GoExe install $mod
    }
    # Ensure Go bin is permanently in User PATH
    $GoBin = & $GoExe env GOPATH
    $GoBinDir = Join-Path $GoBin "bin"
    if ($UserPath -notlike "*$GoBinDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$GoBinDir", "User")
        Write-Host "[PATH] Added $GoBinDir to User PATH" -ForegroundColor Green
    }
} else {
    Write-Host "[WARN] Go binary not found; skipping Go tool installs." -ForegroundColor Red
}

# 3. Python tools inside project .venv (or fallback to python in PATH)
$VenvPy = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    $SysPy = (Get-Command python -ErrorAction SilentlyContinue).Source
    if ($SysPy -and $SysPy -notmatch "WindowsApps") {
        Write-Host "`n[venv] Creating project virtual environment at .venv..." -ForegroundColor Yellow
        & $SysPy -m venv (Join-Path $ProjectRoot ".venv")
    }
}

$PipPy = if (Test-Path $VenvPy) { $VenvPy } else { (Get-Command python -ErrorAction SilentlyContinue).Source }
if ($PipPy) {
    Write-Host "`n[pip] Installing Python security tools (sqlmap, arjun, wafw00f, dirsearch)..." -ForegroundColor Yellow
    & $PipPy -m pip install --upgrade sqlmap arjun wafw00f dirsearch
}

# 4. Default wordlist
$WlDir = Join-Path $ProjectRoot "data\wordlists\dirb"
$WlFile = Join-Path $WlDir "common.txt"
New-Item -ItemType Directory -Force -Path $WlDir | Out-Null
if (-not (Test-Path $WlFile)) {
    Write-Host "`n[wordlist] Downloading dirb common.txt from SecLists..." -ForegroundColor Yellow
    $WlUrl = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"
    try {
        Invoke-WebRequest -Uri $WlUrl -OutFile $WlFile -UseBasicParsing -TimeoutSec 30
        Write-Host "[OK] Saved $WlFile" -ForegroundColor Green
    } catch {
        Write-Host "[WARN] Could not download common.txt: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# 5. Summary check
Write-Host "`n======================================================================" -ForegroundColor Cyan
Write-Host "  TOOL VERIFICATION SUMMARY" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
$CheckTools = @("nmap","trivy","exiftool","subfinder","httpx","nuclei","katana","gobuster","ffuf","dalfox","gau","waybackurls","sqlmap","arjun","wafw00f","dirsearch")
foreach ($t in $CheckTools) {
    $found = Get-Command $t -ErrorAction SilentlyContinue
    if (-not $found -and (Test-Path (Join-Path $ProjectRoot ".venv\Scripts\$t.exe"))) {
        $found = @{ Source = (Join-Path $ProjectRoot ".venv\Scripts\$t.exe") }
    }
    if ($found) {
        Write-Host "  [READY]   $t -> $($found.Source)" -ForegroundColor Green
    } else {
        Write-Host "  [MISSING] $t" -ForegroundColor Red
    }
}
Write-Host "`nRestart your terminal and click 'Rescan Bins' in the HexStrike sidebar." -ForegroundColor Cyan
