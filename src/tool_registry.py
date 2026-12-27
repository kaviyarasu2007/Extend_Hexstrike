"""
HexStrike Tool Registry & Dynamic Endpoint Catalog.
Combines 35 richly described curated modules with the full 90-endpoint server catalog
from data/tools_catalog.json for token-efficient lazy discovery.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from src.config import get_config

TOOL_CATEGORIES: Dict[str, List[str]] = {
    "Network & Ports": ["nmap", "rustscan", "masscan"],
    "Subdomain & Recon": ["subfinder", "amass", "httpx", "gau", "waybackurls"],
    "Web Discovery & Fuzzing": [
        "gobuster", "ffuf", "dirsearch", "feroxbuster", "dirb",
        "katana", "arjun", "wfuzz", "paramspider",
    ],
    "Vulnerability Assessment": ["nuclei", "sqlmap", "nikto", "wpscan", "dalfox", "wafw00f"],
    "Cloud & Container": ["trivy", "prowler", "checkov"],
    "Auth & Hash Testing": ["hydra", "john", "hashcat", "smbmap", "netexec", "enum4linux-ng"],
    "Forensics & Analysis": ["binwalk", "exiftool", "checksec"],
}

TOOL_METADATA: Dict[str, Dict[str, Any]] = {
    "nmap": {"name": "Nmap", "binary": "nmap", "category": "Network & Ports", "desc": "Network exploration and service/version discovery scanner.", "default_args": "-T4 -Pn", "needs_ports": True, "input_type": "host_or_ip", "alternatives": ["rustscan", "masscan"]},
    "rustscan": {"name": "RustScan", "binary": "rustscan", "category": "Network & Ports", "desc": "Ultra-fast modern port scanner with adaptive batching.", "default_args": "--batch-size 4500", "needs_ports": True, "input_type": "host_or_ip", "alternatives": ["nmap", "masscan"]},
    "masscan": {"name": "Masscan", "binary": "masscan", "category": "Network & Ports", "desc": "Asynchronous TCP port scanner for high-volume network sweeps.", "default_args": "--rate 1000", "needs_ports": True, "input_type": "host_or_ip", "alternatives": ["nmap", "rustscan"]},
    "subfinder": {"name": "Subfinder", "binary": "subfinder", "category": "Subdomain & Recon", "desc": "Fast passive subdomain enumeration using curated online sources.", "default_args": "", "needs_ports": False, "input_type": "domain", "alternatives": ["amass", "gau", "waybackurls"]},
    "amass": {"name": "OWASP Amass", "binary": "amass", "category": "Subdomain & Recon", "desc": "Attack surface mapping and external asset discovery.", "default_args": "-passive", "needs_ports": False, "input_type": "domain", "alternatives": ["subfinder", "httpx"]},
    "httpx": {"name": "HTTPX", "binary": "httpx", "category": "Subdomain & Recon", "desc": "Fast HTTP probe toolkit with status and technology detection.", "default_args": "", "needs_ports": False, "input_type": "domain_or_url", "alternatives": ["nikto", "wafw00f"]},
    "gau": {"name": "GAU", "binary": "gau", "category": "Subdomain & Recon", "desc": "Fetches known URLs from AlienVault, Wayback, and CommonCrawl.", "default_args": "", "needs_ports": False, "input_type": "domain", "alternatives": ["waybackurls", "katana"]},
    "waybackurls": {"name": "WaybackUrls", "binary": "waybackurls", "category": "Subdomain & Recon", "desc": "Discovers archived URLs and parameters from Wayback Machine.", "default_args": "", "needs_ports": False, "input_type": "domain", "alternatives": ["gau", "katana"]},
    "gobuster": {"name": "Gobuster", "binary": "gobuster", "category": "Web Discovery & Fuzzing", "desc": "High-speed URI and DNS directory brute-forcer.", "default_args": "-q", "needs_ports": False, "input_type": "url", "alternatives": ["ffuf", "feroxbuster", "dirsearch", "dirb"]},
    "ffuf": {"name": "FFUF", "binary": "ffuf", "category": "Web Discovery & Fuzzing", "desc": "Fast Go web fuzzer with flexible filtering.", "default_args": "", "needs_ports": False, "input_type": "url", "alternatives": ["gobuster", "feroxbuster", "wfuzz"]},
    "dirsearch": {"name": "Dirsearch", "binary": "dirsearch", "category": "Web Discovery & Fuzzing", "desc": "Command-line web directory brute-forcer.", "default_args": "", "needs_ports": False, "input_type": "url", "alternatives": ["gobuster", "ffuf", "feroxbuster"]},
    "feroxbuster": {"name": "Feroxbuster", "binary": "feroxbuster", "category": "Web Discovery & Fuzzing", "desc": "Fast recursive content discovery written in Rust.", "default_args": "", "needs_ports": False, "input_type": "url", "alternatives": ["gobuster", "ffuf", "dirsearch"]},
    "dirb": {"name": "DIRB", "binary": "dirb", "category": "Web Discovery & Fuzzing", "desc": "Classic web content scanner using wordlist lookups.", "default_args": "-S", "needs_ports": False, "input_type": "url", "alternatives": ["gobuster", "ffuf"]},
    "katana": {"name": "Katana", "binary": "katana", "category": "Web Discovery & Fuzzing", "desc": "Next-generation crawling and spidering framework.", "default_args": "-silent", "needs_ports": False, "input_type": "url", "alternatives": ["gau", "waybackurls"]},
    "arjun": {"name": "Arjun", "binary": "arjun", "category": "Web Discovery & Fuzzing", "desc": "HTTP parameter discovery suite.", "default_args": "--passive", "needs_ports": False, "input_type": "url", "alternatives": ["ffuf", "paramspider"]},
    "wfuzz": {"name": "Wfuzz", "binary": "wfuzz", "category": "Web Discovery & Fuzzing", "desc": "Flexible web fuzzer (auto-appends FUZZ keyword).", "default_args": "--hc 404", "needs_ports": False, "input_type": "url", "alternatives": ["ffuf", "gobuster"]},
    "paramspider": {"name": "ParamSpider", "binary": "paramspider", "category": "Web Discovery & Fuzzing", "desc": "Mines parameters from web archives.", "default_args": "--level high", "needs_ports": False, "input_type": "domain", "alternatives": ["arjun", "gau"]},
    "nuclei": {"name": "Nuclei", "binary": "nuclei", "category": "Vulnerability Assessment", "desc": "Template-powered CVE and vulnerability scanner.", "default_args": "-severity critical,high,medium", "needs_ports": False, "input_type": "domain_or_url", "alternatives": ["nikto", "dalfox"]},
    "sqlmap": {"name": "SQLMap", "binary": "sqlmap", "category": "Vulnerability Assessment", "desc": "Automated SQL injection detection tool.", "default_args": "--level=1 --risk=1", "needs_ports": False, "input_type": "url", "alternatives": ["nuclei"]},
    "nikto": {"name": "Nikto", "binary": "nikto", "category": "Vulnerability Assessment", "desc": "Web server scanner for outdated files and misconfigurations.", "default_args": "-Tuning 123b", "needs_ports": False, "input_type": "host_or_url", "alternatives": ["nuclei", "wpscan"]},
    "wpscan": {"name": "WPScan", "binary": "wpscan", "category": "Vulnerability Assessment", "desc": "WordPress vulnerability scanner.", "default_args": "--enumerate vp,vt,u", "needs_ports": False, "input_type": "url", "alternatives": ["nuclei", "nikto"]},
    "dalfox": {"name": "DalFox", "binary": "dalfox", "category": "Vulnerability Assessment", "desc": "Parameter analysis and XSS scanner.", "default_args": "--skip-bav", "needs_ports": False, "input_type": "url", "alternatives": ["nuclei"]},
    "wafw00f": {"name": "WAFW00F", "binary": "wafw00f", "category": "Vulnerability Assessment", "desc": "Fingerprints Web Application Firewall products.", "default_args": "", "needs_ports": False, "input_type": "url", "alternatives": ["httpx", "nmap"]},
    "trivy": {"name": "Trivy", "binary": "trivy", "category": "Cloud & Container", "desc": "Container, filesystem, and IaC vulnerability scanner.", "default_args": "--severity HIGH,CRITICAL", "needs_ports": False, "input_type": "target", "alternatives": ["checkov"]},
    "prowler": {"name": "Prowler", "binary": "prowler", "category": "Cloud & Container", "desc": "AWS, GCP, and Azure security compliance audit tool.", "default_args": "--compliance cis", "needs_ports": False, "input_type": "cloud", "alternatives": ["trivy"]},
    "checkov": {"name": "Checkov", "binary": "checkov", "category": "Cloud & Container", "desc": "Static code analysis for Infrastructure-as-Code.", "default_args": "-d .", "needs_ports": False, "input_type": "directory", "alternatives": ["trivy"]},
    "hydra": {"name": "THC-Hydra", "binary": "hydra", "category": "Auth & Hash Testing", "desc": "Network login brute-forcer supporting many protocols.", "default_args": "", "needs_ports": True, "input_type": "host_or_ip", "alternatives": ["netexec", "smbmap"]},
    "john": {"name": "John the Ripper", "binary": "john", "category": "Auth & Hash Testing", "desc": "Fast password hash recovery tool.", "default_args": "", "needs_ports": False, "input_type": "hash_file", "alternatives": ["hashcat"]},
    "hashcat": {"name": "Hashcat", "binary": "hashcat", "category": "Auth & Hash Testing", "desc": "GPU-accelerated rule-based hash cracker.", "default_args": "", "needs_ports": False, "input_type": "hash_file", "alternatives": ["john"]},
    "smbmap": {"name": "SMBMap", "binary": "smbmap", "category": "Auth & Hash Testing", "desc": "SMB share enumeration and permission auditing.", "default_args": "", "needs_ports": False, "input_type": "host_or_ip", "alternatives": ["netexec", "enum4linux-ng"]},
    "netexec": {"name": "NetExec", "binary": "netexec", "category": "Auth & Hash Testing", "desc": "Network and Active Directory pentesting swiss army knife.", "default_args": "-u guest -p ''", "needs_ports": False, "input_type": "host_or_ip", "alternatives": ["smbmap", "enum4linux-ng"]},
    "enum4linux-ng": {"name": "Enum4Linux-NG", "binary": "enum4linux-ng", "category": "Auth & Hash Testing", "desc": "Next-generation Windows/Samba enumeration tool.", "default_args": "-A", "needs_ports": False, "input_type": "host_or_ip", "alternatives": ["smbmap", "netexec"]},
    "binwalk": {"name": "Binwalk", "binary": "binwalk", "category": "Forensics & Analysis", "desc": "Firmware analysis and extraction tool.", "default_args": "-B", "needs_ports": False, "input_type": "target", "alternatives": ["checksec", "exiftool"]},
    "exiftool": {"name": "ExifTool", "binary": "exiftool", "category": "Forensics & Analysis", "desc": "Read and inspect image, audio, and document metadata.", "default_args": "", "needs_ports": False, "input_type": "target", "alternatives": ["binwalk"]},
    "checksec": {"name": "Checksec", "binary": "checksec", "category": "Forensics & Analysis", "desc": "Inspect binary hardening protections (NX, PIE, Canary, RELRO).", "default_args": "", "needs_ports": False, "input_type": "target", "alternatives": ["binwalk"]},
}

_CATALOG_CACHE: Optional[List[Dict[str, Any]]] = None


def load_full_catalog() -> List[Dict[str, Any]]:
    """Load the compact 90-endpoint server catalog from data/tools_catalog.json."""
    global _CATALOG_CACHE
    if _CATALOG_CACHE is not None:
        return _CATALOG_CACHE
    cfg = get_config()
    if cfg.catalog_file.is_file():
        try:
            data = json.loads(cfg.catalog_file.read_text(encoding="utf-8-sig"))
            if isinstance(data, list):
                _CATALOG_CACHE = data
                return _CATALOG_CACHE
        except (OSError, json.JSONDecodeError):
            pass
    _CATALOG_CACHE = [
        {"tool": k, "route": f"/api/tools/{k}", "binary": v["binary"], "params": ["target"]}
        for k, v in TOOL_METADATA.items()
    ]
    return _CATALOG_CACHE


def search_catalog(query: str = "", limit: int = 20) -> List[Dict[str, Any]]:
    """Token-efficient lazy search across all 90 HexStrike server endpoints."""
    q = (query or "").strip().lower()
    catalog = load_full_catalog()
    matches: List[Dict[str, Any]] = []
    for item in catalog:
        t_name = str(item.get("tool", ""))
        meta = TOOL_METADATA.get(t_name, {})
        haystack = f"{t_name} {meta.get('category', '')} {meta.get('desc', '')}".lower()
        if not q or q in haystack:
            matches.append({
                "tool": t_name,
                "route": item.get("route", f"/api/tools/{t_name}"),
                "category": meta.get("category", "Extended"),
                "desc": meta.get("desc", f"HexStrike endpoint for {t_name}"),
                "params": item.get("params", []),
            })
        if len(matches) >= limit:
            break
    return matches


def describe_tool(tool_name: str) -> Optional[Dict[str, Any]]:
    """Return full parameter & metadata schema for a single tool on demand."""
    key = (tool_name or "").strip().lower()
    meta = TOOL_METADATA.get(key)
    for item in load_full_catalog():
        if str(item.get("tool", "")).lower() == key:
            return {
                "tool": key,
                "route": item.get("route", f"/api/tools/{key}"),
                "binary": item.get("binary", key),
                "params": item.get("params", []),
                "category": meta.get("category", "Extended") if meta else "Extended",
                "desc": meta.get("desc", "") if meta else "",
                "default_args": meta.get("default_args", "") if meta else "",
                "alternatives": meta.get("alternatives", []) if meta else [],
            }
    if meta:
        return {"tool": key, "route": f"/api/tools/{key}", **meta}
    return None


def format_smart_payload(
    tool_name: str,
    raw_target: str,
    extra_params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct a universal, failsafe payload for any HexStrike tool endpoint."""
    clean_target = raw_target.strip()
    url_val = clean_target if clean_target.startswith(("http://", "https://")) else f"http://{clean_target}"
    domain_val = (
        clean_target.replace("http://", "")
        .replace("https://", "")
        .split("/")[0]
        .split(":")[0]
    )

    payload: Dict[str, Any] = {
        "target": clean_target,
        "domain": domain_val,
        "url": url_val,
        "host": domain_val,
        "file_path": clean_target,
        "binary": clean_target,
        "use_recovery": True,
        "silent": True,
        "all_sources": False,
    }

    t = tool_name.strip().lower()
    if t == "wfuzz" and "FUZZ" not in payload["url"]:
        payload["url"] = f"{payload['url'].rstrip('/')}/FUZZ"
    elif t == "hydra":
        payload.setdefault("service", "ssh")
        payload.setdefault("username", "admin")
        payload.setdefault("password", "password")
    elif t == "hashcat":
        payload.setdefault("hash_file", clean_target)
        payload.setdefault("hash_type", "0")
        payload.setdefault("attack_mode", "0")
    elif t == "john":
        payload.setdefault("hash_file", clean_target)
    elif t == "smbmap":
        payload.setdefault("username", "guest")
        payload.setdefault("password", "")
    elif t == "trivy":
        payload.setdefault("scan_type", "image")
    elif t == "netexec":
        payload.setdefault("protocol", "smb")

    if extra_params:
        for k, v in extra_params.items():
            if v is not None and v != "":
                payload[k] = v

    return payload
