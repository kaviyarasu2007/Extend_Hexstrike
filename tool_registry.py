"""
HexStrike Tool Registry & Capabilities Engine
Maps all major security tools, their system binary presence, parameter schemes, and fallback alternatives.
Carefully audited for command construction, CLI flags, and parameter compatibility with HexStrike API v6.0.
"""

from typing import Dict, Any, List, Optional
import shutil

TOOL_CATEGORIES = {
    "🌐 Network & Ports": [
        "nmap",
        "rustscan",
        "masscan"
    ],
    "🔎 Subdomain & Recon": [
        "subfinder",
        "amass",
        "httpx",
        "gau",
        "waybackurls"
    ],
    "📁 Web Discovery & Fuzzing": [
        "gobuster",
        "ffuf",
        "dirsearch",
        "feroxbuster",
        "dirb",
        "katana",
        "arjun",
        "wfuzz",
        "paramspider"
    ],
    "🚨 Vulnerability Assessment": [
        "nuclei",
        "sqlmap",
        "nikto",
        "wpscan",
        "dalfox",
        "wafw00f"
    ],
    "☁️ Cloud & Container": [
        "trivy",
        "prowler",
        "checkov"
    ],
    "🔑 Auth & Hash Testing": [
        "hydra",
        "john",
        "hashcat",
        "smbmap",
        "netexec",
        "enum4linux-ng"
    ],
    "🔍 Forensics & Analysis": [
        "binwalk",
        "exiftool",
        "checksec"
    ]
}

TOOL_METADATA: Dict[str, Dict[str, Any]] = {
    "nmap": {
        "name": "Nmap",
        "binary": "nmap",
        "category": "🌐 Network & Ports",
        "desc": "Network exploration and service/version discovery scanner.",
        "default_args": "-T4 -Pn",
        "needs_ports": True,
        "input_type": "host_or_ip",
        "alternatives": ["rustscan", "masscan"]
    },
    "rustscan": {
        "name": "RustScan",
        "binary": "rustscan",
        "category": "🌐 Network & Ports",
        "desc": "Ultra-fast modern port scanner with adaptive batching.",
        "default_args": "--batch-size 4500",
        "needs_ports": True,
        "input_type": "host_or_ip",
        "alternatives": ["nmap", "masscan"]
    },
    "masscan": {
        "name": "Masscan",
        "binary": "masscan",
        "category": "🌐 Network & Ports",
        "desc": "Asynchronous TCP port scanner for high-volume network sweeps.",
        "default_args": "--rate 1000",
        "needs_ports": True,
        "input_type": "host_or_ip",
        "alternatives": ["nmap", "rustscan"]
    },
    "subfinder": {
        "name": "Subfinder",
        "binary": "subfinder",
        "category": "🔎 Subdomain & Recon",
        "desc": "Fast passive subdomain enumeration tool using curated online sources.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "domain",
        "alternatives": ["amass", "gau", "waybackurls"]
    },
    "amass": {
        "name": "OWASP Amass",
        "binary": "amass",
        "category": "🔎 Subdomain & Recon",
        "desc": "In-depth attack surface mapping and external asset discovery.",
        "default_args": "-passive",
        "needs_ports": False,
        "input_type": "domain",
        "alternatives": ["subfinder", "httpx"]
    },
    "httpx": {
        "name": "HTTPX (ProjectDiscovery)",
        "binary": "httpx",
        "category": "🔎 Subdomain & Recon",
        "desc": "Fast multi-purpose HTTP probe toolkit with tech and status detection.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "domain_or_url",
        "alternatives": ["curl", "nikto"]
    },
    "gau": {
        "name": "GAU (GetAllUrls)",
        "binary": "gau",
        "category": "🔎 Subdomain & Recon",
        "desc": "Fetches known URLs from AlienVault, Wayback, and CommonCrawl.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "domain",
        "alternatives": ["waybackurls", "katana"]
    },
    "waybackurls": {
        "name": "WaybackUrls",
        "binary": "waybackurls",
        "category": "🔎 Subdomain & Recon",
        "desc": "Discovers archived URLs and hidden parameters from Wayback Machine.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "domain",
        "alternatives": ["gau", "katana"]
    },
    "gobuster": {
        "name": "Gobuster",
        "binary": "gobuster",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "High-speed URI and DNS directory brute-forcer.",
        "default_args": "-q",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["ffuf", "feroxbuster", "dirsearch", "dirb"]
    },
    "ffuf": {
        "name": "FFUF",
        "binary": "ffuf",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Blazingly fast web fuzzer written in Go (automatically manages /FUZZ and wordlists).",
        "default_args": "",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["gobuster", "feroxbuster", "wfuzz"]
    },
    "dirsearch": {
        "name": "Dirsearch",
        "binary": "dirsearch",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Advanced command-line tool designed to brute-force web directories.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["gobuster", "ffuf", "feroxbuster"]
    },
    "feroxbuster": {
        "name": "Feroxbuster",
        "binary": "feroxbuster",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Fast, simple, recursive content discovery tool written in Rust.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["gobuster", "ffuf", "dirsearch"]
    },
    "dirb": {
        "name": "DIRB",
        "binary": "dirb",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Classic web content scanner using wordlist lookups.",
        "default_args": "-S",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["gobuster", "ffuf"]
    },
    "katana": {
        "name": "Katana",
        "binary": "katana",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Next-generation crawling and spidering framework.",
        "default_args": "-silent",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["gau", "waybackurls"]
    },
    "arjun": {
        "name": "Arjun",
        "binary": "arjun",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "HTTP parameter discovery suite for finding hidden query parameters.",
        "default_args": "--passive",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["ffuf", "paramspider"]
    },
    "wfuzz": {
        "name": "Wfuzz",
        "binary": "wfuzz",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Flexible web application fuzzer (auto-appends FUZZ keyword).",
        "default_args": "--hc 404",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["ffuf", "gobuster"]
    },
    "paramspider": {
        "name": "ParamSpider",
        "binary": "paramspider",
        "category": "📁 Web Discovery & Fuzzing",
        "desc": "Mining parameters from dark corners of Web Archives.",
        "default_args": "--level high",
        "needs_ports": False,
        "input_type": "domain",
        "alternatives": ["arjun", "gau"]
    },
    "nuclei": {
        "name": "Nuclei",
        "binary": "nuclei",
        "category": "🚨 Vulnerability Assessment",
        "desc": "Fast, template-powered vulnerability scanner with community CVE checks.",
        "default_args": "-severity critical,high,medium",
        "needs_ports": False,
        "input_type": "domain_or_url",
        "alternatives": ["nikto", "dalfox"]
    },
    "sqlmap": {
        "name": "SQLMap",
        "binary": "sqlmap",
        "category": "🚨 Vulnerability Assessment",
        "desc": "Automatic SQL injection detection and database takeover tool.",
        "default_args": "--level=1 --risk=1",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["nuclei"]
    },
    "nikto": {
        "name": "Nikto",
        "binary": "nikto",
        "category": "🚨 Vulnerability Assessment",
        "desc": "Comprehensive web server scanner for outdated files, configs, and plugins.",
        "default_args": "-Tuning 123b",
        "needs_ports": False,
        "input_type": "host_or_url",
        "alternatives": ["nuclei", "wpscan"]
    },
    "wpscan": {
        "name": "WPScan",
        "binary": "wpscan",
        "category": "🚨 Vulnerability Assessment",
        "desc": "WordPress vulnerability scanner (core, plugins, themes, users).",
        "default_args": "--enumerate vp,vt,u",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["nuclei", "nikto"]
    },
    "dalfox": {
        "name": "DalFox",
        "binary": "dalfox",
        "category": "🚨 Vulnerability Assessment",
        "desc": "Powerful parameter analysis and Cross-Site Scripting (XSS) scanner.",
        "default_args": "--skip-bav",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["nuclei"]
    },
    "wafw00f": {
        "name": "WAFW00F",
        "binary": "wafw00f",
        "category": "🚨 Vulnerability Assessment",
        "desc": "Identifies and fingerprints Web Application Firewall (WAF) products.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "url",
        "alternatives": ["httpx", "nmap"]
    },
    "trivy": {
        "name": "Trivy",
        "binary": "trivy",
        "category": "☁️ Cloud & Container",
        "desc": "Vulnerability and misconfiguration scanner for containers and repos.",
        "default_args": "--severity HIGH,CRITICAL",
        "needs_ports": False,
        "input_type": "target",
        "alternatives": ["checkov"]
    },
    "prowler": {
        "name": "Prowler",
        "binary": "prowler",
        "category": "☁️ Cloud & Container",
        "desc": "AWS, GCP, and Azure security assessment and compliance audit tool.",
        "default_args": "--compliance cis",
        "needs_ports": False,
        "input_type": "cloud",
        "alternatives": ["trivy"]
    },
    "checkov": {
        "name": "Checkov",
        "binary": "checkov",
        "category": "☁️ Cloud & Container",
        "desc": "Static code analysis tool for Infrastructure-as-Code (IaC).",
        "default_args": "-d .",
        "needs_ports": False,
        "input_type": "directory",
        "alternatives": ["trivy"]
    },
    "hydra": {
        "name": "THC-Hydra",
        "binary": "hydra",
        "category": "🔑 Auth & Hash Testing",
        "desc": "Fast network authentication cracker supporting numerous protocols.",
        "default_args": "",
        "needs_ports": True,
        "input_type": "host_or_ip",
        "alternatives": ["john", "smbmap", "netexec"]
    },
    "john": {
        "name": "John the Ripper",
        "binary": "john",
        "category": "🔑 Auth & Hash Testing",
        "desc": "Legendary fast password hash recovery tool.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "hash_file",
        "alternatives": ["hashcat"]
    },
    "hashcat": {
        "name": "Hashcat",
        "binary": "hashcat",
        "category": "🔑 Auth & Hash Testing",
        "desc": "World's fastest rule-based and GPU-accelerated hash cracker.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "hash_file",
        "alternatives": ["john"]
    },
    "smbmap": {
        "name": "SMBMap",
        "binary": "smbmap",
        "category": "🔑 Auth & Hash Testing",
        "desc": "Handy SMB share enumeration and permission auditing tool.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "host_or_ip",
        "alternatives": ["nmap", "enum4linux-ng", "netexec"]
    },
    "netexec": {
        "name": "NetExec (CrackMapExec)",
        "binary": "netexec",
        "category": "🔑 Auth & Hash Testing",
        "desc": "Modern swiss army knife for pentesting networks and Active Directory.",
        "default_args": "-u guest -p ''",
        "needs_ports": False,
        "input_type": "host_or_ip",
        "alternatives": ["smbmap", "hydra"]
    },
    "enum4linux-ng": {
        "name": "Enum4Linux-NG",
        "binary": "enum4linux-ng",
        "category": "🔑 Auth & Hash Testing",
        "desc": "Next generation Windows and Samba information gathering tool.",
        "default_args": "-A",
        "needs_ports": False,
        "input_type": "host_or_ip",
        "alternatives": ["smbmap", "netexec"]
    },
    "binwalk": {
        "name": "Binwalk",
        "binary": "binwalk",
        "category": "🔍 Forensics & Analysis",
        "desc": "Fast firmware analysis, extraction, and reverse engineering tool.",
        "default_args": "-B",
        "needs_ports": False,
        "input_type": "target",
        "alternatives": ["checksec"]
    },
    "exiftool": {
        "name": "ExifTool",
        "binary": "exiftool",
        "category": "🔍 Forensics & Analysis",
        "desc": "Read, write, and manipulate image, audio, and PDF metadata.",
        "default_args": "",
        "needs_ports": False,
        "input_type": "target",
        "alternatives": ["binwalk"]
    },
    "checksec": {
        "name": "Checksec",
        "binary": "checksec",
        "category": "🔍 Forensics & Analysis",
        "desc": "Examine binary hardening protections (NX, PIE, Canary, RELRO).",
        "default_args": "",
        "needs_ports": False,
        "input_type": "target",
        "alternatives": ["binwalk"]
    }
}


def format_smart_payload(tool_name: str, raw_target: str, extra_params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Constructs a universal, failsafe payload containing all expected parameter variants
    (target, domain, url, host, file_path, hash_file, binary) so no HexStrike endpoint
    errors with 'Parameter is required' or flag incompatibilities.
    """
    clean_target = raw_target.strip()

    # Formulate URL format
    if clean_target.startswith(("http://", "https://")):
        url_val = clean_target
    else:
        url_val = f"http://{clean_target}"

    # Formulate domain format (strip protocol, port, path)
    domain_val = (
        clean_target.replace("http://", "")
        .replace("https://", "")
        .split("/")[0]
        .split(":")[0]
    )

    # Universal base payload with all synonym keys
    payload: Dict[str, Any] = {
        "target": clean_target,
        "domain": domain_val,
        "url": url_val,
        "host": domain_val,
        "file_path": clean_target,
        "binary": clean_target,
        "use_recovery": True,
        "silent": True,
        "all_sources": False
    }

    # Tool-specific parameter safeguards
    if tool_name == "wfuzz" and "FUZZ" not in payload["url"]:
        payload["url"] = f"{payload['url'].rstrip('/')}/FUZZ"

    if tool_name == "hydra":
        payload.setdefault("service", "ssh")
        payload.setdefault("username", "admin")
        payload.setdefault("password", "password")

    if tool_name == "hashcat":
        payload.setdefault("hash_file", clean_target)
        payload.setdefault("hash_type", "0")
        payload.setdefault("attack_mode", "0")

    if tool_name == "john":
        payload.setdefault("hash_file", clean_target)

    if tool_name == "smbmap":
        payload.setdefault("username", "guest")
        payload.setdefault("password", "")

    if tool_name == "trivy":
        payload.setdefault("scan_type", "image")

    if tool_name == "netexec":
        payload.setdefault("protocol", "smb")

    # Merge extra parameters
    if extra_params:
        for k, v in extra_params.items():
            if v is not None and v != "":
                payload[k] = v

    return payload
