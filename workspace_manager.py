"""
Target & Scope Workspace Manager for HexStrike
Enterprise-grade target portfolio management, scope definition, and policy enforcement.
Features:
- CIDR & IP subnet containment checks (IPv4 & IPv6)
- Accurate domain & subdomain hierarchy resolution (no substring false positives)
- Wildcard pattern matching (*.gov, *.internal)
- URL, port, and path stripping to isolate clean network targets
- Automated Cloud Metadata & SSRF safeguards (169.254.169.254, metadata.google.internal)
- Atomic file persistence with corrupted JSON backup protection
- Full CRUD operations, bulk import/export (JSON/CSV), and real-time statistics
"""

import os
import re
import csv
import json
import uuid
import fnmatch
import tempfile
import ipaddress
from io import StringIO
from datetime import datetime
from urllib.parse import urlparse
from typing import List, Dict, Any, Tuple, Optional, Union

# Anchored directly to current directory to avoid CWD discrepancies
DEFAULT_TARGETS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "targets.json")

# Default starter profiles
DEFAULT_PROFILES = [
    {
        "id": "target-local-qa",
        "name": "Local Dashboard QA",
        "target": "127.0.0.1",
        "scope_type": "In-Scope",
        "ports": "8501,8888",
        "notes": "Streamlit Control Center (:8501) and HexStrike AI Server (:8888)",
        "tags": ["local", "qa", "whitebox"],
        "created_at": "2026-09-01T00:00:00"
    },
    {
        "id": "target-example-test",
        "name": "Example Web Target",
        "target": "example.com",
        "scope_type": "In-Scope",
        "ports": "80,443",
        "notes": "Public IANA example domain for safe workflow verification",
        "tags": ["web", "recon", "external"],
        "created_at": "2026-09-01T00:00:00"
    }
]

# Sensitive cloud metadata endpoints that should trigger alerts/blocks
CLOUD_METADATA_IPS = {
    "169.254.169.254",   # AWS / GCP / Azure / OpenStack IMDS
    "169.254.169.250",   # Azure WireServer
    "169.254.169.251",   # Azure HostGAPlugin
    "100.100.100.200",   # Alibaba Cloud IMDS
    "fd00:ec2::254",     # AWS IPv6 IMDS
}
CLOUD_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
    "imds.amazonaws.com"
}


# ============================================================================
# HELPER FUNCTIONS: TARGET NORMALIZATION & MATCHING
# ============================================================================

def extract_host_or_ip(raw: str) -> str:
    """
    Isolate pure hostname, domain, IP, or CIDR from any URL, host:port, or decorated string.
    Examples:
      'https://api.example.com:8443/v1/users?q=1' -> 'api.example.com'
      'http://[::1]:8080/test'                     -> '::1'
      '192.168.1.1:80'                             -> '192.168.1.1'
      '10.0.0.0/24'                                -> '10.0.0.0/24'
    """
    if not raw:
        return ""
    clean = raw.strip()

    # Prepend scheme if missing but looks like URL with scheme
    if "://" in clean:
        parsed = urlparse(clean)
        host = parsed.hostname or ""
        return host.strip().lower()

    # Handle CIDR notations directly (do not split by /)
    if re.match(r"^[\d\.:a-fA-F]+/\d+$", clean):
        return clean.lower()

    # Strip any paths or queries if entered as domain.com/path
    if "/" in clean and not clean.startswith("/"):
        clean = clean.split("/")[0]

    # Handle IPv6 brackets [::1]:port
    if clean.startswith("[") and "]" in clean:
        end_idx = clean.index("]")
        return clean[1:end_idx].strip().lower()

    # Strip port if host:port (IPv4 or domain)
    if ":" in clean and clean.count(":") == 1:
        clean = clean.split(":")[0]

    return clean.strip().lower()


def parse_ip_or_network(value: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address, ipaddress.IPv4Network, ipaddress.IPv6Network]]:
    """Convert string to IP Address or IP Network object, or None if domain/invalid."""
    clean = value.strip()
    try:
        if "/" in clean:
            return ipaddress.ip_network(clean, strict=False)
        return ipaddress.ip_address(clean)
    except ValueError:
        return None


def check_ip_scope_match(target_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address, ipaddress.IPv4Network, ipaddress.IPv6Network],
                         rule_str: str) -> bool:
    """Evaluate whether target_obj matches rule_str (IP or CIDR network)."""
    rule_obj = parse_ip_or_network(rule_str)
    if not rule_obj:
        return False

    # Target is single IP Address
    if isinstance(target_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        if isinstance(rule_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return target_obj == rule_obj
        if isinstance(rule_obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return target_obj in rule_obj

    # Target is CIDR Network
    if isinstance(target_obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        if isinstance(rule_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return rule_obj in target_obj
        if isinstance(rule_obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return target_obj.overlaps(rule_obj)

    return False


def check_domain_scope_match(target_host: str, rule_host: str) -> bool:
    """
    Check if target_host matches rule_host using exact match, subdomain hierarchy, or wildcards.
    NEVER allows parent domains to falsely match restricted subdomains!
    Examples:
      target='sub.example.com', rule='example.com' -> True (subdomain of rule)
      target='example.com', rule='sub.example.com' -> False (parent is NOT restricted)
      target='example.com', rule='restricted-example.com' -> False (no substring collision)
      target='admin.corp.internal', rule='*.corp.internal' -> True (wildcard match)
    """
    t = target_host.lower().strip()
    r = rule_host.lower().strip()

    if not t or not r:
        return False

    # Exact match
    if t == r:
        return True

    # Wildcard pattern (e.g. *.corp.internal or test-*.domain.com)
    if "*" in r:
        if fnmatch.fnmatch(t, r):
            return True

    # Rule is a domain and target is a subdomain of that domain
    # e.g. target='api.example.com', rule='example.com' -> True
    if t.endswith("." + r):
        return True

    return False


# ============================================================================
# MAIN WORKSPACE MANAGER CLASS
# ============================================================================

class WorkspaceManager:
    def __init__(self, file_path: Optional[str] = None):
        self.file_path = file_path or DEFAULT_TARGETS_FILE
        self._ensure_file_exists()

    def _ensure_file_exists(self):
        """Create targets file if not present."""
        if not os.path.exists(self.file_path):
            self.save_targets(DEFAULT_PROFILES)

    def load_targets(self) -> List[Dict[str, Any]]:
        """
        Safely load targets from JSON file.
        Preserves corrupted files with a timestamped backup instead of wiping them.
        """
        if not os.path.exists(self.file_path):
            return DEFAULT_PROFILES.copy()

        try:
            with open(self.file_path, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if not content:
                    return DEFAULT_PROFILES.copy()
                data = json.loads(content)
                if isinstance(data, list):
                    return data
                return DEFAULT_PROFILES.copy()
        except json.JSONDecodeError:
            # Backup corrupted file so user data is not lost!
            bak_path = f"{self.file_path}.corrupt.{int(datetime.now().timestamp())}"
            try:
                import shutil
                shutil.copy2(self.file_path, bak_path)
            except Exception:
                pass
            return DEFAULT_PROFILES.copy()
        except Exception:
            return DEFAULT_PROFILES.copy()

    def save_targets(self, targets: List[Dict[str, Any]]) -> bool:
        """
        Atomic persistence to prevent file truncation or corruption during crash/kill.
        Writes to a temporary file first, then atomically replaces the target file.
        """
        target_dir = os.path.dirname(os.path.abspath(self.file_path)) or "."
        os.makedirs(target_dir, exist_ok=True)

        tmp_file = None
        try:
            # Write to temp file in same directory for atomic replace
            with tempfile.NamedTemporaryFile("w", dir=target_dir, delete=False, encoding="utf-8") as f:
                json.dump(targets, f, indent=2, ensure_ascii=False)
                tmp_file = f.name

            # Atomic replace
            os.replace(tmp_file, self.file_path)
            return True
        except Exception:
            if tmp_file and os.path.exists(tmp_file):
                try:
                    os.remove(tmp_file)
                except Exception:
                    pass
            return False

    def get_target(self, target_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve target profile by ID."""
        for t in self.load_targets():
            if t.get("id") == target_id:
                return t
        return None

    def add_target(
        self,
        name: str,
        target: str,
        scope_type: str = "In-Scope",
        ports: str = "",
        notes: str = "",
        tags: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """Register a new target profile."""
        targets = self.load_targets()
        new_entry = {
            "id": f"target-{uuid.uuid4().hex[:8]}",
            "name": name.strip() or "Unnamed Target",
            "target": target.strip(),
            "scope_type": scope_type,
            "ports": ports.strip(),
            "notes": notes.strip(),
            "tags": [t.strip() for t in (tags or []) if t.strip()],
            "created_at": datetime.now().isoformat()
        }
        targets.append(new_entry)
        self.save_targets(targets)
        return new_entry

    def update_target(self, target_id: str, **updates) -> Optional[Dict[str, Any]]:
        """Update existing target fields by ID."""
        targets = self.load_targets()
        updated_target = None
        for t in targets:
            if t.get("id") == target_id:
                for k, v in updates.items():
                    if k in ["name", "target", "scope_type", "ports", "notes"]:
                        t[k] = str(v).strip()
                    elif k == "tags" and isinstance(v, list):
                        t[k] = [tag.strip() for tag in v if tag.strip()]
                t["updated_at"] = datetime.now().isoformat()
                updated_target = t
                break

        if updated_target:
            self.save_targets(targets)
        return updated_target

    def delete_target(self, target_id: str) -> bool:
        """Delete target profile by ID."""
        targets = self.load_targets()
        filtered = [t for t in targets if t.get("id") != target_id]
        if len(filtered) != len(targets):
            self.save_targets(filtered)
            return True
        return False

    def toggle_scope(self, target_id: str) -> Optional[Dict[str, Any]]:
        """Quick 1-click toggle between In-Scope and Out-of-Scope (Restricted)."""
        target = self.get_target(target_id)
        if not target:
            return None
        current_scope = target.get("scope_type", "In-Scope")
        new_scope = "Out-of-Scope (Restricted)" if current_scope == "In-Scope" else "In-Scope"
        return self.update_target(target_id, scope_type=new_scope)

    def search_targets(
        self,
        query: str = "",
        scope_type: Optional[str] = None,
        tag: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Search and filter registered targets."""
        targets = self.load_targets()
        results = []
        q = query.lower().strip()

        for t in targets:
            # Scope filter
            if scope_type and scope_type != "All" and t.get("scope_type") != scope_type:
                continue

            # Tag filter
            if tag and tag != "All" and tag not in t.get("tags", []):
                continue

            # Query filter (matches name, target, notes, or tags)
            if q:
                in_name = q in t.get("name", "").lower()
                in_target = q in t.get("target", "").lower()
                in_notes = q in t.get("notes", "").lower()
                in_tags = any(q in tag_item.lower() for tag_item in t.get("tags", []))
                if not (in_name or in_target or in_notes or in_tags):
                    continue

            results.append(t)
        return results

    def bulk_add_targets(self, targets_list: List[Dict[str, Any]]) -> int:
        """Bulk add multiple targets with deduplication."""
        existing = self.load_targets()
        existing_targets = {t.get("target", "").lower().strip() for t in existing}
        added_count = 0

        for item in targets_list:
            raw_t = item.get("target", "").strip()
            if not raw_t or raw_t.lower() in existing_targets:
                continue

            entry = {
                "id": f"target-{uuid.uuid4().hex[:8]}",
                "name": item.get("name", "").strip() or f"Target {raw_t}",
                "target": raw_t,
                "scope_type": item.get("scope_type", "In-Scope"),
                "ports": item.get("ports", "").strip(),
                "notes": item.get("notes", "").strip(),
                "tags": item.get("tags", []),
                "created_at": datetime.now().isoformat()
            }
            existing.append(entry)
            existing_targets.add(raw_t.lower())
            added_count += 1

        if added_count > 0:
            self.save_targets(existing)
        return added_count

    def import_from_text(
        self,
        raw_text: str,
        default_scope: str = "In-Scope",
        tags: Optional[List[str]] = None
    ) -> int:
        """
        Parse line-separated list of targets (IPs, domains, CIDRs, or URLs)
        and register them in the workspace.
        """
        lines = [line.strip() for line in raw_text.splitlines() if line.strip() and not line.strip().startswith("#")]
        new_items = []
        for line in lines:
            extracted = extract_host_or_ip(line)
            target_str = extracted or line
            new_items.append({
                "name": f"Imported: {target_str}",
                "target": target_str,
                "scope_type": default_scope,
                "ports": "",
                "notes": f"Batch imported on {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                "tags": tags or ["imported", "batch"]
            })
        return self.bulk_add_targets(new_items)

    def export_targets_json(self) -> str:
        """Export all targets as formatted JSON string."""
        return json.dumps(self.load_targets(), indent=2, ensure_ascii=False)

    def export_targets_csv(self) -> str:
        """Export all targets as CSV formatted string."""
        targets = self.load_targets()
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Name", "Target", "Scope Type", "Ports", "Notes", "Tags", "Created At"])
        for t in targets:
            writer.writerow([
                t.get("id", ""),
                t.get("name", ""),
                t.get("target", ""),
                t.get("scope_type", ""),
                t.get("ports", ""),
                t.get("notes", ""),
                ";".join(t.get("tags", [])),
                t.get("created_at", "")
            ])
        return output.getvalue()

    def get_workspace_statistics(self) -> Dict[str, Any]:
        """Calculate high-level workspace and scope distribution metrics."""
        targets = self.load_targets()
        in_scope = 0
        out_of_scope = 0
        cidrs = 0
        domains = 0
        ips = 0
        all_tags = set()

        for t in targets:
            scope = t.get("scope_type", "")
            if scope == "In-Scope":
                in_scope += 1
            else:
                out_of_scope += 1

            raw = t.get("target", "").strip()
            if "/" in raw and parse_ip_or_network(raw):
                cidrs += 1
            elif parse_ip_or_network(raw):
                ips += 1
            else:
                domains += 1

            for tag in t.get("tags", []):
                all_tags.add(tag)

        return {
            "total_targets": len(targets),
            "in_scope_count": in_scope,
            "out_of_scope_count": out_of_scope,
            "cidr_count": cidrs,
            "ip_count": ips,
            "domain_count": domains,
            "unique_tags": sorted(list(all_tags))
        }

    def add_safeguard_presets(self) -> int:
        """
        1-Click security setup: Adds essential Out-of-Scope safeguards
        (Cloud Metadata, Link-Local, Localhost) if not already registered.
        """
        safeguards = [
            {
                "name": "Cloud Metadata Safeguard (AWS/GCP/Azure IMDS)",
                "target": "169.254.169.254",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "80,443",
                "notes": "Protects cloud instance metadata service against SSRF probes",
                "tags": ["safeguard", "cloud", "imds", "critical"]
            },
            {
                "name": "Localhost IPv4 Loopback Block",
                "target": "127.0.0.0/8",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "All",
                "notes": "Prevents unauthorized local interface scanning",
                "tags": ["safeguard", "network", "loopback"]
            },
            {
                "name": "Link-Local IPv4 Subnet Block",
                "target": "169.254.0.0/16",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "All",
                "notes": "Standard RFC 3927 link-local auto-configuration block",
                "tags": ["safeguard", "network", "rfc3927"]
            }
        ]
        return self.bulk_add_targets(safeguards)

    # ========================================================================
    # INTELLIGENT SCOPE VALIDATION ENGINE
    # ========================================================================

    def validate_scope_detailed(self, target_str: str, strict_in_scope: bool = False) -> Dict[str, Any]:
        """
        Comprehensive scope policy evaluation with rich diagnostics.
        Returns detailed report of rule attribution, host classification, and safety status.
        """
        if not target_str or not target_str.strip():
            return {
                "is_permitted": False,
                "reason": "Target string cannot be empty.",
                "policy": "invalid_input",
                "normalized_host": "",
                "target_type": "empty",
                "is_private": False,
                "is_cloud_metadata": False,
                "matched_profile": None
            }

        extracted = extract_host_or_ip(target_str)
        ip_obj = parse_ip_or_network(extracted)

        is_ip = ip_obj is not None
        is_cidr = "/" in extracted and is_ip
        is_private = False
        is_cloud_metadata = False

        if is_ip:
            if isinstance(ip_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                is_private = ip_obj.is_private or ip_obj.is_loopback
                is_cloud_metadata = str(ip_obj) in CLOUD_METADATA_IPS
            elif isinstance(ip_obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                is_private = ip_obj.is_private or ip_obj.is_loopback
            target_type = "cidr" if is_cidr else ("ipv6" if ip_obj.version == 6 else "ipv4")
        else:
            target_type = "domain"
            is_cloud_metadata = extracted in CLOUD_METADATA_HOSTS

        # 1. Check Automatic Cloud Metadata Guard
        if is_cloud_metadata:
            return {
                "is_permitted": False,
                "reason": f"Target '{target_str}' is an identified Cloud Instance Metadata (IMDS) endpoint. Blocked for safety.",
                "policy": "cloud_metadata_blocked",
                "normalized_host": extracted,
                "target_type": target_type,
                "is_private": is_private,
                "is_cloud_metadata": True,
                "matched_profile": {"name": "HexStrike Automated IMDS Guard", "target": extracted}
            }

        targets = self.load_targets()

        # 2. Check explicit Out-of-Scope (Restricted) rules
        for t in targets:
            if t.get("scope_type") == "Out-of-Scope (Restricted)":
                r_target = t.get("target", "").strip()
                if not r_target:
                    continue

                r_extracted = extract_host_or_ip(r_target)
                matched = False

                # A. Both or either is IP/Network
                if is_ip and parse_ip_or_network(r_extracted):
                    matched = check_ip_scope_match(ip_obj, r_extracted)
                # B. Domain-based matching
                elif not is_ip and not parse_ip_or_network(r_extracted):
                    matched = check_domain_scope_match(extracted, r_extracted)
                # C. Target is domain, restriction is IP (or vice versa): exact match check
                else:
                    matched = (extracted == r_extracted)

                if matched:
                    return {
                        "is_permitted": False,
                        "reason": f"Target '{target_str}' matches Out-of-Scope restriction '{t.get('name')}' ({r_target})",
                        "policy": "out_of_scope_matched",
                        "normalized_host": extracted,
                        "target_type": target_type,
                        "is_private": is_private,
                        "is_cloud_metadata": is_cloud_metadata,
                        "matched_profile": t
                    }

        # 3. Optional Strict In-Scope Enforcement Mode
        if strict_in_scope:
            in_scope_matches = []
            for t in targets:
                if t.get("scope_type") == "In-Scope":
                    r_target = t.get("target", "").strip()
                    if not r_target:
                        continue
                    r_extracted = extract_host_or_ip(r_target)
                    matched = False
                    if is_ip and parse_ip_or_network(r_extracted):
                        matched = check_ip_scope_match(ip_obj, r_extracted)
                    elif not is_ip and not parse_ip_or_network(r_extracted):
                        matched = check_domain_scope_match(extracted, r_extracted)
                    else:
                        matched = (extracted == r_extracted)
                    if matched:
                        in_scope_matches.append(t)

            if not in_scope_matches:
                return {
                    "is_permitted": False,
                    "reason": f"Strict In-Scope Enforcement: Target '{target_str}' does not match any registered In-Scope profile.",
                    "policy": "not_in_scope",
                    "normalized_host": extracted,
                    "target_type": target_type,
                    "is_private": is_private,
                    "is_cloud_metadata": is_cloud_metadata,
                    "matched_profile": None
                }

        # Passed all checks
        return {
            "is_permitted": True,
            "reason": f"Target '{target_str}' is permissible under current scope policies.",
            "policy": "permissible",
            "normalized_host": extracted,
            "target_type": target_type,
            "is_private": is_private,
            "is_cloud_metadata": is_cloud_metadata,
            "matched_profile": None
        }

    def validate_scope(self, target_str: str) -> Tuple[bool, str]:
        """
        Backward-compatible scope check returning (is_permissible, status_message).
        Drop-in replacement for existing caller sites.
        """
        report = self.validate_scope_detailed(target_str, strict_in_scope=False)
        return report["is_permitted"], report["reason"]
