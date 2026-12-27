"""
Target & Scope Workspace Manager for HexStrike.
Features:
- IPv4/IPv6 CIDR overlap checks, exact/subdomain/wildcard domain matching
- Automated Cloud Metadata & IMDS SSRF safeguard (169.254.169.254, metadata.google.internal)
- Atomic JSON persistence with corrupt-file backup protection
- Anchored to data/targets.json with full CRUD, search, import/export, and statistics
"""

from __future__ import annotations

import csv
import fnmatch
import ipaddress
import json
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime
from io import StringIO
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

from src.config import get_config

DEFAULT_TARGETS_FILE = str(get_config().targets_file)

DEFAULT_PROFILES: List[Dict[str, Any]] = [
    {
        "id": "target-local-qa",
        "name": "Local Dashboard QA",
        "target": "127.0.0.1",
        "scope_type": "In-Scope",
        "ports": "8501,8888",
        "notes": "Streamlit Control Center (:8501) and HexStrike AI Server (:8888)",
        "tags": ["local", "qa", "whitebox"],
        "created_at": "2026-09-01T00:00:00",
    },
    {
        "id": "target-example-test",
        "name": "Example Web Target",
        "target": "example.com",
        "scope_type": "In-Scope",
        "ports": "80,443",
        "notes": "Public IANA example domain for safe workflow verification",
        "tags": ["web", "recon", "external"],
        "created_at": "2026-09-01T00:00:00",
    },
]

CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "169.254.169.250",
    "169.254.169.251",
    "100.100.100.200",
    "fd00:ec2::254",
}
CLOUD_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
    "imds.amazonaws.com",
}

IPOrNet = Union[
    ipaddress.IPv4Address,
    ipaddress.IPv6Address,
    ipaddress.IPv4Network,
    ipaddress.IPv6Network,
]


def extract_host_or_ip(raw: str) -> str:
    """Isolate pure hostname, domain, IP, or CIDR from URLs or host:port strings."""
    if not raw:
        return ""
    clean = raw.strip()
    if "://" in clean:
        parsed = urlparse(clean)
        return (parsed.hostname or "").strip().lower()
    if re.match(r"^[\d.:a-fA-F]+/\d+$", clean):
        return clean.lower()
    if "/" in clean and not clean.startswith("/"):
        clean = clean.split("/")[0]
    if clean.startswith("[") and "]" in clean:
        return clean[1:clean.index("]")].strip().lower()
    if ":" in clean and clean.count(":") == 1:
        clean = clean.split(":")[0]
    return clean.strip().lower()


def parse_ip_or_network(value: str) -> Optional[IPOrNet]:
    clean = value.strip()
    try:
        return ipaddress.ip_network(clean, strict=False) if "/" in clean else ipaddress.ip_address(clean)
    except ValueError:
        return None


def check_ip_scope_match(target_obj: IPOrNet, rule_str: str) -> bool:
    rule_obj = parse_ip_or_network(rule_str)
    if not rule_obj:
        return False
    if isinstance(target_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        if isinstance(rule_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return target_obj == rule_obj
        return target_obj in rule_obj
    if isinstance(rule_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return rule_obj in target_obj
    return target_obj.overlaps(rule_obj)


def check_domain_scope_match(target_host: str, rule_host: str) -> bool:
    t = target_host.lower().strip()
    r = rule_host.lower().strip()
    if not t or not r:
        return False
    if t == r:
        return True
    if "*" in r and fnmatch.fnmatch(t, r):
        return True
    return t.endswith("." + r)


class WorkspaceManager:
    def __init__(self, file_path: Optional[str] = None):
        self.file_path = file_path or DEFAULT_TARGETS_FILE
        self._ensure_file_exists()

    def _ensure_file_exists(self) -> None:
        if not os.path.exists(self.file_path):
            self.save_targets(DEFAULT_PROFILES)

    def load_targets(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.file_path):
            return [dict(p) for p in DEFAULT_PROFILES]
        try:
            with open(self.file_path, "r", encoding="utf-8") as fh:
                content = fh.read().strip()
                if not content:
                    return [dict(p) for p in DEFAULT_PROFILES]
                data = json.loads(content)
                return data if isinstance(data, list) else [dict(p) for p in DEFAULT_PROFILES]
        except json.JSONDecodeError:
            bak_path = f"{self.file_path}.corrupt.{int(datetime.now().timestamp())}"
            try:
                shutil.copy2(self.file_path, bak_path)
            except OSError:
                pass
            return [dict(p) for p in DEFAULT_PROFILES]
        except OSError:
            return [dict(p) for p in DEFAULT_PROFILES]

    def save_targets(self, targets: List[Dict[str, Any]]) -> bool:
        target_dir = os.path.dirname(os.path.abspath(self.file_path)) or "."
        os.makedirs(target_dir, exist_ok=True)
        tmp_file = None
        try:
            with tempfile.NamedTemporaryFile("w", dir=target_dir, delete=False, encoding="utf-8") as fh:
                json.dump(targets, fh, indent=2, ensure_ascii=False)
                tmp_file = fh.name
            os.replace(tmp_file, self.file_path)
            return True
        except OSError:
            if tmp_file and os.path.exists(tmp_file):
                try:
                    os.remove(tmp_file)
                except OSError:
                    pass
            return False

    def get_target(self, target_id: str) -> Optional[Dict[str, Any]]:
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
        tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        targets = self.load_targets()
        entry = {
            "id": f"target-{uuid.uuid4().hex[:8]}",
            "name": name.strip() or "Unnamed Target",
            "target": target.strip(),
            "scope_type": scope_type,
            "ports": ports.strip(),
            "notes": notes.strip(),
            "tags": [tg.strip() for tg in (tags or []) if tg.strip()],
            "created_at": datetime.now().isoformat(),
        }
        targets.append(entry)
        self.save_targets(targets)
        return entry

    def update_target(self, target_id: str, **updates: Any) -> Optional[Dict[str, Any]]:
        targets = self.load_targets()
        updated = None
        for t in targets:
            if t.get("id") == target_id:
                for k, v in updates.items():
                    if k in {"name", "target", "scope_type", "ports", "notes"}:
                        t[k] = str(v).strip()
                    elif k == "tags" and isinstance(v, list):
                        t[k] = [tg.strip() for tg in v if tg.strip()]
                t["updated_at"] = datetime.now().isoformat()
                updated = t
                break
        if updated:
            self.save_targets(targets)
        return updated

    def delete_target(self, target_id: str) -> bool:
        targets = self.load_targets()
        filtered = [t for t in targets if t.get("id") != target_id]
        if len(filtered) != len(targets):
            self.save_targets(filtered)
            return True
        return False

    def toggle_scope(self, target_id: str) -> Optional[Dict[str, Any]]:
        target = self.get_target(target_id)
        if not target:
            return None
        new_scope = (
            "Out-of-Scope (Restricted)"
            if target.get("scope_type", "In-Scope") == "In-Scope"
            else "In-Scope"
        )
        return self.update_target(target_id, scope_type=new_scope)

    def search_targets(
        self,
        query: str = "",
        scope_type: Optional[str] = None,
        tag: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        q = query.lower().strip()
        results = []
        for t in self.load_targets():
            if scope_type and scope_type != "All" and t.get("scope_type") != scope_type:
                continue
            if tag and tag != "All" and tag not in t.get("tags", []):
                continue
            if q:
                haystack = " ".join([
                    t.get("name", ""),
                    t.get("target", ""),
                    t.get("notes", ""),
                    " ".join(t.get("tags", [])),
                ]).lower()
                if q not in haystack:
                    continue
            results.append(t)
        return results

    def bulk_add_targets(self, targets_list: List[Dict[str, Any]]) -> int:
        existing = self.load_targets()
        seen = {t.get("target", "").lower().strip() for t in existing}
        added = 0
        for item in targets_list:
            raw_t = item.get("target", "").strip()
            if not raw_t or raw_t.lower() in seen:
                continue
            existing.append({
                "id": f"target-{uuid.uuid4().hex[:8]}",
                "name": item.get("name", "").strip() or f"Target {raw_t}",
                "target": raw_t,
                "scope_type": item.get("scope_type", "In-Scope"),
                "ports": item.get("ports", "").strip(),
                "notes": item.get("notes", "").strip(),
                "tags": item.get("tags", []),
                "created_at": datetime.now().isoformat(),
            })
            seen.add(raw_t.lower())
            added += 1
        if added:
            self.save_targets(existing)
        return added

    def import_from_text(
        self,
        raw_text: str,
        default_scope: str = "In-Scope",
        tags: Optional[List[str]] = None,
    ) -> int:
        lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        items = []
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        for line in lines:
            target_str = extract_host_or_ip(line) or line
            items.append({
                "name": f"Imported: {target_str}",
                "target": target_str,
                "scope_type": default_scope,
                "ports": "",
                "notes": f"Batch imported on {stamp}",
                "tags": tags or ["imported", "batch"],
            })
        return self.bulk_add_targets(items)

    def export_targets_json(self) -> str:
        return json.dumps(self.load_targets(), indent=2, ensure_ascii=False)

    def export_targets_csv(self) -> str:
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Name", "Target", "Scope Type", "Ports", "Notes", "Tags", "Created At"])
        for t in self.load_targets():
            writer.writerow([
                t.get("id", ""),
                t.get("name", ""),
                t.get("target", ""),
                t.get("scope_type", ""),
                t.get("ports", ""),
                t.get("notes", ""),
                ";".join(t.get("tags", [])),
                t.get("created_at", ""),
            ])
        return output.getvalue()

    def get_workspace_statistics(self) -> Dict[str, Any]:
        targets = self.load_targets()
        in_scope = out_of_scope = cidrs = ips = domains = 0
        all_tags = set()
        for t in targets:
            if t.get("scope_type") == "In-Scope":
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
            all_tags.update(t.get("tags", []))
        return {
            "total_targets": len(targets),
            "in_scope_count": in_scope,
            "out_of_scope_count": out_of_scope,
            "cidr_count": cidrs,
            "ip_count": ips,
            "domain_count": domains,
            "unique_tags": sorted(all_tags),
        }

    def add_safeguard_presets(self) -> int:
        safeguards = [
            {
                "name": "Cloud Metadata Safeguard (AWS/GCP/Azure IMDS)",
                "target": "169.254.169.254",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "80,443",
                "notes": "Protects cloud instance metadata service against SSRF probes",
                "tags": ["safeguard", "cloud", "imds", "critical"],
            },
            {
                "name": "Localhost IPv4 Loopback Block",
                "target": "127.0.0.0/8",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "All",
                "notes": "Prevents unauthorized local interface scanning",
                "tags": ["safeguard", "network", "loopback"],
            },
            {
                "name": "Link-Local IPv4 Subnet Block",
                "target": "169.254.0.0/16",
                "scope_type": "Out-of-Scope (Restricted)",
                "ports": "All",
                "notes": "Standard RFC 3927 link-local auto-configuration block",
                "tags": ["safeguard", "network", "rfc3927"],
            },
        ]
        return self.bulk_add_targets(safeguards)

    def _matches_rule(self, extracted: str, ip_obj: Optional[IPOrNet], rule_target: str) -> bool:
        r_extracted = extract_host_or_ip(rule_target)
        r_ip = parse_ip_or_network(r_extracted)
        if ip_obj is not None and r_ip is not None:
            return check_ip_scope_match(ip_obj, r_extracted)
        if ip_obj is None and r_ip is None:
            return check_domain_scope_match(extracted, r_extracted)
        return extracted == r_extracted

    def validate_scope_detailed(self, target_str: str, strict_in_scope: bool = False) -> Dict[str, Any]:
        if not target_str or not target_str.strip():
            return {
                "is_permitted": False,
                "reason": "Target string cannot be empty.",
                "policy": "invalid_input",
                "normalized_host": "",
                "target_type": "empty",
                "is_private": False,
                "is_cloud_metadata": False,
                "matched_profile": None,
            }

        extracted = extract_host_or_ip(target_str)
        ip_obj = parse_ip_or_network(extracted)
        is_ip = ip_obj is not None
        is_private = False
        is_cloud_metadata = False

        if is_ip:
            if isinstance(ip_obj, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                is_private = ip_obj.is_private or ip_obj.is_loopback
                is_cloud_metadata = str(ip_obj) in CLOUD_METADATA_IPS
            else:
                is_private = ip_obj.is_private or ip_obj.is_loopback
            target_type = "cidr" if "/" in extracted else ("ipv6" if ip_obj.version == 6 else "ipv4")
        else:
            target_type = "domain"
            is_cloud_metadata = extracted in CLOUD_METADATA_HOSTS

        if is_cloud_metadata:
            return {
                "is_permitted": False,
                "reason": f"Target '{target_str}' is an identified Cloud Instance Metadata (IMDS) endpoint. Blocked.",
                "policy": "cloud_metadata_blocked",
                "normalized_host": extracted,
                "target_type": target_type,
                "is_private": is_private,
                "is_cloud_metadata": True,
                "matched_profile": {"name": "HexStrike Automated IMDS Guard", "target": extracted},
            }

        targets = self.load_targets()
        for t in targets:
            if t.get("scope_type") == "Out-of-Scope (Restricted)":
                r_target = t.get("target", "").strip()
                if r_target and self._matches_rule(extracted, ip_obj, r_target):
                    return {
                        "is_permitted": False,
                        "reason": f"Target '{target_str}' matches Out-of-Scope restriction '{t.get('name')}' ({r_target}).",
                        "policy": "out_of_scope_matched",
                        "normalized_host": extracted,
                        "target_type": target_type,
                        "is_private": is_private,
                        "is_cloud_metadata": False,
                        "matched_profile": t,
                    }

        if strict_in_scope:
            matched_in = any(
                self._matches_rule(extracted, ip_obj, t.get("target", "").strip())
                for t in targets
                if t.get("scope_type") == "In-Scope" and t.get("target", "").strip()
            )
            if not matched_in:
                return {
                    "is_permitted": False,
                    "reason": f"Strict In-Scope Mode: '{target_str}' does not match any registered In-Scope profile.",
                    "policy": "not_in_scope",
                    "normalized_host": extracted,
                    "target_type": target_type,
                    "is_private": is_private,
                    "is_cloud_metadata": False,
                    "matched_profile": None,
                }

        return {
            "is_permitted": True,
            "reason": f"Target '{target_str}' is permissible under current scope policies.",
            "policy": "permissible",
            "normalized_host": extracted,
            "target_type": target_type,
            "is_private": is_private,
            "is_cloud_metadata": False,
            "matched_profile": None,
        }

    def validate_scope(self, target_str: str, strict_in_scope: bool = False) -> Tuple[bool, str]:
        report = self.validate_scope_detailed(target_str, strict_in_scope=strict_in_scope)
        return report["is_permitted"], report["reason"]
