"""
Comprehensive Unit & Integration Test Suite for HexStrike WorkspaceManager
"""

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.workspace_manager import (
    WorkspaceManager,
    extract_host_or_ip,
    parse_ip_or_network,
    check_ip_scope_match,
    check_domain_scope_match
)

def run_tests():
    print("======================================================================")
    print("[*] RUNNING COMPREHENSIVE WORKSPACE MANAGER TEST SUITE")
    print("======================================================================")

    # ------------------------------------------------------------------------
    # 1. Normalization & Extraction
    # ------------------------------------------------------------------------
    print("\n[TEST 1] Target Normalization & Host Extraction")
    assert extract_host_or_ip("https://api.example.com:8443/v1/users?id=123") == "api.example.com"
    assert extract_host_or_ip("http://192.168.1.50:8080/") == "192.168.1.50"
    assert extract_host_or_ip("10.0.0.0/24") == "10.0.0.0/24"
    assert extract_host_or_ip("http://[::1]:8888/test") == "::1"
    assert extract_host_or_ip("example.com:80") == "example.com"
    assert extract_host_or_ip("   TARGET.CORP   ") == "target.corp"
    print("  [PASS] Host extraction handles URLs, ports, CIDRs, IPv6, and spaces correctly.")

    # ------------------------------------------------------------------------
    # 2. Domain Hierarchy & Subdomain Matching (No False Positives)
    # ------------------------------------------------------------------------
    print("\n[TEST 2] Domain Hierarchy Matching (Eliminating Substring Bugs)")
    # Subdomain is under parent
    assert check_domain_scope_match("api.corp.internal", "corp.internal") is True
    assert check_domain_scope_match("v1.api.corp.internal", "corp.internal") is True
    # Exact match
    assert check_domain_scope_match("corp.internal", "corp.internal") is True
    # Parent is NOT restricted if only child is restricted!
    assert check_domain_scope_match("corp.internal", "api.corp.internal") is False
    # No substring collisions!
    assert check_domain_scope_match("example.com", "restricted-example.com") is False
    assert check_domain_scope_match("notexample.com", "example.com") is False
    # Wildcard patterns
    assert check_domain_scope_match("prod-db.corp.internal", "*.corp.internal") is True
    assert check_domain_scope_match("db.internal", "*.corp.internal") is False
    print("  [PASS] Domain hierarchy and wildcards match accurately without false positives.")

    # ------------------------------------------------------------------------
    # 3. IP & CIDR Subnet Range Matching
    # ------------------------------------------------------------------------
    print("\n[TEST 3] IP & CIDR Subnet Evaluation")
    net_10 = parse_ip_or_network("10.0.0.0/8")
    ip_in_10 = parse_ip_or_network("10.50.2.1")
    ip_out_10 = parse_ip_or_network("192.168.1.1")
    assert check_ip_scope_match(ip_in_10, "10.0.0.0/8") is True
    assert check_ip_scope_match(ip_out_10, "10.0.0.0/8") is False

    # Overlapping CIDRs
    net_overlap = parse_ip_or_network("10.5.0.0/16")
    assert check_ip_scope_match(net_overlap, "10.0.0.0/8") is True
    print("  [PASS] IP address in CIDR network and network overlap checks succeeded.")

    # ------------------------------------------------------------------------
    # 4. WorkspaceManager Policy & Scope Validation
    # ------------------------------------------------------------------------
    print("\n[TEST 4] Scope Policy Validation with Live Rules")
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "test_targets.json")
        wm = WorkspaceManager(file_path=test_file)

        # Add Out-of-Scope CIDR and domain
        wm.add_target(
            name="Internal Corporate Subnet",
            target="10.0.0.0/8",
            scope_type="Out-of-Scope (Restricted)",
            notes="No scanning RFC1918 internal corp"
        )
        wm.add_target(
            name="Restricted Payment Portal",
            target="payments.client.com",
            scope_type="Out-of-Scope (Restricted)",
            notes="Third-party payment processor"
        )
        wm.add_target(
            name="Client Allowed Domain",
            target="client.com",
            scope_type="In-Scope",
            notes="Main scope"
        )

        # Check in-scope target (client.com) is NOT blocked by payments.client.com
        ok, msg = wm.validate_scope("https://client.com")
        assert ok is True, f"client.com was wrongfully blocked: {msg}"

        # Check payments.client.com IS blocked
        ok, msg = wm.validate_scope("https://payments.client.com/login")
        assert ok is False, "payments.client.com should be blocked!"
        assert "Restricted Payment Portal" in msg

        # Check IP inside 10.0.0.0/8 IS blocked
        ok, msg = wm.validate_scope("http://10.20.30.40:8080")
        assert ok is False, "10.20.30.40 should be blocked by 10.0.0.0/8"
        assert "Internal Corporate Subnet" in msg

        # Check IP outside 10.0.0.0/8 is permitted
        ok, msg = wm.validate_scope("1.1.1.1")
        assert ok is True

        # Check Cloud Metadata is automatically blocked
        ok, msg = wm.validate_scope("http://169.254.169.254/latest/meta-data")
        assert ok is False
        assert "Metadata" in msg

        print("  [PASS] Full scope policy validation accurately enforced boundaries.")

    # ------------------------------------------------------------------------
    # 5. CRUD, Search, Bulk Import/Export, and Atomic Persistence
    # ------------------------------------------------------------------------
    print("\n[TEST 5] CRUD, Search, Import/Export, & Statistics")
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "test_crud.json")
        wm = WorkspaceManager(file_path=test_file)

        # Add
        t1 = wm.add_target("Test Host", "192.168.1.100", "In-Scope", ports="22,80", tags=["lab"])
        tid = t1["id"]
        assert wm.get_target(tid) is not None

        # Update
        updated = wm.update_target(tid, name="Renamed Host", ports="22,80,443")
        assert updated["name"] == "Renamed Host"
        assert updated["ports"] == "22,80,443"

        # Toggle Scope
        toggled = wm.toggle_scope(tid)
        assert toggled["scope_type"] == "Out-of-Scope (Restricted)"
        toggled_back = wm.toggle_scope(tid)
        assert toggled_back["scope_type"] == "In-Scope"

        # Search
        res = wm.search_targets(query="Renamed")
        assert len(res) == 1
        res_scope = wm.search_targets(scope_type="In-Scope")
        assert len(res_scope) >= 1

        # Bulk Import from text
        raw_list = """
        app.staging.example.com
        192.168.10.0/24
        https://admin.portal.local:8443
        # Comment line
        """
        imported_count = wm.import_from_text(raw_list, default_scope="In-Scope", tags=["batch"])
        assert imported_count == 3

        # Statistics
        stats = wm.get_workspace_statistics()
        assert stats["total_targets"] >= 5
        assert stats["cidr_count"] >= 1
        assert "batch" in stats["unique_tags"]

        # Export
        json_exp = wm.export_targets_json()
        assert "Renamed Host" in json_exp
        csv_exp = wm.export_targets_csv()
        assert "Renamed Host" in csv_exp

        # Presets
        presets_added = wm.add_safeguard_presets()
        assert presets_added >= 2

        # Delete
        assert wm.delete_target(tid) is True
        assert wm.get_target(tid) is None

        print("  [PASS] CRUD, search, bulk import, CSV/JSON export, and statistics verified.")

    print("\n" + "=" * 70)
    print("[SUCCESS] ALL WORKSPACE TESTS PASSED SUCCESSFULLY!")
    print("======================================================================")

if __name__ == "__main__":
    run_tests()
