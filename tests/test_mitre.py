"""
Tests for MITRE ATT&CK Mapping, STIX 2.1 Threat Intel Serialization, and SOAR Firewall Actions.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from defense.firewall_soar import FirewallSoarEngine
from threat_intel.mitre_mapper import MitreEnrichment, MitreMapper
from threat_intel.stix_exporter import StixExporter


class TestMitreMapper:
    """Verifies MITRE ATT&CK enterprise tactic/technique resolution."""

    def test_direct_technique_resolution(self):
        enrichment = MitreMapper.map_threat(technique_id="T1071.001")
        assert enrichment.technique_id == "T1071.001"
        assert enrichment.tactic_name == "Command and Control"
        assert enrichment.severity == "CRITICAL"
        assert "DGIS" in enrichment.dgis_guidance or "perimeter" in enrichment.dgis_guidance

    def test_base_technique_resolution(self):
        enrichment = MitreMapper.map_threat(technique_id="T1046")
        assert enrichment.technique_id == "T1046"
        assert enrichment.tactic_name == "Reconnaissance"
        assert enrichment.severity == "MEDIUM"

    def test_category_fallback_resolution(self):
        enrichment = MitreMapper.map_threat(threat_category="C2_BEACONING_STEALTH")
        assert enrichment.technique_id in ["T1071", "T1071.001"]
        assert enrichment.tactic_name == "Command and Control"

        enrichment_scan = MitreMapper.map_threat(threat_category="RECON_PORT_SWEEP")
        assert enrichment_scan.technique_id == "T1046"
        assert enrichment_scan.tactic_name == "Reconnaissance"


class TestStixExporter:
    """Verifies STIX 2.1 JSON schema compliance and bundle structure."""

    def test_stix_bundle_structure(self):
        exporter = StixExporter(organization_name="Indian Army DGIS Tactical SOC")
        mock_alerts = [
            {
                "title": "APT C2 Beaconing Detected",
                "severity": "CRITICAL",
                "src_ip": "10.10.2.45",
                "dst_ip": "198.51.100.88",
                "src_port": 49201,
                "dst_port": 8443,
                "proto": "tcp",
                "timestamp": 1700000000.0,
                "mitre_technique": "T1071.001",
            },
            {
                "title": "Reconnaissance Port Sweep",
                "severity": "MEDIUM",
                "src_ip": "192.0.2.140",
                "dst_ip": "10.10.2.10",
                "src_port": 50000,
                "dst_port": 445,
                "proto": "tcp",
                "timestamp": 1700000050.0,
                "mitre_technique": "T1046",
            },
        ]

        bundle_json = exporter.export_to_json(mock_alerts)
        bundle = json.loads(bundle_json)

        assert bundle["type"] == "bundle"
        assert bundle["id"].startswith("bundle--")
        objects = bundle["objects"]
        assert len(objects) >= 5

        # Check for core SDO types
        obj_types = {obj["type"] for obj in objects}
        assert "identity" in obj_types
        assert "attack-pattern" in obj_types
        assert "indicator" in obj_types
        assert "relationship" in obj_types
        assert "observed-data" in obj_types

        # Validate Identity SDO
        identity_sdo = next(o for o in objects if o["type"] == "identity")
        assert identity_sdo["name"] == "Indian Army DGIS Tactical SOC"
        assert "defense" in identity_sdo["sectors"]


class TestFirewallSoar:
    """Verifies SOAR firewall command generation, IP validation, and dry-run execution."""

    def test_generate_firewall_policy(self):
        soar = FirewallSoarEngine(dry_run=True)
        policy = soar.generate_policy(
            src_ip="198.51.100.88",
            threat_category="APT_C2_BEACON",
            mitre_technique="T1071.001",
            severity="CRITICAL",
            target_port=8443,
        )

        assert policy is not None
        assert policy.target_ip == "198.51.100.88"
        assert "iptables -I INPUT 1 -s 198.51.100.88" in policy.iptables_cmd
        assert "nft add rule inet filter input ip saddr 198.51.100.88 drop" in policy.nftables_cmd
        assert "access-list 101 deny ip host 198.51.100.88 any" in policy.cisco_acl
        assert "iptables -D INPUT -s 198.51.100.88" in policy.rollback_iptables

    def test_invalid_ip_injection_rejection(self):
        soar = FirewallSoarEngine(dry_run=True)
        # Attempt command injection via IP parameter
        malicious_ip = "192.168.1.1; rm -rf /"
        policy = soar.generate_policy(
            src_ip=malicious_ip,
            threat_category="EXPLOIT",
            mitre_technique="T1059",
        )
        assert policy is None

    def test_dry_run_application_and_rollback(self):
        soar = FirewallSoarEngine(dry_run=True)
        policy = soar.generate_policy(
            src_ip="203.0.113.5",
            threat_category="RECON",
            mitre_technique="T1046",
        )
        assert policy is not None

        # Apply
        applied = soar.apply_policy(policy)
        assert applied is True
        assert "SIMULATED_SUCCESS" in policy.status

        # Rollback
        rolled_back = soar.rollback_policy("203.0.113.5")
        assert rolled_back is True
        assert "ROLLED_BACK" in policy.status
