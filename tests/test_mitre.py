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
from threat_intel.sitrep_generator import SitrepGenerator
from threat_intel.stix_exporter import StixExporter
from threat_intel.syslog_forwarder import (
    SyslogForwarder,
    escape_cef_extension,
    escape_cef_header,
    escape_rfc5424_param,
)
from dashboard.topology_visualizer import generate_topology_svg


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


class TestSitrepGenerator:
    """Verifies DGIS military Situation Report (SITREP) synthesis."""

    def test_sitrep_generation_with_threats(self):
        soar = FirewallSoarEngine(dry_run=True)
        policy = soar.generate_policy(
            src_ip="198.51.100.88",
            threat_category="APT_C2_BEACON",
            mitre_technique="T1071.001",
            severity="CRITICAL",
        )
        mock_alerts = [
            {
                "title": "APT C2 Beaconing Detected",
                "severity": "CRITICAL",
                "src_ip": "10.10.2.45",
                "dst_ip": "198.51.100.88",
                "src_port": 49201,
                "dst_port": 8443,
                "proto": "tcp",
                "mitre_technique": "T1071.001",
                "mitre_tactic": "Command and Control",
                "dgis_guidance": "Quarantine host at tactical router.",
            }
        ]

        gen = SitrepGenerator()
        sitrep_md = gen.generate_sitrep_markdown(
            telemetry_source="c2_beacon_scan.pcap",
            packets_count=60,
            flows_count=10,
            alerts=mock_alerts,
            soar_policies=[policy] if policy else [],
        )

        assert "RESTRICTED // MILITARY CYBER OPERATIONS SITREP" in sitrep_md
        assert "CYBERCON 1" in sitrep_md
        assert "10.10.2.45" in sitrep_md
        assert "198.51.100.88" in sitrep_md
        assert "T1071.001" in sitrep_md
        assert "iptables" in sitrep_md

    def test_sitrep_generation_clean_baseline(self):
        gen = SitrepGenerator()
        sitrep_md = gen.generate_sitrep_markdown(
            telemetry_source="normal_traffic.pcap",
            packets_count=71,
            flows_count=15,
            alerts=[],
            soar_policies=[],
        )

        assert "CYBERCON 4 (NORMAL DEFENSIVE POSTURE)" in sitrep_md
        assert "Tactical enclave perimeter remained secure" in sitrep_md


class TestTopologyVisualizer:
    """Verifies SVG Attack Topology Visualizer rendering."""

    def test_topology_svg_structure(self):
        flows = [
            {"src_ip": "10.0.0.1", "dst_ip": "10.10.1.10"},
            {"src_ip": "10.10.2.45", "dst_ip": "198.51.100.88"},
        ]
        alerts = [
            {
                "src_ip": "10.10.2.45",
                "dst_ip": "198.51.100.88",
                "mitre_technique": "T1071.001",
            }
        ]

        svg = generate_topology_svg(flows, alerts)
        assert "<svg" in svg
        assert "</svg>" in svg
        assert "ZONE A: SECURE TACTICAL GATEWAY" in svg
        assert "ZONE B: FIELD SECTOR TERMINALS" in svg
        assert "ZONE C: ADVERSARY INFRASTRUCTURE" in svg
        assert "10.10.2.45" in svg
        assert "198.51.100.88" in svg
        assert "[T1071.001]" in svg


class TestSyslogForwarder:
    """Verifies RFC 5424 Syslog and ArcSight CEF formatting and escaping."""

    def test_cef_formatting_and_escaping(self):
        forwarder = SyslogForwarder()
        mock_alert = {
            "title": "Cobalt Strike | Pipe & Equals = Test",
            "severity": "CRITICAL",
            "src_ip": "10.10.2.45",
            "dst_ip": "198.51.100.88",
            "src_port": 49201,
            "dst_port": 8443,
            "proto": "tcp",
            "mitre_technique": "T1071.001",
            "mitre_tactic": "Command and Control",
            "details": "Details with key=val and | separator\nnextline",
            "policy": "iptables drop",
            "top_contributions": [("syn_ratio", 84.2), ("byte_ratio", 12.1)],
            "ja3_hash": "a0e9f5d64349fb13191bc781f81f42e1",
        }

        cef_msg = forwarder.format_cef(mock_alert)
        assert cef_msg.startswith("CEF:0|Indian Army DGIS|IRONCLAD-SOC-IDS|1.0|T1071.001|")
        # Header pipe escaping
        assert "Pipe \\& Equals \\=" in cef_msg or "\\|" in cef_msg
        # Severity mapped to 10
        assert "|10|" in cef_msg
        # Extensions present
        assert "src=10.10.2.45" in cef_msg
        assert "dst=198.51.100.88" in cef_msg
        assert "spt=49201" in cef_msg
        assert "dpt=8443" in cef_msg
        assert "cs1=T1071.001" in cef_msg
        assert "cs1Label=MITRE_Technique" in cef_msg
        assert "cs3Label=XAI_Signals" in cef_msg
        assert "cs4=a0e9f5d64349fb13191bc781f81f42e1" in cef_msg
        assert "act=quarantine" in cef_msg
        # Verify extension escaping of equals sign
        assert "key\\=val" in cef_msg

    def test_rfc5424_formatting(self):
        forwarder = SyslogForwarder(sensor_hostname="TACTICAL-EDGE-09", facility=4)
        mock_alert = {
            "title": "Zero-Day Beacon",
            "severity": "HIGH",
            "src_ip": "10.10.2.77",
            "dst_ip": "203.0.113.195",
            "src_port": 55123,
            "dst_port": 9001,
            "proto": "tcp",
            "timestamp": 1700000000.0,
            "mitre_technique": "T1048",
            "mitre_tactic": "Exfiltration",
            "details": "Encrypted archive exfiltration",
            "top_contributions": [("flow_entropy", 68.5)],
        }

        rfc_msg = forwarder.format_rfc5424(mock_alert)
        # PRI for facility=4, severity=3 (HIGH) is (4*8 + 3) = 35
        assert rfc_msg.startswith("<35>1 ")
        assert "TACTICAL-EDGE-09 ironclad-soc-ids" in rfc_msg
        assert "[ironclad@53281 " in rfc_msg
        assert 'srcIp="10.10.2.77"' in rfc_msg
        assert 'dstIp="203.0.113.195"' in rfc_msg
        assert 'mitreTechnique="T1048"' in rfc_msg
        assert 'xaiSignals="flow_entropy:68.5%"' in rfc_msg
        assert "Zero-Day Beacon: Encrypted archive exfiltration" in rfc_msg

    def test_escaping_utilities(self):
        # Header escaping
        assert escape_cef_header("a|b\\c") == "a\\|b\\\\c"
        # Extension escaping
        assert escape_cef_extension("foo=bar\\baz\nqux") == "foo\\=bar\\\\baz\\nqux"
        # RFC 5424 escaping
        assert escape_rfc5424_param('val="1"\\[2]') == 'val=\\"1\\"\\\\[2\\]'
