"""
IRONCLAD-SOC-IDS Command-Line Interface (CLI)
Military-grade headless network intrusion inspection, threat hunting & SOAR automation.
Enables automated CI/CD pipeline verification and headless SOC daemon integration.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

# Bootstrap project root
sys.path.insert(0, str(Path(__file__).resolve().parent))

from defense.firewall_soar import FirewallSoarEngine
from engine.feature_extractor import FlowManager
from engine.packet_sniffer import PacketSniffer
from engine.signature_matcher import SignatureMatcher
from ml.model import HybridAnomalyDetector
from threat_intel.mitre_mapper import MitreMapper
from threat_intel.sitrep_generator import SitrepGenerator
from threat_intel.stix_exporter import StixExporter
from threat_intel.syslog_forwarder import SyslogForwarder


CLI_BANNER = """
================================================================================
       IRONCLAD-SOC-IDS // TACTICAL MILITARY NETWORK THREAT HUNTER
       Directorate General of Information Systems (DGIS) Defense Engine
================================================================================
"""


def run_headless_inspection(
    pcap_path: str,
    sensitivity: Optional[float] = None,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Executes full end-to-end detection on a PCAP file without UI."""
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP capture not found: {pcap_path}")

    # Load ML models and signature engine
    detector = HybridAnomalyDetector()
    weights_dir = os.path.join(str(Path(__file__).resolve().parent), "ml", "weights")
    if os.path.exists(weights_dir):
        detector.load(weights_dir)
    if sensitivity is not None:
        detector.ae_threshold = sensitivity

    sig_matcher = SignatureMatcher()
    soar_engine = FirewallSoarEngine(dry_run=dry_run)
    flow_mgr = FlowManager(active_timeout=60.0, idle_timeout=15.0)
    sniffer = PacketSniffer(flow_manager=flow_mgr, signature_matcher=sig_matcher)

    packet_count = 0
    alerts: List[Dict[str, Any]] = []

    for pkt_meta, sig_alerts, completed_flow in sniffer.replay_pcap(pcap_path):
        packet_count += 1
        for s_alert in sig_alerts:
            mitre = MitreMapper.map_threat(technique_id=s_alert.mitre_id)
            policy = soar_engine.generate_policy(
                src_ip=s_alert.src_ip,
                threat_category=s_alert.msg,
                mitre_technique=s_alert.mitre_id,
                severity=s_alert.severity,
                target_port=s_alert.dst_port,
            )
            alerts.append({
                "source": "SURICATA_SIGNATURE",
                "title": s_alert.msg,
                "severity": s_alert.severity,
                "src_ip": s_alert.src_ip,
                "dst_ip": s_alert.dst_ip,
                "src_port": s_alert.src_port,
                "dst_port": s_alert.dst_port,
                "proto": s_alert.proto,
                "timestamp": s_alert.timestamp,
                "mitre_technique": s_alert.mitre_id,
                "mitre_tactic": mitre.tactic_name,
                "dgis_guidance": mitre.dgis_guidance,
                "policy_iptables": policy.iptables_cmd if policy else None,
            })

    # Flush lingering active flows
    remaining_flows = sniffer.flush_remaining_flows()
    for flow in remaining_flows:
        verdict = detector.predict_flow(flow)
        if verdict.is_anomaly:
            mitre = MitreMapper.map_threat(
                technique_id=verdict.mitre_technique,
                threat_category=verdict.threat_category,
            )
            policy = soar_engine.generate_policy(
                src_ip=flow.key.src_ip,
                threat_category=verdict.threat_category,
                mitre_technique=verdict.mitre_technique,
                severity="CRITICAL" if verdict.confidence > 0.8 else "HIGH",
                target_port=flow.key.dst_port,
            )
            alerts.append({
                "source": "DEEP_ML_ANOMALY",
                "title": f"Anomaly: {verdict.threat_category}",
                "severity": "CRITICAL" if verdict.confidence > 0.8 else "HIGH",
                "src_ip": flow.key.src_ip,
                "dst_ip": flow.key.dst_ip,
                "src_port": flow.key.src_port,
                "dst_port": flow.key.dst_port,
                "proto": flow.key.proto,
                "timestamp": flow.last_time,
                "mitre_technique": verdict.mitre_technique,
                "mitre_tactic": mitre.tactic_name,
                "dgis_guidance": mitre.dgis_guidance,
                "confidence": verdict.confidence,
                "policy_iptables": policy.iptables_cmd if policy else None,
            })

    return {
        "pcap": pcap_path,
        "packets_processed": packet_count,
        "flows_analyzed": len(remaining_flows),
        "total_threats": len(alerts),
        "critical_threats": sum(1 for a in alerts if a["severity"] == "CRITICAL"),
        "alerts": alerts,
        "soar_policies": soar_engine.get_active_policies(),
    }


def main():
    parser = argparse.ArgumentParser(description="IRONCLAD-SOC-IDS Headless Threat Hunting CLI")
    parser.add_argument("--pcap", type=str, required=True, help="Path to .pcap capture file")
    parser.add_argument("--sensitivity", type=float, default=None, help="Autoencoder anomaly threshold")
    parser.add_argument("--dry-run", action="store_true", default=True, help="Enable SOAR dry-run mode (default)")
    parser.add_argument("--export-stix", type=str, help="Export threat report as OASIS STIX 2.1 JSON file")
    parser.add_argument("--export-soar", type=str, help="Export dynamic firewall containment shell script")
    parser.add_argument("--export-sitrep", type=str, help="Export military Situation Report (SITREP) in Markdown")
    parser.add_argument("--export-cef", type=str, help="Export threat events in ArcSight CEF (Common Event Format)")
    parser.add_argument("--export-syslog", type=str, help="Export threat events in RFC 5424 Syslog format")
    parser.add_argument("--forward-syslog", type=str, help="Forward alerts to remote syslog daemon (HOST:PORT)")
    parser.add_argument("--json", action="store_true", help="Output raw JSON to stdout")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit code 2 if critical threats detected")

    args = parser.parse_args()

    results = run_headless_inspection(
        pcap_path=args.pcap,
        sensitivity=args.sensitivity,
        dry_run=args.dry_run,
    )

    if args.export_stix:
        stix_exporter = StixExporter()
        stix_exporter.export_to_json(results["alerts"], filepath=args.export_stix)
        if not args.json:
            print(f"[✓] Exported STIX 2.1 Threat Intel bundle to: {args.export_stix}")

    if args.export_soar:
        lines = ["#!/usr/bin/env bash", "# IRONCLAD-SOC-IDS Automated Firewall Containment Rules", ""]
        for p in results["soar_policies"]:
            lines.append(f"# Threat: {p.threat_category} ({p.mitre_technique})")
            lines.append(p.iptables_cmd)
        with open(args.export_soar, "w") as f:
            f.write("\n".join(lines) + "\n")
        if not args.json:
            print(f"[✓] Exported SOAR Firewall rules to: {args.export_soar}")

    if args.export_sitrep:
        sitrep_gen = SitrepGenerator()
        sitrep_md = sitrep_gen.generate_sitrep_markdown(
            telemetry_source=results["pcap"],
            packets_count=results["packets_processed"],
            flows_count=results["flows_analyzed"],
            alerts=results["alerts"],
            soar_policies=results["soar_policies"],
        )
        with open(args.export_sitrep, "w") as f:
            f.write(sitrep_md)
        if not args.json:
            print(f"[✓] Exported Military SITREP document to: {args.export_sitrep}")

    if args.export_cef:
        forwarder = SyslogForwarder()
        cef_data = forwarder.export_batch_cef(results["alerts"])
        with open(args.export_cef, "w") as f:
            f.write(cef_data)
        if not args.json:
            print(f"[✓] Exported ArcSight CEF log to: {args.export_cef}")

    if args.export_syslog:
        forwarder = SyslogForwarder()
        syslog_data = forwarder.export_batch_rfc5424(results["alerts"])
        with open(args.export_syslog, "w") as f:
            f.write(syslog_data)
        if not args.json:
            print(f"[✓] Exported RFC 5424 Syslog records to: {args.export_syslog}")

    if args.forward_syslog:
        forwarder = SyslogForwarder()
        parts = args.forward_syslog.split(":")
        host = parts[0]
        port = int(parts[1]) if len(parts) > 1 else 514
        count = forwarder.forward_batch(results["alerts"], host=host, port=port)
        if not args.json:
            print(f"[✓] Forwarded {count} alerts via UDP to syslog collector {host}:{port}")

    if args.json:
        # Output clean JSON for automation
        serializable = {
            "pcap": results["pcap"],
            "packets_processed": results["packets_processed"],
            "flows_analyzed": results["flows_analyzed"],
            "total_threats": results["total_threats"],
            "critical_threats": results["critical_threats"],
            "alerts": results["alerts"],
        }
        print(json.dumps(serializable, indent=2, default=str))
    else:
        print(CLI_BANNER)
        print(f"[*] Target Capture : {results['pcap']}")
        print(f"[*] Packets Parsed : {results['packets_processed']}")
        print(f"[*] Total Flows    : {results['flows_analyzed']}")
        print(f"[*] Threats Flagged: {results['total_threats']} (Critical: {results['critical_threats']})")
        print("-" * 80)

        if not results["alerts"]:
            print("[✓] PERIMETER CLEAR: No adversarial signatures or ML anomalies detected.")
        else:
            for idx, a in enumerate(results["alerts"], start=1):
                print(f"[{idx:02d}] [{a['severity']}] {a['title']}")
                print(f"     Channel  : {a['src_ip']}:{a['src_port']} -> {a['dst_ip']}:{a['dst_port']} ({a['proto'].upper()})")
                print(f"     MITRE    : {a['mitre_technique']} ({a['mitre_tactic']})")
                print(f"     Direct   : {a['dgis_guidance']}")
                if a.get("policy_iptables"):
                    print(f"     SOAR Rule: {a['policy_iptables']}")
                print()

        print("=" * 80)

    if args.fail_on_critical and results["critical_threats"] > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
