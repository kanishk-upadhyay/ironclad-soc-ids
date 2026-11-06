"""
IRONCLAD-SOC-IDS: Tactical Military SOC Command Console
Targeting Directorate General of Information Systems (DGIS) & Indian Army Cyber Defense Operations.
A next-generation, dark-mode, defense-grade SOC console providing real-time alert triage,
C2 beacon jitter forensics, MITRE ATT&CK kill-chain mapping, and automated SOAR firewall containment.
"""

from __future__ import annotations

import datetime
import inspect
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Bootstrap project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from defense.firewall_soar import FirewallSoarEngine, IsolationPolicy
from engine.feature_extractor import FEATURE_NAMES, FlowManager, FlowRecord, format_hexdump
from engine.packet_sniffer import PacketSniffer
from engine.signature_matcher import SignatureAlert, SignatureMatcher
from ml.model import HybridAnomalyDetector
from threat_intel.mitre_mapper import MitreMapper
from threat_intel.sitrep_generator import SitrepGenerator
from threat_intel.stix_exporter import StixExporter
from threat_intel.syslog_forwarder import SyslogForwarder
from dashboard.topology_visualizer import generate_topology_svg

# Forward/backward compatible width dictionary for Streamlit
STRETCH_KW = {"width": "stretch"} if "width" in inspect.signature(st.dataframe).parameters else {"use_container_width": True}

# =============================================================================
# Streamlit Page Configuration & Next-Gen Military Dark-Mode CSS
# =============================================================================
st.set_page_config(
    page_title="IRONCLAD-SOC-IDS | DGIS Tactical Military Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

TACTICAL_CYBER_THEME = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Inter:wght@300;400;500;600;700&display=swap');

    /* Global Military Tactical Styling */
    html, body, [class*="css"], .stApp {
        background-color: #07090e !important;
        color: #d1d5db !important;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
    }

    /* Subtle Cyber Grid Background */
    .stApp::before {
        content: "";
        position: fixed;
        top: 0; left: 0; width: 100vw; height: 100vh;
        background-image: 
            linear-gradient(rgba(14, 23, 38, 0.45) 1px, transparent 1px),
            linear-gradient(90deg, rgba(14, 23, 38, 0.45) 1px, transparent 1px);
        background-size: 32px 32px;
        pointer-events: none;
        z-index: 0;
    }

    /* Top Command Header */
    .hud-header {
        position: relative;
        background: linear-gradient(135deg, rgba(15, 23, 42, 0.95) 0%, rgba(10, 15, 26, 0.95) 100%);
        border: 1px solid rgba(56, 189, 248, 0.25);
        border-top: 3px solid #38bdf8;
        border-radius: 10px;
        padding: 16px 24px;
        margin-bottom: 24px;
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.6), inset 0 1px 0 rgba(255, 255, 255, 0.05);
        backdrop-filter: blur(12px);
    }
    .hud-title {
        font-family: 'Chakra Petch', sans-serif;
        font-size: 1.65rem;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: #f8fafc;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .hud-subtitle {
        font-size: 0.82rem;
        letter-spacing: 0.08em;
        color: #94a3b8;
        text-transform: uppercase;
        margin-top: 2px;
    }
    .hud-badge-army {
        background: linear-gradient(135deg, #15803d 0%, #166534 100%);
        color: #f0fdf4;
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.08em;
        padding: 4px 10px;
        border-radius: 4px;
        border: 1px solid #22c55e;
        display: inline-block;
    }
    .hud-status-box {
        text-align: right;
    }
    .status-pulse-red {
        display: inline-block;
        width: 10px; height: 10px;
        border-radius: 50%;
        background-color: #ef4444;
        box-shadow: 0 0 12px #ef4444;
        animation: pulse-red 1.6s infinite;
        margin-right: 6px;
    }
    .status-pulse-green {
        display: inline-block;
        width: 10px; height: 10px;
        border-radius: 50%;
        background-color: #22c55e;
        box-shadow: 0 0 12px #22c55e;
        animation: pulse-green 2.0s infinite;
        margin-right: 6px;
    }
    @keyframes pulse-red {
        0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.7); }
        70% { transform: scale(1.15); box-shadow: 0 0 0 8px rgba(239, 68, 68, 0); }
        100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
    }
    @keyframes pulse-green {
        0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.7); }
        70% { transform: scale(1.15); box-shadow: 0 0 0 8px rgba(34, 197, 94, 0); }
        100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
    }

    /* Tactical HUD Metric Card */
    .hud-card {
        background: linear-gradient(135deg, rgba(17, 24, 39, 0.85) 0%, rgba(15, 23, 42, 0.85) 100%);
        border: 1px solid rgba(51, 65, 85, 0.7);
        border-radius: 8px;
        padding: 16px 18px;
        position: relative;
        overflow: hidden;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
        backdrop-filter: blur(8px);
        transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .hud-card:hover {
        transform: translateY(-2px);
        border-color: rgba(56, 189, 248, 0.6);
    }
    .hud-card-accent-cyan { border-left: 4px solid #06b6d4; }
    .hud-card-accent-indigo { border-left: 4px solid #6366f1; }
    .hud-card-accent-rose { border-left: 4px solid #f43f5e; }
    .hud-card-accent-amber { border-left: 4px solid #f59e0b; }
    .hud-card-accent-emerald { border-left: 4px solid #10b981; }

    .hud-card-label {
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.12em;
        color: #94a3b8;
        font-weight: 600;
        margin-bottom: 6px;
    }
    .hud-card-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 2.1rem;
        font-weight: 700;
        line-height: 1.1;
        color: #f8fafc;
    }
    .hud-card-footer {
        font-size: 0.74rem;
        color: #64748b;
        margin-top: 6px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }

    /* Threat Alert Card Styling */
    .alert-container {
        background: linear-gradient(180deg, rgba(20, 24, 35, 0.95) 0%, rgba(13, 17, 26, 0.95) 100%);
        border: 1px solid #1e293b;
        border-radius: 8px;
        margin-bottom: 14px;
        overflow: hidden;
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.35);
    }
    .alert-header-critical {
        background: linear-gradient(90deg, rgba(225, 29, 72, 0.25) 0%, rgba(15, 23, 42, 0.1) 100%);
        border-left: 4px solid #e11d48;
        padding: 12px 18px;
    }
    .alert-header-high {
        background: linear-gradient(90deg, rgba(245, 158, 11, 0.25) 0%, rgba(15, 23, 42, 0.1) 100%);
        border-left: 4px solid #f59e0b;
        padding: 12px 18px;
    }
    .alert-header-medium {
        background: linear-gradient(90deg, rgba(14, 165, 233, 0.25) 0%, rgba(15, 23, 42, 0.1) 100%);
        border-left: 4px solid #0ea5e9;
        padding: 12px 18px;
    }

    .badge-pill-critical {
        background-color: #e11d48;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-pill-high {
        background-color: #d97706;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }
    .badge-pill-medium {
        background-color: #0284c7;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.05em;
    }

    .vector-pill {
        background-color: #0f172a;
        color: #38bdf8;
        border: 1px solid #1e293b;
        padding: 4px 10px;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        display: inline-block;
    }

    /* Military Terminal Styling */
    .terminal-box {
        background-color: #030712 !important;
        border: 1px solid #1f2937 !important;
        border-radius: 6px !important;
        padding: 12px 16px !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.82rem !important;
        color: #4ade80 !important;
        box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.8);
    }

    /* Clean Streamlit Tab Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        border-bottom: 1px solid #1e293b;
    }
    .stTabs [data-baseweb="tab"] {
        font-family: 'Chakra Petch', sans-serif;
        font-size: 0.88rem;
        letter-spacing: 0.05em;
        font-weight: 600;
        color: #94a3b8;
        padding: 10px 18px;
        background-color: transparent;
        border-radius: 6px 6px 0 0;
        border: 1px solid transparent;
    }
    .stTabs [aria-selected="true"] {
        color: #38bdf8 !important;
        background-color: #0f172a !important;
        border: 1px solid #1e293b !important;
        border-bottom: 2px solid #38bdf8 !important;
    }
</style>
"""
st.markdown(TACTICAL_CYBER_THEME, unsafe_allow_html=True)


# =============================================================================
# Cached Detector & Engine Loader
# =============================================================================
@st.cache_resource
def load_tactical_defense_suite() -> Tuple[HybridAnomalyDetector, SignatureMatcher]:
    """Loads pre-trained PyTorch Autoencoder + Isolation Forest and Suricata threat rules."""
    weights_dir = os.path.join(str(Path(__file__).resolve().parent.parent), "ml", "weights")
    detector = HybridAnomalyDetector()
    if os.path.exists(weights_dir):
        loaded = detector.load(weights_dir)
        if not loaded:
            detector.is_trained = False
    sig_matcher = SignatureMatcher()
    return detector, sig_matcher


def execute_pcap_forensics(
    pcap_path: str,
    detector: HybridAnomalyDetector,
    sig_matcher: SignatureMatcher,
    soar_engine: FirewallSoarEngine,
) -> Dict[str, Any]:
    """Decodes pcap telemetry, evaluates Suricata signatures and PyTorch flow anomalies."""
    flow_mgr = FlowManager(active_timeout=60.0, idle_timeout=15.0)
    sniffer = PacketSniffer(flow_manager=flow_mgr, signature_matcher=sig_matcher)

    packet_records: List[Dict[str, Any]] = []
    signature_hits: List[SignatureAlert] = []
    analyzed_flows: List[FlowRecord] = []
    alerts: List[Dict[str, Any]] = []

    for pkt_meta, sig_alerts, completed_flow in sniffer.replay_pcap(pcap_path):
        packet_records.append({
            "timestamp": pkt_meta.timestamp,
            "src_ip": pkt_meta.src_ip,
            "dst_ip": pkt_meta.dst_ip,
            "src_port": pkt_meta.src_port,
            "dst_port": pkt_meta.dst_port,
            "proto": pkt_meta.proto,
            "length": pkt_meta.length,
            "flags": pkt_meta.flags,
            "ja3_hash": pkt_meta.ja3_hash or "N/A",
            "hexdump": format_hexdump(pkt_meta.payload, max_bytes=64) if pkt_meta.payload else "(None)",
        })
        for s_alert in sig_alerts:
            signature_hits.append(s_alert)
            mitre = MitreMapper.map_threat(technique_id=s_alert.mitre_id)
            policy = soar_engine.generate_policy(
                src_ip=s_alert.src_ip,
                threat_category=s_alert.msg,
                mitre_technique=s_alert.mitre_id,
                severity=s_alert.severity,
                target_port=s_alert.dst_port,
            )
            alerts.append({
                "type": "SURICATA_SIGNATURE_HIT",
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
                "details": f"Deterministic Suricata SID [{s_alert.rule_sid}] matched header pattern.",
                "policy": policy,
                "hexdump": format_hexdump(pkt_meta.payload, max_bytes=128) if pkt_meta.payload else None,
                "ja3_hash": s_alert.ja3_hash or pkt_meta.ja3_hash,
            })

        if completed_flow is not None:
            analyzed_flows.append(completed_flow)

    # Flush remaining active flows
    remaining = sniffer.flush_remaining_flows()
    analyzed_flows.extend(remaining)

    # Run PyTorch Flow Autoencoder + Isolation Forest Inference
    flow_summaries: List[Dict[str, Any]] = []
    for flow in analyzed_flows:
        verdict = detector.predict_flow(flow)
        f_dict = flow.to_summary_dict()
        f_dict["is_anomaly"] = verdict.is_anomaly
        f_dict["confidence"] = verdict.confidence
        f_dict["threat_category"] = verdict.threat_category
        f_dict["mitre_technique"] = verdict.mitre_technique
        f_dict["ae_error"] = verdict.ae_error
        f_dict["iforest_score"] = verdict.iforest_score
        f_dict["feature_attributions"] = verdict.feature_attributions
        f_dict["top_contributions"] = verdict.top_contributions
        flow_summaries.append(f_dict)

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
                "type": "ML_ANOMALY_DETECTION",
                "title": f"Zero-Day Anomaly: {verdict.threat_category}",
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
                "details": verdict.explanation,
                "confidence": verdict.confidence,
                "policy": policy,
                "hexdump": f_dict.get("hexdump"),
                "ja3_hash": f_dict.get("ja3_hash"),
                "feature_attributions": verdict.feature_attributions,
                "top_contributions": verdict.top_contributions,
            })

    return {
        "packets": packet_records,
        "flows": flow_summaries,
        "signature_hits": signature_hits,
        "alerts": alerts,
        "soar_policies": soar_engine.get_active_policies(),
    }


# =============================================================================
# Main Application Dashboard
# =============================================================================
def main():
    detector, sig_matcher = load_tactical_defense_suite()
    repo_root = Path(__file__).resolve().parent.parent

    # Current Timestamps for Military HUD
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%SZ")
    now_ist = datetime.datetime.now().strftime("%H:%M:%S IST")

    # Sidebar Controls
    with st.sidebar:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.15rem; font-weight: 700; color: #38bdf8; letter-spacing: 0.08em; margin-bottom: 4px;">
            TACTICAL RADAR CONTROLS
        </div>
        <div style="font-size: 0.74rem; color: #64748b; margin-bottom: 16px; text-transform: uppercase;">
            Directorate General of Information Systems
        </div>
        """, unsafe_allow_html=True)

        pcap_source = st.selectbox(
            "Telemetry Stream Source:",
            [
                "🔴 c2_beacon_scan.pcap (Adversary C2 & Port Scan)",
                "🟢 normal_traffic.pcap (Benign C4I Baseline)",
                "📁 Upload Custom Network Capture (.pcap)",
            ],
            index=0,
        )

        custom_file = None
        if "Upload Custom" in pcap_source:
            custom_file = st.file_uploader("Upload .pcap / .pcapng file", type=["pcap", "pcapng"])

        st.markdown("---")
        st.markdown("<div style='font-family: Chakra Petch; font-size: 0.85rem; font-weight: 600; color: #94a3b8; text-transform: uppercase;'>Defensive Engine Profile</div>", unsafe_allow_html=True)
        dry_run = st.toggle("SOAR Dry-Run Mode (Safe Auditing)", value=True, help="Simulate defensive iptables/nftables isolation rules without modifying host kernel tables.")
        sensitivity = st.slider("Autoencoder Sensitivity Threshold", min_value=0.01, max_value=0.10, value=float(detector.ae_threshold), step=0.005)
        detector.ae_threshold = sensitivity

        st.markdown("---")
        run_btn = st.button("⚡ EXECUTE TACTICAL INSPECTION", type="primary", **STRETCH_KW)

        st.markdown("""
        <div style="margin-top: 24px; padding: 12px; background: rgba(15, 23, 42, 0.6); border: 1px solid #1e293b; border-radius: 6px;">
            <div style="font-size: 0.72rem; color: #94a3b8; font-weight: 600; text-transform: uppercase;">Target Command Enclave</div>
            <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.78rem; color: #38bdf8; margin-top: 4px;">GRID-43R // C4I-SECTOR-09</div>
            <div style="font-size: 0.7rem; color: #64748b; margin-top: 2px;">SEC-POSTURE: RESTRICTED</div>
        </div>
        """, unsafe_allow_html=True)

    # Resolve target PCAP path
    if custom_file is not None:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            tmp.write(custom_file.read())
            pcap_path = tmp.name
    elif "c2_beacon_scan.pcap" in pcap_source:
        pcap_path = str(repo_root / "samples" / "c2_beacon_scan.pcap")
    else:
        pcap_path = str(repo_root / "samples" / "normal_traffic.pcap")

    # Ingest & Evaluate
    soar_engine = FirewallSoarEngine(dry_run=dry_run)
    results = execute_pcap_forensics(pcap_path, detector, sig_matcher, soar_engine)

    packets_df = pd.DataFrame(results["packets"])
    flows_df = pd.DataFrame(results["flows"])
    alerts = results["alerts"]
    soar_policies = results["soar_policies"]

    total_pkts = len(packets_df)
    total_flws = len(flows_df)
    total_alrts = len(alerts)
    critical_alrts = sum(1 for a in alerts if a.get("severity") == "CRITICAL")
    soar_blocks = len(soar_policies)
    is_under_attack = total_alrts > 0

    # Top Military HUD Banner
    status_pulse = "status-pulse-red" if is_under_attack else "status-pulse-green"
    status_text = "CYBERCON 1: ACTIVE ATTACK / INGRESS MITIGATION IN PROGRESS" if is_under_attack else "CYBERCON 4: DEFENSIVE MONITORING ACTIVE / ALL CHANNELS SECURE"
    status_color = "#f43f5e" if is_under_attack else "#10b981"

    st.markdown(f"""
    <div class="hud-header">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
            <div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="hud-badge-army">INDIAN ARMY | DGIS</span>
                    <span style="font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; color: #64748b;">AICTE INTERNSHIP TACTICAL PROJECT</span>
                </div>
                <div class="hud-title" style="margin-top: 4px;">
                    🛡️ IRONCLAD-SOC-IDS &nbsp;<span style="color: #38bdf8; font-weight: 400; font-size: 1.15rem;">TACTICAL C4I CYBER DEFENSE CONSOLE</span>
                </div>
                <div class="hud-subtitle">
                    Automated Intrusion Detection, APT C2 Threat Hunter & MITRE ATT&CK Defense Engine
                </div>
            </div>
            <div class="hud-status-box">
                <div style="display: flex; align-items: center; justify-content: flex-end;">
                    <span class="{status_pulse}"></span>
                    <span style="font-family: 'Chakra Petch', sans-serif; font-size: 0.85rem; font-weight: 700; color: {status_color}; letter-spacing: 0.05em;">
                        {status_text}
                    </span>
                </div>
                <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; color: #94a3b8; margin-top: 4px;">
                    ZULU TIME: <span style="color: #f8fafc;">{now_utc}</span> &nbsp;|&nbsp; LOCAL: <span style="color: #38bdf8;">{now_ist}</span>
                </div>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # 5 Glowing HUD Metric Tiles
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.markdown(f"""
        <div class="hud-card hud-card-accent-cyan">
            <div class="hud-card-label">Packets Ingested</div>
            <div class="hud-card-num">{total_pkts}</div>
            <div class="hud-card-footer">
                <span>SCAPY L2/L3 ENGINE</span>
                <span style="color: #06b6d4;">LIVE PARSE</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        st.markdown(f"""
        <div class="hud-card hud-card-accent-indigo">
            <div class="hud-card-label">5-Tuple Sessions</div>
            <div class="hud-card-num">{total_flws}</div>
            <div class="hud-card-footer">
                <span>BIDIRECTIONAL FLOWS</span>
                <span style="color: #6366f1;">ACTIVE TABLE</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
    with col3:
        st.markdown(f"""
        <div class="hud-card hud-card-accent-rose">
            <div class="hud-card-label">Threats Intercepted</div>
            <div class="hud-card-num" style="color: {'#f43f5e' if total_alrts > 0 else '#10b981'};">{total_alrts}</div>
            <div class="hud-card-footer">
                <span>HYBRID ML + SURICATA</span>
                <span style="color: {'#f43f5e' if total_alrts > 0 else '#10b981'};">{'ACTION REQUIRED' if total_alrts > 0 else 'CLEAR'}</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
    with col4:
        st.markdown(f"""
        <div class="hud-card hud-card-accent-amber">
            <div class="hud-card-label">Critical Severity</div>
            <div class="hud-card-num" style="color: {'#f59e0b' if critical_alrts > 0 else '#64748b'};">{critical_alrts}</div>
            <div class="hud-card-footer">
                <span>IMMEDIATE ISOLATION</span>
                <span style="color: #f59e0b;">DEFCON 1</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
    with col5:
        st.markdown(f"""
        <div class="hud-card hud-card-accent-emerald">
            <div class="hud-card-label">SOAR Mitigations</div>
            <div class="hud-card-num" style="color: #10b981;">{soar_blocks}</div>
            <div class="hud-card-footer">
                <span>DYNAMIC FIREWALLS</span>
                <span style="color: #10b981;">{'ACTIVE LEDGER' if soar_blocks > 0 else 'STANDBY'}</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='margin-bottom: 24px;'></div>", unsafe_allow_html=True)

    # Main Tabbed Operations Desks
    tab_alerts, tab_topology, tab_forensics, tab_mitre, tab_soar, tab_explorer = st.tabs([
        "🚨 INCIDENT COMMAND & TRIAGE",
        "🌐 TACTICAL ATTACK TOPOLOGY",
        "📡 C2 BEACONING & ML FORENSICS",
        "🎯 MITRE ATT&CK KILL-CHAIN MATRIX",
        "🛡️ AUTOMATED DEFENSE & SOAR CONSOLE",
        "🔍 DEEP PACKET & TELEMETRY EXPLORER",
    ])

    # =========================================================================
    # TAB 1: Incident Command & Triage
    # =========================================================================
    with tab_alerts:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            TACTICAL INCIDENT QUEUE & THREAT CORRELATION FEED
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Real-time correlation of deterministic Suricata signatures and PyTorch deep reconstruction anomalies.
        </div>
        """, unsafe_allow_html=True)

        with st.expander("📖 Field Analyst Explainer: Understanding Hybrid Threat Correlation", expanded=False):
            st.markdown("""
            - **Deterministic Signatures (Suricata Engine)**: Evaluates L4-L7 payload patterns, known Cobalt Strike / Havoc beacon headers, and unauthorized reverse shell ports. High precision for known threat indicators.
            - **Behavioral Anomaly Engine (PyTorch Deep Autoencoder + Isolation Forest)**: Continuously scores 14-dimensional flow telemetry. Flags zero-day activity, periodic beaconing cadence, and high-entropy data theft even when payloads are encrypted or obfuscated.
            """)

        if not alerts:
            st.markdown("""
            <div style="background: rgba(16, 185, 129, 0.1); border: 1px solid #10b981; border-radius: 8px; padding: 24px; text-align: center;">
                <div style="font-size: 2rem; margin-bottom: 8px;">🛡️</div>
                <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.15rem; font-weight: 700; color: #10b981;">
                    TACTICAL ENCLAVE PERIMETER CLEAR
                </div>
                <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 4px;">
                    No adversary C2 beaconing, port reconnaissance sweeps, or exfiltration anomalies detected in the current telemetry feed.
                </div>
            </div>
            """, unsafe_allow_html=True)
        else:
            for idx, alert in enumerate(alerts):
                sev = alert.get("severity", "HIGH")
                badge_class = "badge-pill-critical" if sev == "CRITICAL" else ("badge-pill-high" if sev == "HIGH" else "badge-pill-medium")
                hdr_class = "alert-header-critical" if sev == "CRITICAL" else ("alert-header-high" if sev == "HIGH" else "alert-header-medium")

                with st.expander(f"[{sev}] {alert['title']} — {alert['src_ip']} ➔ {alert['dst_ip']}:{alert['dst_port']}", expanded=(idx == 0)):
                    c_left, c_right = st.columns([3, 2])
                    with c_left:
                        st.markdown(f"""
                        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 10px;">
                            <span class="{badge_class}">{sev}</span>
                            <span style="font-family: 'JetBrains Mono', monospace; font-size: 0.78rem; color: #94a3b8;">DETECTED BY: {alert['type']}</span>
                        </div>
                        """, unsafe_allow_html=True)

                        st.markdown(f"""
                        <div style="margin-bottom: 12px;">
                            <span style="color: #64748b; font-size: 0.75rem; text-transform: uppercase; font-weight: 600;">Vector Channel:</span><br>
                            <span class="vector-pill">{alert['src_ip']}:{alert['src_port']} ──[{alert['proto'].upper()}]──► {alert['dst_ip']}:{alert['dst_port']}</span>
                        </div>
                        """, unsafe_allow_html=True)

                        st.markdown(f"**Diagnostic Evidence:** `{alert['details']}`")

                        if alert.get("ja3_hash"):
                            st.markdown(f"""
                            <div style="background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.35); padding: 6px 12px; border-radius: 4px; margin-top: 8px; margin-bottom: 8px;">
                                <span style="font-family: 'Chakra Petch', sans-serif; font-size: 0.72rem; font-weight: 700; color: #818cf8; text-transform: uppercase;">🔒 TLS Client Fingerprint (JA3)</span><br>
                                <code style="font-family: 'JetBrains Mono', monospace; font-size: 0.78rem; color: #c7d2fe;">MD5: {alert['ja3_hash']}</code>
                            </div>
                            """, unsafe_allow_html=True)

                        if alert.get("hexdump"):
                            with st.expander("🔍 Inspect Raw Frame Payload (Wireshark Hexdump)", expanded=False):
                                st.code(alert["hexdump"], language="text")

                        st.markdown(f"""
                        <div style="background: rgba(14, 165, 233, 0.1); border-left: 3px solid #0ea5e9; padding: 10px 14px; border-radius: 4px; margin-top: 12px;">
                            <div style="font-family: 'Chakra Petch', sans-serif; font-size: 0.75rem; font-weight: 700; color: #38bdf8; text-transform: uppercase;">
                                🛡️ DGIS Tactical Directive
                            </div>
                            <div style="font-size: 0.82rem; color: #cbd5e1; margin-top: 3px;">
                                {alert.get('dgis_guidance', 'Isolate node at tactical router.')}
                            </div>
                        </div>
                        """, unsafe_allow_html=True)

                    with c_right:
                        tech_id = alert.get("mitre_technique", "T1071")
                        st.markdown(f"**MITRE ATT&CK Technique:** [`{tech_id}`](https://attack.mitre.org/techniques/{tech_id.replace('.', '/')})")
                        st.markdown(f"**Tactic Category:** `{alert.get('mitre_tactic', 'Command and Control')}`")

                        policy: Optional[IsolationPolicy] = alert.get("policy")
                        if policy:
                            st.markdown("<div style='font-size: 0.75rem; font-weight: 600; color: #94a3b8; text-transform: uppercase; margin-top: 8px;'>Active SOAR Quarantine Command:</div>", unsafe_allow_html=True)
                            st.code(policy.iptables_cmd, language="bash")

                        top_contribs = alert.get("top_contributions", [])
                        if top_contribs:
                            st.markdown("<div style='font-size: 0.75rem; font-weight: 700; color: #38bdf8; text-transform: uppercase; margin-top: 10px; margin-bottom: 4px;'>🧠 XAI Feature Attribution Signals:</div>", unsafe_allow_html=True)
                            badges = " ".join([
                                f"<span style='background: rgba(14, 165, 233, 0.15); border: 1px solid rgba(14, 165, 233, 0.4); padding: 3px 8px; border-radius: 4px; font-family: JetBrains Mono, monospace; font-size: 0.74rem; color: #38bdf8; margin-right: 4px; display: inline-block;'>{k.upper()}: +{v:.1f}%</span>"
                                for k, v in top_contribs
                            ])
                            st.markdown(badges, unsafe_allow_html=True)

                        attr_dict = alert.get("feature_attributions")
                        if attr_dict and alert.get("type") == "ML_ANOMALY_DETECTION":
                            with st.expander("📊 Inspect Full XAI Feature Attribution Chart", expanded=False):
                                df_xai = pd.DataFrame([
                                    {"Feature": k.upper(), "Contribution (%)": v}
                                    for k, v in sorted(attr_dict.items(), key=lambda x: x[1], reverse=True)
                                ])
                                chart_xai = alt.Chart(df_xai).mark_bar(cornerRadius=3).encode(
                                    x=alt.X("Contribution (%):Q", scale=alt.Scale(domain=[0, max(100.0, float(df_xai['Contribution (%)'].max() + 5))])),
                                    y=alt.Y("Feature:N", sort="-x", title=None),
                                    color=alt.Color("Contribution (%):Q", scale=alt.Scale(scheme="redyellowblue", reverse=True), legend=None),
                                    tooltip=["Feature", "Contribution (%)"]
                                ).properties(height=240)
                                st.altair_chart(chart_xai, **STRETCH_KW)

    # =========================================================================
    # TAB 2: Tactical Attack Topology
    # =========================================================================
    with tab_topology:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            TACTICAL NETWORK ATTACK TOPOLOGY & VECTOR MAP
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Dynamic spatial mapping of tactical gateways, compromised field sector terminals, and external adversary infrastructure.
        </div>
        """, unsafe_allow_html=True)

        topo_svg = generate_topology_svg(results["flows"], results["alerts"])
        st.markdown(topo_svg, unsafe_allow_html=True)

        st.markdown("<div style='margin-top: 18px;'></div>", unsafe_allow_html=True)
        c_t1, c_t2, c_t3 = st.columns(3)
        with c_t1:
            st.markdown("""
            <div style="background: rgba(14, 165, 233, 0.1); border: 1px solid rgba(14, 165, 233, 0.3); border-radius: 6px; padding: 12px;">
                <div style="font-family: 'Chakra Petch', sans-serif; font-size: 0.8rem; font-weight: 700; color: #38bdf8;">ZONE A: SECURE GATEWAY & DNS</div>
                <div style="font-size: 0.76rem; color: #94a3b8; margin-top: 4px;">Tactical Operations Center (TOC) authoritative relays, NTP time sync, and boundary routers.</div>
            </div>
            """, unsafe_allow_html=True)
        with c_t2:
            st.markdown("""
            <div style="background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.3); border-radius: 6px; padding: 12px;">
                <div style="font-family: 'Chakra Petch', sans-serif; font-size: 0.8rem; font-weight: 700; color: #fbbf24;">ZONE B: FIELD SECTOR NODES</div>
                <div style="font-size: 0.76rem; color: #94a3b8; margin-top: 4px;">Forward field squad radios, ruggedized combat terminals, and IoT sensor telemetry stations.</div>
            </div>
            """, unsafe_allow_html=True)
        with c_t3:
            st.markdown("""
            <div style="background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); border-radius: 6px; padding: 12px;">
                <div style="font-family: 'Chakra Petch', sans-serif; font-size: 0.8rem; font-weight: 700; color: #f87171;">ZONE C: ADVERSARY INFRASTRUCTURE</div>
                <div style="font-size: 0.76rem; color: #94a3b8; margin-top: 4px;">Rogue foreign IP relays, reconnaissance scanning hosts, and covert exfiltration dropboxes.</div>
            </div>
            """, unsafe_allow_html=True)

    # =========================================================================
    # TAB 2: C2 Beaconing & ML Forensics
    # =========================================================================
    with tab_forensics:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            MATHEMATICAL C2 FORENSICS & THERMODYNAMIC FLOW ANALYSIS
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Isolating automated adversary implants by analyzing inter-arrival time (IAT) jitter deviation, payload Shannon entropy, and Autoencoder reconstruction loss.
        </div>
        """, unsafe_allow_html=True)

        with st.expander("📖 Mathematical Deep Dive: Why Jitter & Shannon Entropy Expose APTs", expanded=False):
            st.markdown("""
            - **Inter-Arrival Jitter ($\\\\sigma_{\\\\text{IAT}}$)**: When humans browse, click links, or stream audio/video, network intervals fluctuate ($\\\\sigma_{\\\\text{IAT}} \\\\ge 0.4\\\\text{s}$). Automated botnet implants query on a timer (e.g. exactly 3.0s with $\\\\sigma_{\\\\text{IAT}} \\\\le 0.002\\\\text{s}$), producing an unmistakable flat line on the scatter plot.
            - **Shannon Entropy ($H(X)$)**: Quantifies the randomness of packet bytes from 0.0 (uniform bytes) to 8.0 (pure entropy). Plaintext command telemetry ranges from 3.5 to 5.5. Encrypted or compressed exfiltration archives exceed 7.4.
            - **Autoencoder Reconstruction Error**: Normal military flows reconstruct with low MSE (<0.03). Zero-day anomalies produce massive reconstruction errors (>35.0).
            """)

        if not flows_df.empty:
            feat_rows = []
            for _, r in flows_df.iterrows():
                f_dict = r.get("features", {})
                row = {
                    "flow": f"{r['src_ip']} -> {r['dst_ip']}:{r['dst_port']}",
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "is_anomaly": r["is_anomaly"],
                    "threat_category": r["threat_category"],
                    "confidence": r["confidence"],
                    "ae_error": r["ae_error"],
                    "duration": f_dict.get("flow_duration", 0.0),
                    "total_packets": f_dict.get("total_packets", 0),
                    "iat_mean": f_dict.get("iat_mean", 0.0),
                    "iat_std": f_dict.get("iat_std", 0.0),
                    "entropy": f_dict.get("flow_entropy", 0.0),
                    "byte_ratio": f_dict.get("byte_ratio", 0.0),
                }
                feat_rows.append(row)
            df_plot = pd.DataFrame(feat_rows)

            c_chart1, c_chart2 = st.columns(2)
            with c_chart1:
                st.markdown("<div style='font-family: Chakra Petch; font-size: 0.92rem; font-weight: 600; color: #38bdf8;'>⏱️ C2 Periodic Beaconing Forensics: IAT Mean vs IAT Jitter (Std)</div>", unsafe_allow_html=True)
                chart_iat = alt.Chart(df_plot).mark_circle(size=160).encode(
                    x=alt.X("iat_mean:Q", title="Mean Inter-Arrival Time (seconds)"),
                    y=alt.Y("iat_std:Q", title="IAT Jitter / Standard Deviation (seconds)"),
                    color=alt.Color("is_anomaly:N", scale=alt.Scale(domain=[False, True], range=["#10b981", "#f43f5e"]), title="Anomaly Flagged"),
                    tooltip=["flow", "threat_category", "iat_mean", "iat_std", "confidence"],
                ).properties(height=340).interactive()
                st.altair_chart(chart_iat, **STRETCH_KW)
                st.caption("🔬 Mathematical Proof: The flat line near y ≈ 0.001s isolates automated botnet C2 heartbeats with microscopic jitter.")

            with c_chart2:
                st.markdown("<div style='font-family: Chakra Petch; font-size: 0.92rem; font-weight: 600; color: #38bdf8;'>🧬 Data Exfiltration Forensics: Shannon Entropy vs Byte Asymmetry</div>", unsafe_allow_html=True)
                chart_exfil = alt.Chart(df_plot).mark_circle(size=160).encode(
                    x=alt.X("entropy:Q", title="Shannon Payload Entropy (0.0 - 8.0)"),
                    y=alt.Y("byte_ratio:Q", title="Outbound Byte Asymmetry Ratio"),
                    color=alt.Color("is_anomaly:N", scale=alt.Scale(domain=[False, True], range=["#10b981", "#f43f5e"]), title="Anomaly Flagged"),
                    tooltip=["flow", "threat_category", "entropy", "byte_ratio", "confidence"],
                ).properties(height=340).interactive()
                st.altair_chart(chart_exfil, **STRETCH_KW)
                st.caption("🔬 Mathematical Proof: High entropy (>7.4) coupled with extreme byte upload ratio (>15:1) reveals compressed/encrypted exfiltration.")

            st.markdown("<div style='margin-top: 16px; font-family: Chakra Petch; font-size: 0.92rem; font-weight: 600; color: #38bdf8;'>📉 Deep Autoencoder Reconstruction Loss (MSE) by Flow Conversation</div>", unsafe_allow_html=True)
            chart_mse = alt.Chart(df_plot).mark_bar().encode(
                x=alt.X("flow:N", sort="-y", title="Communication Flow (5-Tuple)"),
                y=alt.Y("ae_error:Q", title="Reconstruction Error MSE"),
                color=alt.Color("is_anomaly:N", scale=alt.Scale(domain=[False, True], range=["#10b981", "#f43f5e"])),
                tooltip=["flow", "threat_category", "ae_error", "confidence"],
            ).properties(height=260).interactive()
            st.altair_chart(chart_mse, **STRETCH_KW)

            # Explainable AI (XAI) Feature Attribution Inspector
            st.markdown("<div style='margin-top: 24px; font-family: Chakra Petch; font-size: 1.05rem; font-weight: 700; color: #f8fafc;'>🧠 EXPLAINABLE AI (XAI) FEATURE ATTRIBUTION INSPECTOR</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size: 0.82rem; color: #94a3b8; margin-bottom: 12px;'>Deconstruct neural network reconstruction error across individual telemetry dimensions for any session.</div>", unsafe_allow_html=True)

            anomalous_flows = [f for f in results["flows"] if f.get("is_anomaly")]
            target_flows = anomalous_flows if anomalous_flows else results["flows"]

            if target_flows:
                flow_labels = [f"{f['src_ip']}:{f['src_port']} -> {f['dst_ip']}:{f['dst_port']} [{f.get('threat_category', 'FLOW')}]" for f in target_flows]
                sel_f_idx = st.selectbox("Select Flow for XAI Feature Attribution Breakdown:", range(len(target_flows)), format_func=lambda i: flow_labels[i])
                sel_f = target_flows[sel_f_idx]

                top_3 = sel_f.get("top_contributions", [])
                c_x1, c_x2 = st.columns([1, 2])
                with c_x1:
                    st.markdown(f"**Flow Category:** `{sel_f.get('threat_category')}`")
                    st.markdown(f"**Autoencoder MSE:** `{sel_f.get('ae_error', 0.0):.4f}`")
                    st.markdown(f"**Isolation Forest:** `{sel_f.get('iforest_score', 0.0):.4f}`")
                    st.markdown("**Top Contributors:**")
                    for rk, (name, pct) in enumerate(top_3, 1):
                        st.markdown(f"{rk}. **`{name.upper()}`**: `+{pct:.1f}%`")
                with c_x2:
                    attr_dict = sel_f.get("feature_attributions", {})
                    if attr_dict:
                        df_attr = pd.DataFrame([{"Feature": k.upper(), "Contribution (%)": v} for k, v in sorted(attr_dict.items(), key=lambda x: x[1], reverse=True)])
                        chart_attr = alt.Chart(df_attr).mark_bar(cornerRadius=3).encode(
                            x=alt.X("Contribution (%):Q", scale=alt.Scale(domain=[0, 100])),
                            y=alt.Y("Feature:N", sort="-x", title=None),
                            color=alt.Color("Contribution (%):Q", scale=alt.Scale(scheme="tealblues", reverse=True), legend=None),
                            tooltip=["Feature", "Contribution (%)"]
                        ).properties(height=260)
                        st.altair_chart(chart_attr, **STRETCH_KW)

    # =========================================================================
    # TAB 3: MITRE ATT&CK Kill-Chain Matrix
    # =========================================================================
    with tab_mitre:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            MITRE ATT&CK ENTERPRISE KILL-CHAIN ALIGNMENT
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Mapping identified tactics, techniques, and procedures (TTPs) directly to military cyber defense operations.
        </div>
        """, unsafe_allow_html=True)

        with st.expander("📖 Military Threat Taxonomy: Mapping TTPs to C4I Defensive Doctrines", expanded=False):
            st.markdown("""
            - **T1071 (Command and Control)**: Communication channels used to maintain persistent access to compromised tactical field nodes.
            - **T1046 (Reconnaissance)**: Port scanning and service enumeration attempts to map internal tactical subnets.
            - **T1048 (Exfiltration)**: Unauthorized egress of classified data over non-standard or alternative communication links.
            """)

        if alerts:
            tactic_counts: Dict[str, int] = {}
            technique_details: List[Dict[str, Any]] = []

            for a in alerts:
                tactic = a.get("mitre_tactic", "Command and Control")
                tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
                tech_id = a.get("mitre_technique", "T1071")
                mitre_info = MitreMapper.map_threat(technique_id=tech_id)
                technique_details.append({
                    "Technique ID": tech_id,
                    "Technique Name": mitre_info.technique_name,
                    "Sub-technique": mitre_info.subtechnique_name,
                    "Tactic": mitre_info.tactic_name,
                    "Severity": mitre_info.severity,
                    "DGIS Defense Action": mitre_info.dgis_guidance,
                })

            col_m1, col_m2 = st.columns([1, 2])
            with col_m1:
                st.markdown("<div style='font-family: Chakra Petch; font-size: 0.9rem; font-weight: 600; color: #38bdf8; margin-bottom: 8px;'>Tactic Distribution</div>", unsafe_allow_html=True)
                df_tactics = pd.DataFrame(list(tactic_counts.items()), columns=["Tactic", "Alert Count"])
                st.dataframe(df_tactics, hide_index=True, **STRETCH_KW)

            with col_m2:
                st.markdown("<div style='font-family: Chakra Petch; font-size: 0.9rem; font-weight: 600; color: #38bdf8; margin-bottom: 8px;'>Identified Techniques & Procedures</div>", unsafe_allow_html=True)
                df_techs = pd.DataFrame(technique_details).drop_duplicates(subset=["Technique ID"])
                st.dataframe(df_techs, hide_index=True, **STRETCH_KW)
        else:
            st.info("No active threats detected. MITRE matrix is clear.")

    # =========================================================================
    # TAB 4: Automated Defense (SOAR) & Terminal Console
    # =========================================================================
    with tab_soar:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            TACTICAL SOAR (SECURITY ORCHESTRATION, AUTOMATION & RESPONSE)
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Dynamic firewall isolation generation for perimeter containment and OASIS STIX 2.1 threat intelligence export.
        </div>
        """, unsafe_allow_html=True)

        with st.expander("📖 SOAR Tactical Containment Playbook: Safe Isolation & Rollback", expanded=False):
            st.markdown("""
            - **Dynamic Quarantine**: Generates immediate drop rules at the edge router (`iptables`, `nftables`, or Cisco IOS ACL) to sever C2 channels without rebooting or disconnecting legitimate traffic.
            - **Dry-Run Auditing**: Ensures safety in production command networks by verifying rule syntax before kernel-level injection.
            - **Rollback Guarantee**: Every generated isolation policy includes a counterpart deletion rule (`iptables -D`) to reverse isolation immediately in case of an operational override.
            """)

        c_exp1, c_exp2, c_exp3, c_exp4 = st.columns(4)
        stix_exporter = StixExporter()
        stix_bundle_json = stix_exporter.export_to_json(alerts)

        with c_exp1:
            st.download_button(
                label="📥 Export OASIS STIX 2.1 JSON",
                data=stix_bundle_json,
                file_name=f"ironclad_stix21_{int(time.time())}.json",
                mime="application/json",
                **STRETCH_KW,
            )

        with c_exp2:
            sh_lines = ["#!/usr/bin/env bash", "# IRONCLAD-SOC-IDS Automated Firewall Isolation Script", ""]
            for p in soar_policies:
                sh_lines.append(f"# Threat: {p.threat_category} ({p.mitre_technique})")
                sh_lines.append(p.iptables_cmd)
            firewall_script = "\n".join(sh_lines)

            st.download_button(
                label="🛡️ Export iptables Containment Script",
                data=firewall_script,
                file_name="quarantine_rules.sh",
                mime="text/x-sh",
                **STRETCH_KW,
            )

        with c_exp3:
            st.download_button(
                label="📄 Export Incident Forensics Report",
                data=json.dumps(alerts, indent=2, default=str),
                file_name="tactical_incident_report.json",
                mime="application/json",
                **STRETCH_KW,
            )

        sitrep_gen = SitrepGenerator()
        sitrep_md = sitrep_gen.generate_sitrep_markdown(
            telemetry_source=pcap_source,
            packets_count=total_pkts,
            flows_count=total_flws,
            alerts=alerts,
            soar_policies=soar_policies,
        )

        with c_exp4:
            st.download_button(
                label="🎖️ Export Military SITREP (AAR)",
                data=sitrep_md,
                file_name=f"dgis_sitrep_{int(time.time())}.md",
                mime="text/markdown",
                **STRETCH_KW,
            )

        c_siem1, c_siem2 = st.columns(2)
        forwarder = SyslogForwarder()
        cef_bundle = forwarder.export_batch_cef(alerts)
        syslog_bundle = forwarder.export_batch_rfc5424(alerts)

        with c_siem1:
            st.download_button(
                label="📡 Export ArcSight CEF SIEM Feed",
                data=cef_bundle,
                file_name=f"ironclad_cef_{int(time.time())}.log",
                mime="text/plain",
                **STRETCH_KW,
            )
        with c_siem2:
            st.download_button(
                label="📋 Export RFC 5424 Syslog Records",
                data=syslog_bundle,
                file_name=f"ironclad_rfc5424_{int(time.time())}.log",
                mime="text/plain",
                **STRETCH_KW,
            )

        with st.expander("📄 Preview Official Military Situation Report (SITREP / AAR)", expanded=False):
            st.markdown(sitrep_md)

        with st.expander("📡 Preview Tactical SIEM Syslog Feeds (CEF & RFC 5424)", expanded=False):
            st.markdown("**ArcSight Common Event Format (CEF:0):**")
            st.code(cef_bundle[:2000] if cef_bundle else "(No alerts to export)", language="text")
            st.markdown("**RFC 5424 Structured Syslog Record:**")
            st.code(syslog_bundle[:2000] if syslog_bundle else "(No alerts to export)", language="text")

        st.markdown("---")
        st.markdown("<div style='font-family: Chakra Petch; font-size: 1.0rem; font-weight: 600; color: #f8fafc; margin-bottom: 12px;'>ACTIVE QUARANTINE LEDGER & MULTI-PLATFORM DEFENSE COMMANDS</div>", unsafe_allow_html=True)
        if soar_policies:
            for p in soar_policies:
                with st.container():
                    st.markdown(f"""
                    <div style="background: rgba(15, 23, 42, 0.7); border: 1px solid #1e293b; border-radius: 6px; padding: 14px; margin-bottom: 12px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                            <span style="font-family: 'JetBrains Mono', monospace; font-size: 0.95rem; font-weight: 700; color: #f43f5e;">
                                🔒 TARGET QUARANTINE: {p.target_ip}
                            </span>
                            <span style="font-size: 0.75rem; color: #94a3b8; font-family: 'Chakra Petch';">
                                MITRE: <span style="color: #38bdf8;">{p.mitre_technique}</span> &nbsp;|&nbsp; SEVERITY: <span style="color: #f59e0b;">{p.severity}</span>
                            </span>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                    c_fw1, c_fw2 = st.columns(2)
                    with c_fw1:
                        st.markdown("*Linux iptables Isolation:*")
                        st.code(p.iptables_cmd, language="bash")
                        st.markdown("*Rollback / Restore Command:*")
                        st.code(p.rollback_iptables, language="bash")
                    with c_fw2:
                        st.markdown("*Modern nftables Command:*")
                        st.code(p.nftables_cmd, language="bash")
                        st.markdown("*Tactical Router (Cisco IOS ACL):*")
                        st.code(p.cisco_acl, language="text")
        else:
            st.info("No active isolation policies generated.")

    # =========================================================================
    # TAB 6: Deep Packet & Telemetry Explorer
    # =========================================================================
    with tab_explorer:
        st.markdown("""
        <div style="font-family: 'Chakra Petch', sans-serif; font-size: 1.1rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px;">
            DEEP PACKET INSPECTION (DPI) & TELEMETRY EXPLORER
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 16px;">
            Comprehensive tabular records of analyzed sessions and raw ingested L2/L3 packets.
        </div>
        """, unsafe_allow_html=True)

        if not flows_df.empty:
            st.markdown("##### Completed Network Sessions (5-Tuple Flows)")
            cols_to_show = ["src_ip", "dst_ip", "src_port", "dst_port", "proto", "duration", "total_packets", "total_bytes", "is_anomaly", "threat_category", "confidence"]
            st.dataframe(flows_df[cols_to_show], **STRETCH_KW)

            with st.expander("🔬 Deep Session Hexdump & JA3 Inspector", expanded=False):
                selected_flow_idx = st.selectbox(
                    "Select Flow to Inspect Payload Bytes:",
                    range(len(flows_df)),
                    format_func=lambda i: f"Flow #{i+1}: {flows_df.iloc[i]['src_ip']}:{flows_df.iloc[i]['src_port']} -> {flows_df.iloc[i]['dst_ip']}:{flows_df.iloc[i]['dst_port']} ({flows_df.iloc[i]['proto'].upper()}) - Threat: {flows_df.iloc[i]['threat_category']}"
                )
                selected_row = flows_df.iloc[selected_flow_idx]
                st.markdown(f"**Session:** `{selected_row['src_ip']}:{selected_row['src_port']} ➔ {selected_row['dst_ip']}:{selected_row['dst_port']}` | **JA3 TLS:** `{selected_row.get('ja3_hash') or 'N/A'}`")
                st.code(selected_row.get("hexdump", "(No payload bytes)"), language="text")

        if not packets_df.empty:
            st.markdown("##### Raw Ingested Packet Headers (First 100 Frames)")
            st.dataframe(packets_df.head(100), **STRETCH_KW)


if __name__ == "__main__":
    main()
