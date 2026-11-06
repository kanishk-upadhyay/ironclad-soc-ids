"""
IRONCLAD-SOC-IDS: Tactical Military SOC Console
Interactive dark-mode Streamlit dashboard engineered for DGIS military cyber defense operations.
Provides real-time alert triage, C2 beacon forensics, MITRE ATT&CK mapping, and SOAR rule execution.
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
from typing import Any, Dict, List, Optional

# Bootstrap project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

# Forward/backward compatible width dictionary for Streamlit
STRETCH_KW = {"width": "stretch"} if "width" in inspect.signature(st.dataframe).parameters else {"use_container_width": True}

from defense.firewall_soar import FirewallSoarEngine, IsolationPolicy
from engine.feature_extractor import FEATURE_NAMES, FlowManager, FlowRecord
from engine.packet_sniffer import PacketSniffer
from engine.signature_matcher import SignatureAlert, SignatureMatcher
from ml.model import HybridAnomalyDetector
from threat_intel.mitre_mapper import MitreMapper
from threat_intel.stix_exporter import StixExporter


# =============================================================================
# Streamlit Page Configuration & Tactical Military Dark-Mode Theme
# =============================================================================
st.set_page_config(
    page_title="IRONCLAD-SOC-IDS | DGIS Tactical Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

TACTICAL_CSS = """
<style>
    /* Dark tactical military theme */
    .stApp {
        background-color: #0d1117;
        color: #c9d1d9;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    
    /* Tactical metric cards */
    .metric-card {
        background: linear-gradient(135deg, #161b22 0%, #21262d 100%);
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px 20px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.4);
    }
    .metric-title {
        font-size: 0.85rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #8b949e;
        margin-bottom: 4px;
        font-weight: 600;
    }
    .metric-value {
        font-size: 1.9rem;
        font-weight: 700;
        color: #f0f6fc;
        font-family: 'JetBrains Mono', 'SF Mono', monospace;
    }
    .metric-sub {
        font-size: 0.75rem;
        margin-top: 4px;
    }
    
    /* Military Banner */
    .military-banner {
        background: linear-gradient(90deg, #1e293b 0%, #0f172a 100%);
        border-left: 4px solid #238636;
        border-right: 1px solid #334155;
        border-top: 1px solid #334155;
        border-bottom: 1px solid #334155;
        border-radius: 6px;
        padding: 12px 18px;
        margin-bottom: 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .badge-dgis {
        background-color: #238636;
        color: #ffffff;
        font-size: 0.75rem;
        font-weight: 700;
        padding: 3px 8px;
        border-radius: 4px;
        letter-spacing: 0.05em;
        text-transform: uppercase;
    }
    
    /* Threat Badges */
    .badge-critical {
        background-color: #da3633;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.8rem;
    }
    .badge-high {
        background-color: #d29922;
        color: black;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.8rem;
    }
    .badge-medium {
        background-color: #1f6feb;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.8rem;
    }
    
    /* Code block dark styling */
    pre, code {
        background-color: #161b22 !important;
        color: #58a6ff !important;
        font-family: 'JetBrains Mono', 'SF Mono', monospace !important;
    }
</style>
"""
st.markdown(TACTICAL_CSS, unsafe_allow_html=True)


# =============================================================================
# Cached Detector & Engine Loader
# =============================================================================
@st.cache_resource
def load_detection_engine() -> Tuple[HybridAnomalyDetector, SignatureMatcher]:
    """Loads pre-trained ML anomaly detector and Suricata signature rules."""
    weights_dir = os.path.join(str(Path(__file__).resolve().parent.parent), "ml", "weights")
    detector = HybridAnomalyDetector()
    if os.path.exists(weights_dir):
        loaded = detector.load(weights_dir)
        if not loaded:
            detector.is_trained = False
    sig_matcher = SignatureMatcher()
    return detector, sig_matcher


def analyze_pcap_file(
    pcap_path: str,
    detector: HybridAnomalyDetector,
    sig_matcher: SignatureMatcher,
    soar_engine: FirewallSoarEngine,
) -> Dict[str, Any]:
    """Processes a PCAP file end-to-end, computing ML flow anomalies and signature hits."""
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
                "type": "SIGNATURE_DETECTION",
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
                "details": f"Signature SID {s_alert.rule_sid} matched.",
                "policy": policy,
            })

        if completed_flow is not None:
            analyzed_flows.append(completed_flow)

    # Flush remaining active flows
    remaining = sniffer.flush_remaining_flows()
    analyzed_flows.extend(remaining)

    # Run ML Anomaly Inference on all completed flows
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
                "title": f"Tactical Anomaly: {verdict.threat_category}",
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
            })

    return {
        "packets": packet_records,
        "flows": flow_summaries,
        "signature_hits": signature_hits,
        "alerts": alerts,
        "soar_policies": soar_engine.get_active_policies(),
    }


# =============================================================================
# Main Application Layout
# =============================================================================
def main():
    detector, sig_matcher = load_detection_engine()

    # DGIS Header Banner
    st.markdown("""
    <div class="military-banner">
        <div>
            <div style="font-size: 0.8rem; color: #8b949e; letter-spacing: 0.1em; font-weight: 700;">
                MINISTRY OF DEFENCE | AICTE INTERNSHIP PROGRAMME
            </div>
            <div style="font-size: 1.45rem; font-weight: 800; color: #f0f6fc; margin-top: 2px;">
                IRONCLAD-SOC-IDS &nbsp;<span class="badge-dgis">DGIS TACTICAL DEFENSE</span>
            </div>
            <div style="font-size: 0.85rem; color: #38bdf8; margin-top: 2px;">
                Tactical Military NIDS, C2 Threat Hunter & MITRE ATT&CK Defense Engine
            </div>
        </div>
        <div style="text-align: right;">
            <span style="display: inline-block; width: 10px; height: 10px; background-color: #238636; border-radius: 50%; margin-right: 6px;"></span>
            <span style="font-size: 0.85rem; font-weight: bold; color: #3fb950; font-family: monospace;">TACTICAL C4I ACTIVE</span>
            <div style="font-size: 0.75rem; color: #8b949e; margin-top: 2px;">SEC-DEFENSE LEVEL: ALPHA</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Sidebar Controls
    with st.sidebar:
        st.header("⚙️ Tactical Console Controls")
        st.markdown("---")

        pcap_source = st.selectbox(
            "Select Telemetry Source:",
            [
                "samples/c2_beacon_scan.pcap (Adversary C2 & Port Scan)",
                "samples/normal_traffic.pcap (Benign Tactical Baseline)",
                "Upload Custom .PCAP Capture",
            ],
            index=0,
        )

        custom_file = None
        if "Upload Custom" in pcap_source:
            custom_file = st.file_uploader("Upload .pcap or .pcapng file", type=["pcap", "pcapng"])

        st.markdown("---")
        st.subheader("Defense & SOAR Mode")
        dry_run = st.toggle("SOAR Dry-Run Mode (Safe Auditing)", value=True, help="When enabled, defensive firewall isolation rules are verified without altering host firewall state.")
        sensitivity = st.slider("ML Anomaly Sensitivity Threshold", min_value=0.01, max_value=0.10, value=float(detector.ae_threshold), step=0.005)
        detector.ae_threshold = sensitivity

        st.markdown("---")
        run_btn = st.button("🚀 Ingest & Inspect Traffic", type="primary", **STRETCH_KW)

    # Resolve target PCAP path
    repo_root = Path(__file__).resolve().parent.parent
    if custom_file is not None:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            tmp.write(custom_file.read())
            pcap_path = tmp.name
    elif "c2_beacon_scan.pcap" in pcap_source:
        pcap_path = str(repo_root / "samples" / "c2_beacon_scan.pcap")
    else:
        pcap_path = str(repo_root / "samples" / "normal_traffic.pcap")

    # Ingest telemetry
    soar_engine = FirewallSoarEngine(dry_run=dry_run)
    with st.spinner("Decoding tactical IP packets and executing hybrid anomaly inference..."):
        results = analyze_pcap_file(pcap_path, detector, sig_matcher, soar_engine)

    packets_df = pd.DataFrame(results["packets"])
    flows_df = pd.DataFrame(results["flows"])
    alerts = results["alerts"]
    soar_policies = results["soar_policies"]

    # Top KPI Summary Cards
    col1, col2, col3, col4, col5 = st.columns(5)
    total_pkts = len(packets_df)
    total_flws = len(flows_df)
    total_alrts = len(alerts)
    critical_alrts = sum(1 for a in alerts if a.get("severity") == "CRITICAL")
    soar_blocks = len(soar_policies)

    with col1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Packets Ingested</div>
            <div class="metric-value">{total_pkts}</div>
            <div class="metric-sub" style="color: #38bdf8;">PCAP Telemetry Feed</div>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Aggregated Flows</div>
            <div class="metric-value">{total_flws}</div>
            <div class="metric-sub" style="color: #a78bfa;">5-Tuple Bidirectional</div>
        </div>
        """, unsafe_allow_html=True)
    with col3:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Threats Flagged</div>
            <div class="metric-value" style="color: {'#f87171' if total_alrts > 0 else '#4ade80'};">{total_alrts}</div>
            <div class="metric-sub" style="color: #f87171;">ML & Suricata Correlated</div>
        </div>
        """, unsafe_allow_html=True)
    with col4:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Critical Severity</div>
            <div class="metric-value" style="color: {'#ef4444' if critical_alrts > 0 else '#9ca3af'};">{critical_alrts}</div>
            <div class="metric-sub" style="color: #ef4444;">Immediate Containment</div>
        </div>
        """, unsafe_allow_html=True)
    with col5:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">SOAR Firewalls</div>
            <div class="metric-value" style="color: #34d399;">{soar_blocks}</div>
            <div class="metric-sub" style="color: #34d399;">Dynamic iptables Rules</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # Main Tabbed Operations Panel
    tab_alerts, tab_forensics, tab_mitre, tab_soar, tab_explorer = st.tabs([
        "🚨 Threat Triage Feed",
        "📡 C2 Beaconing & ML Forensics",
        "🎯 MITRE ATT&CK Matrix",
        "🛡️ Automated Defense (SOAR)",
        "🔍 Raw Telemetry Explorer",
    ])

    # =========================================================================
    # TAB 1: Alert Triage Feed
    # =========================================================================
    with tab_alerts:
        st.subheader("Tactical Threat Feed & Incident Queue")
        if not alerts:
            st.success("✅ Tactical Clear: No malicious signatures or ML flow anomalies detected in the current telemetry feed.")
        else:
            for idx, alert in enumerate(alerts):
                sev = alert.get("severity", "HIGH")
                badge_class = "badge-critical" if sev == "CRITICAL" else ("badge-high" if sev == "HIGH" else "badge-medium")

                with st.expander(f"[{sev}] {alert['title']} — {alert['src_ip']} ➔ {alert['dst_ip']}:{alert['dst_port']}", expanded=(idx == 0)):
                    c_left, c_right = st.columns([2, 1])
                    with c_left:
                        st.markdown(f"**Threat Type:** `{alert['type']}` &nbsp;|&nbsp; **Severity:** <span class='{badge_class}'>{sev}</span>", unsafe_allow_html=True)
                        st.markdown(f"**Adversary Vector:** `{alert['src_ip']}` ➔ `{alert['dst_ip']}:{alert['dst_port']}` (`{alert['proto'].upper()}`)")
                        st.markdown(f"**Diagnostic Details:** {alert['details']}")
                        st.info(f"🛡️ **DGIS Tactical Response Guidance:** {alert.get('dgis_guidance', 'Isolate host immediately.')}")

                    with c_right:
                        tech_id = alert.get("mitre_technique", "T1071")
                        st.markdown(f"**MITRE Technique:** [`{tech_id}`](https://attack.mitre.org/techniques/{tech_id.replace('.', '/')})")
                        st.markdown(f"**MITRE Tactic:** `{alert.get('mitre_tactic', 'Command and Control')}`")

                        policy: Optional[IsolationPolicy] = alert.get("policy")
                        if policy:
                            st.markdown("**Defensive Isolation Rule:**")
                            st.code(policy.iptables_cmd, language="bash")

    # =========================================================================
    # TAB 2: C2 Beaconing & ML Forensics
    # =========================================================================
    with tab_forensics:
        st.subheader("Statistical Flow Anomaly & Inter-Arrival Jitter Analysis")
        st.markdown(
            "Automated Command & Control (C2) agents typically exhibit **ultra-low inter-arrival time (IAT) variance** (periodic beaconing) "
            "and **abnormal byte ratios/entropy**, whereas legitimate tactical communications exhibit natural human/network jitter."
        )

        if not flows_df.empty:
            # Flatten features dictionary into columns for plotting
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
                st.markdown("##### ⏱️ C2 Periodic Beaconing Forensics: IAT Mean vs IAT Jitter (Std)")
                chart_iat = alt.Chart(df_plot).mark_circle(size=140).encode(
                    x=alt.X("iat_mean:Q", title="Mean Inter-Arrival Time (seconds)"),
                    y=alt.Y("iat_std:Q", title="IAT Jitter / Standard Deviation (seconds)"),
                    color=alt.Color("is_anomaly:N", scale=alt.Scale(domain=[False, True], range=["#3fb950", "#f85149"]), title="Anomaly Flagged"),
                    tooltip=["flow", "threat_category", "iat_mean", "iat_std", "confidence"],
                ).properties(height=320).interactive()
                st.altair_chart(chart_iat, **STRETCH_KW)
                st.caption("Notice: Low jitter (y ≈ 0.0) with regular interval (x > 1.0s) isolates automated botnet C2 heartbeats.")

            with c_chart2:
                st.markdown("##### 🧬 Data Exfiltration Forensics: Payload Entropy vs Byte Ratio")
                chart_exfil = alt.Chart(df_plot).mark_circle(size=140).encode(
                    x=alt.X("entropy:Q", title="Shannon Payload Entropy (0.0 - 8.0)"),
                    y=alt.Y("byte_ratio:Q", title="Outbound Byte Asymmetry Ratio"),
                    color=alt.Color("is_anomaly:N", scale=alt.Scale(domain=[False, True], range=["#3fb950", "#f85149"]), title="Anomaly Flagged"),
                    tooltip=["flow", "threat_category", "entropy", "byte_ratio", "confidence"],
                ).properties(height=320).interactive()
                st.altair_chart(chart_exfil, **STRETCH_KW)
                st.caption("Notice: High entropy (>7.0) combined with high byte ratio indicates encrypted/compressed exfiltration.")

            st.markdown("##### 📉 PyTorch Autoencoder Reconstruction Error vs Isolation Forest Outlier Score")
            st.bar_chart(df_plot[["ae_error", "confidence"]].head(20))

    # =========================================================================
    # TAB 3: MITRE ATT&CK Matrix Alignment
    # =========================================================================
    with tab_mitre:
        st.subheader("MITRE ATT&CK Tactics & Techniques Alignment")
        st.markdown("Automated adversary TTP mapping for C4I tactical operations and cyber threat intelligence.")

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
                st.markdown("##### Tactic Threat Distribution")
                df_tactics = pd.DataFrame(list(tactic_counts.items()), columns=["Tactic", "Alert Count"])
                st.dataframe(df_tactics, hide_index=True, **STRETCH_KW)

            with col_m2:
                st.markdown("##### Identified MITRE ATT&CK Techniques")
                df_techs = pd.DataFrame(technique_details).drop_duplicates(subset=["Technique ID"])
                st.dataframe(df_techs, hide_index=True, **STRETCH_KW)
        else:
            st.info("No active threats detected. MITRE matrix is clear.")

    # =========================================================================
    # TAB 4: Automated Defense (SOAR) & STIX 2.1 Export
    # =========================================================================
    with tab_soar:
        st.subheader("Tactical SOAR Isolation Engine & Threat Intelligence Exports")
        st.markdown(
            "Generates defensive iptables, nftables, and Cisco router rules to immediately sever attacker command channels. "
            "Exports standardized OASIS STIX 2.1 threat intelligence bundles."
        )

        c_exp1, c_exp2, c_exp3 = st.columns(3)
        stix_exporter = StixExporter()
        stix_bundle_json = stix_exporter.export_to_json(alerts)

        with c_exp1:
            st.download_button(
                label="📥 Download STIX 2.1 JSON Bundle",
                data=stix_bundle_json,
                file_name=f"ironclad_stix21_{int(time.time())}.json",
                mime="application/json",
                **STRETCH_KW,
            )

        with c_exp2:
            # Generate combined firewall isolation script
            sh_lines = ["#!/usr/bin/env bash", "# IRONCLAD-SOC-IDS Automated Firewall Isolation Script", ""]
            for p in soar_policies:
                sh_lines.append(f"# Threat: {p.threat_category} ({p.mitre_technique})")
                sh_lines.append(p.iptables_cmd)
            firewall_script = "\n".join(sh_lines)

            st.download_button(
                label="🛡️ Download iptables Isolation Script",
                data=firewall_script,
                file_name="quarantine_rules.sh",
                mime="text/x-sh",
                **STRETCH_KW,
            )

        with c_exp3:
            st.download_button(
                label="📄 Download Incident Triage JSON",
                data=json.dumps(alerts, indent=2, default=str),
                file_name="tactical_incident_report.json",
                mime="application/json",
                **STRETCH_KW,
            )

        st.markdown("---")
        st.subheader("Active Firewall Isolation Policies")
        if soar_policies:
            for p in soar_policies:
                with st.container():
                    st.markdown(f"**Target Quarantine Node:** `{p.target_ip}` | **MITRE ID:** `{p.mitre_technique}` | **Severity:** `{p.severity}`")
                    c_fw1, c_fw2 = st.columns(2)
                    with c_fw1:
                        st.markdown("*Linux iptables Isolation Command:*")
                        st.code(p.iptables_cmd, language="bash")
                        st.markdown("*Rollback / Restore Command:*")
                        st.code(p.rollback_iptables, language="bash")
                    with c_fw2:
                        st.markdown("*Modern nftables Command:*")
                        st.code(p.nftables_cmd, language="bash")
                        st.markdown("*Tactical Router (Cisco IOS ACL):*")
                        st.code(p.cisco_acl, language="text")
        else:
            st.info("No active isolation rules generated.")

    # =========================================================================
    # TAB 5: Raw Telemetry Explorer
    # =========================================================================
    with tab_explorer:
        st.subheader("Ingested Packet & Network Flow Telemetry")
        if not flows_df.empty:
            st.markdown("##### Completed Network Flows")
            cols_to_show = ["src_ip", "dst_ip", "src_port", "dst_port", "proto", "duration", "total_packets", "total_bytes", "is_anomaly", "threat_category", "confidence"]
            st.dataframe(flows_df[cols_to_show], **STRETCH_KW)

        if not packets_df.empty:
            st.markdown("##### Raw Ingested Packets (First 100)")
            st.dataframe(packets_df.head(100), **STRETCH_KW)


if __name__ == "__main__":
    main()
