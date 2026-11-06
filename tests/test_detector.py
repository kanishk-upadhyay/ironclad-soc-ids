"""
Tests for Network Flow Ingestion, Feature Extraction, Signature Matching, and ML Anomaly Detection.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pytest
import torch

from engine.feature_extractor import (
    FEATURE_NAMES,
    FlowKey,
    FlowManager,
    FlowRecord,
    PacketMetadata,
    calculate_entropy,
    extract_ja3,
    format_hexdump,
)
from engine.packet_sniffer import PacketSniffer
from engine.signature_matcher import SignatureAlert, SignatureMatcher
from ml.model import FlowAutoencoder, HybridAnomalyDetector


class TestFeatureExtractor:
    """Verifies flow feature extraction and entropy calculations."""

    def test_calculate_entropy_constant(self):
        # All identical bytes -> 0 entropy
        payload = b"AAAAAAAAAA"
        assert calculate_entropy(payload) == 0.0

    def test_calculate_entropy_high(self):
        # High entropy random payload
        payload = bytes(range(256))
        ent = calculate_entropy(payload)
        assert 7.9 <= ent <= 8.0

    def test_flow_record_feature_computation(self):
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, "tcp")
        flow = FlowRecord(key=key, start_time=100.0, last_time=100.0)

        # Add forward packet
        p1 = PacketMetadata(
            timestamp=100.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=12345,
            dst_port=80,
            proto="tcp",
            length=100,
            flags="S",
            payload=b"SYN",
        )
        flow.add_packet(p1)

        # Add backward packet
        p2 = PacketMetadata(
            timestamp=100.5,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=12345,
            proto="tcp",
            length=200,
            flags="SA",
            payload=b"SYNACK",
        )
        flow.add_packet(p2)

        features = flow.compute_features()
        assert len(features) == len(FEATURE_NAMES)
        assert flow.total_packets == 2
        assert flow.total_bytes == 300
        assert features[0] == pytest.approx(0.5, rel=1e-3)  # duration
        assert features[1] == 2.0  # total packets
        assert features[12] == 0.5  # syn ratio (1 SYN out of 2 pkts)

    def test_flow_manager_aggregation(self):
        mgr = FlowManager(active_timeout=60.0, idle_timeout=15.0)
        p1 = PacketMetadata(
            timestamp=100.0,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.20",
            src_port=5000,
            dst_port=443,
            proto="tcp",
            length=64,
            flags="S",
        )
        completed = mgr.process_packet(p1)
        assert completed is None
        assert len(mgr.flows) == 1

        # Reverse packet with FIN
        p2 = PacketMetadata(
            timestamp=100.1,
            src_ip="192.168.1.20",
            dst_ip="192.168.1.10",
            src_port=443,
            dst_port=5000,
            proto="tcp",
            length=64,
            flags="A",
        )
        mgr.process_packet(p2)
        assert len(mgr.flows) == 1

        all_flushed = mgr.flush_all()
        assert len(all_flushed) == 1
        assert len(mgr.flows) == 0

    def test_hexdump_formatter(self):
        sample = b"GET /tactical/telemetry HTTP/1.1\r\nHost: c4i.mil\r\n\r\n"
        dump = format_hexdump(sample, max_bytes=64)
        assert "0000" in dump
        assert "47 45 54 20" in dump
        assert "|GET /tactical/te|" in dump

    def test_ja3_extraction(self):
        import struct
        # Construct synthetic TLS Client Hello
        record_ver = b"\x03\x01"
        hs_ver = struct.pack("!H", 771)  # TLS 1.2
        rand = b"\x11" * 32
        sess = b"\x00"
        ciphers = struct.pack("!H", 4) + struct.pack("!HH", 0xc02f, 0xc030)
        comp = b"\x01\x00"
        curves = struct.pack("!H", 4) + struct.pack("!HH", 23, 24)
        ext_curves = struct.pack("!HH", 10, len(curves)) + curves
        points = struct.pack("!B", 1) + b"\x00"
        ext_points = struct.pack("!HH", 11, len(points)) + points
        ext_blob = ext_curves + ext_points
        exts = struct.pack("!H", len(ext_blob)) + ext_blob

        ch_body = hs_ver + rand + sess + ciphers + comp + exts
        hs_header = b"\x01" + struct.pack("!I", len(ch_body))[1:]
        rec_payload = hs_header + ch_body
        rec_header = b"\x16" + record_ver + struct.pack("!H", len(rec_payload))
        tls_pkt = rec_header + rec_payload

        ja3_str, ja3_hash = extract_ja3(tls_pkt)
        assert ja3_str is not None
        assert ja3_hash is not None
        assert ja3_str == "771,49199-49200,10-11,23-24,0"
        assert len(ja3_hash) == 32


class TestSignatureMatcher:
    """Verifies deterministic Snort/Suricata style rule matching."""

    def test_c2_beacon_signature(self):
        matcher = SignatureMatcher()
        meta = PacketMetadata(
            timestamp=1000.0,
            src_ip="10.10.2.45",
            dst_ip="198.51.100.88",
            src_port=49201,
            dst_port=8443,
            proto="tcp",
            length=250,
            flags="PA",
            payload=b"POST /api/v1/beacon HTTP/1.1\r\nTACTICAL_C2_PING",
        )
        alerts = matcher.evaluate_packet(meta)
        assert len(alerts) >= 1
        alert_sids = [a.rule_sid for a in alerts]
        assert 2000001 in alert_sids  # Cobalt Strike / HTTP Beacon
        assert 2000003 in alert_sids  # Tactical C2 Heartbeat Ping

    def test_syn_scan_signature(self):
        matcher = SignatureMatcher()
        meta = PacketMetadata(
            timestamp=1000.0,
            src_ip="192.0.2.140",
            dst_ip="10.10.2.10",
            src_port=55555,
            dst_port=445,
            proto="tcp",
            length=44,
            flags="S",
            payload=b"",
        )
        alerts = matcher.evaluate_packet(meta)
        alert_sids = [a.rule_sid for a in alerts]
        assert 2000004 in alert_sids  # RECON_SCAN Stealth SYN Port Probe
        assert 2000005 in alert_sids  # RECON_SCAN Tactical Network SMB

    def test_ja3_signature_matching(self):
        matcher = SignatureMatcher()
        meta = PacketMetadata(
            timestamp=1000.0,
            src_ip="10.10.2.45",
            dst_ip="198.51.100.88",
            src_port=49201,
            dst_port=443,
            proto="tcp",
            length=250,
            flags="PA",
            ja3_hash="a0e9f5d64349fb13191bc781f81f42e1",  # Cobalt Strike JA3
        )
        alerts = matcher.evaluate_packet(meta)
        alert_sids = [a.rule_sid for a in alerts]
        assert 2000010 in alert_sids  # Cobalt Strike Known JA3 TLS Fingerprint


class TestMLAnomalyDetector:
    """Verifies the PyTorch Flow Autoencoder and Hybrid Anomaly Ensemble."""

    def test_autoencoder_dimensions(self):
        ae = FlowAutoencoder(input_dim=14, latent_dim=8)
        dummy_input = torch.randn(10, 14)
        output = ae(dummy_input)
        assert output.shape == (10, 14)

    def test_detector_inference_with_trained_weights(self):
        detector = HybridAnomalyDetector()
        weights_dir = os.path.join(str(Path(__file__).resolve().parent.parent), "ml", "weights")
        loaded = detector.load(weights_dir)
        assert loaded is True
        assert detector.is_trained is True

        # Test C2 Beacon anomaly feature vector (periodic 3s, low jitter)
        c2_features = np.array([[
            21.0, 8.0, 1800.0, 1.0, 0.38, 85.0, 225.0, 2.0, 3.0, 0.001, 2.999, 3.001, 0.0, 7.4
        ]], dtype=np.float32)

        verdict_c2 = detector.predict_features(c2_features)
        assert verdict_c2.is_anomaly is True
        assert verdict_c2.threat_category in ["C2_BEACONING_STEALTH", "ANOMALOUS_TACTICAL_FLOW"]

        # Test Port Sweep anomaly feature vector (high SYN ratio, short duration)
        scan_features = np.array([[
            0.1, 2.0, 88.0, 20.0, 20.0, 880.0, 44.0, 0.0, 0.05, 0.001, 0.05, 0.05, 1.0, 1.5
        ]], dtype=np.float32)

        verdict_scan = detector.predict_features(scan_features)
        assert verdict_scan.is_anomaly is True
        assert verdict_scan.threat_category == "RECON_PORT_SWEEP"

        # Verify XAI feature attribution
        assert len(verdict_scan.top_contributions) == 3
        assert len(verdict_scan.feature_attributions) == 14
        assert "XAI Attribution" in verdict_scan.explanation

    def test_feature_attribution_calculation(self):
        detector = HybridAnomalyDetector()
        weights_dir = os.path.join(str(Path(__file__).resolve().parent.parent), "ml", "weights")
        detector.load(weights_dir)

        # Port scan feature vector with 100% SYN flag ratio
        scan_features = np.array([[
            0.05, 2.0, 88.0, 20.0, 40.0, 1760.0, 44.0, 0.0, 0.05, 0.001, 0.05, 0.05, 1.0, 1.5
        ]], dtype=np.float32)

        attributions, top_3 = detector.compute_feature_attributions(scan_features)
        assert len(top_3) == 3
        # Sum of contributions should equal approximately 100%
        total_pct = sum(attributions.values())
        assert 98.0 <= total_pct <= 102.0
        # Top contributing features reflect prominent statistical deviations
        top_names = [name for name, _ in top_3]
        assert any(feat in top_names for feat in ["byte_ratio", "syn_ratio", "iat_std", "packet_rate"])


class TestEndToEndPcapReplay:
    """Verifies end-to-end detection on the synthetic test PCAPs."""

    def test_replay_normal_traffic_pcap(self):
        repo_root = Path(__file__).resolve().parent.parent
        pcap_path = str(repo_root / "samples" / "normal_traffic.pcap")
        assert os.path.exists(pcap_path)

        flow_mgr = FlowManager()
        sig_matcher = SignatureMatcher()
        sniffer = PacketSniffer(flow_manager=flow_mgr, signature_matcher=sig_matcher)

        packets = []
        sig_alerts = []
        for meta, alerts, completed in sniffer.replay_pcap(pcap_path):
            packets.append(meta)
            sig_alerts.extend(alerts)

        assert len(packets) > 0
        # Normal traffic should NOT trigger critical C2 or Exfiltration signatures
        crit_alerts = [a for a in sig_alerts if a.severity == "CRITICAL"]
        assert len(crit_alerts) == 0

    def test_replay_c2_beacon_scan_pcap(self):
        repo_root = Path(__file__).resolve().parent.parent
        pcap_path = str(repo_root / "samples" / "c2_beacon_scan.pcap")
        assert os.path.exists(pcap_path)

        flow_mgr = FlowManager()
        sig_matcher = SignatureMatcher()
        sniffer = PacketSniffer(flow_manager=flow_mgr, signature_matcher=sig_matcher)

        sig_alerts = []
        for meta, alerts, completed in sniffer.replay_pcap(pcap_path):
            sig_alerts.extend(alerts)

        # Must detect Cobalt Strike / C2 beacon and port sweep
        sids = [a.rule_sid for a in sig_alerts]
        assert 2000001 in sids or 2000003 in sids  # C2 Beacon
        assert 2000004 in sids  # Port scan


class TestCliInterface:
    """Verifies the headless CLI threat hunting runner."""

    def test_cli_headless_normal_run(self):
        from cli import run_headless_inspection
        repo_root = Path(__file__).resolve().parent.parent
        pcap_path = str(repo_root / "samples" / "normal_traffic.pcap")

        results = run_headless_inspection(pcap_path=pcap_path, dry_run=True)
        assert results["packets_processed"] > 0
        assert results["critical_threats"] == 0

    def test_cli_headless_attack_run(self):
        from cli import run_headless_inspection
        repo_root = Path(__file__).resolve().parent.parent
        pcap_path = str(repo_root / "samples" / "c2_beacon_scan.pcap")

        results = run_headless_inspection(pcap_path=pcap_path, dry_run=True)
        assert results["packets_processed"] > 0
        assert results["total_threats"] > 0
        assert results["critical_threats"] > 0
        assert len(results["soar_policies"]) > 0
