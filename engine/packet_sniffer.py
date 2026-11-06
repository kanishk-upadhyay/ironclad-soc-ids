"""
Packet Ingestion & PCAP Replay Engine
Supports offline PCAP replay and live interface capture using Scapy,
transforming raw packets into structured telemetry for flow analysis and signature matching.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Generator, Iterable, Iterator, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

from engine.feature_extractor import FlowManager, FlowRecord, PacketMetadata, extract_ja3
from engine.signature_matcher import SignatureAlert, SignatureMatcher


def parse_scapy_packet(pkt: Packet) -> Optional[PacketMetadata]:
    """Extracts standardized metadata and flags from a Scapy packet."""
    if not pkt.haslayer(IP):
        return None

    ip_layer = pkt.getlayer(IP)
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)
    timestamp = float(pkt.time) if hasattr(pkt, "time") else time.time()
    length = int(len(pkt))

    proto = "ip"
    src_port = 0
    dst_port = 0
    flags = ""
    payload = b""

    if pkt.haslayer(TCP):
        tcp_layer = pkt.getlayer(TCP)
        proto = "tcp"
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags = str(tcp_layer.flags)
        if hasattr(tcp_layer, "load"):
            payload = bytes(tcp_layer.load)
    elif pkt.haslayer(UDP):
        udp_layer = pkt.getlayer(UDP)
        proto = "udp"
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
        if hasattr(udp_layer, "load"):
            payload = bytes(udp_layer.load)
    elif pkt.haslayer(ICMP):
        proto = "icmp"
        icmp_layer = pkt.getlayer(ICMP)
        if hasattr(icmp_layer, "load"):
            payload = bytes(icmp_layer.load)

    ja3_str = None
    ja3_hash = None
    if payload and len(payload) >= 44 and payload[0] == 0x16:
        ja3_str, ja3_hash = extract_ja3(payload)

    return PacketMetadata(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        length=length,
        flags=flags,
        payload=payload,
        ja3_hash=ja3_hash,
        ja3_str=ja3_str,
    )


class PacketSniffer:
    """Manages packet ingestion from PCAP files or live interfaces."""

    def __init__(
        self,
        flow_manager: Optional[FlowManager] = None,
        signature_matcher: Optional[SignatureMatcher] = None,
    ):
        self.flow_manager = flow_manager or FlowManager()
        self.signature_matcher = signature_matcher or SignatureMatcher()

    def replay_pcap(
        self,
        pcap_path: str,
        max_packets: Optional[int] = None,
        real_time: bool = False,
        speedup: float = 1.0,
    ) -> Generator[Tuple[PacketMetadata, List[SignatureAlert], Optional[FlowRecord]], None, None]:
        """Replays a pre-captured PCAP file without requiring root privileges.
        Yields (PacketMetadata, SignatureAlerts, CompletedFlowRecord).
        """
        if not os.path.exists(pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

        reader = PcapReader(pcap_path)
        last_pkt_time: Optional[float] = None
        count = 0

        try:
            for pkt in reader:
                if max_packets and count >= max_packets:
                    break

                meta = parse_scapy_packet(pkt)
                if meta is None:
                    continue

                count += 1

                # Optional real-time pacing
                if real_time and last_pkt_time is not None:
                    delta = (meta.timestamp - last_pkt_time) / max(0.1, speedup)
                    if 0 < delta < 5.0:
                        time.sleep(delta)
                last_pkt_time = meta.timestamp

                # Evaluate signature rules
                sig_alerts = self.signature_matcher.evaluate_packet(meta)

                # Process flow state
                completed_flow = self.flow_manager.process_packet(meta)

                yield meta, sig_alerts, completed_flow

        finally:
            reader.close()

    def live_capture(
        self,
        interface: Optional[str] = None,
        count: int = 0,
        bpf_filter: Optional[str] = None,
    ) -> Generator[Tuple[PacketMetadata, List[SignatureAlert], Optional[FlowRecord]], None, None]:
        """Sniffs live traffic from a network interface (requires appropriate OS privileges)."""
        try:
            # Test privilege / interface availability
            sniffer = AsyncSniffer(
                iface=interface,
                count=count,
                filter=bpf_filter,
                store=False,
            )
            sniffer.start()
        except PermissionError as err:
            raise PermissionError(
                f"Live packet capture requires elevated root/administrator privileges: {err}. "
                "Use offline PCAP replay mode for unprivileged execution."
            ) from err
        except Exception as err:
            raise RuntimeError(f"Failed to start live packet capture on interface {interface}: {err}") from err

        try:
            while sniffer.running:
                time.sleep(0.01)
        finally:
            sniffer.stop()

    def flush_remaining_flows(self) -> List[FlowRecord]:
        """Flushes all lingering active flows at end of stream/capture."""
        return self.flow_manager.flush_all()
