"""
Statistical Flow Feature Extraction Engine
Extracts multidimensional temporal, volumetric, and thermodynamic (entropy)
features from raw network packets to power ML anomaly detection and C2 beacon hunting.
"""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import numpy as np


FEATURE_NAMES: List[str] = [
    "flow_duration",
    "total_packets",
    "total_bytes",
    "byte_ratio",
    "packet_rate",
    "byte_rate",
    "mean_packet_size",
    "std_packet_size",
    "iat_mean",
    "iat_std",
    "iat_min",
    "iat_max",
    "syn_ratio",
    "flow_entropy",
]

GREASE_TABLE = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
}


def format_hexdump(data: bytes, max_bytes: int = 128) -> str:
    """Produces canonical Wireshark/tcpdump hex and ASCII side-by-side dump."""
    if not data:
        return "(No application payload bytes)"
    data = data[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_str = f"{left}  {right}" if right else left
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_str:<49} |{ascii_str}|")
    return "\n".join(lines)


def extract_ja3(payload: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Passively extracts JA3 string and MD5 fingerprint from TLS Client Hello packets.
    Returns (ja3_str, ja3_hash) or (None, None) if packet is not a TLS Client Hello.
    """
    if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
        return None, None
    try:
        tls_version = struct.unpack("!H", payload[9:11])[0]
        pos = 43
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return None, None
        cipher_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        ciphers = []
        for i in range(0, cipher_len, 2):
            if pos + i + 2 <= len(payload):
                c = struct.unpack("!H", payload[pos + i : pos + i + 2])[0]
                if c not in GREASE_TABLE:
                    ciphers.append(str(c))
        pos += cipher_len
        if pos >= len(payload):
            return None, None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None, None
        ext_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        end_ext = min(len(payload), pos + ext_len)
        extensions = []
        curves = []
        point_formats = []
        while pos + 4 <= end_ext:
            ext_type, elen = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            if ext_type not in GREASE_TABLE:
                extensions.append(str(ext_type))
                if ext_type == 10 and elen >= 2 and pos + 2 <= len(payload):  # supported_groups
                    glen = struct.unpack("!H", payload[pos : pos + 2])[0]
                    for g in range(0, glen, 2):
                        if pos + 2 + g + 2 <= len(payload):
                            group = struct.unpack("!H", payload[pos + 2 + g : pos + 4 + g])[0]
                            if group not in GREASE_TABLE:
                                curves.append(str(group))
                elif ext_type == 11 and elen >= 1 and pos < len(payload):  # ec_point_formats
                    pflen = payload[pos]
                    for pf in range(pflen):
                        if pos + 1 + pf < len(payload):
                            point_formats.append(str(payload[pos + 1 + pf]))
            pos += elen

        ja3_str = f"{tls_version},{'-'.join(ciphers)},{'-'.join(extensions)},{'-'.join(curves)},{'-'.join(point_formats)}"
        ja3_hash = hashlib.md5(ja3_str.encode("utf-8")).hexdigest()
        return ja3_str, ja3_hash
    except Exception:
        return None, None


def calculate_entropy(payload: bytes) -> float:
    """Calculates Shannon entropy for the payload bytes.
    Returns a float in [0.0, 8.0].
    """
    if not payload:
        return 0.0
    counter = Counter(payload)
    length = len(payload)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return float(entropy)


@dataclass(frozen=True)
class FlowKey:
    """Uniquely identifies a bidirectional communication flow."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str

    @property
    def canonical(self) -> FlowKey:
        """Returns a canonical bidirectional key so forward and reverse packets group together."""
        if (self.src_ip, self.src_port) <= (self.dst_ip, self.dst_port):
            return self
        return FlowKey(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            proto=self.proto,
        )


@dataclass
class PacketMetadata:
    """Lightweight metadata extracted from an individual packet."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    flags: str = ""
    payload: bytes = b""
    ja3_hash: Optional[str] = None
    ja3_str: Optional[str] = None


@dataclass
class FlowRecord:
    """Aggregated state of an active or completed network flow."""
    key: FlowKey
    start_time: float
    last_time: float
    packets_forward: int = 0
    packets_reverse: int = 0
    bytes_forward: int = 0
    bytes_reverse: int = 0
    packet_lengths: List[int] = field(default_factory=list)
    packet_timestamps: List[float] = field(default_factory=list)
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    payload_sample: bytearray = field(default_factory=bytearray)
    max_payload_sample_size: int = 4096
    ja3_hash: Optional[str] = None

    def add_packet(self, pkt: PacketMetadata) -> None:
        """Incorporate a new packet into this flow record."""
        self.last_time = max(self.last_time, pkt.timestamp)
        self.packet_lengths.append(pkt.length)
        self.packet_timestamps.append(pkt.timestamp)
        if pkt.ja3_hash and not self.ja3_hash:
            self.ja3_hash = pkt.ja3_hash

        is_forward = (pkt.src_ip == self.key.src_ip and pkt.src_port == self.key.src_port)
        if is_forward:
            self.packets_forward += 1
            self.bytes_forward += pkt.length
        else:
            self.packets_reverse += 1
            self.bytes_reverse += pkt.length

        # TCP Flag parsing
        flags = pkt.flags.upper()
        if "S" in flags and "A" not in flags:
            self.syn_count += 1
        if "A" in flags:
            self.ack_count += 1
        if "F" in flags:
            self.fin_count += 1
        if "R" in flags:
            self.rst_count += 1
        if "P" in flags:
            self.psh_count += 1

        # Accumulate payload sample for entropy calculation (bounded)
        if pkt.payload and len(self.payload_sample) < self.max_payload_sample_size:
            remaining = self.max_payload_sample_size - len(self.payload_sample)
            self.payload_sample.extend(pkt.payload[:remaining])

    @property
    def total_packets(self) -> int:
        return self.packets_forward + self.packets_reverse

    @property
    def total_bytes(self) -> int:
        return self.bytes_forward + self.bytes_reverse

    @property
    def duration(self) -> float:
        return max(0.000001, self.last_time - self.start_time)

    def compute_features(self) -> np.ndarray:
        """Computes the 14-dimensional normalized statistical feature vector."""
        duration = self.duration
        total_pkts = self.total_packets
        total_bts = self.total_bytes

        # Byte ratio: fwd / (bwd + 1)
        byte_ratio = float(self.bytes_forward) / float(self.bytes_reverse + 1.0)

        # Rates (safely bounded to prevent asymptotic spikes on single-packet flows)
        effective_duration = max(0.05, duration)
        if total_pkts <= 1:
            packet_rate = 1.0
            byte_rate = float(total_bts)
        else:
            packet_rate = float(total_pkts) / effective_duration
            byte_rate = float(total_bts) / effective_duration

        # Packet size statistics
        if self.packet_lengths:
            mean_pkt_size = float(np.mean(self.packet_lengths))
            std_pkt_size = float(np.std(self.packet_lengths))
        else:
            mean_pkt_size = 0.0
            std_pkt_size = 0.0

        # Inter-arrival time (IAT) statistics
        if len(self.packet_timestamps) > 1:
            sorted_ts = sorted(self.packet_timestamps)
            iats = np.diff(sorted_ts)
            iat_mean = float(np.mean(iats))
            iat_std = float(np.std(iats))
            iat_min = float(np.min(iats))
            iat_max = float(np.max(iats))
        else:
            iat_mean = 0.0
            iat_std = 0.0
            iat_min = 0.0
            iat_max = 0.0

        # SYN ratio (critical for SYN scans and reconnaissance)
        syn_ratio = float(self.syn_count) / float(total_pkts) if total_pkts > 0 else 0.0

        # Payload entropy (critical for encrypted C2 & covert exfiltration)
        entropy = calculate_entropy(bytes(self.payload_sample))

        features = np.array([
            duration,
            float(total_pkts),
            float(total_bts),
            byte_ratio,
            packet_rate,
            byte_rate,
            mean_pkt_size,
            std_pkt_size,
            iat_mean,
            iat_std,
            iat_min,
            iat_max,
            syn_ratio,
            entropy,
        ], dtype=np.float32)

        return features

    def to_summary_dict(self) -> Dict[str, object]:
        """Provides a human-readable telemetry summary of the flow."""
        features = self.compute_features()
        feat_dict = {name: float(val) for name, val in zip(FEATURE_NAMES, features)}
        return {
            "src_ip": self.key.src_ip,
            "dst_ip": self.key.dst_ip,
            "src_port": self.key.src_port,
            "dst_port": self.key.dst_port,
            "proto": self.key.proto,
            "start_time": self.start_time,
            "last_time": self.last_time,
            "duration": self.duration,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "fwd_packets": self.packets_forward,
            "bwd_packets": self.packets_reverse,
            "fwd_bytes": self.bytes_forward,
            "bwd_bytes": self.bytes_reverse,
            "ja3_hash": self.ja3_hash,
            "hexdump": format_hexdump(bytes(self.payload_sample), max_bytes=128),
            "features": feat_dict,
        }


class FlowManager:
    """Maintains active flow state tables, window timeouts, and feature batch generation."""

    def __init__(self, active_timeout: float = 60.0, idle_timeout: float = 15.0):
        self.active_timeout = active_timeout
        self.idle_timeout = idle_timeout
        self.flows: Dict[FlowKey, FlowRecord] = {}
        self.completed_flows: List[FlowRecord] = []

    def process_packet(self, pkt: PacketMetadata) -> Optional[FlowRecord]:
        """Updates active flow table with incoming packet.
        Returns the flow record if a flow has terminated (e.g. TCP FIN/RST or timeout).
        """
        raw_key = FlowKey(
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            proto=pkt.proto,
        )
        canonical_key = raw_key.canonical

        now = pkt.timestamp
        flow = self.flows.get(canonical_key)

        if flow is None:
            flow = FlowRecord(
                key=raw_key,
                start_time=now,
                last_time=now,
            )
            self.flows[canonical_key] = flow

        flow.add_packet(pkt)

        # Check for termination conditions (TCP RST or dual FIN handshake completion)
        terminated = False
        flags = pkt.flags.upper()
        if "R" in flags and flow.total_packets >= 2:
            terminated = True
        elif flow.fin_count >= 2 and flow.ack_count >= 2:
            terminated = True

        if terminated:
            self.flows.pop(canonical_key, None)
            self.completed_flows.append(flow)
            return flow

        return None

    def flush_expired(self, current_time: float) -> List[FlowRecord]:
        """Flushes flows that exceeded idle or active timeouts."""
        expired: List[FlowRecord] = []
        for key, flow in list(self.flows.items()):
            idle_duration = current_time - flow.last_time
            active_duration = current_time - flow.start_time

            if idle_duration > self.idle_timeout or active_duration > self.active_timeout:
                self.flows.pop(key, None)
                self.completed_flows.append(flow)
                expired.append(flow)
        return expired

    def flush_all(self) -> List[FlowRecord]:
        """Flushes all currently active flows unconditionally."""
        all_flows = list(self.flows.values())
        self.completed_flows.extend(all_flows)
        self.flows.clear()
        return all_flows
