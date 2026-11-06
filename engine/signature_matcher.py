"""
Suricata/Snort-Style Signature Evaluation Engine
Evaluates military tactical network traffic against deterministic threat signatures,
detecting known APT C2 beacons, reconnaissance sweeps, and covert exfiltration markers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set
from engine.feature_extractor import PacketMetadata, FlowRecord


@dataclass
class SignatureRule:
    """Represents a compiled Snort/Suricata style intrusion signature."""
    sid: int
    msg: str
    proto: str  # 'tcp', 'udp', 'icmp', 'ip', 'any'
    src_net: str
    src_port: str
    dst_net: str
    dst_port: str
    direction: str = "->"
    flags: Optional[Set[str]] = None
    content: Optional[bytes] = None
    nocase: bool = False
    ja3: Optional[str] = None
    mitre_id: str = "T1071"
    mitre_tactic: str = "Command and Control"
    severity: str = "HIGH"  # CRITICAL, HIGH, MEDIUM, LOW
    raw_rule: str = ""

    def matches_proto(self, pkt_proto: str) -> bool:
        if self.proto == "any" or self.proto == "ip":
            return True
        return self.proto.lower() == pkt_proto.lower()

    def matches_ja3(self, pkt_ja3: Optional[str]) -> bool:
        if self.ja3 is None:
            return True
        if not pkt_ja3:
            return False
        return self.ja3.lower() == pkt_ja3.lower()

    def matches_port(self, pkt_port: int, target: str) -> bool:
        if target == "any":
            return True
        try:
            if "," in target:
                ports = [int(p.strip()) for p in target.split(",") if p.strip()]
                return pkt_port in ports
            if ":" in target:
                low, high = map(int, target.split(":"))
                return low <= pkt_port <= high
            return int(target) == pkt_port
        except ValueError:
            return False

    def matches_net(self, pkt_ip: str, target: str) -> bool:
        if target == "any" or target == "$EXTERNAL_NET" or target == "$HOME_NET":
            return True
        return pkt_ip == target

    def matches_flags(self, pkt_flags: str) -> bool:
        if self.flags is None:
            return True
        pkt_flag_set = set(pkt_flags.upper())
        return self.flags.issubset(pkt_flag_set)

    def matches_content(self, payload: bytes) -> bool:
        if self.content is None:
            return True
        if not payload:
            return False
        search_buf = payload.lower() if self.nocase else payload
        pattern = self.content.lower() if self.nocase else self.content
        return pattern in search_buf


@dataclass
class SignatureAlert:
    """An alert triggered by a deterministic signature rule match."""
    rule_sid: int
    msg: str
    severity: str
    mitre_id: str
    mitre_tactic: str
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    matched_content: Optional[str] = None
    ja3_hash: Optional[str] = None


DEFAULT_MILITARY_RULES: List[str] = [
    # C2 Beaconing Signatures
    'alert tcp any any -> any any (msg:"APT_C2 Cobalt Strike Malleable HTTP Beacon Detected"; content:"/api/v1/beacon"; nocase; sid:2000001; mitre:T1071.001; severity:CRITICAL;)',
    'alert tcp any any -> any any (msg:"APT_C2 Havoc Demon Agent Heartbeat Sequence"; content:"|48 61 76 6f 63 5f 44 65 6d 6f 6e|"; sid:2000002; mitre:T1071.001; severity:CRITICAL;)',
    'alert ip any any -> any any (msg:"APT_C2 Military Tactical C2 Heartbeat Ping"; content:"TACTICAL_C2_PING"; nocase; sid:2000003; mitre:T1071; severity:HIGH;)',
    'alert tcp any any -> any any (msg:"APT_C2 Cobalt Strike Known JA3 TLS Fingerprint"; ja3:"a0e9f5d64349fb13191bc781f81f42e1"; sid:2000010; mitre:T1071.001; severity:CRITICAL;)',
    'alert tcp any any -> any any (msg:"APT_C2 Metasploit Reverse HTTPS JA3 TLS Fingerprint"; ja3:"b32309a26951912be7dba376398abc3b"; sid:2000011; mitre:T1071.001; severity:CRITICAL;)',

    # Tactical Reconnaissance / Scanning
    'alert tcp any any -> any 21,22,23,135,139,445,3389,4444,8080 (msg:"RECON_SCAN Stealth SYN Port Probe on Tactical Services"; flags:S; sid:2000004; mitre:T1046; severity:HIGH;)',
    'alert tcp any any -> any 445 (msg:"RECON_SCAN Tactical Network SMB / MS-RPC Enumeration"; flags:S; sid:2000005; mitre:T1021.002; severity:HIGH;)',
    'alert tcp any any -> any 4444 (msg:"SUSPICIOUS_PORT Tactical Reverse Shell Port 4444 Ingress"; sid:2000006; mitre:T1059; severity:HIGH;)',

    # Covert Data Exfiltration
    'alert udp any any -> any 53 (msg:"EXFIL_DNS High-Entropy Covert DNS Exfiltration Subdomain"; content:"exfil."; nocase; sid:2000007; mitre:T1071.004; severity:CRITICAL;)',
    'alert tcp any any -> any any (msg:"EXFIL_HTTP Military Classification Header Leak (RESTRICTED)"; content:"RESTRICTED//CONFIDENTIAL"; nocase; sid:2000008; mitre:T1048; severity:CRITICAL;)',
    'alert icmp any any -> any any (msg:"EXFIL_ICMP Deep ICMP Tunneling Payload Marker"; content:"TUNNEL_DATA"; sid:2000009; mitre:T1048.003; severity:HIGH;)',
]


class SignatureMatcher:
    """Suricata/Snort-style signature engine with built-in military tactical defense rules."""

    def __init__(self, custom_rule_strings: Optional[List[str]] = None):
        self.rules: List[SignatureRule] = []
        rules_to_load = DEFAULT_MILITARY_RULES if custom_rule_strings is None else custom_rule_strings
        for r_str in rules_to_load:
            parsed = self.parse_rule(r_str)
            if parsed:
                self.rules.append(parsed)

    @staticmethod
    def _parse_content_string(raw_content: str) -> bytes:
        """Parses Snort content string, supporting hex pipes like |48 61 76 6f|."""
        parts = []
        tokens = re.split(r"(\|[^|]+\|)", raw_content)
        for token in tokens:
            if token.startswith("|") and token.endswith("|"):
                hex_str = token[1:-1].replace(" ", "").strip()
                try:
                    parts.append(bytes.fromhex(hex_str))
                except ValueError:
                    parts.append(token.encode("utf-8", errors="ignore"))
            else:
                parts.append(token.encode("utf-8", errors="ignore"))
        return b"".join(parts)

    def parse_rule(self, rule_str: str) -> Optional[SignatureRule]:
        """Parses a single Suricata / Snort rule line."""
        rule_str = rule_str.strip()
        if not rule_str or rule_str.startswith("#"):
            return None

        # Regex for header: action proto src_net src_port -> dst_net dst_port (options)
        match = re.match(
            r"^(alert|drop|pass)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)$",
            rule_str,
            re.IGNORECASE,
        )
        if not match:
            return None

        action, proto, src_net, src_port, direction, dst_net, dst_port, options_str = match.groups()

        # Parse options
        msg = "Intrusion Alert"
        sid = 1000000
        flags = None
        content_bytes = None
        nocase = False
        ja3 = None
        mitre_id = "T1071"
        mitre_tactic = "Command and Control"
        severity = "HIGH"

        opts = [opt.strip() for opt in options_str.split(";") if opt.strip()]
        for opt in opts:
            if ":" in opt:
                key, val = opt.split(":", 1)
                key = key.strip().lower()
                val = val.strip().strip('"')

                if key == "msg":
                    msg = val
                elif key == "sid":
                    try:
                        sid = int(val)
                    except ValueError:
                        pass
                elif key == "flags":
                    flags = set(val.upper())
                elif key == "content":
                    content_bytes = self._parse_content_string(val)
                elif key == "ja3":
                    ja3 = val.lower()
                elif key == "mitre":
                    mitre_id = val
                elif key == "severity":
                    severity = val.upper()
                elif key == "tactic":
                    mitre_tactic = val
            else:
                if opt.strip().lower() == "nocase":
                    nocase = True

        return SignatureRule(
            sid=sid,
            msg=msg,
            proto=proto.lower(),
            src_net=src_net,
            src_port=src_port,
            dst_net=dst_net,
            dst_port=dst_port,
            direction=direction,
            flags=flags,
            content=content_bytes,
            nocase=nocase,
            ja3=ja3,
            mitre_id=mitre_id,
            mitre_tactic=mitre_tactic,
            severity=severity,
            raw_rule=rule_str,
        )

    def evaluate_packet(self, pkt: PacketMetadata) -> List[SignatureAlert]:
        """Evaluates a single packet against all loaded signatures."""
        alerts: List[SignatureAlert] = []
        for rule in self.rules:
            if not rule.matches_proto(pkt.proto):
                continue
            if not rule.matches_net(pkt.src_ip, rule.src_net) or not rule.matches_port(pkt.src_port, rule.src_port):
                continue
            if not rule.matches_net(pkt.dst_ip, rule.dst_net) or not rule.matches_port(pkt.dst_port, rule.dst_port):
                continue
            if not rule.matches_flags(pkt.flags):
                continue
            if not rule.matches_content(pkt.payload):
                continue
            if not rule.matches_ja3(pkt.ja3_hash):
                continue

            matched_preview = None
            if rule.content:
                matched_preview = rule.content.decode("latin1", errors="replace")[:64]
            elif rule.ja3:
                matched_preview = f"JA3:{rule.ja3}"

            alerts.append(
                SignatureAlert(
                    rule_sid=rule.sid,
                    msg=rule.msg,
                    severity=rule.severity,
                    mitre_id=rule.mitre_id,
                    mitre_tactic=rule.mitre_tactic,
                    timestamp=pkt.timestamp,
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    proto=pkt.proto,
                    matched_content=matched_preview,
                    ja3_hash=pkt.ja3_hash,
                )
            )
        return alerts

    def evaluate_flow(self, flow: FlowRecord) -> List[SignatureAlert]:
        """Evaluates flow-level aggregated state against signature rules."""
        sample_payload = bytes(flow.payload_sample)
        proto = flow.key.proto.lower()

        alerts: List[SignatureAlert] = []
        for rule in self.rules:
            if not rule.matches_proto(proto):
                continue
            if not rule.matches_port(flow.key.dst_port, rule.dst_port):
                continue
            if rule.content and not rule.matches_content(sample_payload):
                continue

            alerts.append(
                SignatureAlert(
                    rule_sid=rule.sid,
                    msg=rule.msg,
                    severity=rule.severity,
                    mitre_id=rule.mitre_id,
                    mitre_tactic=rule.mitre_tactic,
                    timestamp=flow.last_time,
                    src_ip=flow.key.src_ip,
                    dst_ip=flow.key.dst_ip,
                    src_port=flow.key.src_port,
                    dst_port=flow.key.dst_port,
                    proto=proto,
                    matched_content=str(rule.content) if rule.content else None,
                )
            )
        return alerts
