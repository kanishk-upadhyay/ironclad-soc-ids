"""
MITRE ATT&CK Matrix Mapping & Tactical Threat Context Engine
Enriches intrusion events with MITRE Tactics, Techniques, Sub-techniques,
and DGIS / Military Command Network Defense operational guidance.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@dataclass
class MitreEnrichment:
    """Standardized tactical MITRE ATT&CK context for an intrusion event."""
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    subtechnique_name: Optional[str]
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    dgis_guidance: str
    mitre_url: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "subtechnique_name": self.subtechnique_name,
            "severity": self.severity,
            "dgis_guidance": self.dgis_guidance,
            "mitre_url": self.mitre_url,
        }


# Knowledgebase tailored for Military C4I & Tactical IP Defense
MITRE_TACTICAL_CATALOG: Dict[str, MitreEnrichment] = {
    "T1071": MitreEnrichment(
        tactic_id="TA0011",
        tactic_name="Command and Control",
        technique_id="T1071",
        technique_name="Application Layer Protocol",
        subtechnique_name="Stealthy C2 Communication",
        severity="CRITICAL",
        dgis_guidance="Immediate boundary host isolation. Inspect TLS SNI/JA3 fingerprints and correlate with external tactical ingress logs.",
        mitre_url="https://attack.mitre.org/techniques/T1071/",
    ),
    "T1071.001": MitreEnrichment(
        tactic_id="TA0011",
        tactic_name="Command and Control",
        technique_id="T1071.001",
        technique_name="Application Layer Protocol",
        subtechnique_name="Web Protocols (HTTP/HTTPS Beaconing)",
        severity="CRITICAL",
        dgis_guidance="Enforce upstream egress filtering on perimeter firewall. Block malicious URI endpoints and isolate endpoint node from tactical subnet.",
        mitre_url="https://attack.mitre.org/techniques/T1071/001/",
    ),
    "T1071.004": MitreEnrichment(
        tactic_id="TA0011",
        tactic_name="Command and Control",
        technique_id="T1071.004",
        technique_name="Application Layer Protocol",
        subtechnique_name="DNS Tunneling / Covert Channel",
        severity="CRITICAL",
        dgis_guidance="Blackhole malicious authoritative nameserver. Enforce tactical DNS sinkholing and inspect high-entropy FQDN subdomains.",
        mitre_url="https://attack.mitre.org/techniques/T1071/004/",
    ),
    "T1046": MitreEnrichment(
        tactic_id="TA0043",
        tactic_name="Reconnaissance",
        technique_id="T1046",
        technique_name="Network Service Discovery",
        subtechnique_name="Port Scanning & Service Probing",
        severity="MEDIUM",
        dgis_guidance="Deploy dynamic firewall drop rule for scanning source IP. Alert internal SOC to verify whether scanner is an authorized internal vulnerability assessment.",
        mitre_url="https://attack.mitre.org/techniques/T1046/",
    ),
    "T1048": MitreEnrichment(
        tactic_id="TA0010",
        tactic_name="Exfiltration",
        technique_id="T1048",
        technique_name="Exfiltration Over Alternative Protocol",
        subtechnique_name="High-Volume Asymmetric Outbound Exfiltration",
        severity="CRITICAL",
        dgis_guidance="Sever outbound session immediately via TCP RST injection. Initiate military incident response protocol to identify exfiltrated classified archives.",
        mitre_url="https://attack.mitre.org/techniques/T1048/",
    ),
    "T1048.003": MitreEnrichment(
        tactic_id="TA0010",
        tactic_name="Exfiltration",
        technique_id="T1048.003",
        technique_name="Exfiltration Over Alternative Protocol",
        subtechnique_name="Exfiltration Over Unencrypted/Non-C2 Protocol (ICMP)",
        severity="HIGH",
        dgis_guidance="Filter non-standard ICMP payload lengths at tactical boundary routers. Isolate source host pending memory forensics.",
        mitre_url="https://attack.mitre.org/techniques/T1048/003/",
    ),
    "T1021.002": MitreEnrichment(
        tactic_id="TA0008",
        tactic_name="Lateral Movement",
        technique_id="T1021.002",
        technique_name="Remote Services",
        subtechnique_name="SMB / Windows Admin Shares",
        severity="HIGH",
        dgis_guidance="Quarantine workstation; disable admin share propagation across the local military enclave; inspect NTLM/Kerberos tickets.",
        mitre_url="https://attack.mitre.org/techniques/T1021/002/",
    ),
    "T1059": MitreEnrichment(
        tactic_id="TA0002",
        tactic_name="Execution",
        technique_id="T1059",
        technique_name="Command and Scripting Interpreter",
        subtechnique_name="Interactive Reverse Shell / Remote Execution",
        severity="CRITICAL",
        dgis_guidance="Kill active PID on target host; revoke user session; collect volatile RAM dump for forensic timeline reconstruction.",
        mitre_url="https://attack.mitre.org/techniques/T1059/",
    ),
    "T1595.001": MitreEnrichment(
        tactic_id="TA0043",
        tactic_name="Reconnaissance",
        technique_id="T1595.001",
        technique_name="Active Scanning",
        subtechnique_name="IP Blocks Sweep",
        severity="MEDIUM",
        dgis_guidance="Log source autonomous system; rate-limit ICMP/SYN handshakes on outer gateway.",
        mitre_url="https://attack.mitre.org/techniques/T1595/001/",
    ),
}


class MitreMapper:
    """Resolves threat identifiers, signatures, and flow anomalies into comprehensive MITRE context."""

    @staticmethod
    def map_threat(
        technique_id: Optional[str] = None,
        threat_category: Optional[str] = None,
        sid: Optional[int] = None,
    ) -> MitreEnrichment:
        """Enriches an intrusion event using tech ID, category name, or signature SID."""
        # 1. Direct technique match
        if technique_id and technique_id in MITRE_TACTICAL_CATALOG:
            return MITRE_TACTICAL_CATALOG[technique_id]

        # 2. Check base technique if sub-technique was provided
        if technique_id and "." in technique_id:
            base_id = technique_id.split(".")[0]
            if base_id in MITRE_TACTICAL_CATALOG:
                return MITRE_TACTICAL_CATALOG[base_id]

        # 3. Category based mapping
        if threat_category:
            cat_upper = threat_category.upper()
            if "BEACON" in cat_upper or "C2" in cat_upper:
                return MITRE_TACTICAL_CATALOG["T1071.001"]
            if "SCAN" in cat_upper or "SWEEP" in cat_upper or "RECON" in cat_upper:
                return MITRE_TACTICAL_CATALOG["T1046"]
            if "EXFIL" in cat_upper:
                return MITRE_TACTICAL_CATALOG["T1048"]
            if "SHELL" in cat_upper:
                return MITRE_TACTICAL_CATALOG["T1059"]

        # Default fallback context
        return MitreEnrichment(
            tactic_id="TA0011",
            tactic_name="Command and Control",
            technique_id="T1071",
            technique_name="Application Layer Protocol",
            subtechnique_name="Unclassified Threat Vector",
            severity="HIGH",
            dgis_guidance="Apply tactical packet capture on ingress port; cross-reference host with C4I asset registry.",
            mitre_url="https://attack.mitre.org/techniques/T1071/",
        )
