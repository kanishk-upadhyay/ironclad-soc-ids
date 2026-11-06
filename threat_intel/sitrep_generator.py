"""
DGIS Military Situation Report (SITREP) & After-Action Report (AAR) Generator
Compiles tactical network intrusion events into official military cyber operational documents.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional
from defense.firewall_soar import IsolationPolicy


def format_dtg(dt: Optional[datetime.datetime] = None) -> str:
    """Formats standard military Date-Time Group (DTG) in Zulu time, e.g. 062045Z NOV 2026."""
    d = dt or datetime.datetime.now(datetime.timezone.utc)
    return d.strftime("%d%H%MZ %b %Y").upper()


class SitrepGenerator:
    """Synthesizes tactical network forensics into formal Indian Army DGIS SITREPs."""

    def __init__(self, command_post: str = "T-CDOC GRID-43R // SECTOR-09"):
        self.command_post = command_post

    def generate_sitrep_markdown(
        self,
        telemetry_source: str,
        packets_count: int,
        flows_count: int,
        alerts: List[Dict[str, Any]],
        soar_policies: List[IsolationPolicy],
    ) -> str:
        """Produces a formatted military operational SITREP in Markdown."""
        dtg = format_dtg()
        threat_count = len(alerts)
        critical_count = sum(1 for a in alerts if a.get("severity") == "CRITICAL")
        status_posture = "CYBERCON 1 (ACTIVE DEFENSIVE ENGAGEMENT)" if threat_count > 0 else "CYBERCON 4 (NORMAL DEFENSIVE POSTURE)"

        # Unique compromised internal hosts and external adversary IPs
        internal_compromised = sorted(list({a["src_ip"] for a in alerts if a.get("src_ip", "").startswith("10.")}))
        external_adversaries = sorted(list({a["dst_ip"] for a in alerts if not a.get("dst_ip", "").startswith("10.")}))

        lines = [
            f"# RESTRICTED // MILITARY CYBER OPERATIONS SITREP",
            f"**DTG:** `{dtg}`  ",
            f"**FROM:** `DGIS TACTICAL CYBER OPERATIONS CENTER ({self.command_post})`  ",
            f"**TO:** `HEADQUARTERS CYBER COMMAND // SOUTH BLOCK`  ",
            f"**SUBJECT:** `TACTICAL NETWORK INCIDENT SITREP & AFTER-ACTION ASSESSMENT`  ",
            f"**DEFENSE POSTURE:** `{status_posture}`  ",
            "",
            "---",
            "",
            "## 1. SITUATION & SUMMARY OF ENGAGEMENT",
            f"- **Telemetry Feed Inspected:** `{telemetry_source}`",
            f"- **Cumulative Frames Parsed:** `{packets_count}`",
            f"- **Active Bidirectional Sessions:** `{flows_count}`",
            f"- **Adversary Threat Vectors Flagged:** `{threat_count}` (Critical Containments: `{critical_count}`)",
            "",
            "### Commander's Executive Assessment",
        ]

        if threat_count == 0:
            lines.append(
                "Tactical enclave perimeter remained secure throughout observation window. "
                "Baseline military command traffic (DNS, NTP time synchronization, and encrypted C4I web transactions) "
                "conformed to authorized protocol baselines with zero anomalous deviations."
            )
        else:
            lines.append(
                f"Defensive perimeter intercepted active multi-stage adversary cyber action. "
                f"Correlated analysis identifies **{len(internal_compromised)} compromised tactical endpoint(s)** "
                f"attempting unauthorized communication with **{len(external_adversaries)} external adversary infrastructure node(s)**. "
                "Deterministic Suricata signatures corroborated by deep autoencoder behavioral anomaly detection."
            )

        lines.extend([
            "",
            "## 2. ADVERSARY ATTRIBUTION & MITRE ATT&CK TACTICS",
            "",
            "| Index | Severity | Attack Vector Description | Channel | MITRE TTP | DGIS Tactical Action |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])

        if not alerts:
            lines.append("| 00 | CLEAR | No threats flagged | N/A | N/A | Routine surveillance active |")
        else:
            for idx, a in enumerate(alerts[:25], start=1):
                sev = a.get("severity", "HIGH")
                chan = f"{a.get('src_ip')}:{a.get('src_port')} -> {a.get('dst_ip')}:{a.get('dst_port')}"
                ttp = f"{a.get('mitre_technique')} ({a.get('mitre_tactic', '')[:12]})"
                act = a.get("dgis_guidance", "Isolate host.")[:50] + "..."
                title = a.get("title", "Threat Alert")[:40]
                lines.append(f"| {idx:02d} | **{sev}** | {title} | `{chan}` | `{ttp}` | {act} |")

            if len(alerts) > 25:
                lines.append(f"| ... | ... | *[Truncated: {len(alerts) - 25} additional threat alerts recorded in log]* | ... | ... | ... |")

        lines.extend([
            "",
            "## 3. ASSET IMPACT & COMPROMISE ROSTER",
            f"- **Compromised Tactical Subnet Nodes:** `{', '.join(internal_compromised) if internal_compromised else 'None'}`",
            f"- **Identified Adversary Infrastructure IPs:** `{', '.join(external_adversaries) if external_adversaries else 'None'}`",
            "",
            "## 4. DEFENSIVE MITIGATIONS (SOAR EXECUTION LEDGER)",
            "Automated defensive isolation rules synthesized at boundary gateway routers:",
            "",
        ])

        if not soar_policies:
            lines.append("*No active quarantine policies required.*")
        else:
            for p in soar_policies:
                lines.append(f"- **Quarantine Node `{p.target_ip}`** (Threat: `{p.threat_category}` | MITRE: `{p.mitre_technique}`):")
                lines.append(f"  ```bash\n  {p.iptables_cmd}\n  ```")

        lines.extend([
            "",
            "## 5. RESIDUAL RISK & COMMAND DIRECTIVES",
            "1. **Host Isolation:** Maintain edge firewall drops until field memory acquisition (RAM dump) is concluded.",
            "2. **Cryptographic Revocation:** Revoke session tokens and rotate local tactical enclave credentials.",
            "3. **Threat Intel Sharing:** Forward accompanying STIX 2.1 JSON bundle to Defence Cyber Agency (DCA) and CERT-Army.",
            "",
            "---",
            f"*REPORT GENERATED BY IRONCLAD-SOC-IDS // SEC-AUTH: DGIS-AICTE-P01 // {dtg}*",
        ])

        return "\n".join(lines)
