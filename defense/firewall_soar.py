"""
Tactical SOAR & Dynamic Firewall Isolation Engine
Translates high-severity intrusion alerts into hardened iptables, nftables,
and tactical router ACL isolation rules, supporting dry-run auditing and automated execution.
"""

from __future__ import annotations

import datetime
import ipaddress
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class IsolationPolicy:
    """Represents a concrete network isolation decision produced by SOAR."""
    policy_id: str
    target_ip: str
    threat_category: str
    mitre_technique: str
    severity: str
    timestamp: float
    iptables_cmd: str
    nftables_cmd: str
    cisco_acl: str
    juniper_acl: str
    rollback_iptables: str
    status: str = "GENERATED"  # GENERATED, APPLIED, FAILED, ROLLED_BACK
    execution_output: Optional[str] = None


class FirewallSoarEngine:
    """Orchestrates tactical network isolation and defensive containment policies."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.ledger: Dict[str, IsolationPolicy] = {}  # target_ip -> IsolationPolicy

    @staticmethod
    def _validate_ip(ip_str: str) -> bool:
        """Validates IP format to prevent command injection."""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    def generate_policy(
        self,
        src_ip: str,
        threat_category: str,
        mitre_technique: str,
        severity: str = "CRITICAL",
        target_port: Optional[int] = None,
    ) -> Optional[IsolationPolicy]:
        """Synthesizes vendor-neutral and Linux-native defensive firewall commands."""
        if not self._validate_ip(src_ip):
            return None

        # Ignore private loopback / invalid broadcast
        if src_ip.startswith("127.") or src_ip == "255.255.255.255":
            return None

        policy_id = f"SOAR-DGIS-{int(time.time())}-{src_ip.replace('.', '_')}"
        ts = time.time()
        comment = f"IRONCLAD-DGIS:{mitre_technique}:{threat_category[:12]}"

        # Linux iptables isolation command
        iptables_cmd = f"iptables -I INPUT 1 -s {src_ip} -m comment --comment \"{comment}\" -j DROP"
        rollback_iptables = f"iptables -D INPUT -s {src_ip} -m comment --comment \"{comment}\" -j DROP"

        # Linux modern nftables isolation command
        nftables_cmd = f"nft add rule inet filter input ip saddr {src_ip} drop comment \"{comment}\""

        # Cisco IOS Tactical Edge ACL
        cisco_acl = f"access-list 101 deny ip host {src_ip} any"

        # Juniper JunOS Tactical Edge Filter
        safe_tag = src_ip.replace(".", "-")
        juniper_acl = f"set firewall family inet filter TACTICAL-EDGE term DROP-{safe_tag} from source-address {src_ip}/32 then discard"

        policy = IsolationPolicy(
            policy_id=policy_id,
            target_ip=src_ip,
            threat_category=threat_category,
            mitre_technique=mitre_technique,
            severity=severity,
            timestamp=ts,
            iptables_cmd=iptables_cmd,
            nftables_cmd=nftables_cmd,
            cisco_acl=cisco_acl,
            juniper_acl=juniper_acl,
            rollback_iptables=rollback_iptables,
            status="GENERATED",
        )

        self.ledger[src_ip] = policy
        return policy

    def apply_policy(self, policy: IsolationPolicy) -> bool:
        """Executes defensive isolation rules if running in live enforcement mode."""
        if self.dry_run:
            policy.status = "SIMULATED_SUCCESS (Dry Run Mode)"
            policy.execution_output = "[DRY_RUN] Simulated application of iptables/nftables isolation."
            return True

        if not self._validate_ip(policy.target_ip):
            policy.status = "FAILED"
            policy.execution_output = "Invalid IP address formatting."
            return False

        try:
            # Execute iptables safely with argument list (preventing shell injection)
            cmd = [
                "iptables",
                "-I", "INPUT", "1",
                "-s", policy.target_ip,
                "-m", "comment",
                "--comment", f"IRONCLAD-DGIS:{policy.mitre_technique}",
                "-j", "DROP",
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            policy.status = "APPLIED"
            policy.execution_output = result.stdout or "Rule injected into INPUT table."
            return True
        except FileNotFoundError:
            policy.status = "FAILED"
            policy.execution_output = "iptables binary not present on this host platform."
            return False
        except subprocess.CalledProcessError as e:
            policy.status = "FAILED"
            policy.execution_output = f"Execution error: {e.stderr}"
            return False

    def rollback_policy(self, target_ip: str) -> bool:
        """Rolls back an applied isolation rule for the target IP."""
        if target_ip not in self.ledger:
            return False

        policy = self.ledger[target_ip]
        if self.dry_run:
            policy.status = "ROLLED_BACK (Simulated)"
            policy.execution_output = "[DRY_RUN] Simulated removal of iptables isolation rule."
            return True

        try:
            cmd = [
                "iptables",
                "-D", "INPUT",
                "-s", target_ip,
                "-m", "comment",
                "--comment", f"IRONCLAD-DGIS:{policy.mitre_technique}",
                "-j", "DROP",
            ]
            subprocess.run(cmd, capture_output=True, text=True, check=True)
            policy.status = "ROLLED_BACK"
            return True
        except Exception as e:
            policy.execution_output = f"Rollback failed: {e}"
            return False

    def get_active_policies(self) -> List[IsolationPolicy]:
        """Returns all recorded isolation policies."""
        return list(self.ledger.values())
