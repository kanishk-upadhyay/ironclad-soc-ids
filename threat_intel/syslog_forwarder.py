"""
Tactical SIEM & Syslog (RFC 5424 & ArcSight CEF) Forwarder
Compiles and streams real-time military threat alerts to tactical HQ SIEM collectors.
"""

from __future__ import annotations

import datetime
import os
import re
import socket
from typing import Any, Dict, List, Optional


SEVERITY_SYSLOG_MAP: Dict[str, int] = {
    "CRITICAL": 2,  # Critical: critical conditions
    "HIGH": 3,      # Error: error conditions
    "MEDIUM": 4,    # Warning: warning conditions
    "LOW": 6,       # Informational
}

SEVERITY_CEF_MAP: Dict[str, int] = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 3,
}


def escape_cef_header(value: str) -> str:
    """Escapes backslashes and pipes in CEF header fields."""
    if not value:
        return ""
    # Backslash must be escaped first, then pipe
    return value.replace("\\", "\\\\").replace("|", "\\|")


def escape_cef_extension(value: str) -> str:
    """Escapes backslashes and equals signs in CEF extension values."""
    if not value:
        return ""
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", "\\n")
    )


def escape_rfc5424_param(value: str) -> str:
    """Escapes backslashes, double-quotes, and closing brackets in RFC 5424 SD-PARAM."""
    if not value:
        return ""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


class SyslogForwarder:
    """Formats and transmits threat events in RFC 5424 and ArcSight CEF formats."""

    def __init__(
        self,
        sensor_hostname: str = "DGIS-TACTICAL-SENSOR-01",
        facility: int = 4,  # 4 = Security/Authorization messages
        app_name: str = "ironclad-soc-ids",
    ):
        self.sensor_hostname = sensor_hostname
        self.facility = facility
        self.app_name = app_name

    def format_rfc5424(self, alert: Dict[str, Any]) -> str:
        """Serializes alert into standard RFC 5424 Syslog message.
        Format: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
        """
        sev_str = alert.get("severity", "HIGH").upper()
        sev_num = SEVERITY_SYSLOG_MAP.get(sev_str, 3)
        pri = (self.facility * 8) + sev_num

        ts_raw = alert.get("timestamp")
        if isinstance(ts_raw, (int, float)):
            dt = datetime.datetime.fromtimestamp(ts_raw, tz=datetime.timezone.utc)
        elif isinstance(ts_raw, datetime.datetime):
            dt = ts_raw if ts_raw.tzinfo else ts_raw.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = datetime.datetime.now(datetime.timezone.utc)
        timestamp_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        proc_id = str(os.getpid())
        msg_id = alert.get("mitre_technique", "ALERT").replace(".", "_")

        # Top XAI signals if available
        top_contribs = alert.get("top_contributions", [])
        xai_str = (
            ", ".join(f"{k}:{v:.1f}%" for k, v in top_contribs)
            if top_contribs
            else "N/A"
        )

        # Structured Data
        sd_params = [
            f'srcIp="{escape_rfc5424_param(str(alert.get("src_ip", "")))}"',
            f'dstIp="{escape_rfc5424_param(str(alert.get("dst_ip", "")))}"',
            f'srcPort="{escape_rfc5424_param(str(alert.get("src_port", "")))}"',
            f'dstPort="{escape_rfc5424_param(str(alert.get("dst_port", "")))}"',
            f'proto="{escape_rfc5424_param(str(alert.get("proto", "TCP")).upper())}"',
            f'mitreTechnique="{escape_rfc5424_param(str(alert.get("mitre_technique", "T1071")))}"',
            f'mitreTactic="{escape_rfc5424_param(str(alert.get("mitre_tactic", "Command and Control")))}"',
            f'severity="{escape_rfc5424_param(sev_str)}"',
            f'alertType="{escape_rfc5424_param(str(alert.get("type", "ANOMALY")))}"',
            f'xaiSignals="{escape_rfc5424_param(xai_str)}"',
        ]
        if alert.get("ja3_hash"):
            sd_params.append(f'ja3Hash="{escape_rfc5424_param(str(alert["ja3_hash"]))}"')

        sd = f'[ironclad@53281 {" ".join(sd_params)}]'
        msg = f"{alert.get('title', 'Intrusion Alert')}: {alert.get('details', '')}"

        return f"<{pri}>1 {timestamp_str} {self.sensor_hostname} {self.app_name} {proc_id} {msg_id} {sd} {msg}"

    def format_cef(self, alert: Dict[str, Any]) -> str:
        """Serializes alert into ArcSight Common Event Format (CEF:0).
        Format: CEF:0|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension
        """
        device_vendor = "Indian Army DGIS"
        device_product = "IRONCLAD-SOC-IDS"
        device_version = "1.0"
        event_class_id = alert.get("mitre_technique") or alert.get("type", "ANOMALY")
        name = alert.get("title", "Intrusion Alert Detected")
        sev_str = alert.get("severity", "HIGH").upper()
        severity = SEVERITY_CEF_MAP.get(sev_str, 8)

        hdr = (
            f"CEF:0|{escape_cef_header(device_vendor)}|"
            f"{escape_cef_header(device_product)}|"
            f"{escape_cef_header(device_version)}|"
            f"{escape_cef_header(str(event_class_id))}|"
            f"{escape_cef_header(name)}|"
            f"{severity}"
        )

        # Extensions
        ext_fields: List[str] = [
            f"src={escape_cef_extension(str(alert.get('src_ip', '')))}",
            f"dst={escape_cef_extension(str(alert.get('dst_ip', '')))}",
            f"spt={alert.get('src_port', 0)}",
            f"dpt={alert.get('dst_port', 0)}",
            f"proto={escape_cef_extension(str(alert.get('proto', 'TCP')).upper())}",
            f"cs1={escape_cef_extension(str(alert.get('mitre_technique', 'T1071')))}",
            "cs1Label=MITRE_Technique",
            f"cs2={escape_cef_extension(str(alert.get('mitre_tactic', 'Command and Control')))}",
            "cs2Label=MITRE_Tactic",
        ]

        top_contribs = alert.get("top_contributions", [])
        if top_contribs:
            xai_str = ", ".join(f"{k}:{v:.1f}%" for k, v in top_contribs)
            ext_fields.extend([
                f"cs3={escape_cef_extension(xai_str)}",
                "cs3Label=XAI_Signals",
            ])

        if alert.get("ja3_hash"):
            ext_fields.extend([
                f"cs4={escape_cef_extension(str(alert['ja3_hash']))}",
                "cs4Label=JA3_TLS_Fingerprint",
            ])

        act = "quarantine" if alert.get("policy") else "alert"
        ext_fields.append(f"act={act}")

        details = alert.get("details", "")
        if details:
            ext_fields.append(f"msg={escape_cef_extension(details)}")

        return f"{hdr}|{' '.join(ext_fields)}"

    def export_batch_cef(self, alerts: List[Dict[str, Any]]) -> str:
        """Exports a batch of alerts as newline-delimited CEF records."""
        return "\n".join(self.format_cef(a) for a in alerts)

    def export_batch_rfc5424(self, alerts: List[Dict[str, Any]]) -> str:
        """Exports a batch of alerts as newline-delimited RFC 5424 records."""
        return "\n".join(self.format_rfc5424(a) for a in alerts)

    def forward_alert(
        self,
        alert: Dict[str, Any],
        host: str = "127.0.0.1",
        port: int = 514,
        protocol: str = "udp",
        format_type: str = "cef",
    ) -> bool:
        """Transmits a single formatted alert to a remote syslog daemon."""
        msg = (
            self.format_cef(alert)
            if format_type.lower() == "cef"
            else self.format_rfc5424(alert)
        )
        data = (msg + "\n").encode("utf-8")

        proto_lower = protocol.lower()
        try:
            if proto_lower == "tcp":
                with socket.create_connection((host, port), timeout=3.0) as sock:
                    sock.sendall(data)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2.0)
                sock.sendto(data, (host, port))
                sock.close()
            return True
        except Exception:
            return False

    def forward_batch(
        self,
        alerts: List[Dict[str, Any]],
        host: str = "127.0.0.1",
        port: int = 514,
        protocol: str = "udp",
        format_type: str = "cef",
    ) -> int:
        """Transmits a batch of alerts. Returns the count of successfully transmitted messages."""
        sent = 0
        for alert in alerts:
            if self.forward_alert(alert, host=host, port=port, protocol=protocol, format_type=format_type):
                sent += 1
        return sent
