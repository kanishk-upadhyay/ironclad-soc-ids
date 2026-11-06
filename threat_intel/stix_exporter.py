"""
STIX 2.1 Threat Intelligence Export Engine
Formats tactical network intrusion detections, C2 beacons, and MITRE ATT&CK patterns
into OASIS STIX 2.1 standard JSON bundles for military C4I interoperability.
"""

from __future__ import annotations

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional

from threat_intel.mitre_mapper import MitreEnrichment, MitreMapper


def _format_timestamp(ts: Optional[float] = None) -> str:
    """Formats a UNIX timestamp into STIX 2.1 ISO-8601 UTC format with milliseconds and Z."""
    dt = datetime.datetime.fromtimestamp(ts or datetime.datetime.now().timestamp(), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class StixExporter:
    """Generates specification-compliant STIX 2.1 Bundles from tactical intrusion alerts."""

    def __init__(self, organization_name: str = "Indian Army DGIS Tactical SOC"):
        self.organization_name = organization_name
        self.identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'dgis.soc.mil')}"

    def get_identity_object(self) -> Dict[str, Any]:
        """Creates the STIX 2.1 Identity SDO representing the defensive military SOC."""
        now = _format_timestamp()
        return {
            "type": "identity",
            "spec_version": "2.1",
            "id": self.identity_id,
            "created": now,
            "modified": now,
            "name": self.organization_name,
            "identity_class": "organization",
            "sectors": ["defense", "government-military"],
            "description": "Tactical Military Network Intrusion Detection & C2 Threat Hunter SOC",
        }

    def create_attack_pattern(self, mitre: MitreEnrichment) -> Dict[str, Any]:
        """Creates a STIX 2.1 Attack Pattern SDO."""
        ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, mitre.technique_id)}"
        now = _format_timestamp()
        return {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "name": f"{mitre.technique_name}: {mitre.subtechnique_name or mitre.technique_id}",
            "description": f"MITRE ATT&CK {mitre.technique_id} ({mitre.tactic_name}). Tactical Guidance: {mitre.dgis_guidance}",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": mitre.technique_id,
                    "url": mitre.mitre_url,
                }
            ],
            "kill_chain_phases": [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": mitre.tactic_name.lower().replace(" ", "-"),
                }
            ],
        }

    def create_indicator(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        proto: str,
        alert_title: str,
        timestamp: float,
    ) -> Dict[str, Any]:
        """Creates a STIX 2.1 Indicator SDO with standardized Pattern expression."""
        ind_id = f"indicator--{uuid.uuid4()}"
        ts_str = _format_timestamp(timestamp)
        pattern = f"[ipv4-addr:value = '{src_ip}' AND network-traffic:dst_ref.value = '{dst_ip}' AND network-traffic:dst_port = {dst_port}]"

        return {
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts_str,
            "modified": ts_str,
            "created_by_ref": self.identity_id,
            "name": f"Adversary Network Activity: {alert_title}",
            "description": f"Tactical indicator for {proto.upper()} traffic from {src_ip} towards {dst_ip}:{dst_port}",
            "indicator_types": ["malicious-activity", "anomalous-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": ts_str,
        }

    def create_relationship(self, indicator_id: str, attack_pattern_id: str) -> Dict[str, Any]:
        """Creates a STIX 2.1 Relationship SRO linking an Indicator to an Attack Pattern."""
        rel_id = f"relationship--{uuid.uuid4()}"
        now = _format_timestamp()
        return {
            "type": "relationship",
            "spec_version": "2.1",
            "id": rel_id,
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": indicator_id,
            "target_ref": attack_pattern_id,
        }

    def create_observed_data(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        timestamp: float,
    ) -> Dict[str, Any]:
        """Creates a STIX 2.1 Observed Data object representing real telemetry."""
        obs_id = f"observed-data--{uuid.uuid4()}"
        ts_str = _format_timestamp(timestamp)

        # STIX 2.1 cyber-observable-objects representation
        objects = {
            "0": {"type": "ipv4-addr", "value": src_ip},
            "1": {"type": "ipv4-addr", "value": dst_ip},
            "2": {
                "type": "network-traffic",
                "src_ref": "0",
                "dst_ref": "1",
                "src_port": src_port,
                "dst_port": dst_port,
                "protocols": [proto.lower()],
            },
        }

        return {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": obs_id,
            "created": ts_str,
            "modified": ts_str,
            "first_observed": ts_str,
            "last_observed": ts_str,
            "number_observed": 1,
            "objects": objects,
        }

    def build_bundle(self, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Builds a complete STIX 2.1 Bundle containing all alerts, patterns, and relationships."""
        bundle_id = f"bundle--{uuid.uuid4()}"
        stix_objects = [self.get_identity_object()]
        attack_patterns_seen: Dict[str, str] = {}  # tech_id -> ap_id

        for alert in alerts:
            tech_id = alert.get("mitre_technique", "T1071")
            mitre = MitreMapper.map_threat(technique_id=tech_id)

            # Attack Pattern (deduplicated by tech_id)
            if tech_id not in attack_patterns_seen:
                ap_obj = self.create_attack_pattern(mitre)
                stix_objects.append(ap_obj)
                attack_patterns_seen[tech_id] = ap_obj["id"]

            ap_id = attack_patterns_seen[tech_id]

            # Indicator
            ind_obj = self.create_indicator(
                src_ip=alert.get("src_ip", "0.0.0.0"),
                dst_ip=alert.get("dst_ip", "0.0.0.0"),
                dst_port=int(alert.get("dst_port", 0)),
                proto=alert.get("proto", "tcp"),
                alert_title=alert.get("title", "Tactical Anomaly Alert"),
                timestamp=float(alert.get("timestamp", datetime.datetime.now().timestamp())),
            )
            stix_objects.append(ind_obj)

            # Relationship
            rel_obj = self.create_relationship(ind_obj["id"], ap_id)
            stix_objects.append(rel_obj)

            # Observed Data
            obs_obj = self.create_observed_data(
                src_ip=alert.get("src_ip", "0.0.0.0"),
                dst_ip=alert.get("dst_ip", "0.0.0.0"),
                src_port=int(alert.get("src_port", 0)),
                dst_port=int(alert.get("dst_port", 0)),
                proto=alert.get("proto", "tcp"),
                timestamp=float(alert.get("timestamp", datetime.datetime.now().timestamp())),
            )
            stix_objects.append(obs_obj)

        bundle = {
            "type": "bundle",
            "id": bundle_id,
            "objects": stix_objects,
        }
        return bundle

    def export_to_json(self, alerts: List[Dict[str, Any]], filepath: Optional[str] = None) -> str:
        """Serializes STIX bundle to a JSON string or writes directly to file."""
        bundle = self.build_bundle(alerts)
        json_output = json.dumps(bundle, indent=2)
        if filepath:
            with open(filepath, "w") as f:
                f.write(json_output)
        return json_output
