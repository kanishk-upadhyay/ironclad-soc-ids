"""
Hybrid Anomaly Detection Model Architecture
Deep Flow Autoencoder (PyTorch) + Isolation Forest (scikit-learn)
Specialized for detecting zero-day network anomalies, C2 beaconing, and port sweeps.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from engine.feature_extractor import FEATURE_NAMES, FlowRecord


class FlowAutoencoder(nn.Module):
    """Deep symmetric autoencoder for flow feature reconstruction."""

    def __init__(self, input_dim: int = 14, latent_dim: int = 8):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        latent = self.encoder(x)
        reconstructed = self.decoder(latent)
        return reconstructed

    def compute_reconstruction_error(self, x: torch.Tensor) -> np.ndarray:
        """Computes sample-wise MSE reconstruction loss."""
        self.eval()
        with torch.no_grad():
            reconstructed = self.forward(x)
            mse = torch.mean((x - reconstructed) ** 2, dim=1)
            return mse.cpu().numpy()


@dataclass
class AnomalyVerdict:
    """Detection verdict and diagnostic scores for a network flow."""
    is_anomaly: bool
    confidence: float  # [0.0, 1.0]
    ae_error: float
    iforest_score: float
    threat_category: str
    mitre_technique: str
    mitre_tactic: str
    explanation: str


class HybridAnomalyDetector:
    """Ensemble detector marrying a deep reconstruction autoencoder with isolation forest."""

    def __init__(
        self,
        input_dim: int = 14,
        latent_dim: int = 8,
        ae_threshold: float = 1.85,
        iforest_threshold: float = 0.55,
        device: Optional[str] = None,
    ):
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.ae_threshold = ae_threshold
        self.iforest_threshold = iforest_threshold

        self.device = torch.device(
            device or ("cuda" if torch.cuda.is_available() else "cpu")
        )
        self.autoencoder = FlowAutoencoder(input_dim=input_dim, latent_dim=latent_dim).to(self.device)
        self.isolation_forest: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.is_trained = False

    def predict_flow(self, flow: FlowRecord) -> AnomalyVerdict:
        """Evaluates an individual FlowRecord through the hybrid anomaly ensemble."""
        features = flow.compute_features().reshape(1, -1)
        return self.predict_features(features, flow_summary=flow.to_summary_dict())

    def predict_features(
        self,
        features: np.ndarray,
        flow_summary: Optional[Dict[str, object]] = None,
    ) -> AnomalyVerdict:
        """Infers anomaly scores for a raw 14-dim feature vector."""
        if not self.is_trained:
            # Fallback heuristic mode if weights are not yet loaded/trained
            return self._heuristic_fallback(features, flow_summary)

        # Scale features
        x_scaled = self.scaler.transform(features)

        # 1. Autoencoder Reconstruction Error
        self.autoencoder.eval()
        with torch.no_grad():
            tensor_x = torch.tensor(x_scaled, dtype=torch.float32).to(self.device)
            # Need at least batch size > 1 for BatchNorm in eval mode if training mode was used,
            # but in eval mode BatchNorm uses running stats so single sample is valid.
            ae_recon = self.autoencoder(tensor_x)
            ae_err = float(torch.mean((tensor_x - ae_recon) ** 2).item())

        # 2. Isolation Forest Outlier Score
        # decision_function: lower means more anomalous (negative for outliers)
        raw_if_score = float(self.isolation_forest.decision_function(x_scaled)[0])
        # Map decision function roughly to [0.0, 1.0] where 1.0 is highly anomalous
        # Typical range of decision_function is [-0.5, 0.5]
        iforest_anomaly_score = float(1.0 / (1.0 + np.exp(raw_if_score * 4.0)))

        # Normalized AE score bounded to [0.0, 1.0]
        ae_norm = min(1.0, ae_err / max(0.001, self.ae_threshold * 2.5))

        # Combined hybrid confidence
        confidence = float(0.55 * ae_norm + 0.45 * iforest_anomaly_score)

        # Robust ensemble anomaly criterion: models must corroborate or show extreme deviation
        is_anomaly = (confidence >= 0.62) or (ae_err >= self.ae_threshold * 4.0) or (iforest_anomaly_score >= 0.68)

        # Contextual Threat Classification based on flow features
        feat_raw = features[0]
        duration = feat_raw[0]
        total_pkts = feat_raw[1]
        total_bts = feat_raw[2]
        byte_ratio = feat_raw[3]
        iat_mean = feat_raw[8]
        iat_std = feat_raw[9]
        syn_ratio = feat_raw[12]
        entropy = feat_raw[13]

        threat_category = "BENIGN_FLOW"
        mitre_tech = "N/A"
        mitre_tactic = "Normal Traffic"
        explanation = "Flow characteristics align with normal tactical baseline."

        if is_anomaly:
            if syn_ratio >= 0.6 and total_pkts <= 15:
                threat_category = "RECON_PORT_SWEEP"
                mitre_tech = "T1046"
                mitre_tactic = "Reconnaissance"
                explanation = f"Stealth SYN reconnaissance detected: syn_ratio={syn_ratio:.2f}, packets={int(total_pkts)}."
            elif (iat_std <= 0.25 and total_pkts >= 4 and iat_mean >= 0.8):
                threat_category = "C2_BEACONING_STEALTH"
                mitre_tech = "T1071"
                mitre_tactic = "Command and Control"
                explanation = f"Periodic C2 beaconing pattern identified: iat_mean={iat_mean:.2f}s with low jitter (std={iat_std:.4f}s)."
            elif entropy >= 7.1 or (byte_ratio >= 8.0 and total_bts >= 4000):
                threat_category = "DATA_EXFILTRATION"
                mitre_tech = "T1048"
                mitre_tactic = "Exfiltration"
                explanation = f"Covert data exfiltration anomaly: entropy={entropy:.2f}, byte_ratio={byte_ratio:.2f}, bytes={int(total_bts)}."
            else:
                threat_category = "ANOMALOUS_TACTICAL_FLOW"
                mitre_tech = "T1071.001"
                mitre_tactic = "Command and Control"
                explanation = f"Multi-metric anomaly triggered: AE reconstruction error={ae_err:.3f} (thresh={self.ae_threshold:.2f})."

        return AnomalyVerdict(
            is_anomaly=is_anomaly,
            confidence=round(confidence, 4),
            ae_error=round(ae_err, 4),
            iforest_score=round(iforest_anomaly_score, 4),
            threat_category=threat_category,
            mitre_technique=mitre_tech,
            mitre_tactic=mitre_tactic,
            explanation=explanation,
        )

    def _heuristic_fallback(
        self,
        features: np.ndarray,
        flow_summary: Optional[Dict[str, object]] = None,
    ) -> AnomalyVerdict:
        """Lightweight analytical fallback when ML weights are compiling or uninitialized."""
        feat_raw = features[0]
        duration = feat_raw[0]
        total_pkts = feat_raw[1]
        total_bts = feat_raw[2]
        byte_ratio = feat_raw[3]
        iat_mean = feat_raw[8]
        iat_std = feat_raw[9]
        syn_ratio = feat_raw[12]
        entropy = feat_raw[13]

        is_c2 = (iat_std <= 0.35 and total_pkts >= 4 and iat_mean >= 0.8) or (iat_std <= 0.15 and total_pkts >= 3)
        is_scan = syn_ratio >= 0.5 and total_pkts <= 15
        is_exfil = entropy >= 7.1 or (byte_ratio >= 8.0 and total_bts >= 4000)

        is_anomaly = is_c2 or is_scan or is_exfil
        confidence = 0.85 if is_anomaly else 0.05

        if is_scan:
            category = "RECON_PORT_SWEEP"
            tech = "T1046"
            tactic = "Reconnaissance"
            exp = "High SYN ratio port sweep pattern detected."
        elif is_c2:
            category = "C2_BEACONING_STEALTH"
            tech = "T1071"
            tactic = "Command and Control"
            exp = "Fixed periodic beaconing interval with minimal jitter."
        elif is_exfil:
            category = "DATA_EXFILTRATION"
            tech = "T1048"
            tactic = "Exfiltration"
            exp = "High entropy data exfiltration volume anomaly."
        else:
            category = "BENIGN_FLOW"
            tech = "N/A"
            tactic = "Normal Traffic"
            exp = "Baseline traffic."

        return AnomalyVerdict(
            is_anomaly=is_anomaly,
            confidence=confidence,
            ae_error=0.1,
            iforest_score=0.1,
            threat_category=category,
            mitre_technique=tech,
            mitre_tactic=tactic,
            explanation=exp,
        )

    def save(self, directory: str) -> None:
        """Serializes PyTorch Autoencoder weights, Isolation Forest model, and scaler."""
        os.makedirs(directory, exist_ok=True)
        torch.save(self.autoencoder.state_dict(), os.path.join(directory, "autoencoder.pt"))
        if self.isolation_forest is not None:
            joblib.dump(self.isolation_forest, os.path.join(directory, "isolation_forest.joblib"))
        if self.scaler is not None:
            joblib.dump(self.scaler, os.path.join(directory, "scaler.joblib"))

        config = {
            "input_dim": self.input_dim,
            "latent_dim": self.latent_dim,
            "ae_threshold": self.ae_threshold,
            "iforest_threshold": self.iforest_threshold,
            "feature_names": FEATURE_NAMES,
        }
        with open(os.path.join(directory, "thresholds.json"), "w") as f:
            json.dump(config, f, indent=2)

    def load(self, directory: str) -> bool:
        """Loads serialized model artifacts from directory."""
        ae_path = os.path.join(directory, "autoencoder.pt")
        if_path = os.path.join(directory, "isolation_forest.joblib")
        sc_path = os.path.join(directory, "scaler.joblib")
        cfg_path = os.path.join(directory, "thresholds.json")

        if not (os.path.exists(ae_path) and os.path.exists(if_path) and os.path.exists(sc_path)):
            return False

        if os.path.exists(cfg_path):
            with open(cfg_path, "r") as f:
                cfg = json.load(f)
                self.ae_threshold = cfg.get("ae_threshold", self.ae_threshold)
                self.iforest_threshold = cfg.get("iforest_threshold", self.iforest_threshold)

        state_dict = torch.load(ae_path, map_location=self.device)
        self.autoencoder.load_state_dict(state_dict)
        self.autoencoder.eval()

        self.isolation_forest = joblib.load(if_path)
        self.scaler = joblib.load(sc_path)
        self.is_trained = True
        return True
