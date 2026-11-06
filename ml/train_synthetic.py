"""
Baseline Training Pipeline for Tactical Flow Anomaly Models
Synthesizes realistic military network traffic profiles (telemetry, C4I services, VoIP)
and anomaly vectors (C2 beacons, port sweeps, exfiltration), training the deep
Autoencoder and Isolation Forest models with calibrated detection thresholds.
"""

from __future__ import annotations

import argparse
import os
import random
import sys
from pathlib import Path
from typing import Tuple

# Bootstrap workspace root into sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset

from engine.feature_extractor import FEATURE_NAMES
from ml.model import FlowAutoencoder, HybridAnomalyDetector


def generate_synthetic_benign_flows(n_samples: int = 5000, seed: int = 42) -> np.ndarray:
    """Generates synthetic normal tactical military network flow features.
    Simulates command telemetry, tactical VoIP, tactical DNS, NTP, and C4I web services.
    """
    np.random.seed(seed)
    features = np.zeros((n_samples, len(FEATURE_NAMES)), dtype=np.float32)

    for i in range(n_samples):
        traffic_type = random.choice(["telemetry", "dns", "web_c4i", "voip", "file_sync", "ntp"])

        if traffic_type == "telemetry":
            # Short periodic sensor telemetry with natural network jitter
            duration = np.random.uniform(1.0, 15.0)
            total_pkts = np.random.randint(5, 30)
            total_bytes = total_pkts * np.random.uniform(80, 220)
            byte_ratio = np.random.uniform(0.8, 1.4)
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(10.0, 45.0)
            iat_mean = duration / (total_pkts - 1)
            iat_std = np.random.uniform(0.4, 1.2)  # Natural jitter
            iat_min = max(0.01, iat_mean - iat_std)
            iat_max = iat_mean + iat_std * 2.0
            syn_ratio = 1.0 / total_pkts
            entropy = np.random.uniform(3.8, 5.5)

        elif traffic_type == "dns":
            # Fast DNS queries / replies
            duration = np.random.uniform(0.02, 0.3)
            total_pkts = 2
            total_bytes = np.random.uniform(120, 350)
            byte_ratio = np.random.uniform(0.4, 0.7)
            eff_dur = max(0.05, duration)
            packet_rate = total_pkts / eff_dur
            byte_rate = total_bytes / eff_dur
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(5.0, 20.0)
            iat_mean = duration
            iat_std = 0.0
            iat_min = duration
            iat_max = duration
            syn_ratio = 0.0
            entropy = np.random.uniform(4.0, 5.2)

        elif traffic_type == "web_c4i":
            # HTTPS / REST C4I dashboard access
            duration = np.random.uniform(2.0, 40.0)
            total_pkts = np.random.randint(20, 120)
            total_bytes = total_pkts * np.random.uniform(350, 950)
            byte_ratio = np.random.uniform(0.1, 0.5)  # Client receives more data
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(120.0, 380.0)
            iat_mean = duration / (total_pkts - 1)
            iat_std = np.random.uniform(0.3, 1.5)
            iat_min = 0.001
            iat_max = np.random.uniform(1.0, 4.0)
            syn_ratio = 1.0 / total_pkts
            entropy = np.random.uniform(5.0, 6.2)

        elif traffic_type == "voip":
            # Tactical RTP/VoIP voice communication
            duration = np.random.uniform(10.0, 60.0)
            total_pkts = int(duration * 50)  # 50 pps
            total_bytes = total_pkts * np.random.uniform(160, 220)
            byte_ratio = np.random.uniform(0.85, 1.15)
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(5.0, 15.0)
            iat_mean = 0.02
            iat_std = np.random.uniform(0.002, 0.01)
            iat_min = 0.015
            iat_max = 0.035
            syn_ratio = 0.0
            entropy = np.random.uniform(4.5, 5.8)

        elif traffic_type == "ntp":
            # Fast NTP time synchronization
            duration = np.random.uniform(0.005, 0.05)
            total_pkts = 2
            total_bytes = np.random.uniform(96, 180)
            byte_ratio = np.random.uniform(0.9, 1.1)
            eff_dur = max(0.05, duration)
            packet_rate = total_pkts / eff_dur
            byte_rate = total_bytes / eff_dur
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = 0.0
            iat_mean = duration
            iat_std = 0.0
            iat_min = duration
            iat_max = duration
            syn_ratio = 0.0
            entropy = np.random.uniform(0.1, 1.5)

        else:  # file_sync
            # Tactical file replication / map update
            duration = np.random.uniform(5.0, 30.0)
            total_pkts = np.random.randint(100, 500)
            total_bytes = total_pkts * np.random.uniform(1100, 1460)
            byte_ratio = np.random.uniform(2.0, 6.0)
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(200.0, 500.0)
            iat_mean = duration / (total_pkts - 1)
            iat_std = np.random.uniform(0.05, 0.25)
            iat_min = 0.0005
            iat_max = 0.8
            syn_ratio = 1.0 / total_pkts
            entropy = np.random.uniform(5.8, 6.6)

        features[i] = [
            duration,
            float(total_pkts),
            float(total_bytes),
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
        ]

    return features


def generate_synthetic_attack_flows(n_samples: int = 1500, seed: int = 1337) -> np.ndarray:
    """Generates synthetic anomalous military network attack flows.
    Simulates C2 beaconing (stealthy periodic heartbeats), port sweeps, and covert exfiltration.
    """
    np.random.seed(seed)
    features = np.zeros((n_samples, len(FEATURE_NAMES)), dtype=np.float32)

    for i in range(n_samples):
        attack_type = random.choice(["c2_beacon", "port_sweep", "data_exfil"])

        if attack_type == "c2_beacon":
            # Periodic C2 beaconing: precise timer, tiny jitter, identical packet lengths
            beacon_interval = random.choice([2.0, 5.0, 10.0, 15.0])
            total_pkts = np.random.randint(6, 25)
            duration = (total_pkts - 1) * beacon_interval
            total_bytes = total_pkts * np.random.uniform(140, 260)
            byte_ratio = np.random.uniform(0.9, 1.2)
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(0.0, 4.0)  # Highly uniform size
            iat_mean = beacon_interval
            iat_std = np.random.uniform(0.001, 0.08)  # Minimal jitter, dead giveaway for automated C2
            iat_min = beacon_interval - iat_std
            iat_max = beacon_interval + iat_std
            syn_ratio = 0.0
            entropy = np.random.uniform(6.9, 7.8)  # Encrypted C2 payload

        elif attack_type == "port_sweep":
            # Reconnaissance / SYN scan: ultra fast, high SYN flag ratio, minimal response bytes
            duration = np.random.uniform(0.05, 1.5)
            total_pkts = np.random.randint(1, 4)
            total_bytes = total_pkts * np.random.uniform(40, 64)
            byte_ratio = np.random.uniform(10.0, 50.0)
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = 0.0
            iat_mean = duration / max(1, (total_pkts - 1))
            iat_std = 0.001
            iat_min = 0.001
            iat_max = duration
            syn_ratio = 1.0  # All packets are SYN
            entropy = np.random.uniform(1.0, 3.0)

        else:  # data_exfil
            # Covert Exfiltration: massive outbound byte ratio, maximum payload packing, high entropy
            duration = np.random.uniform(2.0, 15.0)
            total_pkts = np.random.randint(50, 400)
            total_bytes = total_pkts * np.random.uniform(1300, 1490)
            byte_ratio = np.random.uniform(18.0, 120.0)  # Extreme asymmetric upload
            packet_rate = total_pkts / duration
            byte_rate = total_bytes / duration
            mean_pkt_size = total_bytes / total_pkts
            std_pkt_size = np.random.uniform(10.0, 50.0)
            iat_mean = duration / (total_pkts - 1)
            iat_std = np.random.uniform(0.005, 0.04)
            iat_min = 0.001
            iat_max = 0.08
            syn_ratio = 1.0 / total_pkts
            entropy = np.random.uniform(7.4, 7.99)  # Encrypted/compressed exfiltration archive

        features[i] = [
            duration,
            float(total_pkts),
            float(total_bytes),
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
        ]

    return features


def train_models(
    output_dir: str = "ml/weights",
    epochs: int = 40,
    batch_size: int = 64,
    lr: float = 0.002,
) -> HybridAnomalyDetector:
    """Orchestrates synthetic dataset generation, training, threshold tuning, and model export."""
    print("=" * 65)
    print("IRONCLAD-SOC-IDS: Tactical Anomaly Model Training Pipeline")
    print("=" * 65)

    # 1. Generate Synthetic Datasets
    print("[1/5] Synthesizing military baseline traffic and threat profiles...")
    X_benign = generate_synthetic_benign_flows(n_samples=6000, seed=42)
    X_attack = generate_synthetic_attack_flows(n_samples=1500, seed=1337)

    # Split benign for train/val
    n_train = 5000
    X_train_benign = X_benign[:n_train]
    X_val_benign = X_benign[n_train:]

    # 2. Fit Scaler
    print("[2/5] Fitting standard feature scaler...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_benign)
    X_val_benign_scaled = scaler.transform(X_val_benign)
    X_attack_scaled = scaler.transform(X_attack)

    # 3. Train PyTorch Flow Autoencoder
    print(f"[3/5] Training Deep Flow Autoencoder for {epochs} epochs...")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    autoencoder = FlowAutoencoder(input_dim=len(FEATURE_NAMES), latent_dim=8).to(device)

    dataset = TensorDataset(torch.tensor(X_train_scaled, dtype=torch.float32))
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)

    criterion = nn.MSELoss()
    optimizer = optim.Adam(autoencoder.parameters(), lr=lr, weight_decay=1e-5)
    scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    autoencoder.train()
    for epoch in range(1, epochs + 1):
        total_loss = 0.0
        for (batch_x,) in loader:
            batch_x = batch_x.to(device)
            optimizer.zero_grad()
            reconstructed = autoencoder(batch_x)
            loss = criterion(reconstructed, batch_x)
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * len(batch_x)
        scheduler.step()

        if epoch % 10 == 0 or epoch == epochs:
            avg_loss = total_loss / len(dataset)
            print(f"  Epoch [{epoch:02d}/{epochs}] Reconstruction MSE: {avg_loss:.5f}")

    # 4. Train Isolation Forest
    print("[4/5] Training Isolation Forest ensemble...")
    iforest = IsolationForest(
        n_estimators=120,
        contamination=0.03,
        random_state=42,
        n_jobs=-1,
    )
    iforest.fit(X_train_scaled)

    # 5. Calibrate Thresholds & Evaluate
    print("[5/5] Calibrating thresholds and benchmarking anomaly detection accuracy...")
    autoencoder.eval()
    with torch.no_grad():
        val_recon = autoencoder(torch.tensor(X_val_benign_scaled, dtype=torch.float32).to(device))
        val_mse = torch.mean((torch.tensor(X_val_benign_scaled).to(device) - val_recon) ** 2, dim=1).cpu().numpy()

        atk_recon = autoencoder(torch.tensor(X_attack_scaled, dtype=torch.float32).to(device))
        atk_mse = torch.mean((torch.tensor(X_attack_scaled).to(device) - atk_recon) ** 2, dim=1).cpu().numpy()

    # Set AE threshold at 98th percentile of benign validation error
    ae_threshold = float(np.percentile(val_mse, 98))
    print(f"  Calibrated Autoencoder MSE Threshold (98th percentile): {ae_threshold:.4f}")
    print(f"  Benign Mean MSE: {float(np.mean(val_mse)):.4f} | Attack Mean MSE: {float(np.mean(atk_mse)):.4f}")

    # Benchmark combined detector
    detector = HybridAnomalyDetector(
        input_dim=len(FEATURE_NAMES),
        latent_dim=8,
        ae_threshold=ae_threshold,
        iforest_threshold=0.55,
        device=str(device),
    )
    detector.autoencoder = autoencoder
    detector.isolation_forest = iforest
    detector.scaler = scaler
    detector.is_trained = True

    # Test on combined validation pool
    val_combined = np.vstack([X_val_benign, X_attack])
    y_true = np.array([0] * len(X_val_benign) + [1] * len(X_attack))
    y_pred = []
    y_scores = []

    for sample in val_combined:
        res = detector.predict_features(sample.reshape(1, -1))
        y_pred.append(1 if res.is_anomaly else 0)
        y_scores.append(res.confidence)

    y_pred = np.array(y_pred)
    y_scores = np.array(y_scores)
    auc = roc_auc_score(y_true, y_scores)

    print("\n" + "-" * 50)
    print("DETECTION BENCHMARK RESULTS:")
    print(f"ROC-AUC Score: {auc:.4f}")
    print("-" * 50)
    print(classification_report(y_true, y_pred, target_names=["Benign", "Attack"]))

    # Save models
    detector.save(output_dir)
    print(f"[✓] Model weights, scaler, and thresholds exported to: {output_dir}")
    return detector


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train IRONCLAD-SOC Anomaly Models")
    parser.add_argument("--output-dir", type=str, default="ml/weights")
    parser.add_argument("--epochs", type=int, default=35)
    args = parser.parse_args()

    train_models(output_dir=args.output_dir, epochs=args.epochs)
