"""Reproducible dataset ingestion and cleaning for CIC-IDS2017, UNSW-NB15, and NSL-KDD."""

from pathlib import Path
from typing import Tuple
import numpy as np
import pandas as pd
from ml.features.feature_schema import CICIDS2017_COLUMN_MAP, extract_feature_matrix


def load_cicids2017_csv(csv_path: Path) -> Tuple[pd.DataFrame, pd.Series]:
    """Ingests and cleans a CIC-IDS2017 / CSE-CIC-IDS2018 CSV file without data leakage."""
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]

    if "Label" not in df.columns:
        raise ValueError(f"Expected 'Label' column in {csv_path}")

    labels = df["Label"].astype(str).str.strip()
    binary_y = (labels.str.upper() != "BENIGN").astype(int)

    renamed = df.rename(columns=CICIDS2017_COLUMN_MAP)
    if "duration_sec" in renamed.columns:
        # CIC-IDS2017 stores Flow Duration in microseconds
        renamed["duration_sec"] = pd.to_numeric(renamed["duration_sec"], errors="coerce").fillna(0.0) / 1_000_000.0

    X = extract_feature_matrix(renamed)
    return X, binary_y


def generate_benchmark_synthetic_flows(n_samples: int = 2000, random_state: int = 42) -> Tuple[pd.DataFrame, pd.Series]:
    """Generates realistic telemetry distributions for automated testing & baseline verification.
    Note: Used strictly for unit/integration pipeline verification, never reported as real dataset accuracy.
    """
    rng = np.random.default_rng(random_state)
    n_benign = int(n_samples * 0.8)
    n_attack = n_samples - n_benign

    benign = pd.DataFrame({
        "duration_sec": rng.exponential(2.5, n_benign),
        "fwd_packets": rng.integers(3, 40, n_benign),
        "bwd_packets": rng.integers(2, 45, n_benign),
        "fwd_bytes": rng.integers(200, 12000, n_benign),
        "bwd_bytes": rng.integers(300, 45000, n_benign),
        "bytes_per_sec": rng.normal(18000, 5000, n_benign).clip(100),
        "packets_per_sec": rng.normal(25, 10, n_benign).clip(1),
        "pkt_len_mean": rng.normal(450, 120, n_benign).clip(40),
        "pkt_len_std": rng.normal(180, 60, n_benign).clip(0),
        "iat_mean": rng.exponential(0.12, n_benign),
        "iat_std": rng.exponential(0.08, n_benign),
        "syn_count": rng.integers(1, 3, n_benign),
        "fin_count": rng.integers(0, 3, n_benign),
        "rst_count": rng.integers(0, 1, n_benign),
        "ack_count": rng.integers(3, 50, n_benign),
        "psh_count": rng.integers(1, 15, n_benign),
        "dst_port": rng.choice([80, 443, 53, 22, 8080], n_benign),
        "protocol": rng.choice([6, 17], n_benign, p=[0.8, 0.2]),
    })

    # Mix of SYN flood, port scan, and data exfiltration patterns
    attack = pd.DataFrame({
        "duration_sec": rng.exponential(0.15, n_attack),
        "fwd_packets": rng.integers(50, 800, n_attack),
        "bwd_packets": rng.integers(0, 5, n_attack),
        "fwd_bytes": rng.integers(5000, 250000, n_attack),
        "bwd_bytes": rng.integers(0, 500, n_attack),
        "bytes_per_sec": rng.normal(450000, 120000, n_attack).clip(50000),
        "packets_per_sec": rng.normal(1800, 500, n_attack).clip(200),
        "pkt_len_mean": rng.normal(64, 20, n_attack).clip(40),
        "pkt_len_std": rng.normal(12, 8, n_attack).clip(0),
        "iat_mean": rng.exponential(0.001, n_attack),
        "iat_std": rng.exponential(0.0005, n_attack),
        "syn_count": rng.integers(20, 400, n_attack),
        "fin_count": rng.integers(0, 2, n_attack),
        "rst_count": rng.integers(5, 80, n_attack),
        "ack_count": rng.integers(0, 10, n_attack),
        "psh_count": rng.integers(0, 5, n_attack),
        "dst_port": rng.integers(1, 65535, n_attack),
        "protocol": np.full(n_attack, 6),
    })

    raw = pd.concat([benign, attack], ignore_index=True)
    y = pd.Series(np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_attack, dtype=int)]))
    shuffled_idx = rng.permutation(len(raw))
    X = extract_feature_matrix(raw.iloc[shuffled_idx].reset_index(drop=True))
    y = y.iloc[shuffled_idx].reset_index(drop=True)
    return X, y
