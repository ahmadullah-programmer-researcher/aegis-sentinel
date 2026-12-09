"""Canonical Flow Feature Schema aligned with CIC-IDS2017, UNSW-NB15, and C++ FlowAggregator."""

from typing import List
import numpy as np
import pandas as pd

CANONICAL_FEATURE_COLUMNS: List[str] = [
    "duration_sec",
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "bytes_per_sec",
    "packets_per_sec",
    "pkt_len_mean",
    "pkt_len_std",
    "iat_mean",
    "iat_std",
    "syn_count",
    "fin_count",
    "rst_count",
    "ack_count",
    "psh_count",
    "fwd_bwd_byte_ratio",
    "dst_port",
    "protocol",
]

CICIDS2017_COLUMN_MAP = {
    "Flow Duration": "duration_sec",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Bytes/s": "bytes_per_sec",
    "Flow Packets/s": "packets_per_sec",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Flow IAT Mean": "iat_mean",
    "Flow IAT Std": "iat_std",
    "SYN Flag Count": "syn_count",
    "FIN Flag Count": "fin_count",
    "RST Flag Count": "rst_count",
    "ACK Flag Count": "ack_count",
    "PSH Flag Count": "psh_count",
    "Destination Port": "dst_port",
    "Protocol": "protocol",
}


def extract_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """Normalizes a flow dataframe into the exact feature matrix expected by ML models."""
    out = pd.DataFrame(index=df.index)
    for col in CANONICAL_FEATURE_COLUMNS:
        if col in df.columns:
            out[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
        elif col == "fwd_bwd_byte_ratio":
            fwd = pd.to_numeric(df.get("fwd_bytes", 0.0), errors="coerce").fillna(0.0)
            bwd = pd.to_numeric(df.get("bwd_bytes", 0.0), errors="coerce").fillna(0.0)
            out[col] = (fwd + 1.0) / (bwd + 1.0)
        else:
            out[col] = 0.0

    # Replace infinities resulting from near-zero flow durations
    out = out.replace([np.inf, -np.inf], 0.0)
    return out[CANONICAL_FEATURE_COLUMNS]
