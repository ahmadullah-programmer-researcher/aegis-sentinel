"""Hybrid AI + Statistical + Signature IDS Detection Engine with Explainability & MITRE ATT&CK Mapping."""

import math
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
import pandas as pd

# Ensure ml package is importable when running from backend/
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.features.feature_schema import CANONICAL_FEATURE_COLUMNS, extract_feature_matrix
from ml.training.train_pipeline import train_and_evaluate


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class HybridThreatDetectionEngine:
    """Combines:
    1. Supervised Random Forest classifier
    2. Unsupervised Isolation Forest anomaly detector
    3. KMeans behavioral distance detector
    4. Sliding-window statistical Z-score & port-scan tracker
    5. Protocol-aware & signature IDS rules mapped to MITRE ATT&CK
    """

    def __init__(self, model_dir: str = str(REPO_ROOT / "ml/models/artifacts")):
        self.model_dir = Path(model_dir)
        self.artifact = self._load_or_bootstrap_model()
        # Sliding window state per source IP for behavioral / port-scan / brute-force analysis
        self.src_port_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self.src_failed_auth_ports: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self.byte_rate_baseline: deque = deque(maxlen=500)
        self.byte_rate_baseline.extend([12000.0, 18500.0, 22000.0, 15000.0, 29000.0])

    def _load_or_bootstrap_model(self) -> Dict[str, Any]:
        latest_path = self.model_dir / "aegis_ensemble_latest.joblib"
        if not latest_path.exists():
            train_and_evaluate(output_dir=str(self.model_dir), version_tag="v1.0.0")
        return joblib.load(latest_path)

    def get_model_metrics(self) -> Dict[str, Any]:
        return self.artifact.get("metrics", {})

    def _compute_flow_dict(self, flow: Dict[str, Any]) -> Dict[str, float]:
        dur = max(float(flow.get("duration_sec", 0.05)), 1e-4)
        fwd_pkts = float(flow.get("fwd_packets", 1))
        bwd_pkts = float(flow.get("bwd_packets", 0))
        fwd_bytes = float(flow.get("fwd_bytes", 0))
        bwd_bytes = float(flow.get("bwd_bytes", 0))
        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts
        proto_str = str(flow.get("protocol", "TCP")).upper()
        proto_num = 6 if proto_str in ("TCP", "HTTP", "HTTPS") else (17 if proto_str in ("UDP", "DNS") else 1)

        return {
            "duration_sec": dur,
            "fwd_packets": fwd_pkts,
            "bwd_packets": bwd_pkts,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "bytes_per_sec": total_bytes / dur,
            "packets_per_sec": total_pkts / dur,
            "pkt_len_mean": total_bytes / max(total_pkts, 1.0),
            "pkt_len_std": float(flow.get("pkt_len_std", 15.0)),
            "iat_mean": dur / max(total_pkts, 1.0),
            "iat_std": float(flow.get("iat_std", 0.01)),
            "syn_count": float(flow.get("syn_count", 0)),
            "fin_count": float(flow.get("fin_count", 0)),
            "rst_count": float(flow.get("rst_count", 0)),
            "ack_count": float(flow.get("ack_count", 0)),
            "psh_count": float(flow.get("psh_count", 0)),
            "fwd_bwd_byte_ratio": (fwd_bytes + 1.0) / (bwd_bytes + 1.0),
            "dst_port": float(flow.get("dst_port", 0)),
            "protocol": float(proto_num),
        }

    def analyze_flow(self, flow: Dict[str, Any], threat_intel_hit: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Evaluates a flow across all detection layers and returns 0..N structured detections."""
        detections: List[Dict[str, Any]] = []
        src_ip = flow["src_ip"]
        dst_ip = flow["dst_ip"]
        dst_port = int(flow.get("dst_port", 0))
        features = self._compute_flow_dict(flow)

        # --- Layer 1: ML Ensemble (Random Forest + Isolation Forest + KMeans) ---
        df = extract_feature_matrix(pd.DataFrame([features]))
        scaler = self.artifact["scaler"]
        rf = self.artifact["random_forest"]
        iso = self.artifact["isolation_forest"]
        kmeans = self.artifact["kmeans"]

        X_scaled = scaler.transform(df)
        rf_prob = float(rf.predict_proba(X_scaled)[0][1])
        # IsolationForest decision_function: negative means outlier
        iso_raw = float(iso.decision_function(X_scaled)[0])
        iso_anomaly_score = float(np.clip(0.5 - iso_raw, 0.0, 1.0))
        cluster_dist = float(np.min(kmeans.transform(X_scaled)))

        ensemble_score = round(0.60 * rf_prob + 0.30 * iso_anomaly_score + 0.10 * min(cluster_dist / 10.0, 1.0), 4)

        # Explainable feature contributions
        importances = rf.feature_importances_
        top_contrib_idx = np.argsort(importances)[::-1][:4]
        explainability = {
            CANONICAL_FEATURE_COLUMNS[i]: {
                "value": round(float(df.iloc[0, i]), 3),
                "model_weight": round(float(importances[i]), 4),
            }
            for i in top_contrib_idx
        }

        if ensemble_score >= 0.65:
            severity = "Critical" if ensemble_score >= 0.88 else ("High" if ensemble_score >= 0.76 else "Medium")
            detections.append({
                "title": f"ML Ensemble Network Anomaly ({src_ip} -> {dst_ip}:{dst_port})",
                "threat_category": "Anomalous Network Flow",
                "severity": severity,
                "detection_method": "hybrid_ml_ensemble",
                "confidence_score": ensemble_score,
                "mitre_tactic": "Discovery / Command and Control",
                "mitre_technique": "T1071",
                "evidence": {
                    "rf_probability": round(rf_prob, 4),
                    "isolation_forest_score": round(iso_anomaly_score, 4),
                    "cluster_distance": round(cluster_dist, 3),
                    "top_contributing_features": explainability,
                    "bytes_per_sec": round(features["bytes_per_sec"], 2),
                    "packets_per_sec": round(features["packets_per_sec"], 2),
                },
                "recommended_steps": [
                    f"Inspect recent flows originating from {src_ip} for unauthorized scanning or C2 beaconing.",
                    "Correlate endpoint process activity on the source host if internal.",
                    "Verify whether destination port and traffic rate match approved baseline services.",
                ],
            })

        # --- Layer 2: Behavioral Port Scan & Brute-Force Tracking ---
        self.src_port_history[src_ip].append((dst_ip, dst_port))
        unique_ports = {p for (d, p) in self.src_port_history[src_ip] if d == dst_ip}
        if len(unique_ports) >= 12:
            detections.append({
                "title": f"Horizontal/Vertical Port Scan Detected from {src_ip}",
                "threat_category": "Port Scanning / Reconnaissance",
                "severity": "High",
                "detection_method": "behavioral_stateful",
                "confidence_score": min(0.96, 0.70 + len(unique_ports) * 0.01),
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046",
                "evidence": {
                    "target_ip": dst_ip,
                    "distinct_ports_probed": len(unique_ports),
                    "sample_ports": sorted(list(unique_ports))[:15],
                },
                "recommended_steps": [
                    f"Verify if {src_ip} is an authorized vulnerability scanner.",
                    "Review firewall ACLs protecting exposed internal subnets.",
                    "Check for subsequent authentication attempts following reconnaissance.",
                ],
            })
            self.src_port_history[src_ip].clear()

        if dst_port in (22, 3389, 21, 23, 445, 5900) and features["syn_count"] >= 8 and features["bwd_bytes"] < 400:
            detections.append({
                "title": f"Potential Brute-Force / Credential Stuffing on Port {dst_port}",
                "threat_category": "Brute Force Attempt",
                "severity": "High",
                "detection_method": "protocol_behavioral",
                "confidence_score": 0.84,
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1110",
                "evidence": {
                    "target_service_port": dst_port,
                    "syn_burst_count": int(features["syn_count"]),
                    "rst_count": int(features["rst_count"]),
                },
                "recommended_steps": [
                    f"Inspect authentication logs (/var/log/auth.log or Windows Event 4625) on {dst_ip}.",
                    "Confirm MFA enforcement and account lockout thresholds on the target service.",
                ],
            })

        # --- Layer 3: Protocol-Aware Inspection (DNS Tunneling & Exfiltration) ---
        dns_query = flow.get("dns_query") or ""
        if dns_query:
            subdomain = dns_query.split(".")[0]
            entropy = shannon_entropy(subdomain)
            if len(dns_query) > 52 and entropy > 3.7:
                detections.append({
                    "title": f"Suspected DNS Tunneling / High-Entropy Subdomain Query",
                    "threat_category": "DNS Exfiltration / C2",
                    "severity": "High",
                    "detection_method": "protocol_inspection",
                    "confidence_score": round(min(0.95, 0.68 + (entropy - 3.5) * 0.2), 3),
                    "mitre_tactic": "Exfiltration",
                    "mitre_technique": "T1048.003",
                    "evidence": {
                        "dns_query": dns_query[:120],
                        "query_length": len(dns_query),
                        "shannon_entropy": round(entropy, 3),
                    },
                    "recommended_steps": [
                        "Inspect recursive DNS resolver logs for TXT/NULL record spikes from this host.",
                        "Determine ownership of the parent domain and check passive DNS history.",
                    ],
                })

        if features["fwd_bytes"] > 500_000 and features["fwd_bwd_byte_ratio"] > 25.0:
            detections.append({
                "title": f"Asymmetric Outbound Data Transfer (Possible Exfiltration)",
                "threat_category": "Data Exfiltration",
                "severity": "Critical",
                "detection_method": "statistical_volume",
                "confidence_score": 0.86,
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "evidence": {
                    "outbound_bytes": int(features["fwd_bytes"]),
                    "inbound_bytes": int(features["bwd_bytes"]),
                    "fwd_bwd_ratio": round(features["fwd_bwd_byte_ratio"], 2),
                },
                "recommended_steps": [
                    f"Verify business justification for large outbound transfer from {src_ip} to {dst_ip}.",
                    "Inspect proxy/TLS SNI metadata and endpoint DLP telemetry.",
                ],
            })

        # --- Layer 4: Threat Intelligence Enrichment Match ---
        if threat_intel_hit:
            detections.append({
                "title": f"Communication with Known Threat Indicator ({threat_intel_hit['value']})",
                "threat_category": f"Threat Intel: {threat_intel_hit['threat_type']}",
                "severity": "Critical" if threat_intel_hit["confidence"] >= 0.85 else "High",
                "detection_method": "threat_intelligence",
                "confidence_score": float(threat_intel_hit["confidence"]),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "evidence": {
                    "matched_indicator": threat_intel_hit["value"],
                    "indicator_type": threat_intel_hit["indicator_type"],
                    "intel_source": threat_intel_hit["source"],
                    "notes": threat_intel_hit.get("notes", ""),
                },
                "recommended_steps": [
                    "Validate indicator freshness and rule out shared CDN/cloud hosting false positives.",
                    f"Isolate or quarantine {src_ip} via approved incident response playbook if confirmed malicious.",
                ],
            })

        # Update baseline stats conservatively on low-risk flows
        if not detections:
            self.byte_rate_baseline.append(features["bytes_per_sec"])

        return detections
