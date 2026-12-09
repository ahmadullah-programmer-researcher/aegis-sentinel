# Architecture, ML Research Methodology & Security Compliance

## 1. Security Controls (OWASP ASVS 5.0 & NIST CSF 2.0)
- **Authentication & Session Management (ASVS V2/V3):** Passwords hashed using Argon2id (`time_cost=3, memory_cost=65536`). Short-lived JWT access tokens signed with HS256, optional TOTP MFA (`pyotp`), and strict RBAC (`admin`, `analyst`, `viewer`).
- **API & Transport Hardening (ASVS V4/V13):** Sliding-window IP rate limiter, strict Pydantic v2 schema validation (including IPv4/IPv6 address verification), parameterized SQLAlchemy queries preventing SQL injection, and security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
- **Auditability (NIST CSF DE.AE / RS.AN):** All logins, MFA changes, PCAP uploads, alert state transitions, indicator updates, and report exports are recorded in `audit_logs`.

## 2. Machine Learning Research & Honest Limitations
- **Supported Benchmark Schemas:** `ml/preprocessing/dataset_loader.py` maps CIC-IDS2017 and CSE-CIC-IDS2018 flow features into the 19-feature canonical vector shared with the C++17 `FlowAggregator`.
- **Data Leakage Prevention:** `RobustScaler`, `IsolationForest`, and `MiniBatchKMeans` are fitted strictly on the training split (`train_test_split` with `stratify=y`), and unsupervised anomaly baselines are trained exclusively on benign flows.
- **Known Limitations:**
  1. Encrypted payloads (TLS 1.3 / QUIC) prevent deep packet inspection; detection relies on flow metadata, packet sizes, inter-arrival times, and DNS/SNI metadata.
  2. Lab datasets (CIC-IDS2017, UNSW-NB15, NSL-KDD) exhibit synthetic traffic artifacts and class imbalance; models must be recalibrated on local baseline traffic before lowering alert thresholds in production.
  3. ML alone cannot detect every zero-day intrusion; AegisSentinel pairs ML probability with deterministic stateful IDS rules and curated threat intelligence.
