# AegisSentinel — AI Cybersecurity Monitoring & Intrusion Detection Platform

**Status:** Release Candidate v1.0.0  
**Target Environment:** WSL2 / Ubuntu Linux on Windows  
**Backend Stack:** Python 3.12, FastAPI, Uvicorn, SQLAlchemy, PostgreSQL, JWT Auth, `pytest`  
**Frontend Stack:** React 18, Vite 6, TypeScript, Recharts, Lucide React, Node.js 20 LTS (`nvm`)  
**Flow Engine:** C++17, CMake, `CTest`  
**Endpoints:** REST API under `/api/v1/*` and WebSocket telemetry stream at `/ws/telemetry`  
**Default Local Ports:** Backend `http://127.0.0.1:8000` • Frontend `http://127.0.0.1:5173`

---

## Table of Contents

1. [Overview](#1-overview)
2. [Core Capabilities](#2-core-capabilities)
3. [Repository Structure](#3-repository-structure)
4. [Backend Setup (FastAPI + SQLAlchemy + PostgreSQL)](#4-backend-setup-fastapi--sqlalchemy--postgresql)
5. [Frontend Setup (React + Vite + TypeScript)](#5-frontend-setup-react--vite--typescript)
6. [C++17 Flow Engine Setup (CMake + CTest)](#6-c17-flow-engine-setup-cmake--ctest)
7. [Running the Platform Locally](#7-running-the-platform-locally)
8. [End-to-End Verification & Testing](#8-end-to-end-verification--testing)
9. [Troubleshooting](#9-troubleshooting)
10. [Git & GitHub Upload Workflow](#10-git--github-upload-workflow)
11. [Security & Usage Notice](#11-security--usage-notice)

---

## 1. Overview

**AegisSentinel** is a full-stack AI-assisted Security Operations Center (SOC) and network intrusion detection platform designed for network telemetry analysis, threat detection, alert triage, and incident response. It brings together:

* **Backend Detection & API Service (`backend/`)**: Built with **FastAPI**, providing rule-based intrusion detection mapped to **MITRE ATT&CK** techniques, threat-intelligence indicator matching, ML behavioral anomaly scoring, flow and PCAP ingestion, incident escalation and investigation notes, CSV/JSON report export, real-time WebSocket telemetry streaming (`/ws/telemetry`), JWT bearer authentication, rate limiting, security headers, and CORS preflight handling.
* **SOC Analyst Console (`frontend/`)**: Built with **React**, **Vite**, and **TypeScript** (with `recharts` and `lucide-react`), providing an alert triage queue, alert inspector, incident management workflow, flow/PCAP submission controls, ML feature importance charts, automatic sample/live API mode handling, and a persistent **Day Mode / Night Mode** theme toggle (`localStorage` key `aegis_theme_mode`).
* **Persistence Layer**: **SQLAlchemy** ORM models backed by **PostgreSQL** (with local/development database support and seeded operator credentials).
* **C++17 Flow Engine**: High-throughput network flow feature extraction and scoring engine built and tested with **CMake** and **CTest**.
* **Infrastructure & Deployment (`docker/`, `k8s/`, `gcp/`)**: Container configurations, Kubernetes manifests, and Google Cloud deployment files.

---

## 2. Core Capabilities

* **Multi-Layer Threat Detection:** Combines IDS detection rules mapped to MITRE ATT&CK (`T1046`, `T1048.003`, `T1041`, `T1071`, `T1071.001`), threat-intelligence indicator matching (such as known C2 infrastructure indicators), and ensemble ML scoring.
* **Telemetry & PCAP Ingestion:** Supports structured flow ingestion via `POST /api/v1/telemetry/ingest`, PCAP uploads via `POST /api/v1/telemetry/upload-pcap`, and live streaming via `/ws/telemetry`.
* **SOC Triage & Incident Management:** Filter alerts by severity and status, inspect MITRE ATT&CK metadata and flow evidence, update alert triage state (`open`, `acknowledged`, `investigating`, `resolved`, `false_positive`), escalate alerts into incidents, add investigation notes, and export CSV or JSON reports.
* **Persistent Day & Night Console:** Switch smoothly between **Day Mode** and **Night Mode** in the analyst UI with automatic persistence across reloads via `localStorage` (`aegis_theme_mode`).

---

## 3. Repository Structure

```text
ai-cybersecurity-platform/
├── backend/              # FastAPI app, JWT auth, IDS rules, threat intel, telemetry, ML scoring, pytest suite
├── frontend/             # React + Vite + TypeScript SOC console, charts, triage UI, Day/Night theme
├── docker/               # Dockerfiles and container definitions
├── k8s/                  # Kubernetes deployment manifests
├── gcp/                  # Google Cloud deployment scripts and configuration
├── .gitignore            # Ignore rules for Python, Node/Vite, CMake/C++, logs, and local env files
└── README.md             # Project documentation
```

*(Note: If your C++17 flow engine is stored in a dedicated folder such as `cpp-engine/`, locate `CMakeLists.txt` from the project root before running CMake and CTest.)*

---

## 4. Backend Setup (FastAPI + SQLAlchemy + PostgreSQL)

### 4.1 Navigate to the Backend Directory

```bash
cd "Downloads/ai-cybersecurity-platform/ai-cybersecurity-platform/backend"
```

### 4.2 Create and Activate a Python Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python --version
```

### 4.3 Upgrade `pip` and Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4.4 Environment, Database & CORS Configuration

* **Database (`SQLAlchemy` / PostgreSQL):** Configure your PostgreSQL connection details in `.env` (or environment variables) and verify your database service is running before executing live queries or migrations.
* **CORS & Security Middleware:** Ensure `CORSMiddleware` in `app/main.py` allows your frontend origins (`http://127.0.0.1:5173` and `http://localhost:5173`), `OPTIONS` preflight requests, and `Authorization` / `Content-Type` headers.
* **Seeded Admin Account (Local Testing Only):**
  * **Email:** `admin@aegissentinel.local`
  * **Password:** `Admin@Aegis2026!`
  *(Please Attention ==> Always rotate default credentials before any shared or production deployment. Its Must For EveyOne ... )*

### 4.5 Run Backend Tests (`pytest`)

```bash
source .venv/bin/activate
pytest -v
```

---

## 5. Frontend Setup (React + Vite + TypeScript)

### 5.1 Navigate to the Frontend Directory

```bash
cd "Downloads/ai-cybersecurity-platform/ai-cybersecurity-platform/frontend"
```

### 5.2 Install and Use Node.js 20 LTS via `nvm`

Vite 6 requires **Node.js 20+**. Use `nvm` in WSL so older system Node binaries do not cause version or native dependency mismatches:

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
nvm install 20
nvm use 20
node -v
npm -v
```

### 5.3 Clean Install and Production Build

If you previously installed packages under a different Node version or encountered Rollup native module errors on Linux/WSL, perform a clean install:

```bash
rm -rf node_modules package-lock.json
npm install
npm run build
```

---

## 6. C++17 Flow Engine Setup (CMake + CTest)

Locate `CMakeLists.txt` from the project root first:

```bash
cd "/mnt/c/Users/MAC/Downloads/ai-cybersecurity-platform/ai-cybersecurity-platform"
find . -maxdepth 3 -name CMakeLists.txt
```

Once you confirm the directory containing `CMakeLists.txt` (replace `<cpp_dir>` with that path), configure, build, and run tests:

```bash
cmake -S "<cpp_dir>" -B "<cpp_dir>/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "<cpp_dir>/build" -j
ctest --test-dir "<cpp_dir>/build" --output-on-failure
```

---

## 7. Running the Platform Locally

### 7.1 Terminal 1 — Start the FastAPI Backend (`http://127.0.0.1:8000`)

```bash
cd "Downloads/ai-cybersecurity-platform/ai-cybersecurity-platform/backend"
source .venv/bin/activate
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Optional background execution with logs:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 > /tmp/uvicorn.log 2>&1 &
```

### 7.2 Terminal 2 — Start the Vite Frontend (`http://127.0.0.1:5173`)

```bash
cd "Downloads/ai-cybersecurity-platform/ai-cybersecurity-platform/frontend"
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
nvm use 20
npm run dev -- --host 127.0.0.1 --port 5173
```

Open **`http://127.0.0.1:5173`** in your browser. *(If port `5173` is already bound by another process, Vite automatically selects the next available port such as `5174`.)*

---

## 8. End-to-End Verification & Testing

### 8.1 CORS Preflight, JWT Login & Core Endpoints

```bash
# 1. Verify CORS preflight for Vite dev server
curl -i -s -X OPTIONS http://127.0.0.1:8000/api/v1/auth/login \
  -H "Origin: http://127.0.0.1:5173" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: content-type"

# 2. Authenticate and capture JWT token
TOKEN=$(curl -sf -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@aegissentinel.local","password":"Admin@Aegis2026!"}' \
  | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

echo "Token length: ${#TOKEN}"

# 3. Fetch overview analytics and active alerts
curl -sf http://127.0.0.1:8000/api/v1/analytics/overview -H "Authorization: Bearer $TOKEN"; echo ""
curl -sf http://127.0.0.1:8000/api/v1/alerts -H "Authorization: Bearer $TOKEN"; echo ""
```

### 8.2 Telemetry Ingestion & Threat Detection Check

```bash
curl -sf -X POST http://127.0.0.1:8000/api/v1/telemetry/ingest \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "10.24.8.14",
    "dst_ip": "198.51.100.42",
    "src_port": 54120,
    "dst_port": 443,
    "protocol": "TCP",
    "fwd_packets": 620,
    "bwd_packets": 3,
    "fwd_bytes": 820000,
    "bwd_bytes": 210,
    "duration_sec": 0.35,
    "syn_count": 1,
    "ack_count": 615,
    "psh_count": 410
  }'; echo ""
```

### 8.3 Browser UI Walkthrough

1. **API Status & Sign In:** Open `http://127.0.0.1:5173`, click **Refresh** so the header shows **API Online**, and click **Sign In to API** (`admin@aegissentinel.local` / `Admin@Aegis2026!`).
2. **Day / Night Mode Toggle:** Switch between **Day Mode** and **Night Mode** in the top-right header and reload the page to confirm the theme persists in `localStorage` (`aegis_theme_mode`).
3. **Alert Triage & Incidents:** Select an alert row in **Alert Triage** to inspect flow evidence and MITRE ATT&CK details, update triage status (`acknowledged`, `investigating`, `resolved`, `false_positive`), or escalate to an incident and add investigation notes.
4. **Telemetry, PCAP & Exports:** Submit flows or upload PCAP files under **Telemetry & PCAP**, and export CSV or JSON reports under **Model & Reports**.

---

## 9. Troubleshooting

* **`[Errno 98] address already in use` on port `8000`:** A `uvicorn app.main:app` instance is already listening on `127.0.0.1:8000`. Verify with `curl -sf http://127.0.0.1:8000/api/v1/health` or stop the existing process before starting a new one.
* **Port `5173` already in use:** Vite automatically falls back to another open port (such as `5174`) when `5173` is already occupied.
* **CORS preflight `400 Bad Request` on `OPTIONS`:** Confirm `http://127.0.0.1:5173` and `http://localhost:5173` are present in `CORSMiddleware` `allow_origins` in `backend/app/main.py` and restart Uvicorn.
* **Rollup / native module build errors after switching Node versions:** Remove `node_modules` and `package-lock.json` inside `frontend/`, run `nvm use 20`, and run a clean `npm install`.
* **Bash `syntax error near unexpected token '('` when copying commands:** Ensure URLs in shell commands are plain `http://127.0.0.1:...` strings rather than Markdown `[label](url)` links.
