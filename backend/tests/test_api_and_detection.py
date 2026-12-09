from pathlib import Path
import pytest
from scapy.all import Ether, IP, TCP, wrpcap
import io


@pytest.mark.asyncio
async def test_health_and_auth_flow(client):
    health = await client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    # Unauthenticated request rejected
    unauth = await client.get("/api/v1/alerts")
    assert unauth.status_code == 401

    # Valid admin login
    login = await client.post("/api/v1/auth/login", json={
        "email": "admin@aegissentinel.local",
        "password": "Admin@Aegis2026!",
    })
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = await client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["role"] == "admin"


@pytest.mark.asyncio
async def test_telemetry_detection_and_alert_lifecycle(client):
    login = await client.post("/api/v1/auth/login", json={
        "email": "admin@aegissentinel.local",
        "password": "Admin@Aegis2026!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # 1. Ingest a flow matching Threat Intel (198.51.100.42) + high outbound exfiltration
    resp = await client.post("/api/v1/telemetry/ingest", headers=headers, json={
        "src_ip": "10.0.10.25",
        "dst_ip": "198.51.100.42",
        "src_port": 51234,
        "dst_port": 443,
        "protocol": "TCP",
        "fwd_packets": 450,
        "bwd_packets": 4,
        "fwd_bytes": 950000,
        "bwd_bytes": 320,
        "duration_sec": 0.4,
        "syn_count": 1,
        "ack_count": 440,
        "psh_count": 300,
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_suspicious"] is True
    assert len(body["alerts_generated"]) >= 2

    # 2. Verify alerts appear in API and can be acknowledged/resolved
    alerts_resp = await client.get("/api/v1/alerts", headers=headers)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) >= 2
    target_id = alerts[0]["id"]

    patch_resp = await client.patch(
        f"/api/v1/alerts/{target_id}",
        headers=headers,
        json={"status": "acknowledged", "assigned_to": "admin@aegissentinel.local"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "acknowledged"

    # 3. Export CSV & PDF reports
    csv_resp = await client.get("/api/v1/reports/export?format=csv", headers=headers)
    assert csv_resp.status_code == 200
    assert "Alert Code" in csv_resp.text

    pdf_resp = await client.get("/api/v1/reports/export?format=pdf", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")


@pytest.mark.asyncio
async def test_pcap_upload_and_ml_metrics(client):
    login = await client.post("/api/v1/auth/login", json={
        "email": "admin@aegissentinel.local",
        "password": "Admin@Aegis2026!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Build a synthetic PCAP simulating a 14-port TCP SYN scan
    pkts = [
        Ether() / IP(src="172.16.5.99", dst="10.0.0.10") / TCP(sport=40000 + p, dport=p, flags="S")
        for p in range(20, 35)
    ]
    pcap_file = Path("/tmp/aegis_scan_sample.pcap")
    wrpcap(str(pcap_file), pkts)
    pcap_bytes = pcap_file.read_bytes()
    pcap_file.unlink(missing_ok=True)

    upload = await client.post(
        "/api/v1/telemetry/upload-pcap",
        headers=headers,
        files={"file": ("scan_sample.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert upload.status_code == 200
    assert upload.json()["flows_analyzed"] == 15
    assert upload.json()["alerts_generated"] >= 1

    ml_resp = await client.get("/api/v1/ml/metrics", headers=headers)
    assert ml_resp.status_code == 200
    assert "roc_auc" in ml_resp.json()
