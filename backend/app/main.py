"""FastAPI Application Entrypoint with Lifespan Bootstrap, Security Middleware, and WebSockets."""

from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.api.v1.router import router as api_v1_router
from app.core.config import settings
from app.core.rate_limiter import RateLimitMiddleware
from app.core.security import decode_token, hash_password
from app.database.session import AsyncSessionLocal, Base, engine
from app.intelligence.threat_intel import ThreatIntelService
from app.models.entities import DetectionRule, NetworkDevice, User
from app.websocket.manager import ws_manager


async def bootstrap_database() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        # Seed default admin if none exists
        res = await db.execute(select(User).where(User.email == "admin@aegissentinel.local"))
        if not res.scalar_one_or_none():
            db.add(User(
                email="admin@aegissentinel.local",
                full_name="Lead SOC Architect",
                password_hash=hash_password("Admin@Aegis2026!"),
                role="admin",
                is_active=True,
            ))

        # Seed default IDS rules mapped to MITRE ATT&CK
        rule_exists = await db.execute(select(DetectionRule).limit(1))
        if not rule_exists.scalar_one_or_none():
            db.add_all([
                DetectionRule(
                    rule_code="IDS-1001",
                    name="TCP SYN Scan / Multi-Port Reconnaissance",
                    description="Flags >= 12 distinct destination ports probed by a single source IP.",
                    severity="High",
                    mitre_tactic="Discovery",
                    mitre_technique="T1046",
                    rule_logic={"distinct_ports_threshold": 12},
                ),
                DetectionRule(
                    rule_code="IDS-1002",
                    name="High-Entropy DNS Tunneling Heuristic",
                    description="Detects subdomains > 52 chars with Shannon entropy > 3.7 bits.",
                    severity="High",
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1048.003",
                    rule_logic={"min_length": 52, "min_entropy": 3.7},
                ),
                DetectionRule(
                    rule_code="IDS-1003",
                    name="Asymmetric Outbound Data Exfiltration",
                    description="Detects outbound flows exceeding 500 KB with >25:1 forward/backward byte ratio.",
                    severity="Critical",
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1041",
                    rule_logic={"min_fwd_bytes": 500000, "min_ratio": 25.0},
                ),
                DetectionRule(
                    rule_code="IDS-1004",
                    name="Hybrid ML Ensemble Behavioral Anomaly",
                    description="Random Forest + Isolation Forest + KMeans drift score >= 0.65.",
                    severity="High",
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071",
                    rule_logic={"ensemble_threshold": 0.65},
                ),
            ])

        # Seed authorized sensor node
        dev_exists = await db.execute(select(NetworkDevice).limit(1))
        if not dev_exists.scalar_one_or_none():
            db.add(NetworkDevice(
                hostname="core-gateway-sensor-01",
                ip_address="10.0.0.1",
                segment="dmz-perimeter",
                criticality="critical",
                authorized_for_monitoring=True,
            ))

        await db.commit()
        await ThreatIntelService.seed_initial_indicators(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await bootstrap_database()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description="Enterprise AI Cybersecurity Monitoring, Network Telemetry & Intrusion Detection API",
    lifespan=lifespan,
)

app.add_middleware(RateLimitMiddleware)
allowed_origins = list(
    dict.fromkeys(
        list(settings.CORS_ORIGINS)
        + [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://localhost:3000",
        ]
    )
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(api_v1_router, prefix=settings.API_V1_PREFIX)


@app.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket, token: str = ""):
    if not token:
        await websocket.close(code=1008)
        return
    try:
        decode_token(token)
    except Exception:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
