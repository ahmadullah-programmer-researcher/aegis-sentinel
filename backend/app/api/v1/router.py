"""Complete REST API v1 Endpoints for AegisSentinel."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    create_access_token,
    generate_mfa_secret,
    get_current_user_claims,
    hash_password,
    require_roles,
    verify_mfa_code,
    verify_password,
)
from app.database.session import get_db
from app.detection.engine import HybridThreatDetectionEngine
from app.intelligence.threat_intel import ThreatIntelService
from app.models.entities import (
    AuditLog,
    DetectionRule,
    Incident,
    NetworkConnection,
    NetworkDevice,
    SecurityAlert,
    SystemConfiguration,
    ThreatIndicator,
    User,
)
from app.schemas.dto import (
    AlertResponse,
    AlertUpdateRequest,
    IncidentCreateRequest,
    IncidentNoteRequest,
    LoginRequest,
    TelemetryIngestRequest,
    ThreatIndicatorCreate,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
)
from app.services.pcap_service import parse_pcap_bytes
from app.services.reporting_service import export_alerts_csv, export_alerts_pdf
from app.websocket.manager import ws_manager

router = APIRouter()
detection_engine = HybridThreatDetectionEngine()


async def record_audit(
    db: AsyncSession,
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    source_ip: Optional[str] = None,
) -> None:
    log = AuditLog(
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details or {},
        source_ip=source_ip,
    )
    db.add(log)


# -------------------------
# 1. Health & System Status
# -------------------------
@router.get("/health", tags=["System"])
async def health_check(db: AsyncSession = Depends(get_db)):
    await db.execute(select(1))
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "authorized_interfaces": settings.AUTHORIZED_INTERFACES,
        "ml_model_version": detection_engine.get_model_metrics().get("model_version", "v1.0.0"),
    }


# -------------------------
# 2. Authentication & RBAC
# -------------------------
@router.post("/auth/login", response_model=TokenResponse, tags=["Authentication"])
async def login(payload: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.email == payload.email))
    user = res.scalar_one_or_none()
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if user.mfa_enabled:
        if not payload.mfa_code or not user.mfa_secret or not verify_mfa_code(user.mfa_secret, payload.mfa_code):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid 6-digit MFA code required")

    user.last_login_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        actor_email=user.email,
        action="USER_LOGIN",
        resource_type="user",
        resource_id=user.id,
        source_ip=request.client.host if request.client else None,
    )
    await db.commit()

    token = create_access_token(subject=user.email, role=user.role, extra_claims={"uid": user.id})
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        role=user.role,
        email=user.email,
    )


@router.get("/auth/me", tags=["Authentication"])
async def get_me(claims: Dict[str, Any] = Depends(get_current_user_claims), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.email == claims["sub"]))
    user = res.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "mfa_enabled": user.mfa_enabled,
    }


@router.post("/auth/mfa/setup", tags=["Authentication"])
async def setup_mfa(claims: Dict[str, Any] = Depends(get_current_user_claims), db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.email == claims["sub"]))
    user = res.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    secret = generate_mfa_secret()
    user.mfa_secret = secret
    user.mfa_enabled = True
    await record_audit(db, user.email, "MFA_ENABLED", "user", user.id)
    await db.commit()
    return {"mfa_enabled": True, "totp_secret": secret, "issuer": settings.MFA_ISSUER_NAME}


@router.get("/users", response_model=List[UserResponse], tags=["Users"])
async def list_users(
    claims: Dict[str, Any] = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(User).order_by(desc(User.created_at)))
    return res.scalars().all()


@router.post("/users", response_model=UserResponse, status_code=201, tags=["Users"])
async def create_user(
    payload: UserCreateRequest,
    claims: Dict[str, Any] = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    exists = await db.execute(select(User).where(User.email == payload.email))
    if exists.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(user)
    await record_audit(db, claims["sub"], "USER_CREATED", "user", user.id, {"new_user": payload.email, "role": payload.role})
    await db.commit()
    await db.refresh(user)
    return user


# -------------------------
# 3. Telemetry Ingestion & PCAP Analysis
# -------------------------
async def _process_flow_record(db: AsyncSession, flow: Dict[str, Any]) -> Dict[str, Any]:
    ti_hit = await ThreatIntelService.lookup_flow_indicators(
        db,
        src_ip=flow["src_ip"],
        dst_ip=flow["dst_ip"],
        dns_query=flow.get("dns_query"),
    )
    detections = detection_engine.analyze_flow(flow, threat_intel_hit=ti_hit)
    is_suspicious = len(detections) > 0

    conn = NetworkConnection(
        flow_id=f"{flow['src_ip']}:{flow['src_port']}-{flow['dst_ip']}:{flow['dst_port']}-{flow['protocol']}",
        src_ip=flow["src_ip"],
        dst_ip=flow["dst_ip"],
        src_port=flow["src_port"],
        dst_port=flow["dst_port"],
        protocol=flow["protocol"],
        bytes_sent=flow.get("fwd_bytes", 0),
        bytes_received=flow.get("bwd_bytes", 0),
        packets_count=flow.get("fwd_packets", 1) + flow.get("bwd_packets", 0),
        duration_sec=flow.get("duration_sec", 0.05),
        dns_query=flow.get("dns_query"),
        http_method=flow.get("http_method"),
        http_host=flow.get("http_host"),
        is_suspicious=is_suspicious,
    )
    db.add(conn)

    created_alerts = []
    for det in detections:
        alert = SecurityAlert(
            alert_code=f"ALT-{uuid.uuid4().hex[:8].upper()}",
            title=det["title"],
            threat_category=det["threat_category"],
            severity=det["severity"],
            status="open",
            src_ip=flow["src_ip"],
            dst_ip=flow["dst_ip"],
            dst_port=flow["dst_port"],
            protocol=flow["protocol"],
            detection_method=det["detection_method"],
            confidence_score=det["confidence_score"],
            mitre_tactic=det.get("mitre_tactic"),
            mitre_technique=det.get("mitre_technique"),
            evidence=det.get("evidence", {}),
            recommended_steps=det.get("recommended_steps", []),
        )
        db.add(alert)
        created_alerts.append({
            "alert_code": alert.alert_code,
            "title": alert.title,
            "severity": alert.severity,
            "threat_category": alert.threat_category,
            "src_ip": alert.src_ip,
            "dst_ip": alert.dst_ip,
            "confidence_score": alert.confidence_score,
            "detected_at": datetime.now(timezone.utc).isoformat(),
        })

    await db.commit()

    await ws_manager.broadcast_event("telemetry_flow", {
        "src_ip": conn.src_ip,
        "dst_ip": conn.dst_ip,
        "dst_port": conn.dst_port,
        "protocol": conn.protocol,
        "bytes": conn.bytes_sent + conn.bytes_received,
        "is_suspicious": is_suspicious,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    })

    for ca in created_alerts:
        await ws_manager.broadcast_event("security_alert", ca)

    return {"connection_id": conn.id, "is_suspicious": is_suspicious, "alerts_generated": created_alerts}


@router.post("/telemetry/ingest", tags=["Network Monitoring"])
async def ingest_telemetry(
    payload: TelemetryIngestRequest,
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    return await _process_flow_record(db, payload.model_dump())


@router.post("/telemetry/upload-pcap", tags=["Network Monitoring"])
async def upload_pcap(
    file: UploadFile = File(...),
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    if not file.filename or not file.filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Only .pcap or .pcapng files are accepted")

    raw_bytes = await file.read()
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PCAP file exceeds 25 MB limit")

    try:
        flows = parse_pcap_bytes(raw_bytes)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse PCAP: {exc}")

    total_alerts = 0
    for f in flows:
        res = await _process_flow_record(db, f)
        total_alerts += len(res["alerts_generated"])

    await record_audit(
        db,
        claims["sub"],
        "PCAP_ANALYZED",
        "pcap_file",
        file.filename,
        {"flows_extracted": len(flows), "alerts_generated": total_alerts},
    )
    await db.commit()
    return {"filename": file.filename, "flows_analyzed": len(flows), "alerts_generated": total_alerts}


@router.get("/network/connections", tags=["Network Monitoring"])
async def list_connections(
    limit: int = Query(default=50, le=500),
    suspicious_only: bool = False,
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(NetworkConnection).order_by(desc(NetworkConnection.observed_at)).limit(limit)
    if suspicious_only:
        stmt = stmt.where(NetworkConnection.is_suspicious.is_(True))
    res = await db.execute(stmt)
    rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "flow_id": r.flow_id,
            "src_ip": r.src_ip,
            "dst_ip": r.dst_ip,
            "src_port": r.src_port,
            "dst_port": r.dst_port,
            "protocol": r.protocol,
            "bytes_sent": r.bytes_sent,
            "bytes_received": r.bytes_received,
            "packets_count": r.packets_count,
            "duration_sec": r.duration_sec,
            "dns_query": r.dns_query,
            "is_suspicious": r.is_suspicious,
            "observed_at": r.observed_at,
        }
        for r in rows
    ]


# -------------------------
# 4. Security Alerts & Incidents
# -------------------------
@router.get("/alerts", response_model=List[AlertResponse], tags=["Alerts"])
async def list_alerts(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = None,
    limit: int = Query(default=100, le=500),
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(SecurityAlert).order_by(desc(SecurityAlert.detected_at)).limit(limit)
    if severity:
        stmt = stmt.where(SecurityAlert.severity == severity)
    if status_filter:
        stmt = stmt.where(SecurityAlert.status == status_filter)
    if search:
        like_term = f"%{search}%"
        stmt = stmt.where(
            (SecurityAlert.title.ilike(like_term))
            | (SecurityAlert.src_ip.ilike(like_term))
            | (SecurityAlert.dst_ip.ilike(like_term))
            | (SecurityAlert.alert_code.ilike(like_term))
        )
    res = await db.execute(stmt)
    return res.scalars().all()


@router.patch("/alerts/{alert_id}", response_model=AlertResponse, tags=["Alerts"])
async def update_alert(
    alert_id: str,
    payload: AlertUpdateRequest,
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SecurityAlert).where(SecurityAlert.id == alert_id))
    alert = res.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if payload.status:
        alert.status = payload.status
        if payload.status in ("resolved", "false_positive"):
            alert.resolved_at = datetime.now(timezone.utc)
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to

    await record_audit(db, claims["sub"], "ALERT_UPDATED", "security_alert", alert.id, payload.model_dump(exclude_none=True))
    await db.commit()
    await db.refresh(alert)
    return alert


@router.get("/incidents", tags=["Incidents"])
async def list_incidents(
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Incident).order_by(desc(Incident.created_at)))
    return res.scalars().all()


@router.post("/incidents", status_code=201, tags=["Incidents"])
async def create_incident(
    payload: IncidentCreateRequest,
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    inc = Incident(
        incident_code=f"INC-{uuid.uuid4().hex[:6].upper()}",
        title=payload.title,
        severity=payload.severity,
        summary=payload.summary,
        lead_analyst=claims["sub"],
        related_alert_ids=payload.related_alert_ids,
        timeline_notes=[{
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "author": claims["sub"],
            "note": "Incident opened for active investigation.",
        }],
    )
    db.add(inc)
    await record_audit(db, claims["sub"], "INCIDENT_CREATED", "incident", inc.id, {"code": inc.incident_code})
    await db.commit()
    await db.refresh(inc)
    return inc


@router.post("/incidents/{incident_id}/notes", tags=["Incidents"])
async def add_incident_note(
    incident_id: str,
    payload: IncidentNoteRequest,
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Incident).where(Incident.id == incident_id))
    inc = res.scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    notes = list(inc.timeline_notes or [])
    notes.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "author": claims["sub"],
        "note": payload.note,
    })
    inc.timeline_notes = notes
    await db.commit()
    await db.refresh(inc)
    return inc


# -------------------------
# 5. Threat Intelligence & IDS Rules
# -------------------------
@router.get("/threat-intel", tags=["Threat Intelligence"])
async def list_threat_indicators(
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(ThreatIndicator).order_by(desc(ThreatIndicator.first_seen)))
    return res.scalars().all()


@router.post("/threat-intel", status_code=201, tags=["Threat Intelligence"])
async def create_threat_indicator(
    payload: ThreatIndicatorCreate,
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    ind = ThreatIndicator(
        indicator_type=payload.indicator_type,
        value=payload.value.strip().lower(),
        threat_type=payload.threat_type,
        confidence=payload.confidence,
        source=payload.source,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=payload.ttl_hours),
        notes=payload.notes,
    )
    db.add(ind)
    await record_audit(db, claims["sub"], "THREAT_INDICATOR_ADDED", "threat_indicator", ind.id, {"value": ind.value})
    await db.commit()
    await db.refresh(ind)
    return ind


@router.get("/ids/rules", tags=["IDS"])
async def list_ids_rules(
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(DetectionRule).order_by(DetectionRule.rule_code))
    return res.scalars().all()


# -------------------------
# 6. Analytics, ML Performance, Audit Logs & Reports
# -------------------------
@router.get("/analytics/overview", tags=["Analytics"])
async def get_analytics_overview(
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    total_conns = (await db.execute(select(func.count(NetworkConnection.id)))).scalar() or 0
    suspicious_conns = (
        await db.execute(select(func.count(NetworkConnection.id)).where(NetworkConnection.is_suspicious.is_(True)))
    ).scalar() or 0
    total_bytes = (
        await db.execute(select(func.coalesce(func.sum(NetworkConnection.bytes_sent + NetworkConnection.bytes_received), 0)))
    ).scalar() or 0
    open_alerts = (
        await db.execute(select(func.count(SecurityAlert.id)).where(SecurityAlert.status == "open"))
    ).scalar() or 0
    critical_incidents = (
        await db.execute(select(func.count(Incident.id)).where(Incident.severity == "Critical", Incident.status != "closed"))
    ).scalar() or 0

    sev_rows = (
        await db.execute(select(SecurityAlert.severity, func.count(SecurityAlert.id)).group_by(SecurityAlert.severity))
    ).all()
    severity_dist = {row[0]: row[1] for row in sev_rows}

    proto_rows = (
        await db.execute(select(NetworkConnection.protocol, func.count(NetworkConnection.id)).group_by(NetworkConnection.protocol))
    ).all()
    protocol_dist = [{"protocol": row[0], "count": row[1]} for row in proto_rows]

    cat_rows = (
        await db.execute(
            select(SecurityAlert.threat_category, func.count(SecurityAlert.id)).group_by(SecurityAlert.threat_category)
        )
    ).all()
    threat_categories = [{"category": row[0], "count": row[1]} for row in cat_rows]

    return {
        "monitoring_status": "ACTIVE",
        "authorized_interfaces": settings.AUTHORIZED_INTERFACES,
        "total_connections": total_conns,
        "suspicious_connections": suspicious_conns,
        "total_traffic_bytes": int(total_bytes),
        "active_alerts": open_alerts,
        "critical_incidents": critical_incidents,
        "severity_distribution": severity_dist,
        "protocol_distribution": protocol_dist,
        "threat_categories": threat_categories,
    }


@router.get("/ml/metrics", tags=["AI/ML"])
async def get_ml_performance(claims: Dict[str, Any] = Depends(get_current_user_claims)):
    return detection_engine.get_model_metrics()


@router.get("/audit-logs", tags=["Audit"])
async def get_audit_logs(
    limit: int = Query(default=100, le=500),
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit))
    return res.scalars().all()


@router.get("/config", tags=["System"])
async def get_system_config(
    claims: Dict[str, Any] = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SystemConfiguration))
    configs = res.scalars().all()
    return {
        "authorized_interfaces": settings.AUTHORIZED_INTERFACES,
        "anomaly_score_threshold": settings.ANOMALY_SCORE_THRESHOLD,
        "threat_intel_ttl_hours": settings.THREAT_INTEL_TTL_HOURS,
        "promiscuous_mode": settings.ENABLE_PROMISCUOUS_MODE,
        "custom_entries": [{"key": c.key, "value": c.value, "description": c.description} for c in configs],
    }


@router.get("/reports/export", tags=["Reporting"])
async def export_security_report(
    format: str = Query(default="csv", pattern="^(csv|pdf)$"),
    claims: Dict[str, Any] = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(SecurityAlert).order_by(desc(SecurityAlert.detected_at)).limit(250))
    alerts = res.scalars().all()

    await record_audit(db, claims["sub"], "REPORT_EXPORTED", "report", format.upper(), {"alert_count": len(alerts)})
    await db.commit()

    if format == "csv":
        csv_text = export_alerts_csv(alerts)
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="aegissentinel-security-report.csv"'},
        )
    pdf_bytes = export_alerts_pdf(alerts)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="aegissentinel-security-report.pdf"'},
    )
