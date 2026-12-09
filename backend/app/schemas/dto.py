"""Pydantic v2 Request & Response DTOs with strict input validation."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, EmailStr, Field, field_validator
import ipaddress


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    mfa_code: Optional[str] = Field(default=None, min_length=6, max_length=6)

    @field_validator("email")
    @classmethod
    def validate_login_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email address format")
        return v


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    role: str
    email: str


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")

    @field_validator("email")
    @classmethod
    def validate_user_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email address format")
        return v


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    mfa_enabled: bool
    created_at: datetime


class TelemetryIngestRequest(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP", pattern="^(TCP|UDP|ICMP|DNS|HTTP|HTTPS)$")
    fwd_packets: int = Field(ge=1, default=1)
    bwd_packets: int = Field(ge=0, default=0)
    fwd_bytes: int = Field(ge=0, default=64)
    bwd_bytes: int = Field(ge=0, default=0)
    duration_sec: float = Field(ge=0.0, default=0.05)
    syn_count: int = Field(ge=0, default=0)
    fin_count: int = Field(ge=0, default=0)
    rst_count: int = Field(ge=0, default=0)
    ack_count: int = Field(ge=0, default=0)
    psh_count: int = Field(ge=0, default=0)
    dns_query: Optional[str] = Field(default=None, max_length=255)
    http_method: Optional[str] = Field(default=None, max_length=16)
    http_host: Optional[str] = Field(default=None, max_length=255)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        ipaddress.ip_address(v)
        return v


class AlertUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(open|acknowledged|investigating|resolved|false_positive)$")
    assigned_to: Optional[str] = Field(default=None, max_length=120)


class AlertResponse(BaseModel):
    id: str
    alert_code: str
    title: str
    threat_category: str
    severity: str
    status: str
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    protocol: str
    detection_method: str
    confidence_score: float
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    evidence: Dict[str, Any]
    recommended_steps: List[str]
    assigned_to: Optional[str]
    detected_at: datetime


class ThreatIndicatorCreate(BaseModel):
    indicator_type: str = Field(pattern="^(ip|domain|sha256)$")
    value: str = Field(min_length=3, max_length=255)
    threat_type: str = Field(min_length=2, max_length=64)
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = Field(default="analyst-entry", max_length=64)
    ttl_hours: int = Field(default=72, ge=1, le=8760)
    notes: Optional[str] = None


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=4, max_length=200)
    severity: str = Field(pattern="^(Critical|High|Medium|Low)$")
    summary: str = Field(min_length=10)
    related_alert_ids: List[str] = Field(default_factory=list)


class IncidentNoteRequest(BaseModel):
    note: str = Field(min_length=3, max_length=2000)
