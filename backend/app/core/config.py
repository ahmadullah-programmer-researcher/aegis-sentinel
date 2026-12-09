"""Centralized Pydantic settings with strict validation."""

from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "AegisSentinel AI Cybersecurity Platform"
    APP_ENV: str = "development"
    DEBUG: bool = False
    SECRET_KEY: str = "dev-only-secret-key-replace-in-production-64-chars-minimum-len"
    API_V1_PREFIX: str = "/api/v1"
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:5173"]

    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    MFA_ISSUER_NAME: str = "AegisSentinel"
    RATE_LIMIT_PER_MINUTE: int = 180

    DATABASE_URL: str = "sqlite+aiosqlite:///./aegis_sentinel.db"
    REDIS_URL: str = "redis://localhost:6379/0"

    AUTHORIZED_INTERFACES: List[str] = ["lo", "eth0"]
    ENABLE_PROMISCUOUS_MODE: bool = False
    PCAP_STORAGE_DIR: str = "./data/pcaps"

    OTX_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    THREAT_INTEL_TTL_HOURS: int = 24

    MODEL_REGISTRY_PATH: str = "../ml/models/artifacts"
    ANOMALY_SCORE_THRESHOLD: float = 0.65

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
