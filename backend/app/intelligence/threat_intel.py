"""Threat Intelligence Enrichment & Freshness Verification Service."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.entities import ThreatIndicator


class ThreatIntelService:
    @staticmethod
    async def lookup_flow_indicators(
        db: AsyncSession,
        src_ip: str,
        dst_ip: str,
        dns_query: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        candidates = [src_ip, dst_ip]
        if dns_query:
            candidates.append(dns_query.lower().strip("."))

        stmt = select(ThreatIndicator).where(ThreatIndicator.value.in_(candidates))
        result = await db.execute(stmt)
        indicators = result.scalars().all()

        for ind in indicators:
            exp = ind.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp > now:
                return {
                    "id": ind.id,
                    "indicator_type": ind.indicator_type,
                    "value": ind.value,
                    "threat_type": ind.threat_type,
                    "confidence": ind.confidence,
                    "source": ind.source,
                    "notes": ind.notes,
                    "expires_at": exp.isoformat(),
                }
        return None

    @staticmethod
    async def seed_initial_indicators(db: AsyncSession) -> None:
        existing = await db.execute(select(ThreatIndicator).limit(1))
        if existing.scalar_one_or_none():
            return

        now = datetime.now(timezone.utc)
        samples = [
            ThreatIndicator(
                indicator_type="ip",
                value="198.51.100.42",
                threat_type="Known C2 Infrastructure (Documentation Test Range)",
                confidence=0.92,
                source="Aegis-Curated-Feed",
                expires_at=now + timedelta(days=90),
                notes="RFC 5737 TEST-NET-2 indicator for safe SOC verification.",
            ),
            ThreatIndicator(
                indicator_type="domain",
                value="c2-beacon-test.example.org",
                threat_type="Simulated Malware Callback Domain",
                confidence=0.89,
                source="Aegis-Curated-Feed",
                expires_at=now + timedelta(days=90),
                notes="RFC 2606 reserved domain for detection validation.",
            ),
        ]
        db.add_all(samples)
        await db.commit()
