"""ORM tables: ingested logs and generated alerts."""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from database import Base


def utcnow() -> datetime:
    """Naive UTC datetime (SQLite stores no tz info, so everything is normalised to UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class LogEntry(Base):
    __tablename__ = "logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)   # event time (UTC)
    event_id: Mapped[int] = mapped_column(Integer, index=True)
    username: Mapped[str] = mapped_column(String(256))
    source_ip: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(32))
    is_failed_login: Mapped[bool] = mapped_column(Boolean, default=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (
        Index("ix_logs_ip_failed_ts", "source_ip", "is_failed_login", "timestamp"),
        Index("ix_logs_user_failed_ts", "username", "is_failed_login", "timestamp"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("logs.id", ondelete="SET NULL"))
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    rule_name: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))          # low|medium|high|critical
    description: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64))
    username: Mapped[Optional[str]] = mapped_column(String(256))
    dedup_key: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(16), default="active")   # active|mitigated
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    mitigated_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    __table_args__ = (
        Index("ix_alerts_status_agent", "status", "agent_id"),
        Index("ix_alerts_dedup", "rule_name", "agent_id", "dedup_key", "status", "created_at"),
    )
