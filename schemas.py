"""Pydantic request/response models."""
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601-style timestamp into naive UTC. Raises ValueError if invalid."""
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


class LogIn(BaseModel):
    """Payload contract sent by remote agents."""
    agent_id: str = Field(min_length=1, max_length=128)
    timestamp: str = Field(min_length=1, max_length=64)
    event_id: int = Field(ge=0, le=2_147_483_647)
    username: str = Field(max_length=256)
    source_ip: str = Field(max_length=64)
    message: str = Field(max_length=8192)
    severity: str = Field(min_length=1, max_length=32)

    @field_validator("timestamp")
    @classmethod
    def _valid_timestamp(cls, v: str) -> str:
        try:
            parse_timestamp(v)
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601, e.g. 2026-11-09T10:15:00Z") from exc
        return v


class IngestResult(BaseModel):
    log_id: int
    alerts_generated: int
    alert_ids: list[int]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    log_id: Optional[int]
    agent_id: str
    rule_name: str
    severity: str
    description: str
    source_ip: Optional[str]
    username: Optional[str]
    status: str
    created_at: datetime
    mitigated_at: Optional[datetime]


class AgentRisk(BaseModel):
    agent_id: str
    risk_level: str
    risk_score: int
    active_alerts: int
    alerts_by_severity: dict[str, int]
    total_logs: int
    last_seen: Optional[datetime]


class RiskSummary(BaseModel):
    generated_at: datetime
    overall_risk_level: str
    total_active_alerts: int
    agents: list[AgentRisk]
