"""Dynamic per-agent risk scoring from ACTIVE (unmitigated) alerts."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import config
from models import Alert, LogEntry, utcnow
from schemas import AgentRisk, RiskSummary

_LEVEL_ORDER = ["Low", "Medium", "High", "Critical"]


def level_for(score: int) -> str:
    for minimum, level in config.RISK_LEVELS:
        if score >= minimum:
            return level
    return "Low"


def compute_risk_summary(db: Session) -> RiskSummary:
    agents: dict[str, dict] = {}

    # Every agent that ever sent a log (so clean hosts show up as Low).
    for agent_id, total, last_seen in db.execute(
        select(LogEntry.agent_id, func.count(LogEntry.id), func.max(LogEntry.timestamp))
        .group_by(LogEntry.agent_id)
    ):
        agents[agent_id] = {"total": total, "last_seen": last_seen, "sev": {}}

    # Active alert counts per agent/severity in a single grouped query.
    for agent_id, severity, count in db.execute(
        select(Alert.agent_id, Alert.severity, func.count(Alert.id))
        .where(Alert.status == "active")
        .group_by(Alert.agent_id, Alert.severity)
    ):
        entry = agents.setdefault(agent_id, {"total": 0, "last_seen": None, "sev": {}})
        entry["sev"][severity] = count

    result: list[AgentRisk] = []
    for agent_id, d in agents.items():
        score = sum(config.SEVERITY_WEIGHTS.get(s, 0) * c for s, c in d["sev"].items())
        result.append(AgentRisk(
            agent_id=agent_id, risk_level=level_for(score), risk_score=score,
            active_alerts=sum(d["sev"].values()), alerts_by_severity=d["sev"],
            total_logs=d["total"], last_seen=d["last_seen"],
        ))
    result.sort(key=lambda a: (-a.risk_score, a.agent_id))

    overall = max((a.risk_level for a in result), key=_LEVEL_ORDER.index, default="Low")
    return RiskSummary(
        generated_at=utcnow(), overall_risk_level=overall,
        total_active_alerts=sum(a.active_alerts for a in result), agents=result,
    )
