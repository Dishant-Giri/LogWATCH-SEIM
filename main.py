"""LogWatch-SIEM central server. Run: uvicorn main:app --host 0.0.0.0 --port 8000"""
import threading
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import select
from sqlalchemy.orm import Session

import config
from database import get_db, init_db
from detection import DetectionEngine, is_failed_login
from models import Alert, LogEntry, utcnow
from risk import compute_risk_summary
from schemas import AlertOut, IngestResult, LogIn, RiskSummary, parse_timestamp
from security import require_api_key


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()          # tables created on startup
    yield


app = FastAPI(
    title="LogWatch-SIEM Server",
    version="1.0.0",
    root_path=config.ROOT_PATH,      # supports serving under a custom domain sub-path
    lifespan=lifespan,
)

if config.ALLOWED_HOSTS != ["*"]:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["X-API-Key", "Content-Type"],
)

engine = DetectionEngine()
_ingest_lock = threading.Lock()   # serialises detect+insert so concurrent agents can't create duplicate alerts

# Every /api route requires the API key; there is no unauthenticated path to data.
api = APIRouter(prefix="/api", dependencies=[Depends(require_api_key)])


# NOTE: plain `def` endpoints run in FastAPI's threadpool, so blocking SQLite calls
# never stall the asyncio event loop.
@api.post("/logs", response_model=IngestResult, status_code=201)
def ingest_log(payload: LogIn, db: Session = Depends(get_db)):
    entry = LogEntry(
        agent_id=payload.agent_id,
        timestamp=parse_timestamp(payload.timestamp),
        event_id=payload.event_id,
        username=payload.username,
        source_ip=payload.source_ip,
        message=payload.message,
        severity=payload.severity.lower(),
        is_failed_login=is_failed_login(payload.event_id, payload.message),
    )
    with _ingest_lock:
        try:
            db.add(entry)
            db.flush()
            alerts = engine.run(db, entry)
            db.commit()
        except Exception:
            db.rollback()
            raise
    return IngestResult(log_id=entry.id, alerts_generated=len(alerts), alert_ids=[a.id for a in alerts])


@api.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    status: Optional[Literal["active", "mitigated"]] = None,
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None,
    agent_id: Optional[str] = Query(None, max_length=128),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(Alert).order_by(Alert.created_at.desc(), Alert.id.desc())
    if status:
        stmt = stmt.where(Alert.status == status)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if agent_id:
        stmt = stmt.where(Alert.agent_id == agent_id)
    return db.scalars(stmt.limit(limit).offset(offset)).all()


@api.patch("/alerts/{alert_id}/mitigate", response_model=AlertOut)
def mitigate_alert(alert_id: int, db: Session = Depends(get_db)):
    """Mark an alert as mitigated so it stops counting toward the agent's risk score."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    if alert.status != "mitigated":
        alert.status = "mitigated"
        alert.mitigated_at = utcnow()
        db.commit()
    return alert


@api.get("/risk-summary", response_model=RiskSummary)
def risk_summary(db: Session = Depends(get_db)):
    return compute_risk_summary(db)


app.include_router(api)


@app.get("/health", include_in_schema=False)
def health():
    """Unauthenticated liveness probe for load balancers; exposes no data."""
    return {"status": "ok"}
