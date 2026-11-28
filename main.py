"""LogWatch-SIEM central server. Run: uvicorn main:app --host 0.0.0.0 --port 8000"""
import threading
import time
from contextlib import asynccontextmanager
from typing import Literal, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

import config
from database import get_db, init_db
from detection import DetectionEngine, is_failed_login
from models import Alert, LogEntry, utcnow
from risk import compute_risk_summary
from schemas import AlertOut, IngestResult, LogIn, RiskSummary, parse_timestamp
from security import require_api_key
from web_scanner import TargetRejectedError, build_log_payloads, scan_url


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

# Cooldown for URL scans (one scan per host every 30s)
_SCAN_COOLDOWN_S = 30
_recent_scans: dict[str, float] = {}
_recent_scans_lock = threading.Lock()


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048, examples=["https://my-app.vercel.app"])


# Every /api route on this router requires the API key.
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


@app.post("/api/scan-url")
def scan_url_endpoint(req: ScanRequest, db: Session = Depends(get_db)):
    host_hint = (urlsplit(req.url.strip()).hostname or "").lower()
    now = time.monotonic()
    with _recent_scans_lock:
        if host_hint and now - _recent_scans.get(host_hint, 0.0) < _SCAN_COOLDOWN_S:
            raise HTTPException(status_code=429, detail=f"'{host_hint}' was scanned recently; retry in a moment")
        _recent_scans[host_hint] = now

    try:
        result = scan_url(req.url)
    except TargetRejectedError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Use the target domain as agent_id so it appears in host risk lists and PDF reports
    payloads = build_log_payloads(result, agent_id=result.host)
    alerts_triggered = 0

    with _ingest_lock:
        try:
            for raw in payloads:
                payload = LogIn(**raw)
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
                db.add(entry)
                db.flush()
                alerts = engine.run(db, entry)
                alerts_triggered += len(alerts)
            db.commit()
        except Exception:
            db.rollback()
            raise

    summary = compute_risk_summary(db)
    host_risk = next((a.risk_score for a in summary.agents if a.agent_id == result.host), 0)

    return {
        "host": result.host,
        "logs_ingested": len(payloads),
        "alerts_triggered": alerts_triggered,
        "risk_score": host_risk,
        "status": "completed",
    }


@app.get("/health", include_in_schema=False)
def health():
    """Unauthenticated liveness probe for load balancers; exposes no data."""
    return {"status": "ok"}