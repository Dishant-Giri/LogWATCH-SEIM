# =====================================================================
# ADD TO main.py  (does not modify any existing endpoint)
# =====================================================================
# Names marked  <-- MAP  are YOUR existing symbols. I haven't seen main.py /
# schemas.py, so rename those 5 to match your code; nothing else needs to change.
#   LogEntry                 your pydantic model in schemas.py (needs a `host` field)
#   get_db()                 returns a sqlite3.Connection to siem_core.db
#   insert_log(conn, entry)  your ingestion/normalisation step
#   run_detection(conn, entry)   your detection step (returns list of alerts or a count)
#   recalc_host_risk(conn, host) your risk-scoring step (returns the score)
# ---------------------------------------------------------------------
import threading
import time
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, Field

from web_scanner import TargetRejectedError, build_log_payloads, scan_url
# from schemas import LogEntry                      # <-- MAP (probably already imported)


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048, examples=["https://my-app.vercel.app"])


# --- light abuse protection: one scan per host every 30 s -------------------
_SCAN_COOLDOWN_S = 30
_recent_scans: dict = {}
_recent_scans_lock = threading.Lock()


# --- single-transaction helper ----------------------------------------------
class _DeferredCommit:
    """Proxy for a sqlite3 connection that swallows commit().

    Your existing helpers probably call conn.commit() after every insert. Passing them
    this proxy keeps their code untouched while the whole scan stays in ONE transaction;
    the real commit() happens once, in the endpoint. (If your helpers open their own
    connections instead of accepting `conn`, add a conn parameter to them first.)
    """

    def __init__(self, conn):
        self._conn = conn

    def commit(self):  # intentionally a no-op
        pass

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _alert_count(result) -> int:
    return result if isinstance(result, int) else len(result or [])


# Plain `def` (not async): the blocking scan runs in FastAPI's threadpool, not the event loop.
@app.post("/api/scan-url")  # add your usual auth, e.g. dependencies=[Depends(verify_api_key)]
def scan_url_endpoint(req: ScanRequest):
    host_hint = (urlsplit(req.url.strip()).hostname or "").lower()
    now = time.monotonic()
    with _recent_scans_lock:
        if host_hint and now - _recent_scans.get(host_hint, 0.0) < _SCAN_COOLDOWN_S:
            raise HTTPException(status_code=429, detail=f"'{host_hint}' was scanned recently; retry in a moment")
        _recent_scans[host_hint] = now

    try:
        result = scan_url(req.url)               # network work happens BEFORE touching the DB
    except TargetRejectedError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    payloads = build_log_payloads(result)

    conn = get_db()                              # <-- MAP
    tx = _DeferredCommit(conn)
    alerts_triggered = 0
    try:
        for payload in payloads:
            entry = LogEntry(**payload)          # <-- MAP: strict schema validation
            insert_log(tx, entry)                # <-- MAP
            alerts_triggered += _alert_count(run_detection(tx, entry))   # <-- MAP
        risk_score = recalc_host_risk(tx, result.host)                   # <-- MAP: once per batch
        conn.commit()                            # the only commit
    except Exception:
        conn.rollback()                          # all-or-nothing
        raise
    finally:
        conn.close()

    return {
        "host": result.host,
        "logs_ingested": len(payloads),
        "alerts_triggered": alerts_triggered,
        "risk_score": risk_score,
        "status": "completed",
    }