"""LogWatch-SIEM web dashboard (Flask, server-side rendered).

Environment variables:
  LOGWATCH_DB          Path to siem_core.db            (default: siem_core.db)
  LOGWATCH_HOST        Bind address                    (default: 127.0.0.1)
  LOGWATCH_PORT        Bind port                       (default: 8080)
  LOGWATCH_ORG         Operator name shown in legal pages
  LOGWATCH_CONTACT     Contact email shown in legal pages
  DASHBOARD_USER/PASS  Optional HTTP Basic authentication
  REFRESH_SECONDS      Live feed refresh interval      (default: 10)
  SIEM_API_URL         FastAPI scan service base URL   (default: http://127.0.0.1:8000)
"""
import hmac
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, Response, abort, redirect, render_template, request, url_for

import reporter
from db import DB_PATH, SiemDB

app = Flask(__name__)

ORG = os.environ.get("LOGWATCH_ORG", "the LogWatch-SIEM operator")
CONTACT = os.environ.get("LOGWATCH_CONTACT", "security@localhost")
REFRESH = max(3, int(os.environ.get("REFRESH_SECONDS", "10")))
LEGAL_UPDATED = "November 9, 2026"

SIEM_API_URL = os.environ.get("SIEM_API_URL", "http://127.0.0.1:8000").rstrip("/")
SCAN_TIMEOUT = (3, 15)  # (connect, read) seconds, so worker threads cannot hang
HTTP = requests.Session()  # reused connection pool for the scan service

SCAN_MESSAGES = {
    "empty": "Enter a URL to scan.",
    "invalid": "Enter a valid http or https URL, for example https://your-project.vercel.app.",
    "unreachable": "The scan service is not reachable. Confirm it is running and that SIEM_API_URL is correct.",
    "timeout": "The scan service did not respond within 15 seconds. Try again.",
    "server": "The scan service returned an error. Check its logs.",
}


@app.context_processor
def inject_globals():
    return {"org": ORG, "contact": CONTACT, "legal_updated": LEGAL_UPDATED,
            "refresh_seconds": REFRESH, "year": datetime.now(timezone.utc).year}


@app.template_filter("sev_class")
def sev_class(value):
    return {
        "critical": "bg-red-700 text-white",
        "high": "bg-orange-600 text-white",
        "medium": "bg-amber-400 text-slate-900",
        "low": "bg-emerald-700 text-white",
    }.get(str(value or "").lower(), "bg-slate-500 text-white")


@app.before_request
def basic_auth():
    user, pw = os.environ.get("DASHBOARD_USER"), os.environ.get("DASHBOARD_PASS")
    if not user or not pw or request.endpoint in ("healthz", "static"):
        return None
    a = request.authorization
    if a and hmac.compare_digest(a.username or "", user) and hmac.compare_digest(a.password or "", pw):
        return None
    return Response("Authentication required.", 401,
                    {"WWW-Authenticate": 'Basic realm="LogWatch-SIEM"'})


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


def live_context():
    try:
        with SiemDB(DB_PATH) as db:
            return {
                "error": None,
                "summary": db.summary(),
                "alerts": db.alerts(limit=30),
                "hosts": db.host_risks(limit=15),
                "iocs": db.ioc_detections(limit=15),
                "ioc_counts": db.ioc_counts(),
                "report_hosts": db.hosts_with_alerts(),
                "now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
    except Exception as exc:  # database missing, locked or malformed
        return {"error": str(exc), "summary": None, "alerts": [], "hosts": [], "iocs": [],
                "ioc_counts": {}, "report_hosts": [],
                "now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}


def scan_banner():
    """Build the feedback banner from the short status in the query string."""
    status = request.args.get("scan")
    if status == "ok":
        target = (request.args.get("target") or "")[:253]
        return {"ok": True,
                "message": f"Scan complete for {target}. Results are included in the feed, "
                           "host list and report host dropdown below."}
    if status == "error":
        reason = request.args.get("reason", "")
        message = SCAN_MESSAGES.get(reason) or (request.args.get("detail") or "")[:160]
        return {"ok": False, "message": message or "The scan could not be completed."}
    return None


@app.route("/")
def dashboard():
    return render_template("dashboard.html", scan=scan_banner(), **live_context())


@app.route("/partials/live")
def live_partial():
    return render_template("_live.html", **live_context())


def _back(**params):
    # 303 so the browser follows with GET and a reload never re-submits the scan
    return redirect(url_for("dashboard", **params) + "#scan", code=303)


def _api_detail(resp):
    """Extract a short human-readable message from a FastAPI 400/422 body."""
    try:
        detail = resp.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    if isinstance(detail, list):
        detail = "; ".join(str(i.get("msg", "")) for i in detail if isinstance(i, dict))
    return (str(detail) if detail else "The scan service rejected the URL.")[:160]


@app.route("/scan-url", methods=["POST"])
def scan_url():
    raw = (request.form.get("url") or "").strip()
    if not raw:
        return _back(scan="error", reason="empty")
    if len(raw) > 2048:
        return _back(scan="error", reason="invalid")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return _back(scan="error", reason="invalid")

    try:
        resp = HTTP.post(f"{SIEM_API_URL}/api/scan-url", json={"url": raw}, timeout=SCAN_TIMEOUT)
    except requests.exceptions.ConnectionError:  # includes connect timeouts
        return _back(scan="error", reason="unreachable")
    except requests.exceptions.Timeout:  # read timeout
        return _back(scan="error", reason="timeout")
    except requests.exceptions.RequestException:
        return _back(scan="error", reason="server")

    if resp.status_code in (400, 422):
        return _back(scan="error", detail=_api_detail(resp))
    if not resp.ok:
        return _back(scan="error", reason="server")
    return _back(scan="ok", target=parsed.hostname)


@app.route("/report.pdf")
def report():
    host = (request.args.get("host") or "").strip() or None
    hours = request.args.get("hours", type=int)
    if hours is not None and not 1 <= hours <= 8760:
        abort(400, "hours must be between 1 and 8760")
    try:
        pdf = reporter.build_report(DB_PATH, None, host, hours)
    except FileNotFoundError:
        abort(503, "Database not available")
    name = f"logwatch-incident-report-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.pdf"
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")


@app.route("/terms")
def terms():
    return render_template("terms.html")


@app.route("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="favicon.svg"), code=301)


@app.route("/healthz")
def healthz():
    return {"status": "ok"}


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(503)
def error_page(err):
    return render_template("error.html", code=err.code, message=err.description), err.code


if __name__ == "__main__":
    app.run(host=os.environ.get("LOGWATCH_HOST", "127.0.0.1"),
            port=int(os.environ.get("LOGWATCH_PORT", "8080")))