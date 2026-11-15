"""LogWatch-SIEM web dashboard (Flask, server-side rendered).

Environment variables:
  LOGWATCH_DB          Path to siem_core.db            (default: siem_core.db)
  LOGWATCH_HOST        Bind address                    (default: 127.0.0.1)
  LOGWATCH_PORT        Bind port                       (default: 8080)
  LOGWATCH_ORG         Operator name shown in legal pages
  LOGWATCH_CONTACT     Contact email shown in legal pages
  DASHBOARD_USER/PASS  Optional HTTP Basic authentication
  REFRESH_SECONDS      Live feed refresh interval      (default: 10)
"""
import hmac
import os
from datetime import datetime, timezone

from flask import Flask, Response, abort, redirect, render_template, request, send_from_directory, url_for

import reporter
from db import DB_PATH, SiemDB

app = Flask(__name__)

ORG = os.environ.get("LOGWATCH_ORG", "the LogWatch-SIEM operator")
CONTACT = os.environ.get("LOGWATCH_CONTACT", "security@localhost")
REFRESH = max(3, int(os.environ.get("REFRESH_SECONDS", "10")))
LEGAL_UPDATED = "November 9, 2026"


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


@app.route("/")
def dashboard():
    return render_template("dashboard.html", **live_context())


@app.route("/partials/live")
def live_partial():
    return render_template("_live.html", **live_context())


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
