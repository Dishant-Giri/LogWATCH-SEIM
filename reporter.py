"""Automated forensic incident report generator for LogWatch-SIEM.

Every value in the PDF is read from siem_core.db at generation time.
No placeholder or hardcoded incident data is used.

CLI:
    python reporter.py --db siem_core.db --out report.pdf [--host HOST] [--hours 24]
"""
import argparse
import io
import os
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from db import SEVERITY_RANK, SiemDB

INK = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#1e293b")
MUTED = colors.HexColor("#475569")
RULE = colors.HexColor("#cbd5e1")
ZEBRA = colors.HexColor("#f1f5f9")
ACCENT = colors.HexColor("#0369a1")
SEV_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#15803d"),
}

_base = getSampleStyleSheet()
TITLE = ParagraphStyle("T", parent=_base["Title"], fontName="Helvetica-Bold",
                       fontSize=20, leading=24, alignment=0, textColor=INK, spaceAfter=4)
SUBTITLE = ParagraphStyle("S", parent=_base["Normal"], fontSize=10, textColor=MUTED, leading=14)
H1 = ParagraphStyle("H1", parent=_base["Heading2"], fontName="Helvetica-Bold",
                    fontSize=13, textColor=ACCENT, spaceBefore=14, spaceAfter=6)
BODY = ParagraphStyle("B", parent=_base["Normal"], fontSize=9.5, leading=14, textColor=INK)
CELL = ParagraphStyle("C", parent=_base["Normal"], fontSize=7.5, leading=9.5, textColor=INK)
CELL_HEAD = ParagraphStyle("CH", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)


def _p(value, style=CELL):
    text = "" if value is None else str(value)
    return Paragraph(escape(text) if text else "n/a", style)


def _sev_cell(sev):
    key = str(sev or "").lower()
    color = SEV_COLORS.get(key, MUTED)
    label = escape(str(sev).capitalize()) if sev else "n/a"
    return Paragraph(f'<font color="{color.hexval()}"><b>{label}</b></font>', CELL)


def _table(header, rows, widths):
    data = [[Paragraph(escape(h), CELL_HEAD) for h in header]] + rows
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), SLATE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for i in range(1, len(data)):
        if i % 2 == 0:
            style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(style))
    return t


def _kv_table(pairs):
    data = [[Paragraph(f"<b>{escape(k)}</b>", CELL), _p(v)] for k, v in pairs]
    t = Table(data, colWidths=[4.5 * cm, 12.5 * cm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("BACKGROUND", (0, 0), (0, -1), ZEBRA),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _page_chrome(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setStrokeColor(RULE)
    canvas.line(2 * cm, 1.6 * cm, w - 2 * cm, 1.6 * cm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(2 * cm, 1.1 * cm, "LogWatch-SIEM Incident Report - Confidential")
    canvas.drawRightString(w - 2 * cm, 1.1 * cm, f"Page {doc.page}")
    canvas.restoreState()


def collect(db, host=None, hours=None, alert_limit=200, log_limit=100):
    """Query all report data from the live database."""
    alerts = db.alerts(limit=alert_limit, host=host, hours=hours)
    alerts_sorted = sorted(alerts, key=lambda a: -SEVERITY_RANK.get(str(a["severity"]).lower(), -1))
    affected = sorted({a["host"] for a in alerts if a["host"]})
    if host and host not in affected:
        affected.append(host)
    risks = [r for r in db.host_risks() if r["host"] in affected] if affected else []
    return {
        "summary": db.summary(),
        "alerts": alerts_sorted,
        "alert_count": len(alerts),
        "affected_hosts": affected,
        "risks": risks,
        "ioc_counts": db.ioc_counts(host, hours),
        "iocs": db.ioc_detections(limit=100, host=host, hours=hours),
        "logs": db.logs(limit=log_limit, hosts=affected, hours=hours) if affected else [],
    }


def _executive_summary(d, host, hours):
    scope = f"host {host}" if host else "all monitored hosts"
    window = f"the last {hours} hours" if hours else "the full retention period of the database"
    if d["alert_count"] == 0:
        return (f"No alerts were recorded for {escape(scope)} over {window}. "
                "No incident findings are reported for this scope.")
    sev = {}
    for a in d["alerts"]:
        k = str(a["severity"] or "unrated").lower()
        sev[k] = sev.get(k, 0) + 1
    sev_text = ", ".join(f"{n} {k}" for k, n in sorted(
        sev.items(), key=lambda kv: -SEVERITY_RANK.get(kv[0], -1)))
    bf = d["ioc_counts"].get("Brute force", 0)
    pe = d["ioc_counts"].get("Privilege escalation", 0)
    return (f"This report covers {escape(scope)} over {window}. The database holds "
            f"{d['alert_count']} alert(s) in scope ({escape(sev_text)}) affecting "
            f"{len(d['affected_hosts'])} host(s). Indicators of compromise in scope: "
            f"{bf} brute-force detection(s) and {pe} privilege escalation detection(s).")


def _recommendations(d):
    items = []
    if d["ioc_counts"].get("Brute force", 0):
        items.append("Review authentication logs for the source addresses listed in the IOC table. "
                     "Consider blocking repeat offenders and enforcing account lockout thresholds.")
    if d["ioc_counts"].get("Privilege escalation", 0):
        items.append("Verify that each flagged privilege change was authorised. "
                     "Audit sudo, group membership and service account changes on the affected hosts.")
    if any(r["risk_level"] in ("high", "critical") for r in d["risks"]):
        items.append("Prioritise investigation of hosts rated high or critical in the host risk table.")
    return items


def build_report(db_path=None, output=None, host=None, hours=None):
    """Generate the PDF. Returns bytes when output is None, otherwise writes to
    the given path or file-like object and returns None."""
    with SiemDB(db_path) as db:
        d = collect(db, host, hours)
        db_name = os.path.basename(db.path)

    buf = io.BytesIO() if output is None else output
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=2 * cm, bottomMargin=2.2 * cm,
                            title="LogWatch-SIEM Incident Report", author="LogWatch-SIEM")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    s = d["summary"]
    story = [
        Paragraph("Forensic Incident Report", TITLE),
        Paragraph("LogWatch-SIEM: Enterprise Endpoint Log Monitoring &amp; Threat Detection", SUBTITLE),
        Spacer(1, 10),
        _kv_table([
            ("Generated", now),
            ("Data source", db_name),
            ("Scope: host", host or "All hosts"),
            ("Scope: time window", f"Last {hours} hours" if hours else "All records"),
            ("Log records in database", f"{s['total_logs']:,}"),
            ("Alert records in database", f"{s['total_alerts']:,}"),
        ]),
        Paragraph("1. Executive summary", H1),
        Paragraph(_executive_summary(d, host, hours), BODY),
    ]

    # 2. Affected hosts
    story.append(Paragraph("2. Affected hosts and risk levels", H1))
    if d["affected_hosts"]:
        risk_map = {r["host"]: r for r in d["risks"]}
        rows = []
        for h in d["affected_hosts"]:
            r = risk_map.get(h)
            n = sum(1 for a in d["alerts"] if a["host"] == h)
            rows.append([_p(h), _p(r["risk_score"] if r else None),
                         _sev_cell(r["risk_level"] if r else None), _p(n),
                         _p(r["last_updated"] if r else None)])
        story.append(_table(["Host", "Risk score", "Risk level", "Alerts in scope", "Score updated"],
                            rows, [4.5, 2.5, 2.8, 3.2, 4.0]))
    else:
        story.append(Paragraph("No affected hosts in scope.", BODY))

    # 3. IOC detections
    story.append(Paragraph("3. Indicators of compromise", H1))
    story.append(Paragraph(
        f"Brute force: {d['ioc_counts'].get('Brute force', 0)}. "
        f"Privilege escalation: {d['ioc_counts'].get('Privilege escalation', 0)}.", BODY))
    story.append(Spacer(1, 4))
    if d["iocs"]:
        rows = [[_p(a["timestamp"]), _p(a["host"]), _p(a["ioc_type"] or a["alert_type"]),
                 _p(a["src_ip"]), _p(a["username"]), _sev_cell(a["severity"])] for a in d["iocs"]]
        story.append(_table(["Time", "Host", "Indicator", "Source IP", "User", "Severity"],
                            rows, [3.2, 3.0, 3.6, 2.8, 2.6, 1.8]))
    else:
        story.append(Paragraph("No brute-force or privilege escalation detections in scope.", BODY))

    # 4. Alert detail
    story.append(Paragraph("4. Alert detail", H1))
    if d["alerts"]:
        rows = [[_p(a["timestamp"]), _p(a["host"]), _sev_cell(a["severity"]),
                 _p(a["alert_type"]), _p(a["src_ip"]), _p(a["description"])] for a in d["alerts"]]
        story.append(_table(["Time", "Host", "Severity", "Type", "Source IP", "Description"],
                            rows, [2.9, 2.6, 1.7, 2.7, 2.5, 4.6]))
        if d["alert_count"] >= 200:
            story.append(Spacer(1, 4))
            story.append(Paragraph("Output limited to the 200 most recent alerts in scope.", BODY))
    else:
        story.append(Paragraph("No alerts in scope.", BODY))

    # 5. Related log evidence
    story.append(Paragraph("5. Related log evidence", H1))
    if d["logs"]:
        rows = [[_p(l["timestamp"]), _p(l["host"]), _p(l["source"]), _p(l["event_type"]),
                 _p(l["src_ip"]), _p(l["message"])] for l in d["logs"]]
        story.append(_table(["Time", "Host", "Source", "Event", "Source IP", "Message"],
                            rows, [2.9, 2.4, 2.2, 2.4, 2.4, 5.0]))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"Most recent {len(d['logs'])} log records from affected hosts.", BODY))
    else:
        story.append(Paragraph("No related log records in scope.", BODY))

    # 6. Recommended actions (only derived from findings present in the data)
    recs = _recommendations(d)
    if recs:
        block = [Paragraph("6. Recommended actions", H1)]
        block += [Paragraph(f"{i}. {escape(r)}", BODY) for i, r in enumerate(recs, 1)]
        story.append(KeepTogether(block))

    doc.build(story, onFirstPage=_page_chrome, onLaterPages=_page_chrome)
    return buf.getvalue() if output is None else None


def main():
    ap = argparse.ArgumentParser(description="Generate a LogWatch-SIEM incident report PDF.")
    ap.add_argument("--db", default=None, help="Path to siem_core.db (default: LOGWATCH_DB or siem_core.db)")
    ap.add_argument("--out", default="incident_report.pdf")
    ap.add_argument("--host", default=None)
    ap.add_argument("--hours", type=int, default=None)
    a = ap.parse_args()
    build_report(a.db, a.out, a.host, a.hours)
    print(f"Report written to {a.out}")


if __name__ == "__main__":
    main()
