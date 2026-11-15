"""Read-only access layer for the LogWatch-SIEM core database (siem_core.db),
bridged directly to Module 2's SQLAlchemy schema (models.py & risk.py).
"""
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.environ.get("LOGWATCH_DB", "siem_core.db")

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_WEIGHTS = {"low": 1, "medium": 3, "high": 8, "critical": 20}
CLOSED_STATES = ("mitigated", "closed", "resolved", "dismissed", "false_positive")

BRUTE_FORCE_PATTERNS = ("%brute%",)
PRIVESC_PATTERNS = ("%privilege%", "%escalat%")


def risk_level_from_score(score):
    """Matches Module 2 (config.py) RISK_LEVELS thresholds."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "low"
    if s >= 20:
        return "critical"
    if s >= 8:
        return "high"
    if s >= 3:
        return "medium"
    return "low"


def _format_ts(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value).split(".")[0].replace("T", " ")


class SiemDB:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        if not os.path.isfile(self.path):
            raise FileNotFoundError(f"Database not found: {self.path}")
        self.conn = sqlite3.connect(f"file:{os.path.abspath(self.path)}?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _count(self, table, where=None, params=()):
        sql = f"SELECT COUNT(*) FROM {table}"
        if where:
            sql += f" WHERE {where}"
        return self.conn.execute(sql, params).fetchone()[0]

    def _scope(self, host_col, ts_col, host=None, hours=None):
        conds, params = [], []
        if host:
            conds.append(f"{host_col} = ?")
            params.append(host)
        if hours:
            conds.append(f"datetime({ts_col}) >= datetime('now', ?)")
            params.append(f"-{int(hours)} hours")
        return conds, params

    # ---- alerts (maps Module 2 `alerts` columns to Module 3 template keys) ----
    def alerts(self, limit=50, host=None, hours=None, extra_where=None, extra_params=()):
        conds, params = self._scope("agent_id", "created_at", host, hours)
        if extra_where:
            conds.append(extra_where)
            params.extend(extra_params)
        where = f" WHERE {' AND '.join(conds)}" if conds else ""
        lim = f" LIMIT {int(limit)}" if limit else ""
        sql = f"""
            SELECT id, created_at AS timestamp, agent_id AS host,
                   rule_name AS alert_type, severity, rule_name AS ioc_type,
                   description, source_ip AS src_ip, username, status
            FROM alerts
            {where}
            ORDER BY created_at DESC, id DESC
            {lim}
        """
        out = []
        for r in self.conn.execute(sql, params).fetchall():
            d = dict(r)
            d["timestamp"] = _format_ts(d["timestamp"])
            out.append(d)
        return out

    def _ioc_clause(self, patterns):
        parts, params = [], []
        for col in ("rule_name", "description"):
            for p in patterns:
                parts.append(f"lower({col}) LIKE ?")
                params.append(p)
        return "(" + " OR ".join(parts) + ")", params

    def ioc_detections(self, limit=25, host=None, hours=None):
        clause, params = self._ioc_clause(BRUTE_FORCE_PATTERNS + PRIVESC_PATTERNS)
        return self.alerts(limit, host, hours, clause, params)

    def ioc_counts(self, host=None, hours=None):
        counts = {}
        for label, patterns in (("Brute force", BRUTE_FORCE_PATTERNS),
                                ("Privilege escalation", PRIVESC_PATTERNS)):
            clause, params = self._ioc_clause(patterns)
            conds, sp = self._scope("agent_id", "created_at", host, hours)
            conds.append(clause)
            counts[label] = self._count("alerts", " AND ".join(conds), sp + params)
        return counts

    # ---- hosts (computes live risk scores matching Module 2 `risk.py`) ----
    def host_risks(self, limit=None, host=None):
        agents = {}
        log_sql = "SELECT agent_id, MAX(timestamp) AS last_seen FROM logs GROUP BY agent_id"
        for r in self.conn.execute(log_sql).fetchall():
            if host and r["agent_id"] != host:
                continue
            agents[r["agent_id"]] = {"last_updated": _format_ts(r["last_seen"]), "sev": {}}

        alert_sql = """
            SELECT agent_id, lower(severity) AS sev, COUNT(id) AS cnt
            FROM alerts WHERE status = 'active'
            GROUP BY agent_id, lower(severity)
        """
        for r in self.conn.execute(alert_sql).fetchall():
            if host and r["agent_id"] != host:
                continue
            entry = agents.setdefault(r["agent_id"], {"last_updated": None, "sev": {}})
            entry["sev"][r["sev"]] = r["cnt"]

        rows = []
        for agent_id, d in agents.items():
            score = sum(SEVERITY_WEIGHTS.get(s, 0) * c for s, c in d["sev"].items())
            rows.append({
                "host": agent_id,
                "risk_score": score,
                "risk_level": risk_level_from_score(score),
                "last_updated": d["last_updated"],
            })
        rows.sort(key=lambda x: (-x["risk_score"], x["host"]))
        return rows[: int(limit)] if limit else rows

    def hosts_with_alerts(self):
        cur = self.conn.execute("SELECT DISTINCT agent_id FROM alerts WHERE agent_id IS NOT NULL ORDER BY agent_id")
        return [r[0] for r in cur.fetchall()]

    # ---- logs (maps Module 2 `logs` columns to Module 3 template keys) ----
    def logs(self, limit=50, hosts=None, hours=None):
        conds, params = self._scope("agent_id", "timestamp", None, hours)
        if hosts:
            conds.append(f"agent_id IN ({','.join('?' * len(hosts))})")
            params.extend(hosts)
        where = f" WHERE {' AND '.join(conds)}" if conds else ""
        lim = f" LIMIT {int(limit)}" if limit else ""
        sql = f"""
            SELECT id, timestamp, agent_id AS host, 'Windows Security' AS source,
                   CAST(event_id AS TEXT) AS event_type, severity,
                   message, source_ip AS src_ip, username
            FROM logs
            {where}
            ORDER BY timestamp DESC, id DESC
            {lim}
        """
        out = []
        for r in self.conn.execute(sql, params).fetchall():
            d = dict(r)
            d["timestamp"] = _format_ts(d["timestamp"])
            out.append(d)
        return out

    # ---- summary ----
    def summary(self):
        ph = ",".join("?" * len(CLOSED_STATES))
        open_alerts = self._count("alerts", f"status IS NULL OR lower(status) NOT IN ({ph})", CLOSED_STATES)
        by_sev = {}
        for r in self.conn.execute("SELECT lower(severity) AS sev, COUNT(*) AS n FROM alerts GROUP BY lower(severity)"):
            by_sev[r["sev"]] = r["n"]
        hosts = self.host_risks()
        return {
            "total_logs": self._count("logs"),
            "total_alerts": self._count("alerts"),
            "open_alerts": open_alerts,
            "by_severity": by_sev,
            "monitored_hosts": len(hosts),
            "high_risk_hosts": sum(1 for h in hosts if h["risk_level"] in ("high", "critical")),
        }