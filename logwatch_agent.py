#!/usr/bin/env python3
"""
LogWatch-Agent - lightweight endpoint log collector for a central SIEM.

Pipeline:  collect (Windows Security log | simulator) -> parse/flag -> SQLite
           write-ahead queue -> HTTP POST (requests) with retry/backoff.

Only third-party dependency: requests   (pip install requests)

Config precedence (lowest -> highest):
    built-in DEFAULTS  <  --config file.json  <  LOGWATCH_<KEY> env vars  <  CLI flags

Example config.json:
    {
      "server_host": "siem.localdomain",     # IP, hostname/FQDN, or full URL (https://siem.corp:8443)
      "server_port": 8000,
      "scheme": "http",
      "endpoint_path": "/api/logs",
      "simulate_logs": "auto"                # auto | on | off
    }

Examples:
    python logwatch_agent.py --server 192.168.1.50 --port 8000
    python logwatch_agent.py --server siem.localdomain --simulate on
    LOGWATCH_API_KEY=... python logwatch_agent.py --once --debug

Real Windows collection uses the built-in `wevtutil` (no pywin32) and needs an
elevated prompt (or membership in "Event Log Readers") to read the Security log.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import random
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

VERSION = "1.0.0"
log = logging.getLogger("logwatch")

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
DEFAULTS = {
    "server_host": "127.0.0.1",        # IP, domain (siem.localdomain) or full URL
    "server_port": 8000,               # ignored if server_host is a full URL
    "scheme": "http",                  # http | https (ignored if host is a full URL)
    "endpoint_path": "/api/logs",
    "api_key": "secure_siem_token_123",  # override via LOGWATCH_API_KEY in production
    "verify_tls": True,
    "agent_id": "",                    # default: logwatch-<hostname>
    "simulate_logs": "auto",           # auto (simulate if not Windows) | on | off
    "fallback_to_simulation": True,    # use simulator if real log is unreadable
    "poll_interval": 5.0,              # seconds between collection cycles
    "max_events_per_poll": 200,
    "forward_benign": False,           # also forward non-flagged (info) events
    "connect_timeout": 3.0,
    "read_timeout": 5.0,
    "max_retries": 3,                  # attempts per event per flush
    "backoff_base": 1.0,
    "backoff_cap": 30.0,
    "queue_db": "logwatch_queue.db",
    "max_queue_size": 10000,           # oldest dropped beyond this
    "flush_batch": 500,                # max queued events sent per cycle
    "bruteforce_threshold": 5,         # failures from one IP inside the window
    "bruteforce_window": 120,          # seconds
}


def _coerce(value, default):
    if isinstance(default, bool):
        return value if isinstance(value, bool) else str(value).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(value)
    if isinstance(default, float):
        return float(value)
    return str(value)


def load_config(args: argparse.Namespace) -> dict:
    cfg = dict(DEFAULTS)
    if args.config:
        with open(args.config, "r", encoding="utf-8") as fh:
            for k, v in json.load(fh).items():
                if k in DEFAULTS:
                    cfg[k] = _coerce(v, DEFAULTS[k])
                else:
                    log.warning("Unknown config key ignored: %s", k)
    for k, default in DEFAULTS.items():
        env = os.environ.get(f"LOGWATCH_{k.upper()}")
        if env is not None:
            cfg[k] = _coerce(env, default)
    if args.server:
        cfg["server_host"] = args.server
    if args.port:
        cfg["server_port"] = args.port
    if args.simulate:
        cfg["simulate_logs"] = args.simulate
    if args.interval:
        cfg["poll_interval"] = args.interval
    if not cfg["agent_id"]:
        cfg["agent_id"] = f"logwatch-{socket.gethostname()}"
    return cfg


def build_url(cfg: dict) -> str:
    """Accepts an IP, a hostname/FQDN, or a full URL for server_host."""
    host = str(cfg["server_host"]).strip()
    if not host:
        raise ValueError("server_host is empty")
    path = "/" + str(cfg["endpoint_path"]).lstrip("/")
    if "://" in host:
        parts = urlsplit(host)
        if not parts.netloc:
            raise ValueError(f"Invalid server URL: {host}")
        return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}{path}"
    if ":" in host and not host.startswith("["):  # bare IPv6 literal
        host = f"[{host}]"
    return f"{cfg['scheme']}://{host}:{cfg['server_port']}{path}"


def resolve_simulate(value) -> bool:
    v = str(value).strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return platform.system() != "Windows"  # "auto"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
_local_ip_cache = None


def local_ip() -> str:
    global _local_ip_cache
    if _local_ip_cache:
        return _local_ip_cache
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # UDP connect: no packet is sent
        _local_ip_cache = s.getsockname()[0]
    except OSError:
        _local_ip_cache = "127.0.0.1"
    finally:
        s.close()
    return _local_ip_cache


def clean_ip(value) -> str:
    v = (value or "").strip()
    if v.lower().startswith("::ffff:"):
        v = v[7:]
    if v in ("", "-", "::1", "localhost"):
        return local_ip() if v in ("", "-") else "127.0.0.1"
    return v


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_ts(ts: str) -> str:
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z?$", ts or "")
    return f"{m.group(1)}Z" if m else utc_now_iso()


# --------------------------------------------------------------------------- #
# Parsing / detection  (raw event dict -> schema payload or None)
# --------------------------------------------------------------------------- #
SYSTEM_ACCT_RE = re.compile(r"^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+|.*\$)$", re.I)
DANGEROUS_PRIVS = ("SeDebugPrivilege", "SeTcbPrivilege", "SeLoadDriverPrivilege", "SeImpersonatePrivilege",
                   "SeTakeOwnershipPrivilege", "SeBackupPrivilege", "SeRestorePrivilege")
SENSITIVE_PATH_RE = re.compile(
    r"(\\config\\(SAM|SYSTEM|SECURITY)$|ntds\.dit|lsass.*\.dmp|\\\.ssh\\|id_rsa|\.kdbx$|"
    r"passwords?\.(txt|xlsx|csv)|\\Login Data$|\\Windows\\NTDS\\)", re.I)
SUBSTATUS = {
    "0xc0000064": "unknown user name", "0xc000006a": "wrong password", "0xc000006d": "logon failure",
    "0xc0000234": "account locked out", "0xc0000072": "account disabled", "0xc0000070": "workstation restriction",
}
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "8": "network-cleartext", "9": "new-credentials", "10": "RDP", "11": "cached"}


class FailureTracker:
    """Sliding-window count of failed logons per source IP (brute-force detection)."""

    def __init__(self, window: int):
        self.window = window
        self.hits = defaultdict(deque)

    def _prune(self, ip: str) -> deque:
        q, now = self.hits[ip], time.monotonic()
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def record(self, ip: str) -> int:
        q = self._prune(ip)
        q.append(time.monotonic())
        return len(q)

    def count(self, ip: str) -> int:
        return len(self._prune(ip))


def _payload(cfg, raw, eid, user, ip, msg, sev) -> dict:
    return {  # exact schema, exact key order
        "agent_id": cfg["agent_id"],
        "timestamp": normalize_ts(raw.get("time", "")),
        "event_id": int(eid),
        "username": (user or "unknown").strip() or "unknown",
        "source_ip": clean_ip(ip),
        "message": msg,
        "severity": sev,
    }


def parse_event(raw: dict, cfg: dict, tracker: FailureTracker):
    """Return a schema-conformant payload for flagged events, else None."""
    eid, f, host = raw["event_id"], raw["fields"], raw.get("computer", "localhost")
    ip = clean_ip(f.get("IpAddress"))
    thr, win = cfg["bruteforce_threshold"], cfg["bruteforce_window"]

    if eid == 4625:  # ---- failed login
        user = f.get("TargetUserName") or "unknown"
        reason = SUBSTATUS.get((f.get("SubStatus") or "").lower(), f.get("SubStatus") or "n/a")
        ltype = LOGON_TYPES.get(f.get("LogonType", ""), f"type {f.get('LogonType', '?')}")
        msg, sev = f"Failed logon for '{user}' from {ip} ({ltype}, reason: {reason}) on {host}", "medium"
        n = tracker.record(ip)
        if n >= thr * 2:
            sev, msg = "critical", msg + f" [BRUTE FORCE: {n} failures from {ip} in {win}s]"
        elif n >= thr:
            sev, msg = "high", msg + f" [repeated failures: {n} from {ip} in {win}s]"
        return _payload(cfg, raw, eid, user, ip, msg, sev)

    if eid == 4624:  # ---- success: only interesting right after a brute-force burst
        user = f.get("TargetUserName") or "unknown"
        n = tracker.count(ip)
        if n >= thr:
            return _payload(cfg, raw, eid, user, ip,
                            f"Successful logon for '{user}' from {ip} AFTER {n} recent failures "
                            f"- possible compromised credentials on {host}", "critical")
        if cfg["forward_benign"] and not SYSTEM_ACCT_RE.match(user):
            return _payload(cfg, raw, eid, user, ip, f"Successful logon for '{user}' from {ip} on {host}", "info")
        return None

    if eid == 4672:  # ---- special privileges assigned (privilege escalation indicator)
        user = f.get("SubjectUserName") or "unknown"
        if SYSTEM_ACCT_RE.match(user):
            return None
        privs = [p for p in re.split(r"\s+", (f.get("PrivilegeList") or "").strip()) if p]
        sev = "high" if any(p in DANGEROUS_PRIVS for p in privs) else "medium"
        return _payload(cfg, raw, eid, user, ip,
                        f"Special privileges assigned to '{user}' on {host}: {', '.join(privs) or 'n/a'}", sev)

    if eid == 4648:  # ---- explicit credential use (runas / lateral movement)
        subj, tgt = f.get("SubjectUserName") or "unknown", f.get("TargetUserName") or "unknown"
        proc = (f.get("ProcessName") or "n/a").strip()
        # Ignore noisy Windows boot/session processes and system accounts
        if SYSTEM_ACCT_RE.match( tgt ) or (
            SYSTEM_ACCT_RE.match(subj)
            and proc.lower().endswith(("\\wininit.exe", "\\winlogon.exe", "\\svchost.exe", "\\lsass.exe"))
        ):
            return None
        return _payload(cfg, raw, eid, subj, ip,
                        f"Explicit credentials used: '{subj}' as '{tgt}' to {f.get('TargetServerName', 'n/a')} "
                        f"via {proc}", "medium")

    if eid in (4728, 4732, 4756):  # ---- added to security-enabled group
        actor, group = f.get("SubjectUserName") or "unknown", f.get("TargetUserName") or "unknown"
        sev = "high" if "admin" in group.lower() else "medium"
        return _payload(cfg, raw, eid, actor, ip,
                        f"'{actor}' added member {f.get('MemberName') or f.get('MemberSid', 'n/a')} "
                        f"to group '{group}' on {host}", sev)

    if eid == 4720:  # ---- account created
        actor, new = f.get("SubjectUserName") or "unknown", f.get("TargetUserName") or "unknown"
        return _payload(cfg, raw, eid, actor, ip, f"User account '{new}' created by '{actor}' on {host}", "medium")

    if eid == 4698:  # ---- scheduled task created (persistence)
        actor = f.get("SubjectUserName") or "unknown"
        return _payload(cfg, raw, eid, actor, ip,
                        f"Scheduled task created by '{actor}': {f.get('TaskName', 'n/a')} on {host}", "medium")

    if eid == 1102:  # ---- audit log cleared (defense evasion)
        actor = f.get("SubjectUserName") or "unknown"
        return _payload(cfg, raw, eid, actor, ip, f"Security audit log cleared by '{actor}' on {host}", "critical")

    if eid in (4663, 4656):  # ---- file/object access: flag sensitive paths only
        obj = f.get("ObjectName") or ""
        if not SENSITIVE_PATH_RE.search(obj):
            return None
        user = f.get("SubjectUserName") or "unknown"
        return _payload(cfg, raw, eid, user, ip,
                        f"Suspicious file access: '{user}' accessed '{obj}' "
                        f"(mask {f.get('AccessMask', 'n/a')}, process {f.get('ProcessName', 'n/a')}) on {host}", "high")
    return None


# --------------------------------------------------------------------------- #
# Collectors
# --------------------------------------------------------------------------- #
class WindowsEventCollector:
    """Reads the Security log through wevtutil, resuming from the last EventRecordID."""
    EVENT_IDS = [4624, 4625, 4648, 4672, 4698, 4720, 4728, 4732, 4756, 4663, 4656, 1102]
    NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    def __init__(self, store: "QueueStore", max_events: int):
        self.store, self.max_events = store, max_events
        self.last_id = int(store.get_meta("last_record_id", "0"))
        self._pending = self.last_id

    def collect(self):
        """Return list of raw events, or None if the log is inaccessible."""
        ids = " or ".join(f"EventID={i}" for i in self.EVENT_IDS)
        xpath = f"*[System[({ids}) and EventRecordID>{self.last_id}]]"
        cmd = ["wevtutil", "qe", "Security", f"/q:{xpath}", f"/c:{self.max_events}", "/f:xml",
               "/rd:true" if self.last_id == 0 else "/rd:false"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.warning("wevtutil failed: %s", exc)
            return None
        if res.returncode != 0:
            log.warning("Cannot read Security log (rc=%s): %s", res.returncode, res.stderr.strip()[:200])
            return None
        try:
            root = ET.fromstring(f"<Events>{res.stdout}</Events>")
        except ET.ParseError as exc:
            log.warning("Could not parse wevtutil output: %s", exc)
            return []
        events, ns = [], self.NS
        for ev in root.findall("e:Event", ns):
            sysel = ev.find("e:System", ns)
            if sysel is None:
                continue
            fields = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", ns) if d.get("Name")}
            ud = ev.find("e:UserData", ns)  # e.g. 1102 keeps its data here
            if ud is not None:
                for el in ud.iter():
                    if el.text and el.text.strip():
                        fields[el.tag.rsplit("}", 1)[-1]] = el.text.strip()
            rid = int(sysel.findtext("e:EventRecordID", "0", ns))
            self._pending = max(self._pending, rid)
            tc = sysel.find("e:TimeCreated", ns)
            events.append({
                "event_id": int(sysel.findtext("e:EventID", "0", ns)),
                "time": tc.get("SystemTime", "") if tc is not None else "",
                "computer": sysel.findtext("e:Computer", "localhost", ns),
                "fields": fields, "_rid": rid,
            })
        events.sort(key=lambda e: e["_rid"])  # oldest first
        return events

    def commit(self):
        if self._pending > self.last_id:
            self.last_id = self._pending
            self.store.set_meta("last_record_id", str(self.last_id))


class SimulatedCollector:
    """Generates realistic Windows Security-log style events for testing."""
    USERS = ["alice.m", "bob.k", "jdoe", "svc_backup", "Administrator", "contractor01", "helpdesk"]
    BAD_USERS = ["admin", "root", "guest", "sqlsvc", "test", "oracle"]
    EXTERNAL = [f"203.0.113.{i}" for i in range(10, 60)] + [f"198.51.100.{i}" for i in range(10, 40)]
    INTERNAL = [f"10.0.{random.randint(1, 4)}.{i}" for i in range(20, 60)]
    SENSITIVE = [r"C:\Windows\System32\config\SAM", r"C:\Windows\NTDS\ntds.dit", r"C:\Users\bob.k\.ssh\id_rsa",
                 r"C:\Users\alice.m\Documents\passwords.xlsx", r"C:\Temp\lsass.dmp"]
    BENIGN_FILES = [r"C:\Users\alice.m\Documents\report.docx", r"C:\Program Files\App\app.log"]

    def __init__(self):
        self.host = socket.gethostname() or "WIN-SIM01"

    def _ev(self, eid, **fields):
        return {"event_id": eid, "time": utc_now_iso(), "computer": self.host, "fields": fields}

    def _failed(self, ip, user, sub=None, ltype=None):
        return self._ev(4625, TargetUserName=user, IpAddress=ip, LogonType=ltype or random.choice(["3", "10", "2"]),
                        SubStatus=sub or random.choice(["0xc000006a", "0xc0000064", "0xc000006a"]))

    def _brute_force(self):
        ip, user = random.choice(self.EXTERNAL), random.choice(self.BAD_USERS + ["Administrator"])
        evs = [self._failed(ip, user, ltype="3") for _ in range(random.randint(6, 13))]
        if random.random() < 0.4:  # attacker eventually gets in
            evs.append(self._ev(4624, TargetUserName=user, IpAddress=ip, LogonType="10"))
        return evs

    def _one(self):
        user = random.choice(self.USERS)
        kind = random.choices(
            ["logon", "failed", "priv", "explicit", "group", "acct", "sens_file", "benign_file", "cleared"],
            weights=[35, 20, 15, 8, 4, 3, 10, 5, 1])[0]
        if kind == "logon":
            return self._ev(4624, TargetUserName=user, IpAddress=random.choice(self.INTERNAL), LogonType="2")
        if kind == "failed":
            return self._failed(random.choice(self.EXTERNAL + self.INTERNAL), random.choice(self.USERS + self.BAD_USERS))
        if kind == "priv":
            privs = random.choice([["SeSecurityPrivilege", "SeBackupPrivilege", "SeDebugPrivilege"],
                                   ["SeChangeNotifyPrivilege"], ["SeImpersonatePrivilege", "SeTcbPrivilege"]])
            return self._ev(4672, SubjectUserName=user, PrivilegeList="\n\t\t\t".join(privs))
        if kind == "explicit":
            return self._ev(4648, SubjectUserName=user, TargetUserName="Administrator",
                            TargetServerName=f"SRV-{random.randint(1, 9):02d}", ProcessName=r"C:\Windows\System32\runas.exe")
        if kind == "group":
            return self._ev(4732, SubjectUserName=user, TargetUserName=random.choice(["Administrators", "Remote Desktop Users"]),
                            MemberName=f"CN={random.choice(self.USERS)},DC=corp,DC=local")
        if kind == "acct":
            return self._ev(4720, SubjectUserName=user, TargetUserName=f"tmp_{random.randint(100, 999)}")
        if kind == "sens_file":
            return self._ev(4663, SubjectUserName=user, ObjectName=random.choice(self.SENSITIVE), AccessMask="0x1",
                            ProcessName=random.choice([r"C:\Windows\System32\cmd.exe", r"C:\Tools\procdump.exe"]))
        if kind == "benign_file":
            return self._ev(4663, SubjectUserName=user, ObjectName=random.choice(self.BENIGN_FILES), AccessMask="0x1",
                            ProcessName=r"C:\Windows\explorer.exe")
        return self._ev(1102, SubjectUserName=user)

    def collect(self):
        events = [self._one() for _ in range(random.randint(0, 3))]
        if random.random() < 0.08:
            events += self._brute_force()
        return events

    def commit(self):
        pass


# --------------------------------------------------------------------------- #
# Durable queue (SQLite) - every event is written here before transmission
# --------------------------------------------------------------------------- #
class QueueStore:
    def __init__(self, path: str, max_size: int):
        self.max_size = max_size
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        "payload TEXT NOT NULL, created_at REAL NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.db.commit()

    def add(self, payload: dict):
        self.db.execute("INSERT INTO queue (payload, created_at) VALUES (?, ?)", (json.dumps(payload), time.time()))
        over = self.size() - self.max_size
        if over > 0:
            self.db.execute("DELETE FROM queue WHERE id IN (SELECT id FROM queue ORDER BY id LIMIT ?)", (over,))
            log.warning("Queue full: dropped %d oldest event(s)", over)
        self.db.commit()

    def peek(self, n: int):
        return self.db.execute("SELECT id, payload FROM queue ORDER BY id LIMIT ?", (n,)).fetchall()

    def delete(self, rid: int):
        self.db.execute("DELETE FROM queue WHERE id = ?", (rid,))
        self.db.commit()

    def size(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    def get_meta(self, key, default=""):
        row = self.db.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (key, value))
        self.db.commit()

    def close(self):
        self.db.close()


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #
class Sender:
    OK, RETRY, AUTH, REJECT = "ok", "retry", "auth", "reject"

    def __init__(self, cfg: dict, url: str, stop: threading.Event):
        self.cfg, self.url, self.stop = cfg, url, stop
        self.session = requests.Session()
        self.session.headers.update({
            "X-API-Key": cfg["api_key"],
            "Content-Type": "application/json",
            "User-Agent": f"LogWatch-Agent/{VERSION}",
        })
        self.online = True
        self.failures = 0
        self.next_attempt = 0.0

    def _post_once(self, payload: dict) -> str:
        try:
            r = self.session.post(self.url, data=json.dumps(payload),
                                  timeout=(self.cfg["connect_timeout"], self.cfg["read_timeout"]),
                                  verify=self.cfg["verify_tls"])
        except requests.exceptions.RequestException as exc:
            log.debug("POST failed: %s", exc.__class__.__name__)
            return self.RETRY
        if 200 <= r.status_code < 300:
            return self.OK
        if r.status_code in (401, 403):
            log.error("Server rejected API key (HTTP %s) - check api_key; events stay queued", r.status_code)
            return self.AUTH
        if r.status_code in (408, 425, 429) or r.status_code >= 500:
            return self.RETRY
        log.error("Server rejected event permanently (HTTP %s): %s", r.status_code, r.text[:150])
        return self.REJECT

    def send(self, payload: dict) -> str:
        for attempt in range(1, self.cfg["max_retries"] + 1):
            status = self._post_once(payload)
            if status != self.RETRY:
                return status
            if attempt < self.cfg["max_retries"]:
                delay = min(self.cfg["backoff_cap"], self.cfg["backoff_base"] * 2 ** (attempt - 1))
                if self.stop.wait(delay * random.uniform(0.8, 1.2)):
                    break
        return self.RETRY

    def flush(self, queue: QueueStore):
        """Drain queue oldest-first; stop at first failure and back off (circuit breaker)."""
        if time.monotonic() < self.next_attempt:
            return
        sent = 0
        for rid, body in queue.peek(self.cfg["flush_batch"]):
            if self.stop.is_set():
                return
            status = self.send(json.loads(body))
            if status in (self.OK, self.REJECT):
                queue.delete(rid)
                sent += status == self.OK
                continue
            self.failures += 1
            self.next_attempt = time.monotonic() + min(60, 2 ** self.failures)
            if self.online:
                log.warning("Server unreachable/unavailable - buffering locally (%d queued)", queue.size())
                self.online = False
            return
        if not self.online and sent:
            log.info("Server connection restored; queue drained")
        if sent:
            self.online, self.failures = True, 0
            log.info("Sent %d event(s); %d still queued", sent, queue.size())


# --------------------------------------------------------------------------- #
# Agent
# --------------------------------------------------------------------------- #
def build_collector(cfg: dict, store: QueueStore):
    if resolve_simulate(cfg["simulate_logs"]):
        log.info("Mode: SIMULATION (synthetic Windows Security events)")
        return SimulatedCollector()
    if platform.system() != "Windows":
        if cfg["fallback_to_simulation"]:
            log.warning("Real collection needs Windows; falling back to simulation")
            return SimulatedCollector()
        raise SystemExit("Real log collection requires Windows. Set simulate_logs=on.")
    log.info("Mode: REAL Windows Security log")
    return WindowsEventCollector(store, cfg["max_events_per_poll"])


def run(cfg: dict, once: bool = False) -> int:
    try:
        url = build_url(cfg)
    except ValueError as exc:
        log.error("Config error: %s", exc)
        return 2
    stop = threading.Event()
    for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
        if sig is not None:
            try:
                signal.signal(sig, lambda *_: stop.set())
            except (ValueError, OSError):
                pass

    store = QueueStore(cfg["queue_db"], cfg["max_queue_size"])
    sender = Sender(cfg, url, stop)
    tracker = FailureTracker(cfg["bruteforce_window"])
    collector = build_collector(cfg, store)
    log.info("LogWatch-Agent %s | agent_id=%s | target=%s | queued=%d", VERSION, cfg["agent_id"], url, store.size())

    while not stop.is_set():
        try:
            raws = collector.collect()
            if raws is None:  # real log unreadable
                if cfg["fallback_to_simulation"]:
                    log.warning("Real log inaccessible (run elevated?) - switching to simulation")
                    collector = SimulatedCollector()
                raws = []
            queued = 0
            seen_in_batch = set()
            for raw in raws:
                payload = parse_event(raw, cfg, tracker)
                if payload:
                    dedup_key = (payload["timestamp"], payload["event_id"], payload["username"], payload["message"])
                    if dedup_key in seen_in_batch:
                        continue
                    seen_in_batch.add(dedup_key)
                    store.add(payload)  # write-ahead: never lose an event to a crash/outage
                    queued += 1
            collector.commit()
            if queued:
                log.info("Flagged %d event(s) from %d raw", queued, len(raws))
            sender.flush(store)
        except Exception:  # noqa: BLE001 - the agent loop must never die
            log.exception("Cycle error (continuing)")
        if once:
            break
        stop.wait(cfg["poll_interval"])

    log.info("Shutting down (%d event(s) remain queued on disk)", store.size())
    store.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="LogWatch-Agent: lightweight endpoint log collector")
    ap.add_argument("--config", help="path to JSON config file")
    ap.add_argument("--server", help="server IP, domain (siem.localdomain) or full URL")
    ap.add_argument("--port", type=int, help="server port")
    ap.add_argument("--simulate", choices=["auto", "on", "off"], help="log simulation toggle")
    ap.add_argument("--interval", type=float, help="poll interval in seconds")
    ap.add_argument("--once", action="store_true", help="run a single collect/flush cycle and exit")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")
    try:
        cfg = load_config(args)
    except (OSError, ValueError) as exc:
        log.error("Cannot load config: %s", exc)
        return 2
    return run(cfg, once=args.once)


if __name__ == "__main__":
    sys.exit(main())
