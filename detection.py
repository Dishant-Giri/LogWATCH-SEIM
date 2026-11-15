"""
Rule-Based Detection Engine
===========================
Each rule is a small class implementing `DetectionRule.evaluate(db, log)` and returning
zero or more `AlertSpec`s. `DetectionEngine` runs every rule on each ingested log, applies
de-duplication, and persists new alerts. To add a rule: subclass DetectionRule and append
it to `default_rules()`.

Rules implemented
  1. BruteForceRule          : > N failed logins from the same source_ip OR username in a sliding window.
  2. PrivilegeEscalationRule : high-risk Windows event IDs and privilege-related keywords.
"""
from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

import config
from models import Alert, LogEntry, utcnow

log = logging.getLogger("siem.detection")

# --------------------------------------------------------------------------------
# Failed-login classification (stored on the log row so window counts are one indexed query)
# --------------------------------------------------------------------------------
FAILED_LOGIN_EVENT_IDS = {4625, 4771, 529, 530, 531, 532, 533, 534, 535, 536, 537, 539}
FAILED_LOGIN_KEYWORDS = (
    "failed password", "failed login", "failed logon", "authentication failure",
    "invalid user", "logon failure", "login failed", "invalid password", "bad password",
)


def is_failed_login(event_id: int, message: str) -> bool:
    msg = (message or "").lower()
    return event_id in FAILED_LOGIN_EVENT_IDS or any(k in msg for k in FAILED_LOGIN_KEYWORDS)


# --------------------------------------------------------------------------------
# Privilege-escalation indicators
# --------------------------------------------------------------------------------
# event_id -> (severity, description)
PRIVESC_EVENT_IDS: dict[int, tuple[str, str]] = {
    4672: ("medium", "Special privileges assigned to new logon"),
    4720: ("medium", "User account created"),
    4698: ("medium", "Scheduled task created"),
    7045: ("medium", "New service installed"),
    4719: ("high", "System audit policy changed"),
    4728: ("high", "Member added to security-enabled global group"),
    4732: ("high", "Member added to security-enabled local group (e.g. Administrators)"),
    4756: ("high", "Member added to security-enabled universal group"),
    1102: ("critical", "Audit log cleared"),
}
PRIVESC_KEYWORDS = (
    "privilege escalation", "sudo", "runas", "added to administrators",
    "added to domain admins", "sudoers", "mimikatz", "sedebugprivilege",
    "uac bypass", "chmod +s", "setuid", "token impersonation",
)
_PRIVESC_REGEX = re.compile(
    "|".join(rf"(?<!\w){re.escape(k)}(?!\w)" for k in PRIVESC_KEYWORDS), re.IGNORECASE
)


# --------------------------------------------------------------------------------
# Rule framework
# --------------------------------------------------------------------------------
@dataclass
class AlertSpec:
    rule_name: str
    severity: str                 # low | medium | high | critical
    description: str
    dedup_key: str                # identical key within the dedup window => no duplicate alert
    source_ip: Optional[str] = None
    username: Optional[str] = None


class DetectionRule(ABC):
    name: str = "RULE"
    dedup_seconds: int = 300

    @abstractmethod
    def evaluate(self, db: Session, entry: LogEntry) -> list[AlertSpec]:
        """Inspect the new log (and history in db) and return alerts to raise."""


def _usable(value: Optional[str]) -> bool:
    return bool(value) and value.strip() not in {"-", "N/A", "n/a", "unknown", "::1", "127.0.0.1"}


class BruteForceRule(DetectionRule):
    """More than BRUTE_FORCE_THRESHOLD failed logins from one source_ip or username
    inside a sliding window ending at the current event's timestamp."""

    name = "BRUTE_FORCE"

    def __init__(self, threshold: int | None = None, window_seconds: int | None = None):
        self.threshold = threshold or config.BRUTE_FORCE_THRESHOLD
        self.window_seconds = window_seconds or config.BRUTE_FORCE_WINDOW_SECONDS
        self.dedup_seconds = self.window_seconds

    def _count(self, db: Session, column, value: str, entry: LogEntry) -> int:
        start = entry.timestamp - timedelta(seconds=self.window_seconds)
        stmt = select(func.count()).select_from(LogEntry).where(
            column == value,
            LogEntry.is_failed_login.is_(True),
            LogEntry.timestamp > start,
            LogEntry.timestamp <= entry.timestamp,
        )
        return db.scalar(stmt) or 0

    def evaluate(self, db: Session, entry: LogEntry) -> list[AlertSpec]:
        if not entry.is_failed_login:
            return []
        specs: list[AlertSpec] = []
        for label, column, value in (
            ("source IP", LogEntry.source_ip, entry.source_ip),
            ("username", LogEntry.username, entry.username),
        ):
            if not _usable(value):
                continue
            count = self._count(db, column, value, entry)
            if count > self.threshold:
                severity = "critical" if count >= self.threshold * 3 else "high"
                specs.append(AlertSpec(
                    rule_name=self.name,
                    severity=severity,
                    description=(f"Brute-force suspected: {count} failed logins from {label} "
                                 f"'{value}' within {self.window_seconds}s"),
                    dedup_key=f"bf:{label}:{value}",
                    source_ip=value if column is LogEntry.source_ip else None,
                    username=value if column is LogEntry.username else None,
                ))
        return specs


class PrivilegeEscalationRule(DetectionRule):
    """High-risk event IDs or privilege-escalation keywords in the message."""

    name = "PRIVILEGE_ESCALATION"
    dedup_seconds = config.PRIVESC_DEDUP_SECONDS

    def evaluate(self, db: Session, entry: LogEntry) -> list[AlertSpec]:
        specs: list[AlertSpec] = []
        if entry.event_id in PRIVESC_EVENT_IDS:
            severity, desc = PRIVESC_EVENT_IDS[entry.event_id]
            specs.append(AlertSpec(
                rule_name=self.name, severity=severity,
                description=f"Event {entry.event_id}: {desc} (user '{entry.username}')",
                dedup_key=f"pe:event:{entry.event_id}:{entry.username}",
                source_ip=entry.source_ip or None, username=entry.username or None,
            ))
        match = _PRIVESC_REGEX.search(entry.message or "")
        if match:
            keyword = match.group(0).lower()
            specs.append(AlertSpec(
                rule_name=self.name, severity="high",
                description=f"Privilege-escalation keyword '{keyword}' in log message (user '{entry.username}')",
                dedup_key=f"pe:kw:{keyword}:{entry.username}",
                source_ip=entry.source_ip or None, username=entry.username or None,
            ))
        return specs


def default_rules() -> list[DetectionRule]:
    return [BruteForceRule(), PrivilegeEscalationRule()]


# --------------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------------
class DetectionEngine:
    def __init__(self, rules: list[DetectionRule] | None = None):
        self.rules = rules if rules is not None else default_rules()

    @staticmethod
    def _is_duplicate(db: Session, entry: LogEntry, spec: AlertSpec, rule: DetectionRule) -> bool:
        since = utcnow() - timedelta(seconds=rule.dedup_seconds)
        stmt = select(Alert.id).where(
            Alert.rule_name == spec.rule_name,
            Alert.agent_id == entry.agent_id,
            Alert.dedup_key == spec.dedup_key,
            Alert.status == "active",
            Alert.created_at >= since,
        ).limit(1)
        return db.scalar(stmt) is not None

    def run(self, db: Session, entry: LogEntry) -> list[Alert]:
        """Evaluate all rules for one log; adds new Alert rows to the session (caller commits)."""
        created: list[Alert] = []
        for rule in self.rules:
            try:
                specs = rule.evaluate(db, entry)
            except Exception:  # one faulty rule must never drop log ingestion
                log.exception("Rule %s failed", rule.name)
                continue
            for spec in specs:
                if self._is_duplicate(db, entry, spec, rule):
                    continue
                alert = Alert(
                    log_id=entry.id, agent_id=entry.agent_id, rule_name=spec.rule_name,
                    severity=spec.severity, description=spec.description,
                    source_ip=spec.source_ip, username=spec.username, dedup_key=spec.dedup_key,
                )
                db.add(alert)
                db.flush()          # assigns alert.id and makes it visible to later dedup checks
                created.append(alert)
        return created
