"""
web_scanner.py - Zero-Agent Web Telemetry Scanner for LogWatch-SIEM.

Black-box HTTP/TLS/security audit of a deployed site (e.g. https://my-app.vercel.app).
No agent and no Vercel API token needed: every finding is derived from what the
public URL actually returns, then converted into log payloads for POST /api/logs.

Checks:  availability + latency | TLS certificate | HTTP->HTTPS redirect |
         security headers | sensitive path exposure (/.env, /.git/config, ...)

Design notes
  * SSRF defence in depth: (1) scheme/port/userinfo/hostname validation,
    (2) DNS resolution must yield ONLY public IPs, (3) every redirect hop is
    re-validated, (4) a connection-level guard re-checks the real peer IP, which
    defeats DNS-rebinding between "validate" and "connect".
  * One requests.Session (keep-alive pool) per scan; path probes run on a
    ThreadPoolExecutor(max_workers=4); HEAD first, GET(stream) only on 405/501 or
    to confirm a critical exposure; body reads are capped at 4 KB.
  * Only third-party dependency: requests (urllib3 comes with it).

Config (env):
  SCANNER_ALLOWED_SUFFIXES  comma list, default ".vercel.app". Set to "" to allow
                            any PUBLIC host. Keep the default for a student-facing
                            service so it cannot be used as a general-purpose scanner.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

__all__ = ["scan_url", "build_log_payloads", "validate_target", "TargetRejectedError", "ScanResult", "Finding"]

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
TIMEOUT = 5                    # seconds, per request
BODY_CAP = 4096                # max bytes ever read from a response body
MAX_REDIRECTS = 3
SLOW_MS = 2000                 # latency above this lowers availability to "low"
CERT_WARN_DAYS = 14
HSTS_MIN_AGE = 15_552_000      # 180 days
STRICT_200_CRITICAL = False    # True = every 200 on a sensitive path is flagged, even HTML soft-404s
USER_AGENT = "LogWatch-WebScanner/1.0 (authorized security audit)"
SCANNER_USER = "web-scanner"

ALLOWED_SUFFIXES = tuple(
    s.strip().lower() for s in os.getenv("SCANNER_ALLOWED_SUFFIXES", ".vercel.app").split(",") if s.strip()
)

# Synthetic event IDs for web telemetry (kept out of the Windows 4xxx range)
EV_AVAILABILITY, EV_TLS, EV_REDIRECT, EV_HEADER, EV_PATH = 9001, 9002, 9003, 9004, 9005

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_BLOCKED_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".lan")
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

# header (lowercase) -> (display name, severity when missing)
_HEADER_META = {
    "content-security-policy": ("Content-Security-Policy", "medium"),
    "strict-transport-security": ("Strict-Transport-Security", "medium"),
    "x-frame-options": ("X-Frame-Options", "low"),
    "x-content-type-options": ("X-Content-Type-Options", "low"),
    "referrer-policy": ("Referrer-Policy", "low"),
}
REQUIRED_HEADERS = frozenset(_HEADER_META)

CRITICAL_PATHS = frozenset({"/.env", "/.git/config"})
HIGH_PATHS = frozenset({"/api/debug"})
INFO_PATHS = frozenset({"/robots.txt"})
PROBE_PATHS = tuple(sorted(CRITICAL_PATHS | HIGH_PATHS | INFO_PATHS))  # deterministic order

# Pre-compiled regexes (module level)
_ENV_RE = re.compile(rb"^\s*(?:export\s+)?[A-Z][A-Z0-9_]+\s*=\s*\S", re.M)
_GIT_RE = re.compile(rb"^\s*\[(?:core|remote\s+\"[^\"]*\"|branch\s+\"[^\"]*\")\]", re.M | re.I)
_HTML_RE = re.compile(r"text/html|application/xhtml", re.I)
_FRAME_ANCESTORS_RE = re.compile(r"frame-ancestors", re.I)
_NOSNIFF_RE = re.compile(r"\bnosniff\b", re.I)
_HSTS_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.I)


# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #
class TargetRejectedError(ValueError):
    """Target failed SSRF / policy validation (maps to HTTP 400)."""


@dataclass(frozen=True, slots=True)
class Finding:
    event_id: int
    severity: str          # info | low | medium | high | critical
    message: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    host: str
    ip: str
    findings: tuple
    duration_ms: int


@dataclass(frozen=True, slots=True)
class _Probe:
    status: int
    headers: object
    body: bytes


# --------------------------------------------------------------------------- #
# SSRF protection
# --------------------------------------------------------------------------- #
def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_unspecified or ip.is_multicast):
        return False
    return ip.is_global


def _resolve_public_ips(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise TargetRejectedError(f"Could not resolve '{host}'") from exc
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips:
        raise TargetRejectedError(f"Could not resolve '{host}'")
    for ip in ips:
        if not _is_public_ip(ip):
            raise TargetRejectedError(f"'{host}' resolves to a non-public address ({ip}) - blocked")
    ips.sort(key=lambda s: ":" in s)  # IPv4 first
    return ips


def validate_target(url: str, enforce_allowlist: bool = True):
    """Return (ascii_host, [public_ips]) or raise TargetRejectedError. No network I/O except DNS."""
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        raise TargetRejectedError("URL is empty or too long")
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise TargetRejectedError("Malformed URL") from exc
    if parts.scheme.lower() not in _ALLOWED_SCHEMES:
        raise TargetRejectedError("Only http:// and https:// URLs are allowed")
    if parts.username or parts.password:
        raise TargetRejectedError("Credentials in URL are not allowed")
    if port not in _ALLOWED_PORTS:
        raise TargetRejectedError("Only default ports 80/443 are allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise TargetRejectedError("URL has no hostname")
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise TargetRejectedError(f"Host '{host}' is not allowed")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not _is_public_ip(str(literal)):
        raise TargetRejectedError("Private, loopback, link-local and reserved addresses are blocked")
    if enforce_allowlist and ALLOWED_SUFFIXES and not host.endswith(ALLOWED_SUFFIXES):
        raise TargetRejectedError(f"Only hosts ending in {', '.join(ALLOWED_SUFFIXES)} can be scanned")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetRejectedError("Invalid hostname") from exc
    return host, _resolve_public_ips(host)


# Connection-level guard: re-check the *actual* peer IP after connect (anti DNS-rebinding)
def _assert_public_peer(sock) -> None:
    try:
        peer = sock.getpeername()[0]
    except OSError:
        return
    if not _is_public_ip(peer):
        sock.close()
        raise ConnectionError(f"blocked connection to non-public peer {peer}")


class _GuardedHTTPConnection(HTTPConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _assert_public_peer(sock)
        return sock


class _GuardedHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _assert_public_peer(sock)
        return sock


class _GuardedHTTPPool(HTTPConnectionPool):
    ConnectionCls = _GuardedHTTPConnection


class _GuardedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _GuardedHTTPSConnection


class _SafeAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _GuardedHTTPPool, "https": _GuardedHTTPSPool}


def _make_session() -> requests.Session:
    s = requests.Session()
    s.trust_env = False  # ignore proxy env vars / .netrc so the guard can't be bypassed
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"})
    adapter = _SafeAdapter(pool_connections=4, pool_maxsize=4, max_retries=0)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


# --------------------------------------------------------------------------- #
# HTTP helpers (bounded memory)
# --------------------------------------------------------------------------- #
def _request(session: requests.Session, method: str, url: str):
    return session.request(method, url, timeout=TIMEOUT, allow_redirects=False, stream=True)


def _probe(session: requests.Session, url: str, want_body: bool = False) -> _Probe:
    """HEAD by default; GET(stream) on 405/501 or when a body sample is requested. Reads <= 4 KB."""
    method = "GET" if want_body else "HEAD"
    resp = _request(session, method, url)
    try:
        if method == "HEAD" and resp.status_code in (405, 501):
            resp.close()
            method, resp = "GET", _request(session, "GET", url)
        data = resp.raw.read(BODY_CAP, decode_content=True) if method == "GET" else b""
        return _Probe(resp.status_code, resp.headers, data)
    finally:
        resp.close()


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #
def check_availability(session: requests.Session, host: str):
    """Returns (findings, final_response_headers | None)."""
    url = f"https://{host}/"
    findings, resp = [], None
    start = time.perf_counter()
    try:
        for _ in range(MAX_REDIRECTS + 1):
            resp = _request(session, "GET", url)
            loc = resp.headers.get("Location")
            if resp.status_code in _REDIRECT_CODES and loc:
                resp.close()
                nxt = urljoin(url, loc)
                try:
                    validate_target(nxt, enforce_allowlist=False)  # re-validate every hop
                except TargetRejectedError as exc:
                    findings.append(Finding(EV_AVAILABILITY, "medium", f"Root redirect to blocked destination not followed: {exc}"))
                    break
                url = nxt
                continue
            break
    except requests.exceptions.Timeout:
        return [Finding(EV_AVAILABILITY, "high", f"Timeout: no response from https://{host}/ within {TIMEOUT}s")], None
    except requests.exceptions.RequestException as exc:
        return [Finding(EV_AVAILABILITY, "high", f"Connection failed to https://{host}/ ({exc.__class__.__name__})")], None

    ms = round((time.perf_counter() - start) * 1000)
    status, headers = resp.status_code, resp.headers
    resp.close()
    if status >= 500:
        sev = "high"
    elif status >= 400 or ms > SLOW_MS:
        sev = "low"
    else:
        sev = "info"
    msg = f"GET {url} -> HTTP {status} in {ms} ms" + (" (slow response)" if ms > SLOW_MS else "")
    findings.insert(0, Finding(EV_AVAILABILITY, sev, msg))
    return findings, headers


def check_tls(host: str, ip: str, port: int = 443) -> list:
    """Verified TLS handshake against the already-validated IP (SNI = hostname)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                version = tls.version() or "unknown TLS version"
    except ssl.SSLCertVerificationError as exc:
        label = "expired" if exc.verify_code == 10 else "invalid"
        return [Finding(EV_TLS, "high", f"HTTPS certificate {label} for {host}: {exc.verify_message or exc}")]
    except ssl.SSLError as exc:
        return [Finding(EV_TLS, "high", f"TLS handshake failed for {host}: {exc.reason or exc}")]
    except OSError as exc:
        return [Finding(EV_TLS, "high", f"HTTPS unavailable on port {port} for {host} ({exc.__class__.__name__}) - no TLS")]

    if not cert.get("notAfter"):
        return [Finding(EV_TLS, "info", f"TLS established ({version}); certificate expiry not reported")]
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "unknown CA")
    if days < CERT_WARN_DAYS:
        return [Finding(EV_TLS, "medium", f"Certificate for {host} expires in {days} day(s) (issuer {issuer})")]
    return [Finding(EV_TLS, "info", f"Valid TLS certificate ({issuer}), expires in {days} days, {version}")]


def check_http_redirect(session: requests.Session, host: str) -> list:
    try:
        p = _probe(session, f"http://{host}/")
    except requests.exceptions.RequestException as exc:
        return [Finding(EV_REDIRECT, "info", f"Plain HTTP (port 80) not reachable ({exc.__class__.__name__}) - HTTPS-only")]
    if p.status in _REDIRECT_CODES and p.headers.get("Location", "").lower().startswith("https://"):
        return [Finding(EV_REDIRECT, "info", f"HTTP redirects to HTTPS (status {p.status})")]
    return [Finding(EV_REDIRECT, "medium", f"HTTP does not redirect to HTTPS (status {p.status}) - cleartext access allowed")]


def check_security_headers(headers) -> list:
    out = []
    for key in sorted(REQUIRED_HEADERS):
        name, sev = _HEADER_META[key]
        value = headers.get(key)
        if value is None:
            if key == "x-frame-options" and _FRAME_ANCESTORS_RE.search(headers.get("content-security-policy", "")):
                continue  # clickjacking already covered by CSP frame-ancestors
            out.append(Finding(EV_HEADER, sev, f"Missing security header: {name}"))
        elif key == "x-content-type-options" and not _NOSNIFF_RE.search(value):
            out.append(Finding(EV_HEADER, "low", f"{name} present but not 'nosniff' (value: {value[:40]})"))
        elif key == "strict-transport-security":
            m = _HSTS_AGE_RE.search(value)
            if not m or int(m.group(1)) < HSTS_MIN_AGE:
                out.append(Finding(EV_HEADER, "low", f"{name} max-age is short or missing (value: {value[:60]})"))
    if not out:
        out.append(Finding(EV_HEADER, "info", "All required security headers present"))
    return out


def check_path(session: requests.Session, base: str, path: str):
    """Probe one sensitive path. Returns a Finding or None (404 / not exposed)."""
    url = f"{base}{path}"
    try:
        p = _probe(session, url)
    except requests.exceptions.RequestException:
        return None
    if p.status != 200:
        return None
    if path in INFO_PATHS:
        return Finding(EV_PATH, "info", f"{path} is publicly reachable (200) - make sure it does not list sensitive routes")

    base_sev = "critical" if path in CRITICAL_PATHS else "high"
    if STRICT_200_CRITICAL:
        return Finding(EV_PATH, base_sev, f"EXPOSED: {path} returned 200 OK")
    if _HTML_RE.search(p.headers.get("Content-Type", "")):
        return Finding(EV_PATH, "medium", f"{path} returned 200 but serves HTML (likely SPA catch-all / soft-404) - verify it is not a real file")

    note = "non-HTML 200 OK"
    if path in CRITICAL_PATHS:  # confirm with one capped GET so the log carries evidence
        try:
            body = _probe(session, url, want_body=True).body
            sig = _ENV_RE if path == "/.env" else _GIT_RE
            if sig.search(body):
                note = "secret/config signature confirmed in first 4 KB"
        except requests.exceptions.RequestException:
            pass
    return Finding(EV_PATH, base_sev, f"EXPOSED: {path} returned 200 OK ({note})")


def probe_paths(session: requests.Session, host: str) -> list:
    base = f"https://{host}"
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda p: check_path(session, base, p), PROBE_PATHS))
    return [f for f in results if f is not None]


# --------------------------------------------------------------------------- #
# Orchestration + log formatting
# --------------------------------------------------------------------------- #
def scan_url(url: str) -> ScanResult:
    """Validate, then run all checks. Raises TargetRejectedError for unsafe/unresolvable targets."""
    started = time.perf_counter()
    host, ips = validate_target(url)
    findings: list = []
    with _make_session() as session:
        avail, headers = check_availability(session, host)
        findings += avail
        findings += check_tls(host, ips[0])
        findings += check_http_redirect(session, host)
        if headers is not None:  # site answered over HTTPS -> header audit + path probes are meaningful
            findings += check_security_headers(headers)
            findings += probe_paths(session, host)
    return ScanResult(host, ips[0], tuple(findings), round((time.perf_counter() - started) * 1000))


def build_log_payloads(result: ScanResult, agent_id: str = "web-scanner") -> list:
    """Findings -> dicts matching the LogWatch log schema (host = target domain)."""
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return [
        {
            "agent_id": agent_id,
            "host": result.host,
            "timestamp": ts,
            "event_id": f.event_id,
            "username": SCANNER_USER,
            "source_ip": result.ip,
            "message": f.message,
            "severity": f.severity,
        }
        for f in result.findings
    ]