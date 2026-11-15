# LogWatch-SIEM Central Server (Module 2)

FastAPI + SQLAlchemy + SQLite (`siem_core.db`, auto-created on startup). No message brokers.

## Run
    pip install -r requirements.txt
    uvicorn main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips="*"
Interactive docs: `/docs`.

## Files
- `main.py` - routes: `POST /api/logs`, `GET /api/alerts`, `GET /api/risk-summary`, `PATCH /api/alerts/{id}/mitigate`
- `detection.py` - **detection rules** (BruteForceRule, PrivilegeEscalationRule) + DetectionEngine
- `risk.py` - per-agent risk scoring
- `security.py` - mandatory `X-API-Key` check (constant-time compare) on every `/api` route
- `models.py`, `schemas.py`, `database.py`, `config.py` - tables, payload schemas, DB setup, env config

## Configuration (environment variables)
- `SIEM_API_KEY` (default `secure_siem_token_123`; change in production)
- `SIEM_DB_PATH` (default `./siem_core.db`)
- `SIEM_ALLOWED_HOSTS` (default `*`; e.g. `siem.example.com`)
- `SIEM_CORS_ORIGINS` (default `*`; e.g. `https://dashboard.example.com`)
- `SIEM_ROOT_PATH` (default empty; e.g. `/siem` when proxied under a sub-path)
- `SIEM_BF_THRESHOLD` / `SIEM_BF_WINDOW` (default `3` / `300` seconds)

## Custom domain (nginx example)
    server {
        server_name siem.example.com;
        listen 443 ssl;   # add your certificate
        location / {
            proxy_pass http://127.0.0.1:8000;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
    }
Agents then post to `https://siem.example.com/api/logs`.

## Detection logic
- BRUTE_FORCE: failed logins (event 4625/4771 or "failed password"-style text) > 3 from the same
  source_ip or username in a 300 s sliding window. High; Critical at >= 9 attempts.
- PRIVILEGE_ESCALATION: event IDs 4672, 4720, 4698, 7045 (medium); 4719, 4728, 4732, 4756 (high);
  1102 audit log cleared (critical); or keywords (sudo, runas, mimikatz, ...) -> high.
- Duplicate alerts (same rule/agent/key while still active) are suppressed within the rule's window.

## Risk score (active alerts only)
Weights: low 1, medium 3, high 8, critical 20. Score >= 20 Critical, >= 8 High, >= 3 Medium, else Low.
`PATCH /api/alerts/{id}/mitigate` removes an alert from the score.
