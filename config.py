"""Central configuration. Everything deployment-specific comes from environment variables."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# --- Storage -----------------------------------------------------------------
DB_PATH = os.getenv("SIEM_DB_PATH", str(BASE_DIR / "siem_core.db"))

# --- Authentication ----------------------------------------------------------
# Default matches the integration contract; override with SIEM_API_KEY in production.
API_KEY = os.getenv("SIEM_API_KEY", "secure_siem_token_123")
if not API_KEY.strip():
    raise RuntimeError("SIEM_API_KEY must not be empty: API key validation is mandatory.")

# --- Custom domain / reverse proxy support ------------------------------------
# ROOT_PATH: set when served under a sub-path, e.g. https://example.com/siem  -> "/siem"
ROOT_PATH = os.getenv("SIEM_ROOT_PATH", "")
# ALLOWED_HOSTS: comma-separated Host headers, e.g. "siem.example.com,localhost"
ALLOWED_HOSTS = [h.strip() for h in os.getenv("SIEM_ALLOWED_HOSTS", "*").split(",") if h.strip()]
# CORS_ORIGINS: dashboard origins (Module 3), e.g. "https://dashboard.example.com"
CORS_ORIGINS = [o.strip() for o in os.getenv("SIEM_CORS_ORIGINS", "*").split(",") if o.strip()]

# --- Detection tuning ----------------------------------------------------------
BRUTE_FORCE_THRESHOLD = int(os.getenv("SIEM_BF_THRESHOLD", "3"))      # alert when count > threshold
BRUTE_FORCE_WINDOW_SECONDS = int(os.getenv("SIEM_BF_WINDOW", "300"))  # sliding window (5 min)
PRIVESC_DEDUP_SECONDS = int(os.getenv("SIEM_PRIVESC_DEDUP", "300"))

# --- Risk scoring ---------------------------------------------------------------
# Each ACTIVE (unmitigated) alert adds its weight to the agent's score.
SEVERITY_WEIGHTS = {"low": 1, "medium": 3, "high": 8, "critical": 20}
# (minimum score, level) checked from highest to lowest.
RISK_LEVELS = [(20, "Critical"), (8, "High"), (3, "Medium"), (0, "Low")]
