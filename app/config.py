from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file from project root
_base_dir = Path(__file__).resolve().parent.parent
load_dotenv(_base_dir / ".env")

# ---------------------------------------------------------------------------
# Core Configuration
# ---------------------------------------------------------------------------
GOOGLE_API_KEY: str | None = os.getenv("GOOGLE_API_KEY")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
GEMINI_FALLBACK_MODEL: str = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-3.8-flash")

_raw_origins: str = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
ALLOWED_ORIGINS: list[str] = (
    ["*"]
    if _raw_origins.strip() == "*"
    else [o.strip() for o in _raw_origins.split(",") if o.strip()]
)

MAX_FILE_BYTES: int = int(os.getenv("DEMO_MAX_FILE_BYTES", str(3 * 1024 * 1024)))  # 3 MB limit per PDF
MAX_PDF_PAGES: int = int(os.getenv("DEMO_MAX_PDF_PAGES", "10"))
MAX_FILES_PER_AUDIT: int = int(os.getenv("DEMO_MAX_FILES_PER_AUDIT", "3"))

LOG_LEVEL: str = os.getenv("LOG_LEVEL", "info").lower()
SESSIONS_PERSIST_DIR: Path = _base_dir / "data" / "sessions"

# ---------------------------------------------------------------------------
# Demo Abuse & Cost Protection Configuration (Dynamic helpers for env overrides)
# ---------------------------------------------------------------------------
def is_demo_uploads_enabled() -> bool:
    raw = os.getenv("DEMO_UPLOADS_ENABLED", "true").strip().lower()
    return raw not in ("false", "0", "no", "off")


def get_daily_extraction_cap() -> int:
    try:
        return max(0, int(os.getenv("DEMO_DAILY_EXTRACTION_CAP", "100")))
    except ValueError:
        return 100


def get_rate_limit_hourly() -> int:
    try:
        return max(1, int(os.getenv("DEMO_RATE_LIMIT_HOURLY", "5")))
    except ValueError:
        return 5


def get_rate_limit_daily() -> int:
    try:
        return max(1, int(os.getenv("DEMO_RATE_LIMIT_DAILY", "15")))
    except ValueError:
        return 15


def get_max_file_bytes() -> int:
    try:
        return max(1024, int(os.getenv("DEMO_MAX_FILE_BYTES", str(MAX_FILE_BYTES))))
    except ValueError:
        return MAX_FILE_BYTES


def get_max_pdf_pages() -> int:
    try:
        return max(1, int(os.getenv("DEMO_MAX_PDF_PAGES", str(MAX_PDF_PAGES))))
    except ValueError:
        return MAX_PDF_PAGES


def get_retention_hours() -> int:
    try:
        return max(1, int(os.getenv("DEMO_RETENTION_HOURS", "24")))
    except ValueError:
        return 24


def get_turnstile_secret_key() -> str:
    return os.getenv("TURNSTILE_SECRET_KEY", "").strip()


def get_upstash_redis_config() -> tuple[str, str]:
    url = os.getenv("UPSTASH_REDIS_REST_URL", "").strip().rstrip("/")
    token = os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip()
    return url, token


# Single config constant for 6-digit HS/HTS root mismatch rule severity ('advisory' | 'warning' | 'critical')
HS_ROOT_MISMATCH_SEVERITY: str = os.getenv("HS_ROOT_MISMATCH_SEVERITY", "advisory").strip().lower()


def get_hs_root_mismatch_severity() -> str:
    raw = (os.getenv("HS_ROOT_MISMATCH_SEVERITY") or HS_ROOT_MISMATCH_SEVERITY or "advisory").strip().lower()
    if raw == "critical":
        return "CRITICAL"
    if raw == "warning":
        return "WARNING"
    return "ADVISORY"


# ---------------------------------------------------------------------------
# Supabase Persistence Configuration
# ---------------------------------------------------------------------------
SUPABASE_URL: str = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_KEY: str = (
    os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    or os.getenv("SUPABASE_SECRET_KEY")
    or os.getenv("SUPABASE_KEY")
    or ""
).strip()

SUPABASE_ENABLED: bool = bool(
    SUPABASE_URL
    and SUPABASE_KEY
    and not SUPABASE_URL.startswith("https://your-project")
    and not SUPABASE_KEY.startswith("your_supabase")
)
