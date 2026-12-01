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

_DEFAULT_DEV_ORIGINS: tuple[str, ...] = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
)


def get_environment() -> str:
    return os.getenv("ENVIRONMENT", os.getenv("APP_ENV", "development")).strip().lower()


def is_production() -> bool:
    return get_environment() in ("production", "prod")


def parse_allowed_origins(raw_origins: str | None = None) -> list[str]:
    """
    Parses comma-separated CORS origins strictly.
    - Never returns wildcard '*' (disallows wildcard credentials bypass).
    - In non-production, defaults to localhost dev origins when unset/empty.
    - In production, empty or wildcard-only config returns [] (fail closed).
    """
    raw = os.getenv("ALLOWED_ORIGINS", "") if raw_origins is None else raw_origins
    origins: list[str] = []
    for entry in raw.split(","):
        cleaned = entry.strip().rstrip("/")
        if cleaned and cleaned != "*":
            origins.append(cleaned)
    if origins:
        return origins
    if raw.strip() == "*" or is_production():
        return []
    return list(_DEFAULT_DEV_ORIGINS)


ALLOWED_ORIGINS: list[str] = parse_allowed_origins()

MAX_FILE_BYTES: int = int(os.getenv("DEMO_MAX_FILE_BYTES", str(3 * 1024 * 1024)))  # 3 MB limit per PDF
MAX_PDF_PAGES: int = int(os.getenv("DEMO_MAX_PDF_PAGES", "10"))
MAX_FILES_PER_AUDIT: int = int(os.getenv("DEMO_MAX_FILES_PER_AUDIT", "3"))
MAX_REQUEST_BODY_BYTES: int = int(
    os.getenv("DEMO_MAX_REQUEST_BODY_BYTES", str(10 * 1024 * 1024))  # 10 MB total body limit
)
REQUEST_TIMEOUT_SECONDS: float = float(os.getenv("DEMO_REQUEST_TIMEOUT_SECONDS", "90"))
TRUSTED_PROXY_COUNT: int = int(os.getenv("TRUSTED_PROXY_COUNT", "1"))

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


def get_max_request_body_bytes() -> int:
    try:
        return max(1024, int(os.getenv("DEMO_MAX_REQUEST_BODY_BYTES", str(MAX_REQUEST_BODY_BYTES))))
    except ValueError:
        return MAX_REQUEST_BODY_BYTES


def get_request_timeout_seconds() -> float:
    try:
        return max(0.01, float(os.getenv("DEMO_REQUEST_TIMEOUT_SECONDS", str(REQUEST_TIMEOUT_SECONDS))))
    except ValueError:
        return REQUEST_TIMEOUT_SECONDS


def get_trusted_proxy_count() -> int:
    try:
        return max(0, int(os.getenv("TRUSTED_PROXY_COUNT", str(TRUSTED_PROXY_COUNT))))
    except ValueError:
        return TRUSTED_PROXY_COUNT


def is_cleanup_scheduled() -> bool:
    raw = os.getenv("CLEANUP_SCHEDULED", "false").strip().lower()
    return raw in ("true", "1", "yes", "on")


def is_api_docs_enabled() -> bool:
    """D2: /docs, /redoc, and /openapi.json are disabled unless ENABLE_API_DOCS=true."""
    raw = os.getenv("ENABLE_API_DOCS", "false").strip().lower()
    return raw in ("true", "1", "yes", "on")


def get_turnstile_secret_key() -> str:
    return os.getenv("TURNSTILE_SECRET_KEY", "").strip()


def get_upstash_redis_config() -> tuple[str, str]:
    url = os.getenv("UPSTASH_REDIS_REST_URL", "").strip().rstrip("/")
    token = os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip()
    return url, token


# Single config constants for configurable rule severities ('advisory' | 'warning' | 'critical')
HS_ROOT_MISMATCH_SEVERITY: str = os.getenv("HS_ROOT_MISMATCH_SEVERITY", "advisory").strip().lower()
OVERSHIPMENT_NO_INCREASE_SEVERITY: str = os.getenv("OVERSHIPMENT_NO_INCREASE_SEVERITY", "critical").strip().lower()
TOTAL_VALUE_VARIANCE_SEVERITY: str = os.getenv("TOTAL_VALUE_VARIANCE_SEVERITY", "warning").strip().lower()
PO_AMENDMENT_UNREFERENCED_SEVERITY: str = os.getenv("PO_AMENDMENT_UNREFERENCED_SEVERITY", "advisory").strip().lower()
PACKING_CONFIG_MISMATCH_SEVERITY: str = os.getenv("PACKING_CONFIG_MISMATCH_SEVERITY", "advisory").strip().lower()
CIF_FREIGHT_UNITEMIZED_SEVERITY: str = os.getenv("CIF_FREIGHT_UNITEMIZED_SEVERITY", "advisory").strip().lower()
REQUIRED_DOCS_MISSING_SEVERITY: str = os.getenv("REQUIRED_DOCS_MISSING_SEVERITY", "advisory").strip().lower()
COPIED_PRIOR_DESC_RULE_ENABLED: bool = os.getenv("COPIED_PRIOR_DESC_RULE_ENABLED", "false").strip().lower() in ("true", "1", "yes", "on")
COPIED_PRIOR_DESC_SEVERITY: str = os.getenv("COPIED_PRIOR_DESC_SEVERITY", "advisory").strip().lower()
UNMATCHED_TOTAL_COMPARE_SEVERITY: str = os.getenv("UNMATCHED_TOTAL_COMPARE_SEVERITY", "warning").strip().lower()
WEIGHT_XDOC_EPSILON_KG: float = 0.5
WEIGHT_XDOC_SEVERITY: str = os.getenv("WEIGHT_XDOC_SEVERITY", "critical").strip().lower()
WEIGHT_EQUALITY_SEVERITY: str = os.getenv("WEIGHT_EQUALITY_SEVERITY", "advisory").strip().lower()
PL_NO_QTY_SEVERITY: str = os.getenv("PL_NO_QTY_SEVERITY", "advisory").strip().lower()
PARTNO_MISSING_SEVERITY: str = os.getenv("PARTNO_MISSING_SEVERITY", "advisory").strip().lower()


def is_mock_extraction_enabled() -> bool:
    """
    Test-only flag allowing offline deterministic extraction against local/fixture PDFs
    without calling Gemini. Strictly ignored when running in any production environment.
    """
    for env_key in ("ENVIRONMENT", "APP_ENV", "ENV", "PORTGATE_ENV", "VERCEL_ENV", "NODE_ENV"):
        if (os.getenv(env_key) or "").strip().lower() == "production":
            return False
    return os.getenv("MOCK_EXTRACTION", "").strip().lower() in ("true", "1", "yes", "on")


def _resolve_rule_severity(env_name: str, constant_default: str) -> str:
    raw = (os.getenv(env_name) or constant_default or "advisory").strip().lower()
    if raw == "critical":
        return "CRITICAL"
    if raw == "warning":
        return "WARNING"
    return "ADVISORY"


def get_hs_root_mismatch_severity() -> str:
    return _resolve_rule_severity("HS_ROOT_MISMATCH_SEVERITY", HS_ROOT_MISMATCH_SEVERITY)


def get_overshipment_no_increase_severity() -> str:
    return _resolve_rule_severity("OVERSHIPMENT_NO_INCREASE_SEVERITY", OVERSHIPMENT_NO_INCREASE_SEVERITY)


def get_total_value_variance_severity() -> str:
    return _resolve_rule_severity("TOTAL_VALUE_VARIANCE_SEVERITY", TOTAL_VALUE_VARIANCE_SEVERITY)


def get_po_amendment_unreferenced_severity() -> str:
    return _resolve_rule_severity("PO_AMENDMENT_UNREFERENCED_SEVERITY", PO_AMENDMENT_UNREFERENCED_SEVERITY)


def get_packing_config_mismatch_severity() -> str:
    return _resolve_rule_severity("PACKING_CONFIG_MISMATCH_SEVERITY", PACKING_CONFIG_MISMATCH_SEVERITY)


def get_cif_freight_unitemized_severity() -> str:
    return _resolve_rule_severity("CIF_FREIGHT_UNITEMIZED_SEVERITY", CIF_FREIGHT_UNITEMIZED_SEVERITY)


def get_required_docs_missing_severity() -> str:
    return _resolve_rule_severity("REQUIRED_DOCS_MISSING_SEVERITY", REQUIRED_DOCS_MISSING_SEVERITY)


def is_copied_prior_desc_rule_enabled() -> bool:
    raw = os.getenv("COPIED_PRIOR_DESC_RULE_ENABLED")
    if raw is None:
        return COPIED_PRIOR_DESC_RULE_ENABLED
    return raw.strip().lower() in ("true", "1", "yes", "on")


def get_copied_prior_desc_severity() -> str:
    return _resolve_rule_severity("COPIED_PRIOR_DESC_SEVERITY", COPIED_PRIOR_DESC_SEVERITY)


def get_unmatched_total_compare_severity() -> str:
    return _resolve_rule_severity("UNMATCHED_TOTAL_COMPARE_SEVERITY", UNMATCHED_TOTAL_COMPARE_SEVERITY)


def get_weight_xdoc_epsilon_kg() -> float:
    try:
        return max(0.0, float(os.getenv("WEIGHT_XDOC_EPSILON_KG", str(WEIGHT_XDOC_EPSILON_KG))))
    except ValueError:
        return WEIGHT_XDOC_EPSILON_KG


def get_weight_xdoc_severity() -> str:
    return _resolve_rule_severity("WEIGHT_XDOC_SEVERITY", WEIGHT_XDOC_SEVERITY)


def get_weight_equality_severity() -> str:
    return _resolve_rule_severity("WEIGHT_EQUALITY_SEVERITY", WEIGHT_EQUALITY_SEVERITY)


def get_pl_no_qty_severity() -> str:
    return _resolve_rule_severity("PL_NO_QTY_SEVERITY", PL_NO_QTY_SEVERITY)


def get_partno_missing_severity() -> str:
    return _resolve_rule_severity("PARTNO_MISSING_SEVERITY", PARTNO_MISSING_SEVERITY)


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
