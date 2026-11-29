"""
app/services/security.py — Request IP extraction, token redaction, and logging filters.
"""

from __future__ import annotations

import logging
import re
from fastapi import Request

from app import config

# Matches tokens in /links/<tok>, /upload/<tok>, /shipments/<tok> or standalone shp_/sup_ tokens
_PATH_TOKEN_RE = re.compile(r"(/+(?:links|upload|shipments)/+)([^/?\s#]+)", re.IGNORECASE)
_BEARER_TOKEN_RE = re.compile(r"\b(sup_|shp_)([A-Za-z0-9_\-]{5,})\b")


def redact_token(token: str) -> str:
    """Returns a redacted representation preserving at most the first 4 characters."""
    tok = (token or "").strip()
    if len(tok) <= 4:
        return "***"
    return f"{tok[:4]}***"


def redact_tokens_in_text(text: str) -> str:
    """Masks path/capability tokens in log strings while keeping up to 4 leading chars."""
    if not text:
        return text

    def _replace_path(match: re.Match[str]) -> str:
        prefix, tok = match.group(1), match.group(2)
        return f"{prefix}{redact_token(tok)}"

    def _replace_bare(match: re.Match[str]) -> str:
        prefix, rest = match.group(1), match.group(2)
        return redact_token(f"{prefix}{rest}")

    masked = _PATH_TOKEN_RE.sub(_replace_path, str(text))
    return _BEARER_TOKEN_RE.sub(_replace_bare, masked)


class TokenRedactingFilter(logging.Filter):
    """Logging filter that strips capability tokens from log messages and format arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_tokens_in_text(rendered)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
            elif isinstance(record.msg, str):
                record.msg = redact_tokens_in_text(record.msg)
        except Exception:
            pass
        return True


def extract_client_ip(request: Request) -> str:
    """
    Extracts client IP without blindly trusting spoofable proxy headers:
    - When TRUSTED_PROXY_COUNT <= 0: ignores proxy headers and returns request.client.host.
    - When TRUSTED_PROXY_COUNT >= 1: uses the right-most proxy-appended entry from
      X-Forwarded-For (index -TRUSTED_PROXY_COUNT), falling back to X-Real-IP and client.host.
    Raw IPs are hashed immediately by callers and must never be stored or logged.
    """
    trusted_hops = config.get_trusted_proxy_count()
    if trusted_hops > 0:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            hops = [part.strip() for part in forwarded.split(",") if part.strip()]
            if hops:
                idx = max(0, len(hops) - trusted_hops)
                return hops[idx]
        for header_name in ("cf-connecting-ip", "x-real-ip"):
            header_val = request.headers.get(header_name, "").strip()
            if header_val:
                return header_val

    if request.client and request.client.host:
        return request.client.host
    return "unknown"
