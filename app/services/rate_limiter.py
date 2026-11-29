"""
app/services/rate_limiter.py — Serverless-safe rate limits & global daily extraction cap.

Supports:
1. Upstash Redis REST API (free tier) when UPSTASH_REDIS_REST_URL & UPSTASH_REDIS_REST_TOKEN are set.
2. Supabase PostgreSQL (`shipments` table under `owner_id = "__system_ratelimit__"`) when Supabase is enabled.
3. Local in-memory / test fallback when neither Upstash nor Supabase is configured.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple

import httpx
from fastapi import HTTPException, status

from app import config
from app.services.session_store import session_store

logger = logging.getLogger("portgate.ratelimit")

SYSTEM_RATELIMIT_OWNER = "__system_ratelimit__"


class RateLimitStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Fallback local counters for dev/tests: key -> (count, expires_at_ts)
        self._local_counters: Dict[str, Tuple[int, float]] = {}

    def reset(self) -> None:
        """Clears local counters (used in test fixtures)."""
        with self._lock:
            self._local_counters.clear()

    def _now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    async def _upstash_get_int(self, url: str, token: str, key: str) -> Optional[int]:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    f"{url}/get/{key}",
                    headers={"Authorization": f"Bearer {token}"},
                )
                if resp.status_code == 200:
                    val = resp.json().get("result")
                    return int(val) if val is not None else 0
        except Exception as exc:
            logger.warning("Upstash GET failed for %s: %s", key, exc)
        return None

    async def _upstash_incr(self, url: str, token: str, key: str, ttl_seconds: int) -> Optional[int]:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    f"{url}/pipeline",
                    headers={"Authorization": f"Bearer {token}"},
                    json=[
                        ["INCR", key],
                        ["EXPIRE", key, ttl_seconds, "NX"],
                    ],
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, list) and len(data) > 0 and "result" in data[0]:
                        return int(data[0]["result"])
        except Exception as exc:
            logger.warning("Upstash INCR failed for %s: %s", key, exc)
        return None

    def _supabase_get_int(self, key: str) -> Optional[int]:
        sb = session_store.supabase_client
        if not sb:
            return None
        row_id = f"__rl__::{hashlib.sha256(key.encode()).hexdigest()[:24]}"
        try:
            res = (
                sb.table("shipments")
                .select("audit_payload")
                .eq("session_token", row_id)
                .limit(1)
                .execute()
            )
            if not res.data:
                return 0
            payload = res.data[0].get("audit_payload") or {}
            exp_str = payload.get("expires_at")
            if exp_str:
                exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                if self._now_utc() >= exp_dt:
                    return 0
            return int(payload.get("count", 0))
        except Exception as exc:
            logger.warning("Supabase rate limit read failed for %s: %s", key, exc)
            return None

    def _supabase_incr(self, key: str, ttl_seconds: int) -> Optional[int]:
        sb = session_store.supabase_client
        if not sb:
            return None
        row_id = f"__rl__::{hashlib.sha256(key.encode()).hexdigest()[:24]}"
        now = self._now_utc()
        try:
            res = (
                sb.table("shipments")
                .select("audit_payload")
                .eq("session_token", row_id)
                .limit(1)
                .execute()
            )
            current_count = 0
            expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
            if res.data:
                payload = res.data[0].get("audit_payload") or {}
                exp_str = payload.get("expires_at")
                if exp_str:
                    exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                    if now < exp_dt:
                        current_count = int(payload.get("count", 0))
                        expires_at = exp_str

            new_count = current_count + 1
            sb.table("shipments").upsert({
                "session_token": row_id,
                "owner_id": SYSTEM_RATELIMIT_OWNER,
                "po_invoice_key": f"RL::{key[:120]}",
                "audit_payload": {
                    "key": key,
                    "count": new_count,
                    "expires_at": expires_at,
                },
                "updated_at": now.isoformat(),
            }).execute()
            return new_count
        except Exception as exc:
            logger.warning("Supabase rate limit write failed for %s: %s", key, exc)
            return None

    def _local_get_int(self, key: str) -> int:
        now_ts = self._now_utc().timestamp()
        with self._lock:
            entry = self._local_counters.get(key)
            if not entry:
                return 0
            count, exp_ts = entry
            if now_ts >= exp_ts:
                del self._local_counters[key]
                return 0
            return count

    def _local_incr(self, key: str, ttl_seconds: int) -> int:
        now_ts = self._now_utc().timestamp()
        with self._lock:
            entry = self._local_counters.get(key)
            if entry and now_ts < entry[1]:
                new_count = entry[0] + 1
                exp_ts = entry[1]
            else:
                new_count = 1
                exp_ts = now_ts + ttl_seconds
            self._local_counters[key] = (new_count, exp_ts)
            return new_count

    async def get_count(self, key: str) -> int:
        up_url, up_tok = config.get_upstash_redis_config()
        if up_url and up_tok:
            val = await self._upstash_get_int(up_url, up_tok, key)
            if val is not None:
                return val

        sb_val = self._supabase_get_int(key)
        if sb_val is not None:
            return sb_val

        return self._local_get_int(key)

    async def increment(self, key: str, ttl_seconds: int) -> int:
        up_url, up_tok = config.get_upstash_redis_config()
        if up_url and up_tok:
            val = await self._upstash_incr(up_url, up_tok, key, ttl_seconds)
            if val is not None:
                return val

        sb_val = self._supabase_incr(key, ttl_seconds)
        if sb_val is not None:
            return sb_val

        return self._local_incr(key, ttl_seconds)

    async def check_and_consume_extraction_quota(self, owner_id: str, client_ip: str) -> None:
        """
        Enforces:
        1. Global daily extraction cap (DEMO_DAILY_EXTRACTION_CAP, default 100)
        2. Per-visitor (owner_id) hourly (5/hr) and daily (15/day) limits
        3. Per-IP hourly (5/hr) and daily (15/day) limits
        Raises HTTP 429 with a friendly message if any limit is exceeded.
        """
        now = self._now_utc()
        day_bucket = now.strftime("%Y-%m-%d")
        hour_bucket = now.strftime("%Y-%m-%dT%H")

        safe_owner = hashlib.sha256((owner_id or "sandbox_default").encode()).hexdigest()[:20]
        safe_ip = hashlib.sha256((client_ip or "unknown").encode()).hexdigest()[:20]

        daily_cap = config.get_daily_extraction_cap()
        hourly_limit = config.get_rate_limit_hourly()
        daily_limit = config.get_rate_limit_daily()

        global_key = f"pg:rl:global:day:{day_bucket}"
        owner_hour_key = f"pg:rl:vis:{safe_owner}:hr:{hour_bucket}"
        owner_day_key = f"pg:rl:vis:{safe_owner}:day:{day_bucket}"
        ip_hour_key = f"pg:rl:ip:{safe_ip}:hr:{hour_bucket}"
        ip_day_key = f"pg:rl:ip:{safe_ip}:day:{day_bucket}"

        # Read current counts before incrementing so blocked callers don't burn global cap
        global_count = await self.get_count(global_key)
        if global_count >= daily_cap:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    "Daily demo extraction capacity reached. Please try again tomorrow "
                    "or explore the seeded sample shipment."
                ),
            )

        owner_hr = await self.get_count(owner_hour_key)
        ip_hr = await self.get_count(ip_hour_key)
        if owner_hr >= hourly_limit or ip_hr >= hourly_limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Hourly demo limit reached ({hourly_limit} document audits per hour). "
                    "Please try again later or explore the sample shipment."
                ),
            )

        owner_day = await self.get_count(owner_day_key)
        ip_day = await self.get_count(ip_day_key)
        if owner_day >= daily_limit or ip_day >= daily_limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Daily demo limit reached ({daily_limit} document audits per day). "
                    "Please try again tomorrow or explore the sample shipment."
                ),
            )

        # Consume quota
        await self.increment(global_key, ttl_seconds=90000)
        await self.increment(owner_hour_key, ttl_seconds=3700)
        await self.increment(owner_day_key, ttl_seconds=90000)
        await self.increment(ip_hour_key, ttl_seconds=3700)
        await self.increment(ip_day_key, ttl_seconds=90000)


rate_limiter = RateLimitStore()


async def verify_turnstile_token(token: Optional[str], client_ip: str) -> None:
    """
    Verifies Cloudflare Turnstile token ONLY when TURNSTILE_SECRET_KEY is configured.
    """
    secret = config.get_turnstile_secret_key()
    if not secret:
        return

    if not token or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bot verification required. Please complete the Turnstile check before uploading.",
        )

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={
                    "secret": secret,
                    "response": token.strip(),
                    "remoteip": client_ip,
                },
            )
            payload = resp.json()
            if not payload.get("success"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Bot verification failed. Please refresh the check and try again.",
                )
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Turnstile verification request failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Bot verification service is temporarily unavailable. Please try again.",
        ) from exc
