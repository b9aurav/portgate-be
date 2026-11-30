"""
app/main.py — FastAPI Application Entrypoint.

Handles application initialization, middleware registration, and router mounting.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import config
from app.api.routes import router
from app.services.security import TokenRedactingFilter, redact_tokens_in_text

# ---------------------------------------------------------------------------
# Logging Setup (with automatic capability-token redaction)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
_token_filter = TokenRedactingFilter()
logger = logging.getLogger("portgate")
logger.addFilter(_token_filter)
for _handler in logging.getLogger().handlers:
    _handler.addFilter(_token_filter)


class _BodyTooLargeError(Exception):
    pass


class RequestGuardMiddleware:
    """
    Pure ASGI middleware enforcing:
    1. Maximum HTTP request body size (HTTP 413 JSON).
    2. Overall request timeout (HTTP 504 JSON).
    3. Request ID / process-time headers and token-redacted logging.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())[:8]
        start = time.perf_counter()
        max_body_bytes = config.get_max_request_body_bytes()
        timeout_seconds = config.get_request_timeout_seconds()

        headers_dict = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }
        content_length_raw = headers_dict.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                resp = JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
                await resp(scope, receive, send)
                return
            if content_length > max_body_bytes:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": "Request payload exceeds maximum allowed size."},
                )
                await resp(scope, receive, send)
                return

        received_bytes = 0

        async def _limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > max_body_bytes:
                    raise _BodyTooLargeError()
            return message

        response_started = False
        captured_status = 500

        async def _send_wrapper(message: Message) -> None:
            nonlocal response_started, captured_status
            if message["type"] == "http.response.start":
                response_started = True
                captured_status = message["status"]
                elapsed_ms = (time.perf_counter() - start) * 1000
                extra_headers = [
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"x-process-time-ms", f"{elapsed_ms:.1f}".encode("ascii")),
                ]
                message = {
                    **message,
                    "headers": list(message.get("headers") or []) + extra_headers,
                }
            await send(message)

        method = scope.get("method", "GET")
        redacted_path = redact_tokens_in_text(scope.get("path", "/"))

        try:
            await asyncio.wait_for(
                self.app(scope, _limited_receive, _send_wrapper),
                timeout=timeout_seconds,
            )
        except _BodyTooLargeError:
            captured_status = 413
            if not response_started:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": "Request payload exceeds maximum allowed size."},
                )
                await resp(scope, receive, _send_wrapper)
        except asyncio.TimeoutError:
            captured_status = 504
            logger.warning("Request timed out on %s %s [%s]", method, redacted_path, request_id)
            if not response_started:
                resp = JSONResponse(
                    status_code=504,
                    content={"detail": "Request timed out. Please retry shortly."},
                )
                await resp(scope, receive, _send_wrapper)
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000
            logger.info(
                "%s %s -> %d (%.0f ms) [%s]",
                method,
                redacted_path,
                captured_status,
                elapsed_ms,
                request_id,
            )


# ---------------------------------------------------------------------------
# App Initialization
# ---------------------------------------------------------------------------
_docs_enabled = config.is_api_docs_enabled()
app = FastAPI(
    title="PortGate",
    summary="Pre-Shipment 3-Way Document Check Engine — Overseas Suppliers",
    version="2.0.0",
    docs_url="/docs" if _docs_enabled else None,
    redoc_url="/redoc" if _docs_enabled else None,
    openapi_url="/openapi.json" if _docs_enabled else None,
)

# Middleware ordering: inner guard middleware first, strict CORS outermost
app.add_middleware(RequestGuardMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Workspace-Id"],
)


# ---------------------------------------------------------------------------
# Global Exception Handler (never leaks tracebacks or internal messages)
# ---------------------------------------------------------------------------
@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "Unhandled exception on %s %s",
        request.method,
        redact_tokens_in_text(request.url.path),
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Please retry shortly."},
    )


# ---------------------------------------------------------------------------
# Mount Routes
# ---------------------------------------------------------------------------
app.include_router(router)


# ---------------------------------------------------------------------------
# Dev Entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    is_dev = os.environ.get("RENDER") is None and os.environ.get("ENV") != "production"

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=port,
        reload=is_dev,
        log_level=config.LOG_LEVEL,
    )

