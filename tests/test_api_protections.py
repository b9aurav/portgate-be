"""
tests/test_api_protections.py — Backend API Security & Abuse Protection Tests (Task 2 & Task 3).
"""

from __future__ import annotations

import asyncio
import hmac
import io
import logging
import secrets
from unittest.mock import patch

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import config
from app.main import app, unhandled_exception_handler
from app.services.linter import run_deterministic_audit
from app.services.security import extract_client_ip, redact_token, redact_tokens_in_text
from app.services.session_store import session_store


def _valid_pdf(content: bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n") -> io.BytesIO:
    return io.BytesIO(content)


def test_cors_allowlist_never_allows_wildcard(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert "*" not in config.ALLOWED_ORIGINS
    assert config.parse_allowed_origins("*") == []

    monkeypatch.setenv("ENVIRONMENT", "production")
    assert config.parse_allowed_origins("") == []
    assert config.parse_allowed_origins("*") == []
    assert config.parse_allowed_origins("https://portgate.vercel.app/,*") == [
        "https://portgate.vercel.app"
    ]

    monkeypatch.setenv("ENVIRONMENT", "development")
    assert config.parse_allowed_origins("") == [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Disallowed origin must be rejected on CORS preflight
    res_evil = client.options(
        "/api/health",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res_evil.status_code == 400
    assert "access-control-allow-origin" not in res_evil.headers

    # Allowed dev origin passes CORS preflight cleanly
    allowed_origin = config.ALLOWED_ORIGINS[0]
    res_ok = client.options(
        "/api/health",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res_ok.status_code == 200
    assert res_ok.headers.get("access-control-allow-origin") == allowed_origin


def test_extract_client_ip_respects_trusted_proxy_hops(monkeypatch: pytest.MonkeyPatch):
    def _make_request(xff: str, socket_host: str = "10.0.0.5") -> Request:
        headers = [(b"x-forwarded-for", xff.encode())] if xff else []
        return Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/health",
                "headers": headers,
                "client": (socket_host, 12345),
            }
        )

    # Spoofed left-most IP cannot impersonate arbitrary IPs when proxy appends rightmost entry
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "1")
    req = _make_request("1.2.3.4, 198.51.100.77")
    assert extract_client_ip(req) == "198.51.100.77"

    # Multi-proxy setup takes Nth from right
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "2")
    req_two = _make_request("9.9.9.9, 198.51.100.88, 10.20.30.40")
    assert extract_client_ip(req_two) == "198.51.100.88"

    # TRUSTED_PROXY_COUNT=0 ignores proxy headers entirely and uses socket host
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "0")
    assert extract_client_ip(req) == "10.0.0.5"


def test_request_body_size_limit_returns_413_json(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEMO_MAX_REQUEST_BODY_BYTES", "2048")
    oversized_body = b"x" * 4096

    res = client.post(
        "/api/audit",
        content=oversized_body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res.status_code == 413
    assert "detail" in res.json()


def test_request_timeout_middleware_returns_504_json(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEMO_REQUEST_TIMEOUT_SECONDS", "0.05")

    slow_path = "/api/__test_slow_timeout"
    if not any(r.path == slow_path for r in app.routes):
        tmp_router = APIRouter()

        @tmp_router.get(slow_path)
        async def _slow():
            await asyncio.sleep(0.25)
            return {"ok": True}

        app.include_router(tmp_router)

    res = client.get(slow_path)
    assert res.status_code == 504
    assert res.json()["detail"] == "Request timed out. Please retry shortly."


def test_max_files_limit_and_reaudit_protections(
    client: TestClient, dirty_packet_v1, monkeypatch: pytest.MonkeyPatch
):
    audit = run_deterministic_audit(dirty_packet_v1)
    stored = session_store.create_or_replace_session(
        audit,
        owner_id="sandbox_reaudit_prot",
        files={"po": b"%PDF-1.4\n", "mock": False},
    )
    sup_token = stored.supplier_token

    # 1. >3 files rejected on /api/audit
    res_too_many = client.post(
        "/api/audit",
        files=[
            ("po_pdf", ("po.pdf", _valid_pdf(), "application/pdf")),
            ("inv_pdf", ("inv.pdf", _valid_pdf(), "application/pdf")),
            ("pl_pdf", ("pl.pdf", _valid_pdf(), "application/pdf")),
            ("extra_pdf", ("extra.pdf", _valid_pdf(), "application/pdf")),
        ],
        data={"mock": "true"},
        headers={"X-Workspace-Id": "sandbox_reaudit_prot"},
    )
    assert res_too_many.status_code == 400
    assert "Maximum 3 files" in res_too_many.json()["detail"]

    # 2. >3 files rejected on /api/links/{token}/re-audit
    res_reaudit_many = client.post(
        f"/api/links/{sup_token}/re-audit",
        files=[
            ("invoice_file", ("inv.pdf", _valid_pdf(), "application/pdf")),
            ("packing_list_file", ("pl.pdf", _valid_pdf(), "application/pdf")),
            ("extra1", ("e1.pdf", _valid_pdf(), "application/pdf")),
            ("extra2", ("e2.pdf", _valid_pdf(), "application/pdf")),
        ],
    )
    assert res_reaudit_many.status_code == 400
    assert "Maximum 3 files" in res_reaudit_many.json()["detail"]

    # 3. Non-PDF magic bytes rejected on re-audit
    res_bad_magic = client.post(
        f"/api/links/{sup_token}/re-audit",
        files={"invoice_file": ("inv.pdf", io.BytesIO(b"HTML_NOT_PDF"), "application/pdf")},
        data={"mock": "false"},
    )
    assert res_bad_magic.status_code == 400

    # 4. Kill switch blocks real re-audit (503)
    monkeypatch.setenv("DEMO_UPLOADS_ENABLED", "false")
    res_kill = client.post(
        f"/api/links/{sup_token}/re-audit",
        files={"invoice_file": ("custom_inv.pdf", _valid_pdf(), "application/pdf")},
        data={"mock": "false"},
    )
    assert res_kill.status_code == 503
    assert "disabled" in res_kill.json()["detail"].lower()

    # 5. Rate limiter blocks re-audit after hourly limit (429)
    import app.api.routes as routes_module
    from app.services.extractor import build_mock_packet

    monkeypatch.setattr(
        routes_module,
        "extract_shipment_packet",
        lambda po_bytes=None, inv_bytes=None, pl_bytes=None, model=None, locked_po=None: build_mock_packet(),
    )
    monkeypatch.setenv("DEMO_UPLOADS_ENABLED", "true")
    monkeypatch.setenv("DEMO_RATE_LIMIT_HOURLY", "1")
    r1 = client.post(
        f"/api/links/{sup_token}/re-audit",
        files={"invoice_file": ("custom_inv.pdf", _valid_pdf(), "application/pdf")},
        data={"mock": "false"},
        headers={"X-Forwarded-For": "198.51.100.21"},
    )
    assert r1.status_code == 200
    r2 = client.post(
        f"/api/links/{sup_token}/re-audit",
        files={"invoice_file": ("custom_inv2.pdf", _valid_pdf(), "application/pdf")},
        data={"mock": "false"},
        headers={"X-Forwarded-For": "198.51.100.21"},
    )
    assert r2.status_code == 429


def test_constant_time_token_comparison_and_uniform_404_on_patch(
    client: TestClient, dirty_packet_v1
):
    audit = run_deterministic_audit(dirty_packet_v1)
    stored = session_store.create_or_replace_session(
        audit,
        owner_id="sandbox_ct_token_test",
    )
    sup_tok = stored.supplier_token
    # Entropy >= 128 bits (sup_ + >=40 base64url chars => ~256 bits)
    assert len(sup_tok.removeprefix("sup_")) >= 32

    with patch("app.services.session_store.hmac.compare_digest", wraps=hmac.compare_digest) as spy:
        found = session_store.get_session_by_supplier_token(sup_tok)
        assert found is not None
        assert spy.called

    # Revoke link and check uniform 404 across GET, POST re-audit, and PATCH
    session_store.rotate_magic_link(token=stored.session_token, owner_id="sandbox_ct_token_test", revoke=True)

    r_unknown = client.get("/api/links/sup_unknown_abc123")
    r_revoked = client.get(f"/api/links/{sup_tok}")
    r_patch_revoked = client.patch(
        f"/api/links/{sup_tok}/discrepancies/DISC-CARTONS",
        json={"resolution_state": "REVISION_REQUESTED", "actor_role": "SUPPLIER_PORTAL"},
    )
    r_patch_unknown = client.patch(
        "/api/links/sup_unknown_abc123/discrepancies/DISC-CARTONS",
        json={"resolution_state": "REVISION_REQUESTED", "actor_role": "SUPPLIER_PORTAL"},
    )

    assert r_unknown.status_code == 404
    assert r_revoked.status_code == 404
    assert r_patch_revoked.status_code == 404
    assert r_patch_unknown.status_code == 404
    assert r_unknown.json() == r_revoked.json() == r_patch_revoked.json() == r_patch_unknown.json()
    assert "sup_unknown_abc123" not in r_unknown.text
    assert sup_tok not in r_revoked.text


def test_generic_500_error_hides_exception_details_and_logs_redact_tokens(
    client: TestClient, caplog: pytest.LogCaptureFixture
):
    secret_tok = f"sup_{secrets.token_urlsafe(24)}"
    assert redact_token(secret_tok) == f"{secret_tok[:4]}***"
    assert secret_tok not in redact_tokens_in_text(f"GET /api/links/{secret_tok}")
    assert f"{secret_tok[:4]}***" in redact_tokens_in_text(f"GET /api/links/{secret_tok}")
    assert secret_tok not in redact_tokens_in_text(f"GET /upload/{secret_tok}")

    with caplog.at_level(logging.INFO, logger="portgate"):
        client.get(f"/api/links/{secret_tok}")

    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_tok not in combined_logs

    # Direct check of unhandled exception handler: no exception type or message leaked
    async def _call_err():
        req = Request({"type": "http", "method": "GET", "path": f"/api/links/{secret_tok}", "headers": []})
        return await unhandled_exception_handler(req, RuntimeError("SUPER_SECRET_DB_CONN_STRING"))

    resp = asyncio.run(_call_err())
    assert resp.status_code == 500
    body_text = resp.body.decode()
    assert "SUPER_SECRET_DB_CONN_STRING" not in body_text
    assert "RuntimeError" not in body_text
    assert "Internal server error" in body_text
