"""
tests/test_security_and_demo.py — Security, Cost Protection, Isolation, and Accuracy Tests.
"""

from __future__ import annotations

import copy
import hashlib
import io
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.schemas.domain import ShipmentPacket
from app.schemas.extraction import ExtractedInvLine, ExtractedMetadata, ExtractedPLLine, ExtractedPOLine, ExtractedShipmentPacket
from app.services.linter import run_deterministic_audit
from app.services.session_store import session_store


def _pdf_bytes(extra: bytes = b"") -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + extra + b"\n%%EOF"


def _make_multipage_pdf(pages: int) -> bytes:
    page_objs = b"\n".join(
        f"{i + 2} 0 obj\n<< /Type /Page /Parent 1 0 R >>\nendobj".encode()
        for i in range(pages)
    )
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Pages /Count " + str(pages).encode() + b" >>\nendobj\n" + page_objs + b"\n%%EOF"


def test_p0_1_rejects_oversize_wrong_type_and_excess_pages(client: TestClient):
    ws = "sandbox_p0_limits"
    valid = ("doc.pdf", io.BytesIO(_pdf_bytes()), "application/pdf")

    # 1. Oversize > 3 MB -> 413
    oversize_bytes = _pdf_bytes(b"A" * (3 * 1024 * 1024 + 64))
    res_big = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(oversize_bytes), "application/pdf"),
            "inv_pdf": valid,
            "pl_pdf": valid,
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": ws},
    )
    assert res_big.status_code == 413
    assert "3 mb" in res_big.json()["detail"].lower()

    # 2. Wrong extension / content type -> 400
    res_ext = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.txt", io.BytesIO(_pdf_bytes()), "text/plain"),
            "inv_pdf": valid,
            "pl_pdf": valid,
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": ws},
    )
    assert res_ext.status_code == 400

    # 3. Exceeds 10 pages -> 400
    eleven_page_pdf = _make_multipage_pdf(11)
    res_pages = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(eleven_page_pdf), "application/pdf"),
            "inv_pdf": valid,
            "pl_pdf": valid,
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": ws},
    )
    assert res_pages.status_code == 400
    assert "10-page" in res_pages.json()["detail"].lower()

    # 4. Also enforced on supplier re-audit route
    from app.services.extractor import build_mock_packet, extracted_to_shipment_packet

    stored = session_store.create_or_replace_session(
        run_deterministic_audit(extracted_to_shipment_packet(build_mock_packet())),
        owner_id=ws,
    )
    sup_tok = stored.supplier_token
    res_sup_big = client.post(
        f"/api/links/{sup_tok}/re-audit",
        files={"invoice_file": ("inv.pdf", io.BytesIO(oversize_bytes), "application/pdf")},
        data={"mock": "false"},
    )
    assert res_sup_big.status_code == 413


def test_p0_1_rate_limit_429_and_global_daily_cap(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DEMO_RATE_LIMIT_HOURLY", "5")
    monkeypatch.setenv("DEMO_RATE_LIMIT_DAILY", "15")
    monkeypatch.setenv("DEMO_DAILY_EXTRACTION_CAP", "100")

    ws = "sandbox_rate_limit_test"
    for i in range(5):
        res = client.post(
            "/api/audit",
            files={
                "po_pdf": ("po.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
                "inv_pdf": ("inv.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
                "pl_pdf": ("pl.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            },
            data={"mock": "false"},
            headers={"X-Workspace-Id": ws, "X-Forwarded-For": "203.0.113.10"},
        )
        assert res.status_code == 200, f"Call {i+1} failed: {res.text}"

    # 6th call in same hour -> 429
    res_429 = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "inv_pdf": ("inv.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "pl_pdf": ("pl.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": ws, "X-Forwarded-For": "203.0.113.10"},
    )
    assert res_429.status_code == 429
    assert "limit" in res_429.json()["detail"].lower()

    # Global daily cap test with fresh visitor & IP
    monkeypatch.setenv("DEMO_DAILY_EXTRACTION_CAP", "5")
    res_cap = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "inv_pdf": ("inv.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "pl_pdf": ("pl.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": "sandbox_other_visitor", "X-Forwarded-For": "203.0.113.99"},
    )
    assert res_cap.status_code == 429
    assert "daily demo extraction capacity" in res_cap.json()["detail"].lower()


def test_p0_1_kill_switch_blocks_live_uploads_but_keeps_samples_working(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("DEMO_UPLOADS_ENABLED", "false")

    # Real upload -> 503
    res_blocked = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "inv_pdf": ("inv.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "pl_pdf": ("pl.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
        },
        data={"mock": "false"},
        headers={"X-Workspace-Id": "sandbox_killswitch"},
    )
    assert res_blocked.status_code == 503
    assert "disabled" in res_blocked.json()["detail"].lower()

    # Sample workspace seeding & mock=true remain operational and never call AI
    res_sample = client.get("/api/shipments", headers={"X-Workspace-Id": "sandbox_killswitch"})
    assert res_sample.status_code == 200
    assert len(res_sample.json()) >= 1

    res_mock = client.post(
        "/api/audit",
        files={
            "po_pdf": ("po.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "inv_pdf": ("inv.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
            "pl_pdf": ("pl.pdf", io.BytesIO(_pdf_bytes()), "application/pdf"),
        },
        data={"mock": "true"},
        headers={"X-Workspace-Id": "sandbox_killswitch"},
    )
    assert res_mock.status_code == 200


def test_p0_2_24h_auto_delete_purges_old_sessions(clean_packet: ShipmentPacket):
    audit = run_deterministic_audit(clean_packet)
    stored = session_store.create_or_replace_session(
        audit,
        owner_id="sandbox_ttl_test",
        files={"po": b"%PDF old", "inv": b"%PDF old", "pl": b"%PDF old"},
    )
    tok = stored.session_token

    # Age session to 25 hours ago
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    session_store._sessions[tok].updated_at = old_ts
    session_store._files[tok]["_stored_at"] = old_ts

    purged = session_store.purge_expired_sessions(retention_hours=24)
    assert purged >= 1
    assert session_store.get_session(tok) is None
    assert tok not in session_store._files


def test_p0_3_workspace_isolation_across_visitors(client: TestClient, clean_packet: ShipmentPacket):
    audit = run_deterministic_audit(clean_packet)
    stored_a = session_store.create_or_replace_session(audit, owner_id="sandbox_visitor_A")
    tok_a = stored_a.session_token

    # Visitor B listing shipments does NOT see Visitor A's uploaded shipment
    res_list_b = client.get("/api/shipments", headers={"X-Workspace-Id": "sandbox_visitor_B"})
    assert res_list_b.status_code == 200
    tokens_b = [s["session_token"] for s in res_list_b.json()]
    assert tok_a not in tokens_b

    # Visitor B fetching Visitor A's shipment directly -> 404
    res_get_b = client.get(f"/api/shipments/{tok_a}", headers={"X-Workspace-Id": "sandbox_visitor_B"})
    assert res_get_b.status_code == 404

    # Visitor A fetching own shipment -> 200
    res_get_a = client.get(f"/api/shipments/{tok_a}", headers={"X-Workspace-Id": "sandbox_visitor_A"})
    assert res_get_a.status_code == 200


def test_p1_1_supplier_token_stored_hashed_and_get_has_no_side_effects(
    client: TestClient, dirty_packet_v1: ShipmentPacket
):
    audit = run_deterministic_audit(dirty_packet_v1)
    stored = session_store.create_or_replace_session(audit, owner_id="sandbox_hash_test")
    sup_tok = stored.supplier_token
    assert sup_tok and sup_tok.startswith("sup_") and len(sup_tok) >= 40

    # Stored session must contain SHA-256 hash, NEVER raw supplier_token
    raw_stored = session_store._sessions[stored.session_token]
    assert raw_stored.supplier_token is None
    assert raw_stored.supplier_token_hash == hashlib.sha256(sup_tok.encode()).hexdigest()

    # GET /api/links/{token} works with raw token, returns sanitized payload without hash, and does not mutate state
    before_dump = raw_stored.model_dump(mode="json")
    res = client.get(f"/api/links/{sup_tok}")
    assert res.status_code == 200
    body = res.json()
    assert body.get("supplier_token_hash") is None
    assert body.get("supplier_token") is None
    after_dump = session_store._sessions[stored.session_token].model_dump(mode="json")
    assert before_dump == after_dump

    # /api/health exposes boolean rate-limit store flag without secrets
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert isinstance(health_res.json().get("upstash_redis_configured"), bool)

    # Passing the hash itself to /api/links/{hash} must return 404
    assert client.get(f"/api/links/{raw_stored.supplier_token_hash}").status_code == 404


def test_p1_2_lut_arn_rules_and_fail_closed_extraction_check(
    client: TestClient, clean_packet: ShipmentPacket
):
    # 1. Missing LUT ARN cannot be escalated to broker, and requires explicit reason for sign-off
    pkt_lut = copy.deepcopy(clean_packet)
    pkt_lut.commercial_invoice.lut_arn_number = ""
    audit_lut = run_deterministic_audit(pkt_lut)
    stored = session_store.create_or_replace_session(audit_lut, owner_id="sandbox_lut_test")
    tok = stored.session_token

    res_esc = client.patch(
        f"/api/links/{tok}/discrepancies/DISC-LUT-ARN",
        json={"resolution_state": "ESCALATED_TO_BROKER", "actor_role": "BUYER_WORKBENCH"},
        headers={"X-Workspace-Id": "sandbox_lut_test"},
    )
    assert res_esc.status_code == 400

    res_no_reason = client.patch(
        f"/api/links/{tok}/discrepancies/DISC-LUT-ARN",
        json={"resolution_state": "ACCEPTED_EXCEPTION", "resolution_note": "   ", "actor_role": "BUYER_WORKBENCH"},
        headers={"X-Workspace-Id": "sandbox_lut_test"},
    )
    assert res_no_reason.status_code == 400

    res_with_reason = client.patch(
        f"/api/links/{tok}/discrepancies/DISC-LUT-ARN",
        json={
            "resolution_state": "ACCEPTED_EXCEPTION",
            "resolution_reason_chip": "Supplier confirmed IGST / ARN offline",
            "resolution_note": "Confirmed ARN AD240426009182Z via signed email",
            "actor_role": "BUYER_WORKBENCH",
        },
        headers={"X-Workspace-Id": "sandbox_lut_test"},
    )
    assert res_with_reason.status_code == 200
    assert res_with_reason.json()["summary"]["status"] == "CLEARED_WITH_EXCEPTIONS"

    # 2. Fail-closed extraction check: any low_confidence_field blocks Docs Reconciled
    pkt_review = copy.deepcopy(clean_packet)
    pkt_review.commercial_invoice.invoice_number = "INV-UNKNOWN"
    audit_review = run_deterministic_audit(pkt_review)
    assert len(audit_review.low_confidence_fields) > 0
    assert audit_review.summary.status == "ACTION_REQUIRED"


def test_p1_2_port_and_city_consistency_not_hardcoded_to_uslax():
    from app.services.extractor import extracted_to_shipment_packet
    from app.services.serializer import build_audit_response
    from app.services.linter import run_deterministic_lint

    extracted = ExtractedShipmentPacket(
        metadata=ExtractedMetadata(
            po_number="PO-NY-100",
            invoice_no="INV-NY-100",
            packing_list_no="PL-NY-100",
            exporter_name="Bharat Auto Components Pvt. Ltd.",
            exporter_gstin="24AABCB1234C1Z1",
            exporter_lut_arn="AD240426009999Z",
            importer_name="East Coast Auto Supply Inc.",
            importer_city_state="Newark, NJ",
            port_of_loading="INMUN1",
            port_of_discharge="USNYC",
            incoterm="FOB Mundra",
            po_incoterm="FOB Mundra",
            total_cartons_declared=10,
            total_cartons=10,
        ),
        po_lines=[ExtractedPOLine(sku="AUTO-BRK-1", desc="Cast Iron Brake Rotor Assembly", hts="8708.30.5030", qty=100, open=100, price=20.0)],
        inv_lines=[ExtractedInvLine(desc="Cast Iron Brake Rotor Assembly", hsn="8708.30.00", qty=100, rate=20.0, line_total=2000.0, net_wt_kg=400.0, gross_wt_kg=420.0, ctns=10)],
        pl_lines=[ExtractedPLLine(desc="Cast Iron Brake Rotor Assembly", ctns=10, net_wt_kg=400.0, gross_wt_kg=420.0)],
    )
    pkt = extracted_to_shipment_packet(extracted)
    findings, passed = run_deterministic_lint(pkt)
    res = build_audit_response(pkt, findings, passed)
    assert res.metadata["port_of_discharge"] == "USNYC"
    assert res.metadata["importer_city_state"] == "Newark, NJ"
    assert res.packet.corridor == "INMUN1 -> USNYC"
