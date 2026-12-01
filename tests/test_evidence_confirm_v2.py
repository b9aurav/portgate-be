"""
tests/test_evidence_confirm_v2.py — Automated tests for:
- Part A: Verbatim pypdfium2 evidence verification, scanned PDFs, deterministic rule->evidence mapping, portgate_summary
- Part B: Human review gate text, POST /confirm-match endpoint + audit log, DISC-PARTNO-MISSING
- Part C: MOCK_EXTRACTION v1->v2 PDF flow (Shreeji & Packet 1), production safety guard, simulation v2 VERIFIED_CLEAN
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from fpdf import FPDF

from app.config import is_mock_extraction_enabled
from app.schemas.extraction import ExtractedShipmentPacket
from app.services.extractor import (
    build_mock_packet,
    extracted_to_shipment_packet,
    verify_packet_evidence_against_pdfs,
)
from app.services.linter import run_deterministic_audit, run_deterministic_lint
from app.services.session_store import session_store


SHREEJI_DIR = Path(__file__).resolve().parent / "fixtures" / "shreeji_v1"
PACKET1_DIR = Path(__file__).resolve().parent / "fixtures" / "packet1_V1"


def _make_blank_pdf_bytes() -> bytes:
    """Create a 1-page PDF with zero text layer (simulates a scanned/image-only PDF)."""
    pdf = FPDF()
    pdf.add_page()
    raw = pdf.output()
    return bytes(raw)


def test_part_a_pdf_evidence_verification_and_scanned_fallback():
    extracted = build_mock_packet()
    packet = extracted_to_shipment_packet(extracted, portgate_id="SHP-VER-01", is_demo_fixture=False)

    # Inject a synthetic PortGate sentence onto evidence_snippets and verify it is stripped
    packet.evidence_snippets.append(
        packet.evidence_snippets[0].model_copy(
            update={
                "field": "metadata.fake_note",
                "snippet": "Line 3 net weight 680.0 kg exceeds gross weight 620.0 kg (Synthetic).",
                "doc": "inv",
                "page": 1,
            }
        )
    )

    po_bytes = (SHREEJI_DIR / "test_po.pdf").read_bytes()
    inv_bytes = (SHREEJI_DIR / "test_tally_inv.pdf").read_bytes()
    pl_bytes = (SHREEJI_DIR / "test_pl.pdf").read_bytes()

    verify_packet_evidence_against_pdfs(packet, po_bytes=po_bytes, inv_bytes=inv_bytes, pl_bytes=pl_bytes)
    assert packet.scanned_documents == []
    assert all("Synthetic" not in ev.snippet for ev in packet.evidence_snippets)
    assert all(ev.verified is True for ev in packet.evidence_snippets)
    assert len(packet.evidence_snippets) >= 12

    # Blank/scanned PDFs -> empty evidence for scanned docs and scanned_documents flagged
    blank_pdf = _make_blank_pdf_bytes()
    pkt_scanned = extracted_to_shipment_packet(extracted, portgate_id="SHP-SCAN-01", is_demo_fixture=False)
    verify_packet_evidence_against_pdfs(pkt_scanned, po_bytes=blank_pdf, inv_bytes=blank_pdf, pl_bytes=blank_pdf)
    assert pkt_scanned.evidence_snippets == []
    assert set(pkt_scanned.scanned_documents) == {"po", "inv", "pl"}


def test_part_a_shreeji_finding_to_evidence_mapping_exact():
    extracted = build_mock_packet()
    packet = extracted_to_shipment_packet(extracted, portgate_id="SHP-MAP-01", is_demo_fixture=True)
    po_bytes = (SHREEJI_DIR / "test_po.pdf").read_bytes()
    inv_bytes = (SHREEJI_DIR / "test_tally_inv.pdf").read_bytes()
    pl_bytes = (SHREEJI_DIR / "test_pl.pdf").read_bytes()
    verify_packet_evidence_against_pdfs(packet, po_bytes=po_bytes, inv_bytes=inv_bytes, pl_bytes=pl_bytes)

    audit = run_deterministic_audit(packet, session_token="shp_map_check", revision_number=1)
    by_id = {d.id: d for d in audit.discrepancies}

    # DISC-WEIGHT-INV cites Inv Line 3 weight row (680 / 620), NOT total row 1470
    wi_snips = " | ".join(ev.snippet for ev in by_id["DISC-WEIGHT-INV"].evidence)
    assert "680.00" in wi_snips and "620.00" in wi_snips
    assert "1470.00" not in wi_snips

    # DISC-WEIGHT-XDOC cites both Inv Line 3 and PL Line 3 weight rows
    wx_snips = " | ".join(ev.snippet for ev in by_id["DISC-WEIGHT-XDOC"].evidence)
    assert "680.00" in wx_snips
    assert "580.00" in wx_snips

    # DISC-CARTONS cites totals + Line 3 carton rows
    ct_snips = " | ".join(ev.snippet for ev in by_id["DISC-CARTONS"].evidence)
    assert "100" in ct_snips and "108" in ct_snips

    # DISC-PRICE-2 cites Inv Line 2 and PO Line 2 (NOT Line 1)
    pr_snips = " | ".join(ev.snippet for ev in by_id["DISC-PRICE-2"].evidence)
    assert "6.40" in pr_snips
    assert "PCR-W-POLO-WHT-M" in pr_snips
    assert "PCR-M-TEE-NVY-L" not in pr_snips

    # DISC-PL-NOQTY cites PL table header row
    pl_snips = " | ".join(ev.snippet for ev in by_id["DISC-PL-NOQTY"].evidence)
    assert "Cartons (CTNS)" in pl_snips

    # PortGate explanatory summary is present on every finding separately from evidence
    assert all(bool(d.portgate_summary) for d in audit.discrepancies)


def test_part_b_human_review_text_and_confirm_match_clears_gate(client: TestClient):
    extracted = build_mock_packet()
    pkt = extracted_to_shipment_packet(extracted, portgate_id="SHP-CONF-01", is_demo_fixture=False)
    audit_v1 = run_deterministic_audit(pkt, revision_number=1)

    # All 3 lines lack invoice part numbers -> 3 line-match review cards with human B1 text (no raw enums)
    assert len(audit_v1.review_fields) == 3
    for rf in audit_v1.review_fields:
        assert "REVIEW_REQUIRED" not in rf.reason
        assert "UNMATCHED" not in rf.reason
        assert "Needs your confirmation:" in rf.reason
        assert rf.can_confirm_match is True
        assert len(rf.match_options) == 3

    stored = session_store.create_or_replace_session(audit_v1, owner_id="sandbox_confirm_test")
    headers = {"X-Workspace-Id": "sandbox_confirm_test"}

    # Confirm match for Invoice Lines 1, 2, 3 via POST /api/shipments/{token}/confirm-match
    for line_no in (1, 2, 3):
        resp = client.post(
            f"/api/shipments/{stored.session_token}/confirm-match",
            headers=headers,
            json={
                "invoice_line_no": line_no,
                "po_line_no": line_no,
                "reason_chip": "Same item, supplier omits part number",
            },
        )
        assert resp.status_code == 200
        updated = resp.json()

    # Review gate clears after all 3 lines are confirmed, and decision trail records Buyer actions
    assert updated["review_fields"] == []
    assert len(updated["confirmed_line_matches"]) == 3
    confirm_events = [e for e in updated["decision_trail"] if e["action"] == "CONFIRM_MATCH"]
    assert len(confirm_events) == 3
    assert all(e["actor_name"] == "Buyer" for e in confirm_events)

    # Re-assigning line 1 to PO line 2 changes the match deterministically, then back to 1
    r_switch = client.post(
        f"/api/shipments/{stored.session_token}/confirm-match",
        headers=headers,
        json={"invoice_line_no": 1, "po_line_no": 2},
    )
    assert r_switch.status_code == 200
    assert r_switch.json()["inv_lines"][0]["po_line_ref"] == 2


def test_part_b_unconfirmed_matches_block_verified_clean_even_when_zero_discrepancies():
    # Take clean Shreeji v2, but strip inv part_numbers AND set all quantities/weights/HSN valid -> 0 conflicts,
    # yet line matches lack buyer part numbers so DISC-PARTNO-MISSING + unconfirmed gate keep status ACTION_REQUIRED
    rev = ExtractedShipmentPacket.model_validate(
        json.loads((SHREEJI_DIR / "golden_revised_extraction.json").read_text(encoding="utf-8"))
    )
    for it in rev.inv_lines:
        it.part_number = None
    pkt = extracted_to_shipment_packet(rev, portgate_id="SHP-GATE-01", is_demo_fixture=False)
    audit = run_deterministic_audit(pkt, session_token="shp_gate_01")

    assert audit.summary.status == "ACTION_REQUIRED"
    assert len(audit.review_fields) == 3
    assert any(d.id == "DISC-PARTNO-MISSING" for d in audit.discrepancies)


def test_part_c_mock_extraction_v1_to_v2_pdf_upload_reaches_verified_clean(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("MOCK_EXTRACTION", "true")
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    monkeypatch.delenv("NODE_ENV", raising=False)
    assert is_mock_extraction_enabled() is True

    po_pdf = (SHREEJI_DIR / "test_po.pdf").read_bytes()
    inv_v1 = (SHREEJI_DIR / "test_tally_inv.pdf").read_bytes()
    pl_v1 = (SHREEJI_DIR / "test_pl.pdf").read_bytes()
    inv_v2 = (SHREEJI_DIR / "test_tally_inv_v2.pdf").read_bytes()
    pl_v2 = (SHREEJI_DIR / "test_pl_v2.pdf").read_bytes()

    headers = {"X-Workspace-Id": "sandbox_mock_v1_v2"}
    r_v1 = client.post(
        "/api/audit",
        headers=headers,
        files={
            "po_pdf": ("test_po.pdf", po_pdf, "application/pdf"),
            "inv_pdf": ("test_tally_inv.pdf", inv_v1, "application/pdf"),
            "pl_pdf": ("test_pl.pdf", pl_v1, "application/pdf"),
        },
    )
    assert r_v1.status_code == 200
    d_v1 = r_v1.json()
    assert d_v1["summary"]["status"] == "ACTION_REQUIRED"
    assert d_v1["summary"]["deterministic_conflicts"] == 3
    assert d_v1["summary"]["commercial_variances"] == 2
    assert d_v1["summary"]["compliance_advisories"] == 3
    assert len(d_v1["review_fields"]) == 3

    # Upload revised v2 PDFs via supplier portal token
    sup_tok = d_v1["supplier_token"]
    assert sup_tok
    r_v2 = client.post(
        f"/api/links/{sup_tok}/re-audit",
        files={
            "invoice_file": ("test_tally_inv_v2.pdf", inv_v2, "application/pdf"),
            "packing_list_file": ("test_pl_v2.pdf", pl_v2, "application/pdf"),
        },
    )
    assert r_v2.status_code == 200
    d_v2 = r_v2.json()
    assert d_v2["revision_number"] == 2
    assert d_v2["summary"]["unresolved_count"] == 0
    assert d_v2["review_fields"] == []
    assert d_v2["summary"]["status"] == "VERIFIED_CLEAN"
    assert all(d["resolution_state"] == "CLEARED_BY_REVISION" for d in d_v2["discrepancies"])
    assert len(d_v2["auto_resolved_in_latest_rev"]) == 8
    # Standalone v2 lint yields 0 discrepancies (RULE-V06 does NOT flag 2050 * 6.00 = 12300.00)
    from app.services.extractor import extract_mock_packet_from_pdfs
    standalone_v2 = run_deterministic_audit(
        extracted_to_shipment_packet(
            extract_mock_packet_from_pdfs(po_pdf, inv_v2, pl_v2),
            portgate_id="SHP-V2-DIRECT",
            is_demo_fixture=False,
        )
    )
    assert standalone_v2.discrepancies == []
    assert standalone_v2.summary.total_findings == 0
    assert standalone_v2.summary.status == "VERIFIED_CLEAN"
    assert not any(d.rule_id == "RULE-V06-LINE-TOTAL-VS-PO" for d in standalone_v2.discrepancies)


def test_part_c_mock_extraction_ignored_in_production(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MOCK_EXTRACTION", "true")
    for env_key in ("ENVIRONMENT", "VERCEL_ENV", "NODE_ENV"):
        monkeypatch.setenv(env_key, "production")
        assert is_mock_extraction_enabled() is False
        monkeypatch.delenv(env_key, raising=False)


def test_part_c_packet1_v1_to_v2_reaches_verified_clean(client: TestClient):
    v1_raw = ExtractedShipmentPacket.model_validate(
        json.loads((PACKET1_DIR / "golden_extraction.json").read_text(encoding="utf-8"))
    )
    v2_raw = ExtractedShipmentPacket.model_validate(
        json.loads((PACKET1_DIR / "golden_revised_extraction.json").read_text(encoding="utf-8"))
    )

    p1_v1 = extracted_to_shipment_packet(v1_raw, portgate_id="SHP-PKT1-01", is_demo_fixture=False)
    a_v1 = run_deterministic_audit(p1_v1, revision_number=1)
    assert a_v1.summary.status == "ACTION_REQUIRED"
    assert a_v1.summary.unresolved_count >= 5

    stored = session_store.create_or_replace_session(a_v1, owner_id="sandbox_pkt1_v2")
    p1_v2 = extracted_to_shipment_packet(v2_raw, portgate_id="SHP-PKT1-01", is_demo_fixture=False)
    a_v2 = run_deterministic_audit(p1_v2, session_token=stored.session_token, revision_number=2)
    res = session_store.update_session_reaudit(
        token=stored.session_token,
        new_audit=a_v2,
        is_simulated=False,
    )
    assert res is not None
    assert res.revision_number == 2
    assert res.summary.unresolved_count == 0
    assert res.summary.status == "VERIFIED_CLEAN"


def test_portgate_id_never_leaks_session_or_supplier_token(client: TestClient):
    """
    Seeded workspaces and simulated revisions must keep a human display PortGate ID
    (never exposing the raw shp_/sup_ link token in portgate_id or metadata).
    """
    owner = "sandbox_pgid_noleak"
    session_store.ensure_workspace_seeded(owner)
    listed = client.get("/api/shipments", headers={"X-Workspace-Id": owner})
    assert listed.status_code == 200
    seed_tok = listed.json()[0]["session_token"]

    fetched_v1 = client.get(f"/api/shipments/{seed_tok}", headers={"X-Workspace-Id": owner}).json()
    assert not fetched_v1["portgate_id"].startswith("shp_")
    assert not fetched_v1["metadata"]["portgate_id"].startswith("shp_")
    assert fetched_v1["portgate_id"].startswith("SHP-2026-")

    # Create mock demo session with explicit display ID SHP-2026-2020 and run simulated revision
    extracted = build_mock_packet()
    pkt = extracted_to_shipment_packet(extracted, portgate_id="SHP-2026-2020", is_demo_fixture=True)
    audit = run_deterministic_audit(pkt, revision_number=1)
    stored = session_store.create_or_replace_session(audit, owner_id=f"{owner}_sim")
    assert stored.portgate_id == "SHP-2026-2020"

    sim_res = client.post(f"/api/links/{stored.supplier_token}/simulate-revision")
    assert sim_res.status_code == 200
    sim_data = sim_res.json()
    assert sim_data["portgate_id"] == "SHP-2026-2020"
    assert sim_data["metadata"]["portgate_id"] == "SHP-2026-2020"
    assert sim_data["packet"]["portgate_id"] == "SHP-2026-2020"
    assert not sim_data["portgate_id"].startswith("shp_")

    # Verify buyer and supplier fetches keep SHP-2026-2020 without leaking shp_/sup_
    buyer_after = client.get(
        f"/api/shipments/{stored.session_token}",
        headers={"X-Workspace-Id": f"{owner}_sim"},
    ).json()
    supplier_after = client.get(f"/api/links/{stored.supplier_token}").json()
    assert buyer_after["portgate_id"] == "SHP-2026-2020"
    assert supplier_after["portgate_id"] == "SHP-2026-2020"

    # Even if a legacy record stored shp_... as packet.portgate_id, sanitization strips it
    raw_stored = session_store._get_raw_session_internal(stored.session_token)
    assert raw_stored is not None
    raw_stored.portgate_id = stored.session_token
    raw_stored.metadata["portgate_id"] = stored.session_token
    if raw_stored.packet is not None:
        raw_stored.packet.portgate_id = stored.session_token
    cleaned = session_store.get_session(stored.session_token)
    assert cleaned is not None
    assert not cleaned.portgate_id.startswith("shp_")
    assert not str(cleaned.metadata.get("portgate_id", "")).startswith("shp_")
