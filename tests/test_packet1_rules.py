"""
tests/test_packet1_rules.py — Automated tests for Packet 1 extraction golden fixture,
ordered matching, fail-closed checks, additive rules B1-B10, D1 workspace isolation,
and D2 API docs gating. Never calls live Gemini or real Supabase.
"""

from __future__ import annotations

import copy
import importlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.schemas.extraction import ExtractedShipmentPacket
from app.services.extractor import extracted_to_shipment_packet
from app.services.linter import run_deterministic_audit, run_deterministic_lint


GOLDEN_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "packet1_V1" / "golden_extraction.json"
)


def _load_packet1_extracted() -> ExtractedShipmentPacket:
    raw = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    return ExtractedShipmentPacket.model_validate(raw)


def test_packet1_golden_audit_findings_and_extracted_only_facts(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("COPIED_PRIOR_DESC_RULE_ENABLED", raising=False)
    extracted = _load_packet1_extracted()
    packet = extracted_to_shipment_packet(extracted, tolerance_pct=5.0, shipment_id="SHP-PKT1-TEST")
    audit = run_deterministic_audit(packet, session_token="shp_pkt1_test", revision_number=1)

    by_id = {d.id: d for d in audit.discrepancies}
    by_rule = {d.rule_id: d for d in audit.discrepancies}

    # Verify all expected findings on Packet 1
    expected_ids = {
        "DISC-CARTONS",
        "DISC-WEIGHT-INV",
        "DISC-PRICE-1",
        "DISC-OVERSHIP-1",
        "DISC-VALUE-1",
        "DISC-INCOTERM",
        "DISC-HS-1",
        "DISC-CIF-FREIGHT",
        "DISC-AMENDMENT-REF",
        "DISC-PACKING-CONFIG",
        "DISC-REQUIRED-DOCS",
        "DISC-LUT-ARN",
        "DISC-DESC-VAGUE-1",
    }
    assert expected_ids.issubset(set(by_id.keys())), f"Missing: {expected_ids - set(by_id.keys())}"
    assert "DISC-COPIED-DESC" not in by_id  # B10 off by default

    # B1: Overshipment when no_overshipment_allowed=True
    ov = by_id["DISC-OVERSHIP-1"]
    assert ov.rule_id == "RULE-V05-PO-OVERSHIPMENT"
    assert ov.category == "COMMERCIAL_VARIANCE"
    assert ov.severity == "CRITICAL"
    assert "11,400" in ov.description and "10,000" in ov.description
    assert "+1,400" in ov.description and "+14.0%" in ov.description

    # B2 / A6: Price compared against approved amendment $12.75 (+3.9%), citing base $12.50 (+6.0%)
    pr = by_id["DISC-PRICE-1"]
    assert pr.severity == "CRITICAL"
    assert pr.category == "COMMERCIAL_VARIANCE"
    assert "$13.25" in pr.description and "$12.75" in pr.description
    assert "+$0.50" in pr.description and "+3.9%" in pr.description
    assert "$12.50" in pr.description and "+6.0%" in pr.description

    # B3: Extended line total $151,050 vs approved $127,500 (+23,550, +18.5%) — derived from the two above
    val = by_id["DISC-VALUE-1"]
    assert val.rule_id == "RULE-V06-LINE-TOTAL-VS-PO"
    assert val.category == "COMMERCIAL_VARIANCE"
    assert val.severity == "WARNING"
    assert "derived from the two above" in val.title.lower()
    assert "151,050.00" in val.description and "127,500.00" in val.description
    assert "+$23,550.00" in val.description and "+18.5%" in val.description

    # B4: Approved amendment CCA-01 not referenced
    am = by_id["DISC-AMENDMENT-REF"]
    assert am.rule_id == "RULE-C04-AMENDMENT-NOT-REFERENCED"
    assert am.severity == "ADVISORY"
    assert "CCA-01" in am.description

    # B5: HS-6 root divergence 732619 vs 870899
    hs = by_id["DISC-HS-1"]
    assert hs.severity == "ADVISORY"
    assert "732619" in hs.title and "870899" in hs.title

    # B6: Packing config differs (56 vs 50 PCS/ctn, 204/17 = 12.0 vs 10 ctns/pallet)
    pk = by_id["DISC-PACKING-CONFIG"]
    assert pk.rule_id == "RULE-C05-PACKING-CONFIG-VS-PO"
    assert pk.severity == "ADVISORY"
    assert "56 PCS/ctn" in pk.description
    assert "12.0 (204/17) vs. PO 10" in pk.description

    # B7: CIF freight/insurance not itemized
    fr = by_id["DISC-CIF-FREIGHT"]
    assert fr.rule_id == "RULE-C06-CIF-FREIGHT-NOT-ITEMIZED"
    assert fr.severity == "ADVISORY"

    # B8: Required documents missing (bill of lading labeled typically issued after loading)
    rd = by_id["DISC-REQUIRED-DOCS"]
    assert rd.rule_id == "RULE-C07-REQUIRED-DOCS-CHECKLIST"
    assert rd.severity == "ADVISORY"
    assert (
        "Required by PO but not in this packet: certificate of origin, bill of lading (typically issued after loading)"
        in rd.description
    )

    # B9: Reworded LUT/GST treatment without assuming LUT/Bond route
    lut = by_id["DISC-LUT-ARN"]
    assert lut.category == "DETERMINISTIC_CONFLICT"
    assert lut.severity == "CRITICAL"
    assert "Invoice doesn't state the GST treatment of the export (LUT ARN or IGST paid). Only the supplier can supply this." in lut.description
    assert "indicates zero-rated" not in lut.description.lower()

    # C1 / C3: No invented USLAX, PO lines expose base + approved + part/drawing, derived MID flag set
    payload_text = audit.model_dump_json()
    assert "USLAX" not in payload_text
    assert "INMUN1" not in payload_text
    assert "Zero-Rated Export" not in payload_text
    assert audit.metadata["mid_code_derived"] is True
    assert audit.po_lines[0]["part_number"] == "RPAF-OFY-2207"
    assert audit.po_lines[0]["drawing_number"] == "DPI-TRN-2207 Rev C"
    assert audit.po_lines[0]["base_price"] == 12.5
    assert audit.po_lines[0]["price"] == 12.75
    assert audit.po_lines[0]["amendment_ref"] == "CCA-01"
    assert any(len(d.evidence) > 0 for d in audit.discrepancies)
    assert "RULE-C06-CIF-FREIGHT-NOT-ITEMIZED" in by_rule


def test_b10_copied_prior_description_flag(monkeypatch: pytest.MonkeyPatch):
    extracted = _load_packet1_extracted()
    packet = extracted_to_shipment_packet(extracted)

    monkeypatch.setenv("COPIED_PRIOR_DESC_RULE_ENABLED", "true")
    findings, _ = run_deterministic_lint(packet)
    b10 = next((f for f in findings if f.id == "DISC-COPIED-DESC"), None)
    assert b10 is not None
    assert b10.rule_id == "RULE-C08-COPIED-PRIOR-DESCRIPTION"
    assert b10.severity == "ADVISORY"


def test_fail_closed_unmatched_line_skips_price_qty_value_and_links_vague_desc():
    extracted = _load_packet1_extracted()
    extracted.inv_lines[0].part_number = "WRONG-PART-999"
    packet = extracted_to_shipment_packet(extracted)
    audit = run_deterministic_audit(packet, session_token="shp_unmatched")

    ids = {d.id for d in audit.discrepancies}
    assert "DISC-UNEXPECTED-LINE-1" in ids
    assert "DISC-UNMATCHED-TOTAL" in ids
    assert "DISC-DESC-VAGUE-1" not in ids  # A5: linked into unmatched finding, not duplicated
    assert "DISC-PRICE-1" not in ids
    assert "DISC-OVERSHIP-1" not in ids
    assert "DISC-VALUE-1" not in ids

    unmatched = next(d for d in audit.discrepancies if d.id == "DISC-UNEXPECTED-LINE-1")
    assert "Not evaluated: price, quantity and value checks need a matched line" in unmatched.description
    assert "Auto Parts" in unmatched.description and "generic" in unmatched.description.lower()
    assert audit.summary.status == "ACTION_REQUIRED"
    assert any("po_line_match" in f for f in audit.low_confidence_fields)


def test_missing_part_number_flagged_needs_review():
    extracted = _load_packet1_extracted()
    extracted.inv_lines[0].part_number = None
    packet = extracted_to_shipment_packet(extracted)
    audit = run_deterministic_audit(packet, session_token="shp_missing_part")

    assert any("part_number" in f or "match_confidence" in f for f in audit.low_confidence_fields)
    assert audit.inv_lines[0]["match_confidence"] == "REVIEW_REQUIRED"
    assert audit.summary.status == "ACTION_REQUIRED"


def test_single_line_fallback_flags_low_confidence():
    extracted = _load_packet1_extracted()
    extracted.po_lines[0].part_number = None
    extracted.po_lines[0].sku = ""
    extracted.inv_lines[0].part_number = None
    extracted.inv_lines[0].line_no = 2  # prevents line_no match, compatible forging/parts desc? Wait: make inv line match 1-line fallback:
    extracted.inv_lines[0].desc = "Steel Forgings"
    extracted.inv_lines[0].hsn = "870899"
    packet = extracted_to_shipment_packet(extracted)
    audit = run_deterministic_audit(packet, session_token="shp_single_fallback")

    assert audit.inv_lines[0]["match_method"] == "SINGLE_LINE_FALLBACK"
    assert audit.inv_lines[0]["match_confidence"] == "REVIEW_REQUIRED"
    assert any("match_confidence" in f for f in audit.low_confidence_fields)


def test_po_without_amendments_preserves_base_values():
    extracted = _load_packet1_extracted()
    extracted.metadata.po_amendments = []
    packet = extracted_to_shipment_packet(extracted)
    assert packet.buyer_po is not None
    assert packet.buyer_po.line_items[0].unit_price_usd == 12.5
    assert packet.buyer_po.line_items[0].total_usd == 125000.0
    assert packet.buyer_po.line_items[0].amendment_ref is None


def test_required_docs_strips_catchall_and_omitted_evidence_stays_empty():
    extracted = _load_packet1_extracted()
    extracted.metadata.required_documents = [
        "commercial invoice",
        "packing list",
        "certificate of origin",
        "bill of lading",
        "any export / import data required by applicable authorities",
    ]
    extracted.metadata.evidence_snippets = []  # Simulate LLM omitting evidence_snippets
    extracted.po_lines[0].source_text = None
    extracted.inv_lines[0].source_text = None
    extracted.inv_lines[0].weight_source_text = None
    extracted.pl_lines[0].source_text = None
    packet = extracted_to_shipment_packet(extracted)
    audit = run_deterministic_audit(packet, session_token="shp_fallback_ev")

    rd = next(d for d in audit.discrepancies if d.id == "DISC-REQUIRED-DOCS")
    assert "applicable authorities" not in rd.description.lower()
    assert "bill of lading (typically issued after loading)" in rd.description
    assert all(len(item.evidence) == 0 for item in audit.discrepancies)
    assert all(bool(item.portgate_summary) for item in audit.discrepancies)


def test_d1_workspace_isolation_blocks_unauthenticated_and_cross_workspace(client: TestClient):
    # Unauthenticated GET /api/shipments -> 401
    assert client.get("/api/shipments").status_code == 401
    # Explicit sandbox_default / malformed workspace -> 400
    assert client.get("/api/shipments", headers={"X-Workspace-Id": "sandbox_default"}).status_code == 400
    assert client.get("/api/shipments", headers={"X-Workspace-Id": "bad ws!"}).status_code == 400
    # Canonical bypass removed
    assert client.get("/api/shipments/shreeji-po-9921").status_code == 401
    assert client.get("/api/links/shreeji-po-9921").status_code == 404

    # Two distinct fresh workspaces get independent tokens and cannot read each other
    r_a = client.get("/api/shipments", headers={"X-Workspace-Id": "sandbox_iso_alpha"})
    r_b = client.get("/api/shipments", headers={"X-Workspace-Id": "sandbox_iso_beta"})
    assert r_a.status_code == 200 and r_b.status_code == 200
    tok_a = r_a.json()[0]["session_token"]
    tok_b = r_b.json()[0]["session_token"]
    assert tok_a != tok_b

    assert client.get(f"/api/shipments/{tok_a}", headers={"X-Workspace-Id": "sandbox_iso_beta"}).status_code == 404
    assert client.get(f"/api/shipments/{tok_a}").status_code == 401


def test_d2_api_docs_disabled_by_default_and_gated_by_env(monkeypatch: pytest.MonkeyPatch):
    import app.main as main_mod

    try:
        monkeypatch.setenv("ENABLE_API_DOCS", "false")
        reloaded = importlib.reload(main_mod)
        c_off = TestClient(reloaded.app)
        assert c_off.get("/docs").status_code == 404
        assert c_off.get("/redoc").status_code == 404
        assert c_off.get("/openapi.json").status_code == 404

        monkeypatch.setenv("ENABLE_API_DOCS", "true")
        reloaded_on = importlib.reload(main_mod)
        c_on = TestClient(reloaded_on.app)
        assert c_on.get("/docs").status_code == 200
        assert c_on.get("/redoc").status_code == 200
        assert c_on.get("/openapi.json").status_code == 200
    finally:
        monkeypatch.setenv("ENABLE_API_DOCS", "false")
        importlib.reload(main_mod)
