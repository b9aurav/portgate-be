"""
tests/test_shreeji_rules.py — Automated tests for Shreeji Textiles fixture, rules A1–A7,
B1–B3 demo simulation gating / no offline fallback token leaks, 0.4 shipment_ref separation,
and C1 structured review fields. Never calls Gemini or real Supabase.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.schemas.extraction import ExtractedShipmentPacket
from app.services.extractor import (
    build_mock_packet,
    build_mock_revised_packet,
    extracted_to_shipment_packet,
)
from app.services.linter import run_deterministic_audit, run_deterministic_lint
from app.services.session_store import session_store


FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "shreeji_v1"


def test_shreeji_golden_exact_counts_and_findings():
    """
    Shreeji Textiles (PO-PCR-45012, SHP-2026-8841) golden extraction produces:
    - 3 deterministic conflicts (DISC-CARTONS, DISC-WEIGHT-INV, DISC-WEIGHT-XDOC)
    - 2 commercial variances (DISC-PRICE-2, DISC-VALUE-2)
    - 3 advisories (DISC-HS-1, DISC-PL-NOQTY, DISC-PARTNO-MISSING)
    - 0 quantity findings on Line 2 (+2.5% of open balance 2,000 within ±5% PO tolerance)
    - 0 LUT/Incoterm/port findings
    """
    extracted = build_mock_packet()
    packet = extracted_to_shipment_packet(
        extracted,
        portgate_id="SHP-2026-8841",
        is_demo_fixture=True,
    )
    audit = run_deterministic_audit(packet, session_token="shp_shreeji_test", revision_number=1)

    assert audit.summary.status == "ACTION_REQUIRED"
    assert audit.summary.deterministic_conflicts == 3
    assert audit.summary.commercial_variances == 2
    assert audit.summary.compliance_advisories == 3
    assert audit.summary.total_findings == 8

    ids = {d.id for d in audit.discrepancies}
    assert ids == {
        "DISC-CARTONS",
        "DISC-WEIGHT-INV",
        "DISC-WEIGHT-XDOC",
        "DISC-PRICE-2",
        "DISC-VALUE-2",
        "DISC-HS-1",
        "DISC-PL-NOQTY",
        "DISC-PARTNO-MISSING",
    }
    assert not any(fid.startswith("DISC-QTY") for fid in ids)
    assert "DISC-LUT-ARN" not in ids
    assert "DISC-INCOTERM" not in ids

    by_id = {d.id: d for d in audit.discrepancies}
    assert "Line #3: Inv 30 vs PL 38" in by_id["DISC-CARTONS"].description
    assert "680.0 kg > Gross 620.0 kg" in by_id["DISC-WEIGHT-INV"].title
    assert "680.0 kg" in by_id["DISC-WEIGHT-XDOC"].description
    assert "580.0 kg" in by_id["DISC-WEIGHT-XDOC"].description
    assert "1,490.0 kg" in by_id["DISC-WEIGHT-XDOC"].description

    # A1: Line 2 quantity (+2.5% of open balance 2,000) is recorded in passed checks
    assert any("Line #2 quantity (2,050 PCS)" in p and "+2.5%" in p for p in audit.passed)

    # A6: DISC-VALUE-2 compares vs $12,000 open line value, cites $12,300 expected at PO rate & derived tag
    val2 = by_id["DISC-VALUE-2"]
    assert "$13,120.00" in val2.description
    assert "$12,000.00" in val2.description
    assert "$12,300.00" in val2.description
    assert "derived" in val2.title.lower()

    # po_lines exposes prior=3000, open=2000 for Line 2
    po_l2 = next(l for l in audit.po_lines if l["line_no"] == 2)
    assert po_l2["qty"] == 5000
    assert po_l2["prior"] == 3000
    assert po_l2["open"] == 2000


def test_rule_a2_reordered_invoice_and_pl_lines_match_cleanly():
    """A2: Reordered Invoice and Packing List lines still match PO/Inv cleanly without false UOM or xdoc errors."""
    extracted = build_mock_revised_packet(
        extracted_to_shipment_packet(build_mock_packet(), is_demo_fixture=True)
    )
    pkt = extracted.model_copy(deep=True)
    pkt.commercial_invoice.line_items = list(reversed(pkt.commercial_invoice.line_items))
    pkt.packing_list.items = list(reversed(pkt.packing_list.items))

    findings, passed = run_deterministic_lint(pkt)
    assert findings == [], f"Expected 0 findings on reordered clean Rev v2 lines, got {[d.id for d in findings]}"
    assert any("UOM" in p or "Unit of measure" in p for p in passed)


def test_rule_a3_multiple_inverted_lines_and_weight_equality_advisory():
    """A3: Multiple lines with net > gross emit distinct findings; net == gross emits WEIGHT_EQUALITY advisory."""
    extracted = build_mock_revised_packet(
        extracted_to_shipment_packet(build_mock_packet(), is_demo_fixture=True)
    )
    pkt = extracted.model_copy(deep=True)
    # Two inverted lines: PL Line 1 and Inv Line 2
    pkt.packing_list.items[0].net_weight_kg = 510.0
    pkt.packing_list.items[0].gross_weight_kg = 490.0
    pkt.commercial_invoice.line_items[1].net_weight_kg = 400.0
    pkt.commercial_invoice.line_items[1].gross_weight_kg = 380.0
    # Equal net & gross on PL Line 3
    pkt.packing_list.items[2].net_weight_kg = 620.0
    pkt.packing_list.items[2].gross_weight_kg = 620.0

    findings, _ = run_deterministic_lint(pkt)
    inv_ids = [d.id for d in findings if d.rule_id == "RULE-D02-WEIGHT-PHYSICS"]
    eq_items = [d for d in findings if d.rule_id == "RULE-D02B-WEIGHT-EQUALITY"]

    assert len(inv_ids) == 2
    assert "DISC-WEIGHT-INV" in inv_ids
    assert len(eq_items) == 1
    assert eq_items[0].category == "COMPLIANCE_ADVISORY"
    assert eq_items[0].severity == "ADVISORY"
    assert "Equal net and gross weight is unusual" in eq_items[0].description


def test_rule_a7_unverified_fields_tag_findings_and_block_verified_clean():
    """A7 & C1: Missing/needs-review fields populate review_fields, tag overlapping findings, and block VERIFIED_CLEAN."""
    extracted = build_mock_revised_packet(
        extracted_to_shipment_packet(build_mock_packet(), is_demo_fixture=True)
    )
    pkt = extracted.model_copy(deep=True)
    # Zero out Line 1 HSN code (< 4 digits -> flagged in low_confidence_fields / review_fields)
    pkt.commercial_invoice.line_items[0].hsn_code = "61"
    # Zero out Line 2 unit price & invoice number -> flags unit_price & invoice_number
    pkt.commercial_invoice.invoice_number = "INV-UNKNOWN"

    audit = run_deterministic_audit(pkt, session_token="shp_unverified_test", revision_number=1)
    assert audit.summary.status == "ACTION_REQUIRED"
    assert len(audit.review_fields) >= 2
    assert any(rf.highlight_cell == "inv-num" for rf in audit.review_fields)
    assert any(rf.highlight_cell == "inv-hsn1" for rf in audit.review_fields)

    hs_finding = next((d for d in audit.discrepancies if d.id == "DISC-HS-1"), None)
    assert hs_finding is not None
    assert hs_finding.unverified_data is True
    assert hs_finding.description.startswith("[Based on unverified extracted data]")


def test_b1_b2_simulation_gated_to_demo_fixture_and_uses_real_rules(client: TestClient):
    """
    B1/B2: Non-demo packets reject mock=True and /simulate-revision with 400 Bad Request;
    seeded demo fixtures succeed via rule re-run and log SIMULATED_REVISION.
    """
    raw_extracted = ExtractedShipmentPacket.model_validate(
        json.loads((FIXTURE_DIR / "golden_extraction.json").read_text(encoding="utf-8"))
    )

    # 1. Non-demo packet -> rejected (400)
    non_demo_pkt = extracted_to_shipment_packet(
        raw_extracted,
        portgate_id="SHP-2026-9901",
        is_demo_fixture=False,
    )
    non_demo_audit = run_deterministic_audit(non_demo_pkt)
    assert non_demo_audit.is_demo_fixture is False
    assert non_demo_audit.shipment_ref == "SHP-2026-8841"
    assert non_demo_audit.portgate_id == "SHP-2026-9901"

    stored_non_demo = session_store.create_or_replace_session(
        non_demo_audit,
        owner_id="sandbox_b1_nondemo",
    )
    res_block_sim = client.post(f"/api/links/{stored_non_demo.supplier_token}/simulate-revision")
    assert res_block_sim.status_code == 400
    assert "only allowed for seeded demo fixtures" in res_block_sim.json()["detail"].lower()

    res_block_mock = client.post(
        f"/api/links/{stored_non_demo.supplier_token}/re-audit",
        data={"mock": "true"},
    )
    assert res_block_mock.status_code == 400

    # 2. Demo fixture -> succeeds via golden Rev v2 + rule engine -> VERIFIED_CLEAN
    demo_pkt = extracted_to_shipment_packet(
        raw_extracted,
        portgate_id="SHP-2026-9902",
        is_demo_fixture=True,
    )
    demo_audit = run_deterministic_audit(demo_pkt)
    stored_demo = session_store.create_or_replace_session(
        demo_audit,
        owner_id="sandbox_b1_demo",
    )
    res_sim = client.post(f"/api/links/{stored_demo.supplier_token}/simulate-revision")
    assert res_sim.status_code == 200
    sim_data = res_sim.json()
    assert sim_data["revision_number"] == 2
    assert sim_data["summary"]["unresolved_count"] == 0
    assert sim_data["summary"]["status"] in ("VERIFIED_CLEAN", "CLEARED_WITH_EXCEPTIONS")
    assert len(sim_data["auto_resolved_in_latest_rev"]) >= 5
    upload_ev = next(e for e in sim_data["decision_trail"] if e.get("discrepancy_id") == "REVISION_UPLOAD")
    assert "SIMULATED_REVISION" in upload_ev["action"]


def test_b3_reserved_sample_tokens_return_404(client: TestClient):
    """B3: Hardcoded offline/sample placeholder tokens must return 404."""
    for bad_tok in ("shp_sample_shreeji", "offline_sample", "offline_123"):
        assert session_store.get_session(bad_tok) is None
        res = client.get(
            f"/api/shipments/{bad_tok}",
            headers={"X-Workspace-Id": "sandbox_b3_check"},
        )
        assert res.status_code == 404
        res_link = client.get(f"/api/links/{bad_tok}")
        assert res_link.status_code == 404
