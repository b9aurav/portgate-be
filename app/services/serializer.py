"""
app/services/serializer.py — Audit Response & UI Payload Serializer.

Transforms core domain models and linting findings into the complete
AuditResponse contract expected by both the backend API and the Next.js
frontend components (DocumentViewer, AuditSidebar, ExportModal).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from app.schemas.api import AuditResponse, AuditSummary, DiscrepancyItem, ReviewFieldDetail
from app.schemas.domain import EvidenceSnippet, ShipmentPacket

# ---------------------------------------------------------------------------
# CBP MID Code Generator
# ---------------------------------------------------------------------------
_NOISE_WORDS: frozenset[str] = frozenset(
    [
        "PVT", "PRIVATE", "LTD", "LIMITED", "INC", "INCORPORATED", "LLC", "LLP",
        "CORP", "CORPORATION", "CO", "COMPANY", "AND", "THE", "OF", "GROUP",
        "INDUSTRIES", "INDUSTRY", "INTERNATIONAL", "INTL", "ENTERPRISES",
        "ENTERPRISE", "EXPORTS", "EXPORT", "TRADING", "TRADE", "SOLUTIONS",
        "SERVICES", "SERVICE",
    ]
)

_PUNCT_RE = re.compile(r"[&.,\-/\\()\[\]{}'\"]")


def _clean_company_tokens(company_name: str) -> list[str]:
    cleaned = _PUNCT_RE.sub(" ", company_name.upper())
    tokens = cleaned.split()
    return [t for t in tokens if t not in _NOISE_WORDS and t.isalpha()]


def _company_code(company_name: str) -> str:
    tokens = _clean_company_tokens(company_name)
    if not tokens:
        raw_alpha = re.sub(r"[^A-Za-z]", "", company_name).upper()
        return raw_alpha[:6]
    first = tokens[0]
    if len(tokens) == 1:
        return first[:6]
    second = tokens[1]
    return (first[:3] + second[:3])[:6]


def _address_number(street_address: str) -> str:
    numbers = re.findall(r"\d+", street_address)
    for num in numbers:
        if len(num) == 6 and 100000 <= int(num) <= 999999:
            continue
        if len(num) == 5:
            continue
        return num[:4]
    return numbers[0][:4] if numbers else ""


def _city_code(city: str) -> str:
    alpha = re.sub(r"[^A-Za-z]", "", city).upper()
    return alpha[:3]


def generate_cbp_mid(
    country_iso: str,
    company_name: str,
    street_address: str,
    city: str,
) -> str:
    """
    Derives a candidate Manufacturer Identification (MID) code from extracted exporter identity.
    Returns '' if country_iso or company_name is absent (never invents default country).
    """
    cc = re.sub(r"[^A-Za-z]", "", country_iso).upper()[:2]
    if not cc or not (company_name or "").strip():
        return ""
    comp = _company_code(company_name)
    addr = _address_number(street_address)
    cit = _city_code(city)
    return f"{cc}{comp}{addr}{cit}"


# ---------------------------------------------------------------------------
# Extraction Confidence Scoring Engine
# ---------------------------------------------------------------------------
def calculate_extraction_confidence(packet: ShipmentPacket) -> tuple[float, list[str]]:
    """
    Computes a deterministic extraction confidence score (percentage) and
    identifies low-confidence or missing fields across the 3-document packet.

    Formula Components:
    1. Header Completeness & Quality (40% weight)
    2. Line Item Match & Field Validity (40% weight)
    3. Cross-Document Structural Parity (20% weight)
    """
    low_confidence_fields: list[str] = []
    deductions: float = 0.0

    inv = packet.commercial_invoice
    pl = packet.packing_list
    po = packet.buyer_po

    # 1. Commercial Invoice Header Completeness
    if not inv.invoice_number or inv.invoice_number in ("INV-UNKNOWN", "UNKNOWN"):
        low_confidence_fields.append("commercial_invoice.invoice_number")
        deductions += 3.0
    if not inv.invoice_date:
        low_confidence_fields.append("commercial_invoice.invoice_date")
        deductions += 1.5
    if not inv.exporter_name or inv.exporter_name == "Exporter":
        low_confidence_fields.append("commercial_invoice.exporter_name")
        deductions += 2.0
    exp_iso = (getattr(inv, "exporter_country_iso", "") or "").upper().strip()
    is_indian_inv = exp_iso == "IN" or inv.export_tax_route in ("LUT_BOND", "IGST_PAYMENT")
    if is_indian_inv and not inv.exporter_gstin:
        low_confidence_fields.append("commercial_invoice.exporter_gstin")
        deductions += 1.0
    if inv.total_cartons_declared <= 0:
        low_confidence_fields.append("commercial_invoice.total_cartons_declared")
        deductions += 1.5
    if inv.total_net_weight_kg <= 0 or inv.total_gross_weight_kg <= 0:
        low_confidence_fields.append("commercial_invoice.weights")
        deductions += 1.5

    # 2. Packing List Header Completeness
    if not pl.pl_number or pl.pl_number in ("PL-UNKNOWN", "UNKNOWN"):
        low_confidence_fields.append("packing_list.pl_number")
        deductions += 2.5
    if pl.total_cartons <= 0:
        low_confidence_fields.append("packing_list.total_cartons")
        deductions += 1.5
    if pl.total_gross_weight_kg <= 0:
        low_confidence_fields.append("packing_list.gross_weight")
        deductions += 1.5

    # 3. Buyer PO Header Completeness (if 3-way audit)
    if po:
        if not po.po_number or po.po_number in ("PO-UNKNOWN", "UNKNOWN"):
            low_confidence_fields.append("buyer_po.po_number")
            deductions += 3.0
        if not po.buyer_name:
            low_confidence_fields.append("buyer_po.buyer_name")
            deductions += 1.5
        if po.total_po_value_usd <= 0:
            low_confidence_fields.append("buyer_po.total_value")
            deductions += 1.0

        # PO Reference mismatch penalty
        inv_po = (inv.buyer_po_ref or getattr(inv, "po_number", None) or "").strip().upper()
        locked_po = (po.po_number or "").strip().upper()
        if inv_po and locked_po and inv_po != locked_po:
            low_confidence_fields.append("commercial_invoice.buyer_po_ref (mismatched PO)")
            deductions += 15.0

        # Exporter / Supplier name mismatch penalty
        inv_seller = (inv.exporter_name or "").strip()
        po_seller = (getattr(po, "supplier_name", None) or getattr(po, "vendor_name", None) or "").strip()
        if inv_seller and po_seller:
            from app.services.linter import _clean_company_tokens
            tokens_inv = set(_clean_company_tokens(inv_seller))
            tokens_po = set(_clean_company_tokens(po_seller))
            if tokens_inv and tokens_po and not (tokens_inv & tokens_po):
                low_confidence_fields.append("commercial_invoice.exporter_name (mismatched supplier)")
                deductions += 15.0

    # 4. Line Item Field Validity & Semantic Match Confidence (A3/A4 + B1/B2/B4)
    po_uses_part_numbers = bool(
        po and any((getattr(p, "part_number", None) or "").strip() for p in po.line_items)
    )
    confirmed_lines = {
        int(c.invoice_line_no)
        for c in (getattr(packet, "confirmed_line_matches", None) or [])
    }
    if not inv.line_items:
        low_confidence_fields.append("commercial_invoice.line_items")
        deductions += 10.0
    else:
        for idx, line in enumerate(inv.line_items):
            field_prefix = f"commercial_invoice.line_items[{idx}]"
            if getattr(line, "line_no", 0) <= 0:
                low_confidence_fields.append(f"{field_prefix}.line_no")
                deductions += 1.0

            match_method = getattr(line, "match_method", None)
            match_conf = getattr(line, "match_confidence", "HIGH")
            is_confirmed = (
                int(getattr(line, "line_no", 0) or 0) in confirmed_lines
                or match_method == "BUYER_CONFIRMED"
            )
            missing_part = po_uses_part_numbers and not (getattr(line, "part_number", None) or "").strip()

            if not is_confirmed:
                if match_method == "UNMATCHED" or (line.po_line_ref is None and po is not None and match_method is not None):
                    low_confidence_fields.append(f"{field_prefix}.po_line_match")
                    deductions += 5.0
                elif match_conf == "MEDIUM":
                    low_confidence_fields.append(f"{field_prefix}.match_confidence")
                    deductions += 1.0
                elif match_conf == "REVIEW_REQUIRED" or missing_part:
                    low_confidence_fields.append(f"{field_prefix}.match_confidence")
                    deductions += 2.5

            # HSN code formatting check
            clean_hsn = (line.hsn_code or "").replace(".", "").replace(" ", "").strip()
            if len(clean_hsn) < 4:
                low_confidence_fields.append(f"{field_prefix}.hsn_code")
                deductions += 1.0

            # Line quantity, unit price & line value checks (A3)
            if line.quantity <= 0:
                low_confidence_fields.append(f"{field_prefix}.quantity")
                deductions += 1.0
            if line.unit_price_usd <= 0:
                low_confidence_fields.append(f"{field_prefix}.unit_price")
                deductions += 1.0
            if line.total_usd <= 0:
                low_confidence_fields.append(f"{field_prefix}.line_value")
                deductions += 1.0

            # Description length check
            if len((line.description or "").strip()) < 10:
                low_confidence_fields.append(f"{field_prefix}.description")
                deductions += 0.5

    # 5. Clamped confidence computation
    if deductions == 0.0:
        confidence_pct = 99.8
    else:
        confidence_pct = round(max(60.0, min(99.8, 100.0 - deductions)), 1)

    return confidence_pct, low_confidence_fields


def _match_evidence_for_field(
    evidence_pool: List[EvidenceSnippet],
    doc_key: str,
    field_token: str,
    line_no: Optional[int] = None,
) -> Optional[EvidenceSnippet]:
    token_l = field_token.lower()
    for ev in evidence_pool:
        if not getattr(ev, "verified", True):
            continue
        if ev.doc and ev.doc.lower() != doc_key.lower():
            continue
        if line_no is not None:
            ev_line = getattr(ev, "line", None)
            if ev_line is not None and int(ev_line) != line_no:
                continue
        if token_l and (token_l in ev.field.lower() or (line_no is not None and "row" in ev.field.lower() and "weights" not in ev.field.lower())):
            return ev
    return None


def collect_review_fields(
    packet: ShipmentPacket,
    low_confidence_fields: List[str],
) -> List[ReviewFieldDetail]:
    """Builds structured review-field metadata (C1) for UI navigation & highlight."""
    if not low_confidence_fields:
        return []
    inv = packet.commercial_invoice
    pl = packet.packing_list
    po = packet.buyer_po
    evidence_pool = list(getattr(packet, "evidence_snippets", None) or [])
    details: List[ReviewFieldDetail] = []

    line_re = re.compile(r"line_items\[(\d+)\]\.(.+)$")

    for raw_key in low_confidence_fields:
        base_key = raw_key.split(" (")[0].strip()
        note = raw_key.split(" (", 1)[1].rstrip(")") if " (" in raw_key else ""
        m = line_re.search(base_key)
        if m:
            idx = int(m.group(1))
            attr = m.group(2)
            line_no = inv.line_items[idx].line_no if idx < len(inv.line_items) else idx + 1
            item = inv.line_items[idx] if idx < len(inv.line_items) else None
            val = ""
            label = attr.replace("_", " ").title()
            hl = f"inv-desc{line_no}"
            reason = "Missing, ambiguous, or low-confidence extraction"
            matched_po_line_no: Optional[int] = None
            matched_po_sku: Optional[str] = None
            match_options: List[Dict[str, Any]] = []
            can_confirm_match = False

            if attr == "hsn_code":
                label = "HSN Code"
                val = item.hsn_code if item else ""
                hl = f"inv-hsn{line_no}"
                reason = "HSN code fewer than 4 digits or missing"
            elif attr == "unit_price":
                label = "Unit Price"
                val = f"${item.unit_price_usd:.2f}" if item else ""
                hl = f"inv-rate{line_no}"
                reason = "Missing or non-positive unit price"
            elif attr == "quantity":
                label = "Quantity"
                val = f"{item.quantity:g}" if item else ""
                hl = f"inv-qty{line_no}"
                reason = "Missing or non-positive quantity"
            elif attr == "line_value":
                label = "Line Value"
                val = f"${item.total_usd:,.2f}" if item else ""
                hl = f"inv-amt{line_no}"
                reason = "Missing or non-positive line value"
            elif attr in ("po_line_match", "match_confidence", "part_number"):
                label = "Line match confirmation"
                val = (item.description[:60] if item else "")
                can_confirm_match = bool(po and po.line_items)
                if po and po.line_items:
                    match_options = [
                        {
                            "line_no": p.line_no,
                            "sku": (getattr(p, "part_number", None) or p.sku or f"Line #{p.line_no}"),
                            "desc": p.description[:80],
                            "unit_price": p.unit_price_usd,
                        }
                        for p in po.line_items
                    ]
                    matched_po = (
                        next((p for p in po.line_items if p.line_no == item.po_line_ref), None)
                        if (item and item.po_line_ref is not None)
                        else None
                    )
                    if matched_po is not None:
                        matched_po_line_no = matched_po.line_no
                        matched_po_sku = (
                            getattr(matched_po, "part_number", None)
                            or matched_po.sku
                            or f"Line #{matched_po.line_no}"
                        )
                        method_raw = getattr(item, "match_method", None) or "NORMALIZED_DESC"
                        method_phrase = (
                            "only line on PO and invoice"
                            if method_raw == "SINGLE_LINE_FALLBACK"
                            else "matched by line number & description"
                            if method_raw == "LINE_NUMBER"
                            else "matched by tariff code"
                            if method_raw == "HS_ROOT"
                            else "matched by description"
                        )
                        reason = (
                            f"Needs your confirmation: invoice line {line_no} looks like "
                            f"PO line {matched_po_sku} ({method_phrase})"
                        )
                    else:
                        matched_po_line_no = po.line_items[0].line_no
                        matched_po_sku = (
                            getattr(po.line_items[0], "part_number", None)
                            or po.line_items[0].sku
                            or f"Line #{po.line_items[0].line_no}"
                        )
                        reason = (
                            f"Needs your confirmation: invoice line {line_no} could not be matched automatically "
                            "— choose the corresponding PO line"
                        )
                else:
                    reason = f"Needs your confirmation: invoice line {line_no} requires PO line confirmation"
            elif attr == "description":
                label = "Description"
                val = (item.description if item else "")
                reason = "Short or truncated commodity description"
            details.append(
                ReviewFieldDetail(
                    field=raw_key,
                    document="Commercial Invoice",
                    doc_key="inv",
                    line=line_no,
                    label=label,
                    extracted_value=val or "Missing",
                    reason=reason,
                    evidence=_match_evidence_for_field(evidence_pool, "inv", attr, line_no=line_no),
                    highlight_cell=hl,
                    matched_po_line_no=matched_po_line_no,
                    matched_po_sku=matched_po_sku,
                    match_options=match_options,
                    can_confirm_match=can_confirm_match,
                    confirmed=False,
                )
            )
            continue

        doc_key = "inv"
        doc_label = "Commercial Invoice"
        if base_key.startswith("packing_list."):
            doc_key = "pl"
            doc_label = "Packing List"
        elif base_key.startswith("buyer_po."):
            doc_key = "po"
            doc_label = "Buyer PO"

        attr = base_key.split(".", 1)[1] if "." in base_key else base_key
        hl_map = {
            "po_number": "po-num",
            "buyer_name": "po-buyer",
            "total_value": "po-total",
            "invoice_number": "inv-num",
            "invoice_date": "inv-date",
            "exporter_name": "inv-exporter",
            "exporter_gstin": "inv-gstin",
            "buyer_po_ref": "inv-poref",
            "total_cartons_declared": "inv-ctns",
            "weights": "inv-gross-wt",
            "pl_number": "pl-num",
            "total_cartons": "pl-ctns",
            "gross_weight": "pl-gross-wt",
        }
        val_map = {
            "po_number": po.po_number if po else "",
            "buyer_name": po.buyer_name if po else "",
            "total_value": f"${po.total_po_value_usd:,.2f}" if po else "",
            "invoice_number": inv.invoice_number,
            "invoice_date": inv.invoice_date,
            "exporter_name": inv.exporter_name,
            "exporter_gstin": inv.exporter_gstin or "",
            "buyer_po_ref": inv.buyer_po_ref or "",
            "total_cartons_declared": str(inv.total_cartons_declared),
            "weights": f"Net {inv.total_net_weight_kg:.1f} / Gross {inv.total_gross_weight_kg:.1f} kg",
            "pl_number": pl.pl_number,
            "total_cartons": str(pl.total_cartons),
            "gross_weight": f"{pl.total_gross_weight_kg:.1f} kg",
        }
        details.append(
            ReviewFieldDetail(
                field=raw_key,
                document=doc_label,
                doc_key=doc_key,
                line=None,
                label=attr.replace("_", " ").title(),
                extracted_value=val_map.get(attr, "") or "Missing",
                reason=note or "Missing or low-confidence field during extraction",
                evidence=_match_evidence_for_field(evidence_pool, doc_key, attr),
                highlight_cell=hl_map.get(attr),
            )
        )
    return details


def _tag_unverified_findings(
    findings: List[DiscrepancyItem],
    low_confidence_fields: List[str],
) -> None:
    """A7: Tags findings touching needs-review fields with unverified_data=True."""
    if not low_confidence_fields:
        return

    alias_map = {
        "unit_price": ("unit_price", "rate", "price"),
        "quantity": ("quantity", "qty", "overship"),
        "line_value": ("total_usd", "line_total", "value"),
        "hsn_code": ("hsn", "hts", "hs"),
        "total_cartons_declared": ("carton", "ctns"),
        "total_cartons": ("carton", "ctns"),
        "weights": ("weight", "net", "gross"),
        "gross_weight": ("weight", "gross"),
        "buyer_po_ref": ("buyer_po_ref", "po_number", "po_ref"),
        "po_number": ("buyer_po_ref", "po_number"),
        "exporter_name": ("exporter_name", "supplier"),
        "exporter_gstin": ("gstin", "lut"),
        "part_number": ("part_number", "desc"),
        "po_line_match": ("po_line", "desc", "match"),
        "match_confidence": ("po_line", "desc", "match"),
    }

    line_re = re.compile(r"line_items\[(\d+)\]\.(.+)$")
    for f in findings:
        matched_fields: List[str] = []
        f_fields = f"{f.source_field_a} {f.source_field_b} {f.rule_id} {f.id}".lower()
        for raw_key in low_confidence_fields:
            base = raw_key.split(" (")[0].strip()
            m = line_re.search(base)
            if m:
                idx_str = f"line_items[{m.group(1)}]"
                line_num_str = f"#{int(m.group(1)) + 1}"
                attr = m.group(2)
                tokens = alias_map.get(attr, (attr,))
                same_line = (idx_str in f_fields) or (line_num_str in (f.title or "").lower())
                if same_line and any(t in f_fields for t in tokens):
                    matched_fields.append(raw_key)
            else:
                attr = base.split(".", 1)[1] if "." in base else base
                tokens = alias_map.get(attr, (attr,))
                if any(t in f_fields for t in tokens):
                    matched_fields.append(raw_key)

        if matched_fields:
            f.unverified_data = True
            f.unverified_fields = matched_fields
            prefix = "[Based on unverified extracted data] "
            if f.description and not f.description.startswith(prefix):
                f.description = prefix + f.description
            if f.body and not f.body.startswith(prefix):
                f.body = prefix + f.body
            f.portgate_summary = f.description or f.body


# ---------------------------------------------------------------------------
# AuditResponse Builder
# ---------------------------------------------------------------------------
def build_audit_response(
    packet: ShipmentPacket,
    findings: List[DiscrepancyItem],
    passed_checks: List[str],
    session_token: str = "",
    revision_number: int = 1,
) -> AuditResponse:
    """
    Assembles the final AuditResponse containing both core structured fields
    and flattened UI helper structures.
    """
    inv = packet.commercial_invoice
    pl = packet.packing_list
    po = packet.buyer_po

    deterministic_count = sum(1 for f in findings if f.category == "DETERMINISTIC_CONFLICT")
    variance_count = sum(1 for f in findings if f.category == "COMMERCIAL_VARIANCE")
    advisory_count = sum(1 for f in findings if f.category == "COMPLIANCE_ADVISORY")
    non_advisory_findings = [
        f for f in findings if getattr(f, "severity", "") != "ADVISORY" and getattr(f, "sev", "") != "adv"
    ]
    unresolved_count = sum(
        1 for f in non_advisory_findings if f.resolution_state in ("UNRESOLVED", "REVISION_REQUESTED")
    )
    crit_count = sum(1 for f in findings if f.severity == "CRITICAL")
    warn_count = sum(1 for f in findings if f.severity == "WARNING")

    confidence_pct, low_confidence_fields = calculate_extraction_confidence(packet)
    review_fields = collect_review_fields(packet, low_confidence_fields)
    _tag_unverified_findings(findings, low_confidence_fields)

    status = "VERIFIED_CLEAN"
    if unresolved_count > 0 or len(low_confidence_fields) > 0:
        # Fail closed: any unresolved blocking finding or needs-review extraction field blocks Docs Reconciled
        status = "ACTION_REQUIRED"
    elif len(non_advisory_findings) > 0:
        status = "CLEARED_WITH_EXCEPTIONS"

    summary = AuditSummary(
        status=status,
        audit_mode="3_WAY_FULL" if po is not None else "2_WAY_INVOICE_PL",
        total_findings=len(findings),
        deterministic_conflicts=deterministic_count,
        commercial_variances=variance_count,
        compliance_advisories=advisory_count,
        unresolved_count=unresolved_count,
        critical_count=crit_count,
        warning_count=warn_count,
        passed_count=len(passed_checks),
    )

    # DocumentViewer line items (exposing base vs approved amendment values when present)
    po_lines_ui = [
        {
            "line_no": l.line_no,
            "sku": l.sku,
            "part_number": getattr(l, "part_number", None),
            "drawing_number": getattr(l, "drawing_number", None),
            "desc": l.description,
            "hts": l.hts_code,
            "qty": int(l.quantity),
            "prior": int(l.prior_shipped) if getattr(l, "prior_shipped", None) is not None else 0,
            "open": (
                int(l.open_balance)
                if getattr(l, "open_balance", None) is not None and float(l.open_balance or 0) > 0
                else int(l.quantity)
            ),
            "price": l.unit_price_usd,
            "total": (
                float(l.open_line_value_usd)
                if getattr(l, "open_line_value_usd", None) is not None and float(l.open_line_value_usd or 0) > 0
                else l.total_usd
            ),
            "base_qty": int(l.base_quantity) if getattr(l, "base_quantity", None) is not None else int(l.quantity),
            "base_price": getattr(l, "base_unit_price_usd", None) if getattr(l, "base_unit_price_usd", None) is not None else l.unit_price_usd,
            "base_total": getattr(l, "base_total_usd", None) if getattr(l, "base_total_usd", None) is not None else l.total_usd,
            "amendment_ref": getattr(l, "amendment_ref", None),
        }
        for l in (po.line_items if po else [])
    ]

    inv_lines_ui = [
        {
            "line_no": l.line_no,
            "part_number": getattr(l, "part_number", None),
            "drawing_number": getattr(l, "drawing_number", None),
            "desc": l.description,
            "hsn": l.hsn_code,
            "qty": int(l.quantity),
            "rate": l.unit_price_usd,
            "amount": l.total_usd,
            "po_line_ref": l.po_line_ref,
            "match_confidence": l.match_confidence,
            "match_method": getattr(l, "match_method", None),
        }
        for l in inv.line_items
    ]

    # Weights and cartons array formatting with safe padding across arbitrary datasets
    num_lines = max(len(inv_lines_ui), len(pl.items), 1)

    # 1. Build pl_cartons_list and pl_weights_list
    pl_weights_list: list[list[float]] = []
    pl_cartons_list: list[int] = []

    if len(pl.items) >= num_lines:
        for item in pl.items[:num_lines]:
            pl_weights_list.append([float(item.net_weight_kg), float(item.gross_weight_kg)])
            pl_cartons_list.append(int(item.carton_count))
    elif len(pl.items) > 0:
        # All pl items exist, pad remaining slots up to num_lines with 0
        for item in pl.items:
            pl_weights_list.append([float(item.net_weight_kg), float(item.gross_weight_kg)])
            pl_cartons_list.append(int(item.carton_count))
        for _ in range(num_lines - len(pl.items)):
            pl_weights_list.append([0.0, 0.0])
            pl_cartons_list.append(0)
    else:
        # No pl items, distribute header totals across num_lines
        share_net = round(pl.total_net_weight_kg / num_lines, 2)
        share_gross = round(pl.total_gross_weight_kg / num_lines, 2)
        share_ctns = pl.total_cartons // num_lines
        for idx in range(num_lines):
            if idx == num_lines - 1:
                rem_ctns = max(0, pl.total_cartons - sum(pl_cartons_list))
                rem_net = max(0.0, round(pl.total_net_weight_kg - sum(w[0] for w in pl_weights_list), 2))
                rem_gross = max(0.0, round(pl.total_gross_weight_kg - sum(w[1] for w in pl_weights_list), 2))
                pl_cartons_list.append(rem_ctns)
                pl_weights_list.append([rem_net, rem_gross])
            else:
                pl_cartons_list.append(share_ctns)
                pl_weights_list.append([share_net, share_gross])

    # Mathematical reconciliation for Packing List:
    if pl.total_cartons > 0 and len(pl_cartons_list) > 0:
        pl_diff = pl.total_cartons - sum(pl_cartons_list)
        if pl_diff != 0:
            pl_cartons_list[-1] = max(0, pl_cartons_list[-1] + pl_diff)

    # 2. Build inv_cartons_list and inv_weights_list
    inv_weights_list: list[list[float]] = []
    inv_cartons_list: list[int] = []

    has_inv_line_cartons = any(
        getattr(l, "carton_count", None) is not None and l.carton_count > 0
        for l in inv.line_items
    )

    if has_inv_line_cartons:
        for idx in range(num_lines):
            inv_item = inv.line_items[idx] if idx < len(inv.line_items) else None
            if inv_item and inv_item.carton_count is not None and inv_item.carton_count > 0:
                inv_cartons_list.append(int(inv_item.carton_count))
            else:
                inv_cartons_list.append(0)

            if inv_item and inv_item.net_weight_kg is not None and inv_item.gross_weight_kg is not None and (inv_item.net_weight_kg > 0 or inv_item.gross_weight_kg > 0):
                inv_weights_list.append([float(inv_item.net_weight_kg), float(inv_item.gross_weight_kg)])
            else:
                inv_weights_list.append(pl_weights_list[idx] if idx < len(pl_weights_list) else [0.0, 0.0])
    else:
        # No per-line cartons on invoice; allocate inv.total_cartons_declared
        if inv.total_cartons_declared > 0:
            if inv.total_cartons_declared == pl.total_cartons and len(pl_cartons_list) == num_lines:
                # If totals match, preserve the exact line carton distribution from packing list
                inv_cartons_list = list(pl_cartons_list)
            else:
                # Distribute inv.total_cartons_declared across lines
                share = inv.total_cartons_declared // num_lines
                for idx in range(num_lines):
                    if idx == num_lines - 1:
                        rem = max(0, inv.total_cartons_declared - sum(inv_cartons_list))
                        inv_cartons_list.append(rem)
                    else:
                        inv_cartons_list.append(share)
        else:
            inv_cartons_list = [0] * num_lines

        # Invoice weights fallback to pl_weights_list
        inv_weights_list = [list(w) for w in pl_weights_list]

    # Mathematical reconciliation for Commercial Invoice:
    # Guarantees inv_cartons_list sum strictly matches inv.total_cartons_declared for any input dataset
    if inv.total_cartons_declared > 0 and len(inv_cartons_list) > 0:
        inv_diff = inv.total_cartons_declared - sum(inv_cartons_list)
        if inv_diff != 0:
            inv_cartons_list[-1] = max(0, inv_cartons_list[-1] + inv_diff)

    weights_ui = {
        "inv": inv_weights_list,
        "pl": pl_weights_list,
    }
    cartons_ui = {
        "inv": inv_cartons_list,
        "pl": pl_cartons_list,
    }

    inv_declared_po = inv.buyer_po_ref or getattr(inv, "buyer_po_number", None) or ""

    exp_street = getattr(inv, "exporter_street", None) or ""
    exp_city = getattr(inv, "exporter_city", None) or ""
    exp_state = getattr(inv, "exporter_state", None) or ""
    exp_postal = getattr(inv, "exporter_postal", None) or ""
    exp_country = getattr(inv, "exporter_country_iso", None) or ""

    if not exp_street or not exp_city:
        raw_addr = getattr(inv, "exporter_address", None) or (getattr(po, "supplier_address", None) if po else "") or ""
        if raw_addr:
            parts = [p.strip() for p in raw_addr.split(",") if p.strip()]
            if len(parts) >= 3:
                exp_street = f"{parts[0]}, {parts[1]}" if not exp_street else exp_street
                exp_city = parts[2] if not exp_city else exp_city
                exp_state = parts[3] if (len(parts) > 3 and not exp_state) else exp_state
                exp_postal = parts[4] if (len(parts) > 4 and not exp_postal) else exp_postal
                exp_country = parts[5] if (len(parts) > 5 and len(parts[5]) == 2 and not exp_country) else exp_country
            elif len(parts) == 2:
                exp_street = parts[0] if not exp_street else exp_street
                exp_city = parts[1] if not exp_city else exp_city

    inv_currency = getattr(inv, "currency", None) or ""
    po_currency = (getattr(po, "currency", None) if po else None) or ""

    corridor_str = getattr(packet, "corridor", None) or ""
    corridor_parts = [p.strip() for p in corridor_str.split("->")] if "->" in corridor_str else []
    pol = (
        getattr(packet, "port_of_loading", None)
        or (corridor_parts[0] if len(corridor_parts) >= 1 and corridor_parts[0] else None)
        or ""
    )
    pod = (
        getattr(packet, "port_of_discharge", None)
        or (corridor_parts[1] if len(corridor_parts) >= 2 and corridor_parts[1] else None)
        or ""
    )
    importer_name_val = po.buyer_name if po else ""
    importer_city_val = getattr(packet, "importer_city_state", None) or ""

    mid_code = generate_cbp_mid(
        country_iso=exp_country,
        company_name=inv.exporter_name,
        street_address=exp_street,
        city=exp_city,
    )

    from app.services.security import sanitize_display_portgate_id

    doc_shipment_ref = (
        getattr(packet, "document_shipment_ref", None)
        or (getattr(po, "shipment_ref", None) if po else None)
        or getattr(inv, "shipment_ref", None)
        or getattr(pl, "shipment_ref", None)
        or ""
    )
    portgate_id_val = sanitize_display_portgate_id(
        getattr(packet, "portgate_id", None),
        getattr(packet, "shipment_id", None),
        doc_shipment_ref,
        fallback_seed=session_token,
    )
    is_demo_val = bool(getattr(packet, "is_demo_fixture", False))

    metadata_ui: Dict[str, Any] = {
        "po_number": po.po_number if po else (inv.buyer_po_ref or ""),
        "po_date": (getattr(po, "po_date", None) or "") if po else "",
        "po_status": (getattr(po, "po_status", None) or "") if po else "",
        "po_tolerance_pct": getattr(po, "quantity_tolerance_pct", None) if po else None,
        "po_tolerance_source": (getattr(po, "quantity_tolerance_source", None) or "") if po else "",
        "po_tolerance_statement": (getattr(po, "tolerance_statement", None) or "") if po else "",
        "po_shipment_ref": (getattr(po, "shipment_ref", None) or "") if po else "",
        "inv_shipment_ref": getattr(inv, "shipment_ref", None) or "",
        "pl_shipment_ref": getattr(pl, "shipment_ref", None) or "",
        "document_shipment_ref": doc_shipment_ref,
        "portgate_id": portgate_id_val,
        "is_demo_fixture": is_demo_val,
        "buyer_po_ref": inv_declared_po,
        "invoice_po_ref": inv_declared_po,
        "po_supplier_name": (getattr(po, "supplier_name", None) or getattr(po, "vendor_name", None) or "") if po else "",
        "po_supplier_address": (getattr(po, "supplier_address", None) or "") if po else "",
        "po_amendment_ref": getattr(inv, "po_amendment_ref", None) or "",
        "po_amendments": [a.model_dump(mode="json") for a in (getattr(po, "amendments", None) or [])] if po else [],
        "no_overshipment_allowed": bool(getattr(po, "no_overshipment_allowed", False)) if po else False,
        "no_overshipment_statement": (getattr(po, "no_overshipment_statement", None) or "") if po else "",
        "po_pcs_per_carton": getattr(po, "pcs_per_carton", None) if po else None,
        "po_cartons_per_pallet": getattr(po, "cartons_per_pallet", None) if po else None,
        "po_ispm15_required": getattr(po, "ispm15_required", None) if po else None,
        "required_documents": list(getattr(po, "required_documents", None) or []) if po else [],
        "invoice_no": inv.invoice_number,
        "invoice_date": inv.invoice_date,
        "packing_list_no": pl.pl_number,
        "exporter_name": inv.exporter_name,
        "exporter_street": exp_street,
        "exporter_city": exp_city,
        "exporter_state": exp_state,
        "exporter_postal": exp_postal,
        "exporter_country_iso": exp_country,
        "exporter_gstin": inv.exporter_gstin or "",
        "exporter_iec": getattr(inv, "exporter_iec", None) or "",
        "exporter_lut_arn": inv.lut_arn_number or "",
        "export_tax_route": inv.export_tax_route,
        "freight_insurance_statement": getattr(inv, "freight_insurance_statement", None) or "",
        "legacy_description_note": getattr(inv, "legacy_description_note", None) or "",
        "importer_name": importer_name_val,
        "importer_city_state": importer_city_val,
        "port_of_loading": pol,
        "port_of_discharge": pod,
        "pl_port_of_discharge": getattr(pl, "port_of_discharge", None) or "",
        "pl_pallet_count": getattr(pl, "pallet_count", None),
        "pl_ispm15_stated": getattr(pl, "ispm15_stated", None),
        "pl_carton_allocations": [a.model_dump(mode="json") for a in (getattr(pl, "carton_allocations", None) or [])],
        "incoterm": getattr(inv, "incoterms", None) or getattr(inv, "incoterm", None) or "",
        "currency": inv_currency,
        "po_incoterm": (getattr(po, "incoterms", None) or getattr(po, "incoterm", None) or "") if po else "",
        "po_currency": po_currency,
        "total_cartons_declared": inv.total_cartons_declared,
        "total_cartons": pl.total_cartons,
        "mid_code_derived": bool(mid_code),
        "scanned_documents": list(getattr(packet, "scanned_documents", None) or []),
        "evidence_snippets": [e.model_dump(mode="json") for e in (getattr(packet, "evidence_snippets", None) or [])],
    }

    expires_at = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()

    return AuditResponse(
        session_token=session_token,
        revision_number=revision_number,
        packet=packet,
        summary=summary,
        discrepancies=findings,
        shipment_ref=doc_shipment_ref,
        portgate_id=portgate_id_val,
        is_demo_fixture=is_demo_val,
        is_offline_sample=False,
        mid_code=mid_code,
        metadata=metadata_ui,
        po_lines=po_lines_ui,
        inv_lines=inv_lines_ui,
        weights=weights_ui,
        cartons=cartons_ui,
        items=findings,
        passed=passed_checks,
        link_expires_at=expires_at,
        link_revoked=False,
        extraction_confidence_pct=confidence_pct,
        low_confidence_fields=low_confidence_fields,
        review_fields=review_fields,
        confirmed_line_matches=list(getattr(packet, "confirmed_line_matches", None) or []),
        scanned_documents=list(getattr(packet, "scanned_documents", None) or []),
    )

