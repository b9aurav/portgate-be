"""
app/services/linter.py — 100% Deterministic Python Customs Rules Engine.

Evaluates trade document consistency across 3 tiers:
  Tier 1: Deterministic Conflicts (Internal Math & Invoice <-> Packing List)
    - RULE-D01-CARTON-SYNC          (CRITICAL / crit)
    - RULE-D02-WEIGHT-PHYSICS       (CRITICAL / crit)
    - RULE-D03-GROSS-WT-SYNC        (WARNING / warn)
    - RULE-D04-UOM-CONSISTENCY      (CRITICAL / crit)
    - RULE-D05-LINE-TOTAL-ARITHMETIC (CRITICAL / crit)

  Tier 2: Commercial Variances (Buyer PO vs. Invoice)
    - RULE-V01-PO-PRICE-VARIANCE    (CRITICAL / crit)
    - RULE-V02-PO-QTY-TOLERANCE     (WARNING / warn)

  Tier 3: Compliance Advisories (HSN/HTS Root & Indian Export GST Route)
    - RULE-C01-WCO-HS6-DIVERGENCE   (WARNING / warn)
    - RULE-C02-EXPORT-GST-ROUTE     (WARNING / warn)

The LLM is NEVER consulted here. All rules are pure deterministic Python.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from app import config
from app.schemas.api import AuditResponse, DiscrepancyItem
from app.schemas.domain import (
    EvidenceSnippet,
    InvoiceLineItem,
    POLineItem,
    PackingListCartonGroup,
    ShipmentPacket,
)

CBP_VAGUE_DESCRIPTIONS_VERSION = "2025-09-ACE"

CBP_VAGUE_DESCRIPTIONS = frozenset({
    "apparel",
    "garments",
    "textiles",
    "cloth",
    "clothing",
    "parts",
    "auto parts",
    "samples",
    "general cargo",
    "merchandise",
    "tiles",
    "goods",
})


def _clean_digits(val: str | None) -> str:
    """Extract numeric digits from code for international root comparison."""
    return re.sub(r"\D", "", str(val or ""))


def _extract_incoterm_code(text: str | None) -> str | None:
    """Extract standard 3-letter Incoterm code from delivery terms string."""
    if not text:
        return None
    match = re.search(r"\b(EXW|FCA|CPT|CIP|DAP|DPU|DDP|FAS|FOB|CFR|CIF)\b", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()
    cleaned = text.strip()[:3].upper()
    return cleaned if len(cleaned) == 3 and cleaned.isalpha() else None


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


def _sev_short(severity: str) -> str:
    s = (severity or "WARNING").upper()
    if s == "CRITICAL":
        return "crit"
    if s in ("ADVISORY", "INFO"):
        return "adv"
    return "warn"


def _norm_code(val: str | None) -> str:
    """Alphanumeric uppercase normalization for part numbers and PO/invoice refs."""
    return re.sub(r"[^A-Za-z0-9]", "", str(val or "")).upper()


def _norm_desc(val: str | None) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]", " ", str(val or "").lower())).strip()


def _is_vague_description(desc: str | None) -> bool:
    raw = (desc or "").strip()
    return len(raw) < 10 or raw.lower() in CBP_VAGUE_DESCRIPTIONS


def _is_commodity_compatible(
    item_desc: str | None,
    item_hsn: str | None,
    po_item: POLineItem,
) -> bool:
    """Reject blatant unrelated-chapter clashes (e.g. Ceramics 69 vs Apparel 61) unless description is vague."""
    if _is_vague_description(item_desc):
        return True
    inv_hsn_ch = _clean_digits(item_hsn)[:2]
    po_hts_ch = _clean_digits(po_item.hts_code)[:2]
    if inv_hsn_ch and po_hts_ch and inv_hsn_ch != po_hts_ch:
        textile_chapters = {str(c).zfill(2) for c in range(50, 64)}
        if not (inv_hsn_ch in textile_chapters and po_hts_ch in textile_chapters):
            inv_words = set(re.findall(r"[a-z]{4,}", (item_desc or "").lower())) - {"with", "size", "inch", "pack", "item", "good", "goods"}
            po_words = set(re.findall(r"[a-z]{4,}", (po_item.description or "").lower())) - {"with", "size", "inch", "pack", "item", "good", "goods"}
            if not (inv_words & po_words):
                return False
    return True


def _match_line_to_po(
    line_no: int,
    part_number: Optional[str],
    sku: Optional[str],
    description: Optional[str],
    hsn_code: Optional[str],
    po_line_ref: Optional[int],
    po_lines: List[POLineItem],
    total_doc_lines: int,
) -> Tuple[Optional[POLineItem], str, str]:
    """
    A2 Deterministic matching order for invoice and packing-list lines vs. Buyer PO lines:
      (1) Buyer part number (or legacy SKU match / SKU inside description)
      (2) Line number match (if part numbers do not conflict and commodities are compatible)
      (3) Exact normalized description
      (4) Single-line fallback: if PO and document each have exactly 1 line (and commodities
          do not starkly conflict), match with 'REVIEW_REQUIRED' ('low-confidence match').
    Returns: (matched_po_line, match_confidence, match_method).
    """
    if not po_lines:
        return None, "REVIEW_REQUIRED", "UNMATCHED"

    item_codes = {_norm_code(part_number), _norm_code(sku)} - {""}
    desc_norm = _norm_desc(description)
    desc_lower = (description or "").lower()

    # 1. Buyer part number / SKU exact match
    for p in po_lines:
        p_codes = {_norm_code(getattr(p, "part_number", None)), _norm_code(p.sku)} - {""}
        if item_codes and p_codes and (item_codes & p_codes):
            return p, "HIGH", "PART_NUMBER"
        p_raw_key = (getattr(p, "part_number", None) or p.sku or "").lower().strip()
        if p_raw_key and len(p_raw_key) >= 4 and p_raw_key in desc_lower:
            return p, "HIGH", "PART_NUMBER"

    # Guard against mismatched explicit part number when PO uses part numbers
    po_expects_parts = any(getattr(p, "part_number", None) for p in po_lines)
    if item_codes and po_expects_parts:
        # Part number was present on invoice/PL but matched no PO line
        return None, "REVIEW_REQUIRED", "UNMATCHED"

    # 2. Line number match (skip if exact normalized description matches a different PO line, e.g. reordered rows)
    target_line_no = po_line_ref or line_no
    exact_desc_other = bool(
        desc_norm
        and any(_norm_desc(q.description) == desc_norm and q.line_no != target_line_no for q in po_lines)
    )
    if not exact_desc_other:
        for p in po_lines:
            if p.line_no == target_line_no and _is_commodity_compatible(description, hsn_code, p):
                # If PO expects a part number on this line and invoice omitted it -> REVIEW_REQUIRED
                conf = "REVIEW_REQUIRED" if (getattr(p, "part_number", None) and not item_codes) else "HIGH"
                return p, conf, "LINE_NUMBER"

    # 3. Exact normalized description match
    if desc_norm:
        for p in po_lines:
            if _norm_desc(p.description) == desc_norm:
                conf = "REVIEW_REQUIRED" if (getattr(p, "part_number", None) and not item_codes) else "HIGH"
                return p, conf, "NORMALIZED_DESC"

    # 4. Single-line fallback (low-confidence match)
    if len(po_lines) == 1 and total_doc_lines == 1:
        p0 = po_lines[0]
        if _is_commodity_compatible(description, hsn_code, p0):
            return p0, "REVIEW_REQUIRED", "SINGLE_LINE_FALLBACK"

    # Legacy compatibility fallback: HS-6 root or strong word overlap (for multi-line docs without part_numbers)
    item_hsn_root = _clean_digits(hsn_code)[:6]
    for p in po_lines:
        p_hts_root = _clean_digits(p.hts_code)[:6]
        if item_hsn_root and p_hts_root and item_hsn_root == p_hts_root:
            return p, "MEDIUM", "HS_ROOT"

    return None, "REVIEW_REQUIRED", "UNMATCHED"


def _match_inv_line_to_po(
    inv_item: InvoiceLineItem,
    po_lines: List[POLineItem],
    total_inv_lines: int = 1,
) -> Tuple[Optional[POLineItem], str, str]:
    return _match_line_to_po(
        line_no=inv_item.line_no,
        part_number=getattr(inv_item, "part_number", None),
        sku=getattr(inv_item, "sku", None),
        description=inv_item.description,
        hsn_code=inv_item.hsn_code,
        po_line_ref=inv_item.po_line_ref,
        po_lines=po_lines,
        total_doc_lines=total_inv_lines,
    )


def _match_pl_line_to_po(
    pl_item: PackingListCartonGroup,
    po_lines: List[POLineItem],
    total_pl_lines: int = 1,
) -> Optional[POLineItem]:
    clean_pl_desc = re.sub(r"^cartons\s+\d+\s*-\s*\d+\s*:\s*", "", pl_item.description or "", flags=re.I)
    po_item, _, _ = _match_line_to_po(
        line_no=pl_item.line_no,
        part_number=getattr(pl_item, "part_number", None),
        sku=None,
        description=clean_pl_desc,
        hsn_code=None,
        po_line_ref=None,
        po_lines=po_lines,
        total_doc_lines=total_pl_lines,
    )
    return po_item


def _match_pl_line_to_inv(
    inv_item: InvoiceLineItem,
    pl_items: List[PackingListCartonGroup],
) -> Optional[PackingListCartonGroup]:
    """
    Matches an Invoice line to a Packing List line strictly without positional array fallback:
    1. part_number -> 2. normalized description -> 3. line_no -> 4. single-line pair.
    """
    if not pl_items:
        return None
    inv_code = _norm_code(getattr(inv_item, "part_number", None))
    inv_desc_norm = _norm_desc(inv_item.description)

    if inv_code:
        for pl_it in pl_items:
            if _norm_code(getattr(pl_it, "part_number", None)) == inv_code:
                return pl_it

    def _clean_pl_norm(d: str) -> str:
        return _norm_desc(re.sub(r"^cartons\s+\d+\s*-\s*\d+\s*:\s*", "", d or "", flags=re.I))

    if inv_desc_norm:
        for pl_it in pl_items:
            if _clean_pl_norm(pl_it.description) == inv_desc_norm:
                return pl_it

    target_line = inv_item.po_line_ref or inv_item.line_no
    for pl_it in pl_items:
        if pl_it.line_no == target_line or pl_it.line_no == inv_item.line_no:
            return pl_it

    if len(pl_items) == 1:
        return pl_items[0]
    return None


def _fmt_qty(val: float) -> str:
    """Formats quantities with thousands separators, omitting trailing '.0'."""
    if float(val).is_integer():
        return f"{val:,.0f}"
    return f"{val:,.2f}".rstrip("0").rstrip(".")


def _check_quantity_tolerance(
    inv_item: InvoiceLineItem,
    po_item: POLineItem,
    tolerance_pct: float,
    idx: int,
    tolerance_source: Optional[str] = None,
) -> Tuple[Optional[DiscrepancyItem], Optional[str]]:
    """Checks invoice vs. PO open balance (or quantity) variance against configured tolerance."""
    compare_qty = (
        float(po_item.open_balance)
        if getattr(po_item, "open_balance", None) is not None and float(po_item.open_balance or 0) > 0
        else float(po_item.quantity)
    )
    if compare_qty <= 0:
        return None, None
    qty_diff_pct = ((inv_item.quantity - compare_qty) / compare_qty) * 100.0
    if tolerance_source and tolerance_source.startswith("PO stated"):
        tol_label = f"±{tolerance_pct:g}% PO tolerance (per PO note)"
    elif tolerance_source:
        tol_label = f"±{tolerance_pct:g}% PO tolerance ({tolerance_source})"
    else:
        tol_label = f"±{tolerance_pct:g}% PO tolerance"
    if abs(qty_diff_pct) <= tolerance_pct:
        return None, (
            f"Line #{inv_item.line_no} quantity ({_fmt_qty(inv_item.quantity)} {inv_item.uom}) "
            f"within {tol_label} of open balance {_fmt_qty(compare_qty)} ({qty_diff_pct:+.1f}%)"
        )

    if inv_item.quantity < compare_qty:
        coverage_pct = (inv_item.quantity / compare_qty) * 100.0
        title = (
            f"Line #{inv_item.line_no}: Partial shipment: invoice covers "
            f"{coverage_pct:.0f}% of the open PO balance "
            f"({_fmt_qty(inv_item.quantity)} of {_fmt_qty(compare_qty)} {inv_item.uom}, "
            f"{qty_diff_pct:+.1f}%)"
        )
        desc = "Confirm this is an intended partial or short shipment, or request a corrected invoice."
        impact = (
            "Partial shipment against the open PO balance; buyer confirmation clarifies "
            "whether remaining units will ship separately."
        )
        fix = "Confirm this is an intended partial or short shipment, or request a corrected invoice."
    else:
        title = (
            f"Line #{inv_item.line_no}: Quantity Variance ({qty_diff_pct:+.1f}%) "
            f"Exceeds ±{tolerance_pct:g}% PO Tolerance"
        )
        desc = (
            f"Invoice quantity ({_fmt_qty(inv_item.quantity)} {inv_item.uom}) deviates from "
            f"open PO balance ({_fmt_qty(compare_qty)} {inv_item.uom}) beyond allowed ±{tolerance_pct:g}% tolerance."
        )
        impact = "Quantity variance outside the configured PO tolerance may need buyer review or an updated invoice."
        fix = "Approve as authorized split shipment variance or request supplier re-issue at permitted balance."

    return DiscrepancyItem(
        id=f"DISC-QTY-{inv_item.line_no}",
        rule_id="RULE-V02-PO-QTY-TOLERANCE",
        category="COMMERCIAL_VARIANCE",
        severity="WARNING",
        sev="warn",
        title=title,
        description=desc,
        body=desc,
        impact=impact,
        fix=fix,
        source_doc_a="Buyer PO",
        source_field_a=(
            f"line_items[{idx}].open_balance"
            if getattr(po_item, "open_balance", None) is not None and float(po_item.open_balance or 0) > 0
            else f"line_items[{idx}].quantity"
        ),
        source_val_a=f"{_fmt_qty(compare_qty)} {inv_item.uom}",
        source_doc_b="Commercial Invoice",
        source_field_b=f"line_items[{idx}].quantity",
        source_val_b=f"{_fmt_qty(inv_item.quantity)} {inv_item.uom}",
        highlight_cells=[f"po-open{inv_item.line_no}", f"inv-qty{inv_item.line_no}"],
        cells=[f"po-open{inv_item.line_no}", f"inv-qty{inv_item.line_no}"],
        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
        recommended_actions=[
            "Approve as authorized split/short shipment",
            "Request supplier correction if quantity was mis-keyed",
        ],
    ), None


def run_deterministic_lint(packet: ShipmentPacket) -> Tuple[List[DiscrepancyItem], List[str]]:
    """
    Executes the deterministic compliance rules against the ShipmentPacket.
    Returns (findings, passed_checks).
    """
    findings: List[DiscrepancyItem] = []
    passed_checks: List[str] = []
    inv = packet.commercial_invoice
    pl = packet.packing_list
    po = packet.buyer_po

    # =========================================================================
    # TIER 0: FAIL-CLOSED MANDATORY FIELD CHECKS (Header & Arithmetic Validation)
    # =========================================================================

    # Check 0a: Mandatory customs fields present and non-zero
    missing_required = (
        inv.total_cartons_declared <= 0
        or pl.total_cartons <= 0
        or inv.total_gross_weight_kg <= 0
        or pl.total_gross_weight_kg <= 0
        or inv.total_net_weight_kg <= 0
        or pl.total_net_weight_kg <= 0
        or len(inv.line_items) == 0
        or (po is not None and len(po.line_items) == 0)
    )
    if missing_required:
        desc_missing = (
            "Required cargo declaration fields are missing or zero. Commercial invoice and packing list "
            "should declare positive total cartons, net weight, gross weight, and line items "
            "before broker handoff."
        )
        findings.append(
            DiscrepancyItem(
                id="DISC-MISSING-REQUIRED",
                rule_id="RULE-D00-FAIL-CLOSED-MANDATORY",
                category="DETERMINISTIC_CONFLICT",
                severity="CRITICAL",
                sev="crit",
                title="Missing Weight or Carton Declaration",
                description=desc_missing,
                body=desc_missing,
                impact="Missing weight or carton fields can prevent downstream entry preparation and cause document rework or delays.",
                fix="Supplier must declare positive total cartons, gross/net weights, and complete item lines.",
                source_doc_a="Commercial Invoice",
                source_field_a="total_cartons_declared / weights",
                source_val_a=f"{inv.total_cartons_declared} CTNS, Net {inv.total_net_weight_kg:.1f}kg, Gross {inv.total_gross_weight_kg:.1f}kg",
                source_doc_b="Packing List",
                source_field_b="total_cartons / weights",
                source_val_b=f"{pl.total_cartons} CTNS, Net {pl.total_net_weight_kg:.1f}kg, Gross {pl.total_gross_weight_kg:.1f}kg",
                highlight_cells=["inv-ctns", "pl-ctns"],
                cells=["inv-ctns", "pl-ctns"],
                locs=[["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                recommended_actions=[
                    "Ensure Commercial Invoice declares non-zero total cartons, net weight, and gross weight",
                    "Ensure Packing List declares non-zero total cartons, net weight, and gross weight",
                    "Ensure document line items are fully itemized",
                ],
            )
        )
    else:
        passed_checks.append(
            "Mandatory cargo declarations present (cartons, net weight, gross weight, and line items)"
        )

    # Check 0b: Header vs. Line Sum Arithmetic
    if len(inv.line_items) > 0:
        inv_lines_sum = round(sum(l.total_usd for l in inv.line_items), 2)
        if abs(inv_lines_sum - inv.total_invoice_value_usd) > 0.05:
            diff_sum = abs(inv_lines_sum - inv.total_invoice_value_usd)
            desc_sum = (
                f"Commercial Invoice header declares ${inv.total_invoice_value_usd:,.2f}, "
                f"but sum of line items equals ${inv_lines_sum:,.2f} (variance of ${diff_sum:,.2f}). "
                "Extended line items should reconcile with the invoice header total."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-INVOICE-TOTAL-SUM",
                    rule_id="RULE-D06-HEADER-LINE-SUM-SYNC",
                    category="DETERMINISTIC_CONFLICT",
                    severity="CRITICAL",
                    sev="crit",
                    title="Commercial Invoice Header Total vs. Line Sum Mismatch",
                    description=desc_sum,
                    body=desc_sum,
                    impact="Header total vs. line-sum mismatches can cause broker rework, customs valuation questions, or processing delays.",
                    fix="Regenerate invoice in ERP to ensure line item totals sum exactly to invoice header total.",
                    source_doc_a="Invoice Line Items Sum",
                    source_field_a="sum(line_items.total_usd)",
                    source_val_a=f"${inv_lines_sum:,.2f}",
                    source_doc_b="Commercial Invoice Header",
                    source_field_b="total_invoice_value_usd",
                    source_val_b=f"${inv.total_invoice_value_usd:,.2f}",
                    highlight_cells=["inv-total-amt"],
                    cells=["inv-total-amt"],
                    locs=[["inv", "Commercial Invoice"]],
                    recommended_actions=[
                        "Reconcile invoice header total with sum of extended line totals",
                        "Regenerate Tally invoice with matching header amount",
                    ],
                )
            )
        else:
            passed_checks.append(
                f"Invoice header total (${inv.total_invoice_value_usd:,.2f}) equals sum of line totals"
            )

    # =========================================================================
    # TIER 1: DETERMINISTIC CONFLICTS (Internal Math & Invoice <-> Packing List)
    # =========================================================================

    # 1. RULE-D01-CARTON-SYNC (CRITICAL)
    line_carton_diffs: List[str] = []
    for inv_item in inv.line_items:
        matched_pl = _match_pl_line_to_inv(inv_item, pl.items)
        if (
            matched_pl is not None
            and inv_item.carton_count is not None
            and inv_item.carton_count > 0
            and matched_pl.carton_count > 0
            and int(inv_item.carton_count) != int(matched_pl.carton_count)
        ):
            line_carton_diffs.append(
                f"Line #{inv_item.line_no}: Inv {inv_item.carton_count} vs PL {matched_pl.carton_count}"
            )

    if inv.total_cartons_declared != pl.total_cartons:
        diff = abs(inv.total_cartons_declared - pl.total_cartons)
        line_note = f" Per-line mismatch: {'; '.join(line_carton_diffs)}." if line_carton_diffs else ""
        desc = (
            f"Commercial Invoice declares {inv.total_cartons_declared} cartons, "
            f"but Packing List totals {pl.total_cartons} cartons ({diff} carton variance).{line_note} "
            "Both documents should align before shipping documents and entry summaries are prepared."
        )
        findings.append(
            DiscrepancyItem(
                id="DISC-CARTONS",
                rule_id="RULE-D01-CARTON-SYNC",
                category="DETERMINISTIC_CONFLICT",
                severity="CRITICAL",
                sev="crit",
                title="Carton Count Mismatch (Invoice vs. Packing List)",
                description=desc,
                body=desc,
                impact="Mismatched carton counts can cause delays, document rework or an exam request.",
                fix="Regenerate invoice or packing list in exporter ERP so total carton count is identical.",
                source_doc_a="Commercial Invoice",
                source_field_a="total_cartons_declared",
                source_val_a=f"{inv.total_cartons_declared} CTNS" + (f" ({line_carton_diffs[0]})" if line_carton_diffs else ""),
                source_doc_b="Packing List",
                source_field_b="total_cartons",
                source_val_b=f"{pl.total_cartons} CTNS",
                highlight_cells=["inv-ctns", "pl-ctns"],
                cells=["inv-ctns", "pl-ctns"],
                locs=[["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                recommended_actions=[
                    "Verify physical warehouse tally sheet",
                    "Regenerate either Tally Invoice or Packing List so carton counts match",
                ],
            )
        )
    else:
        passed_checks.append(
            f"Carton parity verified: {inv.total_cartons_declared} CTNS on Invoice equals Packing List"
        )

    # 2. RULE-D02-WEIGHT-PHYSICS (CRITICAL) & RULE-D02B-WEIGHT-EQUALITY (ADVISORY)
    weight_inv_emitted = False
    weight_eq_sev = config.get_weight_equality_severity()

    def _emit_line_weight_inversion(
        doc_code: str,
        doc_label: str,
        line_num: int,
        item_desc: str,
        net_val: float,
        gross_val: float,
        hdr_net: float,
        hdr_gross: float,
    ) -> None:
        nonlocal weight_inv_emitted
        diff = net_val - gross_val
        finding_id = "DISC-WEIGHT-INV" if not weight_inv_emitted else f"DISC-WEIGHT-INV-{doc_code}-{line_num}"
        weight_inv_emitted = True
        desc = (
            f"Line #{line_num} ({item_desc}): Inverted weights declared on {doc_label} — "
            f"Net Weight ({net_val:.1f} kg) exceeds Gross Weight ({gross_val:.1f} kg) by {diff:.1f} kg. "
            f"Net cargo weight cannot physically exceed carton gross weight. "
            f"(Total header weights: Net {hdr_net:.1f} kg vs Gross {hdr_gross:.1f} kg)."
        )
        cells = (
            [f"pl-net{line_num}", f"pl-gross{line_num}", f"inv-net{line_num}", f"inv-gross{line_num}"]
            if doc_code == "PL"
            else [f"inv-net{line_num}", f"inv-gross{line_num}", f"pl-net{line_num}", f"pl-gross{line_num}"]
        )
        findings.append(
            DiscrepancyItem(
                id=finding_id,
                rule_id="RULE-D02-WEIGHT-PHYSICS",
                category="DETERMINISTIC_CONFLICT",
                severity="CRITICAL",
                sev="crit",
                title=f"Line #{line_num} ({doc_label}): Physical Weight Inversion (Net {net_val:.1f} kg > Gross {gross_val:.1f} kg)",
                description=desc,
                body=desc,
                impact="Net weight above gross weight is physically impossible and usually signals a data-entry error. It can cause rework or delays.",
                fix=f"Re-scale Line #{line_num} cartons and swap inverted Net ({net_val:.1f} kg) vs Gross ({gross_val:.1f} kg) weights.",
                source_doc_a=doc_label,
                source_field_a=f"Line #{line_num} Net Weight",
                source_val_a=f"{net_val:.1f} KG",
                source_doc_b=doc_label,
                source_field_b=f"Line #{line_num} Gross Weight",
                source_val_b=f"{gross_val:.1f} KG",
                highlight_cells=cells,
                cells=cells,
                locs=[["pl", "Packing List"], ["inv", "Commercial Invoice"]] if doc_code == "PL" else [["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                recommended_actions=[
                    f"Correct Line #{line_num} Net ({net_val:.1f} kg) and Gross ({gross_val:.1f} kg) weights in {doc_label}",
                    "Perform certified scale weighment before port gate-in",
                ],
            )
        )

    def _emit_line_weight_equality(
        doc_code: str,
        doc_label: str,
        line_num: int,
        item_desc: str,
        net_val: float,
    ) -> None:
        desc_eq = (
            f"Line #{line_num} ({item_desc}) on {doc_label} declares equal Net and Gross weight ({net_val:.1f} kg). "
            "Equal net and gross weight is unusual; tare packaging typically adds weight."
        )
        prefix = "pl" if doc_code == "PL" else "inv"
        cells = [f"{prefix}-net{line_num}", f"{prefix}-gross{line_num}"]
        findings.append(
            DiscrepancyItem(
                id=f"DISC-WEIGHT-EQUAL-{doc_code}-{line_num}",
                rule_id="RULE-D02B-WEIGHT-EQUALITY",
                category="COMPLIANCE_ADVISORY",
                severity=weight_eq_sev,
                sev=_sev_short(weight_eq_sev),
                title=f"Line #{line_num} ({doc_label}): Equal Net & Gross Weight ({net_val:.1f} kg)",
                description=desc_eq,
                body=desc_eq,
                impact="Equal net and gross weights can indicate omitted carton tare weight; confirming scale weights before loading avoids carrier questions.",
                fix=f"Verify tare carton weight for Line #{line_num} on {doc_label} and update Gross Weight if packaging tare was omitted.",
                source_doc_a=doc_label,
                source_field_a=f"Line #{line_num} Net Weight",
                source_val_a=f"{net_val:.1f} KG",
                source_doc_b=doc_label,
                source_field_b=f"Line #{line_num} Gross Weight",
                source_val_b=f"{net_val:.1f} KG",
                highlight_cells=cells,
                cells=cells,
                locs=[["pl" if doc_code == "PL" else "inv", doc_label]],
                recommended_actions=[
                    f"Confirm packaging tare weight for Line #{line_num} on {doc_label}",
                ],
            )
        )

    pl_has_line_issue = False
    for item in pl.items:
        net_val = float(item.net_weight_kg or 0.0)
        gross_val = float(item.gross_weight_kg or 0.0)
        if net_val > gross_val:
            pl_has_line_issue = True
            _emit_line_weight_inversion(
                "PL", "Packing List", item.line_no, item.description,
                net_val, gross_val, pl.total_net_weight_kg, pl.total_gross_weight_kg,
            )
        elif gross_val > 0 and abs(net_val - gross_val) <= 1e-6:
            pl_has_line_issue = True
            _emit_line_weight_equality("PL", "Packing List", item.line_no, item.description, net_val)

    inv_has_line_issue = False
    for item in inv.line_items:
        if item.net_weight_kg is None or item.gross_weight_kg is None:
            continue
        net_val = float(item.net_weight_kg)
        gross_val = float(item.gross_weight_kg)
        if net_val <= 0 and gross_val <= 0:
            continue
        if net_val > gross_val:
            inv_has_line_issue = True
            _emit_line_weight_inversion(
                "INV", "Commercial Invoice", item.line_no, item.description,
                net_val, gross_val, inv.total_net_weight_kg, inv.total_gross_weight_kg,
            )
        elif gross_val > 0 and abs(net_val - gross_val) <= 1e-6:
            inv_has_line_issue = True
            _emit_line_weight_equality("INV", "Commercial Invoice", item.line_no, item.description, net_val)

    for doc_code, doc_name, net_wt, gross_wt, has_line_issue in (
        ("PL", "Packing List", pl.total_net_weight_kg, pl.total_gross_weight_kg, pl_has_line_issue),
        ("INV", "Commercial Invoice", inv.total_net_weight_kg, inv.total_gross_weight_kg, inv_has_line_issue),
    ):
        if has_line_issue:
            continue
        if net_wt > gross_wt:
            finding_id = "DISC-WEIGHT-INV" if not weight_inv_emitted else f"DISC-WEIGHT-INV-{doc_code}-HDR"
            weight_inv_emitted = True
            diff = net_wt - gross_wt
            desc = (
                f"{doc_name} Total Net Weight ({net_wt:.1f} kg) exceeds "
                f"Total Gross Weight ({gross_wt:.1f} kg) by {diff:.1f} kg. Net cargo weight cannot exceed gross weight."
            )
            title = f"{doc_name}: Total Weight Inversion (Net {net_wt:.1f} kg > Gross {gross_wt:.1f} kg)"
            fix = f"Re-scale shipment cartons and swap inverted Net ({net_wt:.1f} kg) vs Gross ({gross_wt:.1f} kg) weights."
            cells = ["pl-net-wt", "pl-gross-wt", "inv-net", "inv-gross"]
            findings.append(
                DiscrepancyItem(
                    id=finding_id,
                    rule_id="RULE-D02-WEIGHT-PHYSICS",
                    category="DETERMINISTIC_CONFLICT",
                    severity="CRITICAL",
                    sev="crit",
                    title=title,
                    description=desc,
                    body=desc,
                    impact="Net weight above gross weight is physically impossible and usually signals a data-entry error. It can cause rework or delays.",
                    fix=fix,
                    source_doc_a=doc_name,
                    source_field_a="total_net_weight_kg",
                    source_val_a=f"{net_wt:.1f} KG",
                    source_doc_b=doc_name,
                    source_field_b="total_gross_weight_kg",
                    source_val_b=f"{gross_wt:.1f} KG",
                    highlight_cells=cells,
                    cells=cells,
                    locs=[["pl", "Packing List"], ["inv", "Commercial Invoice"]],
                    recommended_actions=[
                        "Swap inverted Net/Gross weight header totals",
                        "Perform certified scale weighment before port gate-in",
                    ],
                )
            )
        elif gross_wt > 0 and abs(net_wt - gross_wt) <= 1e-6:
            desc_eq = (
                f"{doc_name} declares equal Total Net and Gross weight ({net_wt:.1f} kg). "
                "Equal net and gross weight is unusual; tare packaging typically adds weight."
            )
            findings.append(
                DiscrepancyItem(
                    id=f"DISC-WEIGHT-EQUAL-{doc_code}-HDR",
                    rule_id="RULE-D02B-WEIGHT-EQUALITY",
                    category="COMPLIANCE_ADVISORY",
                    severity=weight_eq_sev,
                    sev=_sev_short(weight_eq_sev),
                    title=f"{doc_name}: Equal Total Net & Gross Weight ({net_wt:.1f} kg)",
                    description=desc_eq,
                    body=desc_eq,
                    impact="Equal net and gross weights can indicate omitted carton tare weight.",
                    fix=f"Confirm total tare weight on {doc_name}.",
                    source_doc_a=doc_name,
                    source_field_a="total_net_weight_kg",
                    source_val_a=f"{net_wt:.1f} KG",
                    source_doc_b=doc_name,
                    source_field_b="total_gross_weight_kg",
                    source_val_b=f"{gross_wt:.1f} KG",
                    highlight_cells=["pl-net-wt", "pl-gross-wt"] if doc_code == "PL" else ["inv-net", "inv-gross"],
                    cells=["pl-net-wt", "pl-gross-wt"] if doc_code == "PL" else ["inv-net", "inv-gross"],
                    locs=[["pl" if doc_code == "PL" else "inv", doc_name]],
                    recommended_actions=[f"Verify tare weight on {doc_name}"],
                )
            )

    if not weight_inv_emitted and pl.total_net_weight_kg < pl.total_gross_weight_kg:
        passed_checks.append(
            f"Weight physics verified: Net ({pl.total_net_weight_kg:.1f} kg) < Gross ({pl.total_gross_weight_kg:.1f} kg)"
        )

    # 3. RULE-D03-GROSS-WT-SYNC (WARNING)
    if abs(inv.total_gross_weight_kg - pl.total_gross_weight_kg) > 0.5:
        desc = (
            f"Invoice declares {inv.total_gross_weight_kg:.1f} kg Gross Weight vs. "
            f"Packing List {pl.total_gross_weight_kg:.1f} kg."
        )
        findings.append(
            DiscrepancyItem(
                id="DISC-GROSS-SYNC",
                rule_id="RULE-D03-GROSS-WT-SYNC",
                category="DETERMINISTIC_CONFLICT",
                severity="WARNING",
                sev="warn",
                title="Gross Weight Disagreement Across Invoice & Packing List",
                description=desc,
                body=desc,
                impact="Disagreements in gross weight across documents can cause carrier bill-of-lading rework, VGM questions, or delays.",
                fix="Align invoice weight statement table with final packing list scale gross weight.",
                source_doc_a="Commercial Invoice",
                source_field_a="total_gross_weight_kg",
                source_val_a=f"{inv.total_gross_weight_kg:.1f} KG",
                source_doc_b="Packing List",
                source_field_b="total_gross_weight_kg",
                source_val_b=f"{pl.total_gross_weight_kg:.1f} KG",
                highlight_cells=["inv-gross-wt", "pl-gross-wt"],
                cells=["inv-gross-wt", "pl-gross-wt"],
                locs=[["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                recommended_actions=[
                    "Align Invoice header gross weight with final Packing List scale weight",
                ],
            )
        )

    # 3b. RULE-D07-WEIGHT-XDOC (CRITICAL) — Cross-document line & header net/gross parity
    wt_tol = config.get_weight_xdoc_epsilon_kg()
    wt_xdoc_sev = config.get_weight_xdoc_severity()
    wt_diffs: List[str] = []
    wt_cells: List[str] = []

    for inv_item in inv.line_items:
        matched_pl = _match_pl_line_to_inv(inv_item, pl.items)
        if matched_pl is None:
            continue
        if (
            inv_item.net_weight_kg is not None
            and matched_pl.net_weight_kg is not None
            and abs(inv_item.net_weight_kg - matched_pl.net_weight_kg) > wt_tol
        ):
            wt_diffs.append(
                f"Line #{inv_item.line_no} net weight: Invoice {inv_item.net_weight_kg:.1f} kg vs Packing List {matched_pl.net_weight_kg:.1f} kg"
            )
            wt_cells.extend([f"inv-net{inv_item.line_no}", f"pl-net{matched_pl.line_no}"])
        if (
            inv_item.gross_weight_kg is not None
            and matched_pl.gross_weight_kg is not None
            and abs(inv_item.gross_weight_kg - matched_pl.gross_weight_kg) > wt_tol
        ):
            wt_diffs.append(
                f"Line #{inv_item.line_no} gross weight: Invoice {inv_item.gross_weight_kg:.1f} kg vs Packing List {matched_pl.gross_weight_kg:.1f} kg"
            )
            wt_cells.extend([f"inv-gross{inv_item.line_no}", f"pl-gross{matched_pl.line_no}"])

    hdr_net_diff = abs(inv.total_net_weight_kg - pl.total_net_weight_kg)
    if hdr_net_diff > wt_tol:
        wt_diffs.append(
            f"Total net weight: Invoice {inv.total_net_weight_kg:,.1f} kg vs Packing List {pl.total_net_weight_kg:,.1f} kg"
        )
        wt_cells.extend(["inv-net", "pl-net-wt"])
    hdr_gross_diff = abs(inv.total_gross_weight_kg - pl.total_gross_weight_kg)
    if hdr_gross_diff > wt_tol:
        wt_diffs.append(
            f"Total gross weight: Invoice {inv.total_gross_weight_kg:,.1f} kg vs Packing List {pl.total_gross_weight_kg:,.1f} kg"
        )
        wt_cells.extend(["inv-gross-wt", "pl-gross-wt"])

    if wt_diffs:
        gross_note = (
            f" Total gross weights match at {inv.total_gross_weight_kg:,.1f} kg."
            if hdr_gross_diff <= wt_tol and inv.total_gross_weight_kg > 0
            else ""
        )
        desc_xdoc = (
            "Cross-document weight mismatch between Commercial Invoice and Packing List: "
            + "; ".join(wt_diffs)
            + "."
            + gross_note
        )
        dedup_cells = list(dict.fromkeys(wt_cells))
        findings.append(
            DiscrepancyItem(
                id="DISC-WEIGHT-XDOC",
                rule_id="RULE-D07-WEIGHT-XDOC",
                category="DETERMINISTIC_CONFLICT",
                severity=wt_xdoc_sev,
                sev=_sev_short(wt_xdoc_sev),
                title="Cross-Document Weight Mismatch (Invoice vs. Packing List)",
                description=desc_xdoc,
                body=desc_xdoc,
                impact="Mismatched net or gross weights between Commercial Invoice and Packing List can cause bill-of-lading rework, VGM questions, or clearance delays.",
                fix="Reconcile per-line and total net/gross weights between Commercial Invoice and Packing List against certified scale records.",
                source_doc_a="Commercial Invoice",
                source_field_a="weights",
                source_val_a=f"Net {inv.total_net_weight_kg:,.1f} kg / Gross {inv.total_gross_weight_kg:,.1f} kg",
                source_doc_b="Packing List",
                source_field_b="weights",
                source_val_b=f"Net {pl.total_net_weight_kg:,.1f} kg / Gross {pl.total_gross_weight_kg:,.1f} kg",
                highlight_cells=dedup_cells,
                cells=dedup_cells,
                locs=[["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                recommended_actions=[
                    "Reconcile per-line and header net/gross weights between Invoice and Packing List",
                ],
            )
        )
    else:
        passed_checks.append(
            "Cross-document weights reconciled: Invoice and Packing List line and total weights match"
        )

    # 4. RULE-D04-UOM-CONSISTENCY (CRITICAL)
    uom_conflict_found = False
    for idx, inv_item in enumerate(inv.line_items):
        pl_item = _match_pl_line_to_inv(inv_item, pl.items)
        if pl_item is not None and inv_item.uom.upper() != pl_item.uom.upper():
            uom_conflict_found = True
            desc = (
                f"Invoice bills Line #{inv_item.line_no} in '{inv_item.uom}', "
                f"while Packing List declares '{pl_item.uom}'."
            )
            findings.append(
                DiscrepancyItem(
                    id=f"DISC-UOM-{inv_item.line_no}",
                    rule_id="RULE-D04-UOM-CONSISTENCY",
                    category="DETERMINISTIC_CONFLICT",
                    severity="CRITICAL",
                    sev="crit",
                    title=f"Line #{inv_item.line_no}: UOM Conflict ({inv_item.uom} vs. {pl_item.uom})",
                    description=desc,
                    body=desc,
                    impact="Unit of measure conflicts can cause quantity reconciliation errors, document rework, or delays.",
                    fix="Standardize billing unit of measure between invoice and packing list.",
                    source_doc_a="Commercial Invoice",
                    source_field_a=f"line_items[{idx}].uom",
                    source_val_a=f"{inv_item.quantity:g} {inv_item.uom}",
                    source_doc_b="Packing List",
                    source_field_b=f"items[{pl_item.line_no - 1}].uom",
                    source_val_b=f"{pl_item.total_quantity:g} {pl_item.uom}",
                    highlight_cells=[f"inv-qty{inv_item.line_no}", f"pl-qty{pl_item.line_no}"],
                    cells=[f"inv-qty{inv_item.line_no}", f"pl-qty{pl_item.line_no}"],
                    locs=[["inv", "Commercial Invoice"], ["pl", "Packing List"]],
                    recommended_actions=[
                        "Standardize unit of measure across Invoice and Packing List",
                    ],
                )
            )
    if not uom_conflict_found and inv.line_items and pl.items:
        passed_checks.append("Unit of measure (UOM) consistent across Invoice and Packing List")

    # 4b. RULE-C09-PL-NO-LINE-QTY (ADVISORY) — Packing list carton lines missing piece counts
    noqty_lines = [
        str(it.line_no)
        for it in pl.items
        if it.carton_count > 0
        and it.total_quantity <= 0
        and (getattr(it, "pcs_per_carton", None) or 0) <= 0
        and not (getattr(it, "carton_allocations", None) or [])
    ]
    if noqty_lines:
        pl_noqty_sev = config.get_pl_no_qty_severity()
        inv_total_pcs = sum(float(l.quantity or 0) for l in inv.line_items)
        line_refs = ", ".join(f"#{ln}" for ln in noqty_lines)
        desc_noqty = (
            f"Packing List lines {line_refs} declare carton counts ({pl.total_cartons} CTNS total) "
            f"without per-line piece quantities; line-level piece counts cannot be cross-checked "
            f"against the Commercial Invoice ({_fmt_qty(inv_total_pcs)} PCS billed)."
        )
        noqty_cells = [f"pl-qty{ln}" for ln in noqty_lines]
        findings.append(
            DiscrepancyItem(
                id="DISC-PL-NOQTY",
                rule_id="RULE-C09-PL-NO-LINE-QTY",
                category="COMPLIANCE_ADVISORY",
                severity=pl_noqty_sev,
                sev=_sev_short(pl_noqty_sev),
                title="Packing List Declares Carton Totals Without Per-Line Piece Counts",
                description=desc_noqty,
                body=desc_noqty,
                impact="When a packing list omits per-line piece counts, broker or warehouse teams cannot verify unit counts per line against the invoice from document fields alone.",
                fix="Add pieces per carton or total pieces per line on the Packing List if required by your buyer or broker.",
                source_doc_a="Commercial Invoice",
                source_field_a="total_quantity",
                source_val_a=f"{_fmt_qty(inv_total_pcs)} PCS across {len(inv.line_items)} lines",
                source_doc_b="Packing List",
                source_field_b="items.total_quantity",
                source_val_b="Not itemized (carton counts only)",
                highlight_cells=noqty_cells,
                cells=noqty_cells,
                locs=[["pl", "Packing List"], ["inv", "Commercial Invoice"]],
                recommended_actions=[
                    "Confirm piece counts per carton against warehouse tally before shipping",
                ],
            )
        )
    elif pl.items:
        passed_checks.append("Packing List per-line piece counts declared for all carton groups")

    # 5. RULE-D05-LINE-TOTAL-ARITHMETIC (CRITICAL)
    for idx, inv_item in enumerate(inv.line_items):
        calc_total = round(inv_item.quantity * inv_item.unit_price_usd, 2)
        if abs(calc_total - inv_item.total_usd) > 0.05:
            desc = (
                f"Commercial Invoice line #{inv_item.line_no} printed amount is ${inv_item.total_usd:,.2f}, "
                f"but calculated total ({inv_item.quantity:g} × ${inv_item.unit_price_usd:.2f}) equals ${calc_total:,.2f}. "
                "Line-item arithmetic should reconcile before broker handoff."
            )
            findings.append(
                DiscrepancyItem(
                    id=f"DISC-MATH-{inv_item.line_no}",
                    rule_id="RULE-D05-LINE-TOTAL-ARITHMETIC",
                    category="DETERMINISTIC_CONFLICT",
                    severity="CRITICAL",
                    sev="crit",
                    title=f"Line #{inv_item.line_no}: Arithmetic Discrepancy (${calc_total:.2f} calc vs ${inv_item.total_usd:.2f} printed)",
                    description=desc,
                    body=desc,
                    impact="Commercial value arithmetic errors can cause entry rework, valuation questions, or processing delays.",
                    fix="Regenerate invoice in Tally ERP with correct extended line total math.",
                    source_doc_a="Calculated Total (Qty × Rate)",
                    source_field_a=f"line_items[{idx}].total_usd_calculated",
                    source_val_a=f"${calc_total:.2f}",
                    source_doc_b="Commercial Invoice",
                    source_field_b=f"line_items[{idx}].total_usd",
                    source_val_b=f"${inv_item.total_usd:.2f}",
                    highlight_cells=[f"inv-qty{inv_item.line_no}", f"inv-rate{inv_item.line_no}", f"inv-amt{inv_item.line_no}"],
                    cells=[f"inv-qty{inv_item.line_no}", f"inv-rate{inv_item.line_no}", f"inv-amt{inv_item.line_no}"],
                    locs=[["inv", "Commercial Invoice"]],
                    recommended_actions=[
                        "Correct line-total arithmetic in Tally ERP and re-export invoice",
                    ],
                )
            )

    # =========================================================================
    # TIER 2: COMMERCIAL VARIANCES & BASELINE CONTRACT VERIFICATION
    # =========================================================================
    unmatched_inv_lines: set[int] = set()
    if po is not None:
        # Check 2a: Strict PO Reference Match (DISC-PO-MISMATCH)
        po_ref = (getattr(inv, "buyer_po_ref", None) or getattr(inv, "buyer_po_number", None) or getattr(inv, "po_number", None) or "").strip()
        locked_po_no = (po.po_number or "").strip()
        norm_inv_po = re.sub(r"[^A-Za-z0-9]", "", po_ref).upper()
        norm_locked_po = re.sub(r"[^A-Za-z0-9]", "", locked_po_no).upper()
        if po_ref and locked_po_no and norm_inv_po != norm_locked_po:
            desc_po_mismatch = (
                f"Commercial Invoice declares Buyer PO reference '{po_ref}', "
                f"which does not match the authoritative locked Purchase Order '{locked_po_no}'. "
                "Commercial invoices typically need to reference the governing purchase order."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-PO-MISMATCH",
                    rule_id="RULE-C01-PO-REFERENCE-MISMATCH",
                    category="DETERMINISTIC_CONFLICT",
                    severity="CRITICAL",
                    sev="crit",
                    title=f"Wrong Shipment Document: Invoice References PO '{po_ref}' Instead of Locked PO '{locked_po_no}'",
                    description=desc_po_mismatch,
                    body=desc_po_mismatch,
                    impact="Invoicing against a different PO reference can halt reconciliation and cause shipment or entry delays.",
                    fix=f"Upload commercial invoice referencing locked Purchase Order '{locked_po_no}'.",
                    source_doc_a="Buyer PO",
                    source_field_a="po_number",
                    source_val_a=locked_po_no,
                    source_doc_b="Commercial Invoice",
                    source_field_b="buyer_po_ref",
                    source_val_b=po_ref,
                    highlight_cells=["po-number", "inv-po-ref"],
                    cells=["po-number", "inv-po-ref"],
                    locs=[["po", "Buyer PO"], ["inv", "Commercial Invoice"]],
                    recommended_actions=[
                        f"Reject revised document: invoice references '{po_ref}' instead of '{locked_po_no}'",
                        f"Request supplier submit invoice specifically issued for PO '{locked_po_no}'",
                    ],
                )
            )

        # Check 2b: Exporter / Supplier Identity Mismatch (DISC-SUPPLIER-MISMATCH)
        po_supplier = getattr(po, "supplier_name", None) or getattr(po, "vendor_name", None) or ""
        inv_exporter = inv.exporter_name or ""
        if po_supplier and inv_exporter:
            po_tokens = set(_clean_company_tokens(po_supplier))
            inv_tokens = set(_clean_company_tokens(inv_exporter))
            if po_tokens and inv_tokens and not (po_tokens & inv_tokens):
                desc_sup_mismatch = (
                    f"Commercial Invoice is issued by '{inv_exporter}', "
                    f"which does not match the authorized contracting vendor '{po_supplier}' on the locked Buyer PO. "
                    "Exporter identity on the invoice usually needs to match the authorized supplier or an approved manufacturer for buyer and broker review."
                )
                findings.append(
                    DiscrepancyItem(
                        id="DISC-SUPPLIER-MISMATCH",
                        rule_id="RULE-C02-SUPPLIER-IDENTITY-MISMATCH",
                        category="DETERMINISTIC_CONFLICT",
                        severity="CRITICAL",
                        sev="crit",
                        title="Exporter Identity Mismatch Against Locked Buyer PO",
                        description=desc_sup_mismatch,
                        body=desc_sup_mismatch,
                        impact="Supplier identity mismatches can prevent document reconciliation and may require confirmation before entry preparation.",
                        fix=f"Ensure Commercial Invoice is issued by contracted supplier '{po_supplier}'.",
                        source_doc_a="Buyer PO",
                        source_field_a="supplier_name",
                        source_val_a=po_supplier,
                        source_doc_b="Commercial Invoice",
                        source_field_b="exporter_name",
                        source_val_b=inv_exporter,
                        highlight_cells=["po-seller", "inv-exporter"],
                        cells=["po-seller", "inv-exporter"],
                        locs=[["po", "Buyer PO"], ["inv", "Commercial Invoice"]],
                        recommended_actions=[
                            f"Confirm whether '{inv_exporter}' is an authorized sister factory or sub-contractor",
                            f"If unauthorized, reject document and demand invoice from contracted vendor '{po_supplier}'",
                        ],
                    )
                )

        # Check 2c: Line-level PO matching (A2/A3/A5 + A6/B1/B2/B3/B5 + Confirm Match B2)
        confirmed_map = {
            c.invoice_line_no: c
            for c in (getattr(packet, "confirmed_line_matches", None) or [])
        }
        po_by_line = {p.line_no: p for p in po.line_items}
        po_uses_part_numbers = any(bool((getattr(p, "part_number", None) or "").strip()) for p in po.line_items)
        missing_inv_part_lines: List[InvoiceLineItem] = []

        for idx, inv_item in enumerate(inv.line_items):
            conf_entry = confirmed_map.get(inv_item.line_no)
            if conf_entry is not None and conf_entry.po_line_no in po_by_line:
                po_item = po_by_line[conf_entry.po_line_no]
                match_conf, match_method = "HIGH", "BUYER_CONFIRMED"
            else:
                po_item, match_conf, match_method = _match_inv_line_to_po(
                    inv_item,
                    po.line_items,
                    total_inv_lines=len(inv.line_items),
                )
            if match_conf == "REVIEW_REQUIRED" or inv_item.match_confidence != "REVIEW_REQUIRED" or match_method == "BUYER_CONFIRMED":
                inv_item.match_confidence = match_conf
            inv_item.match_method = match_method
            if po_uses_part_numbers and not (getattr(inv_item, "part_number", None) or "").strip():
                missing_inv_part_lines.append(inv_item)
            if not po_item:
                unmatched_inv_lines.add(inv_item.line_no)
                inv_item.po_line_ref = None
                part_label = f" (part {inv_item.part_number})" if getattr(inv_item, "part_number", None) else ""
                vague_suffix = ""
                if _is_vague_description((inv_item.description or "").strip()):
                    vague_suffix = (
                        f" Invoice commodity description '{inv_item.description}' is also generic "
                        "and lacks specific product and material details."
                    )
                desc_unexp = (
                    f"Commercial Invoice line #{inv_item.line_no}{part_label} ('{inv_item.description}', HSN {inv_item.hsn_code}) "
                    f"couldn't be matched to any authorized line item on locked Buyer PO '{po.po_number}'. "
                    f"Not evaluated: price, quantity and value checks need a matched line.{vague_suffix}"
                )
                findings.append(
                    DiscrepancyItem(
                        id=f"DISC-UNEXPECTED-LINE-{inv_item.line_no}",
                        rule_id="RULE-C00-UNORDERED-ITEM",
                        category="DETERMINISTIC_CONFLICT",
                        severity="CRITICAL",
                        sev="crit",
                        title=f"Line #{inv_item.line_no}: Invoice line couldn't be matched to a PO line (part number missing or description differs)",
                        description=desc_unexp,
                        body=desc_unexp,
                        impact="Unmatched invoice lines block automatic reconciliation. Not evaluated: price, quantity and value checks need a matched line.",
                        fix=f"Confirm part number / description on Commercial Invoice line #{inv_item.line_no} against Buyer PO '{po.po_number}', or issue an amended PO.",
                        source_doc_a="Buyer PO",
                        source_field_a="line_items",
                        source_val_a="No matching PO line",
                        source_doc_b="Commercial Invoice",
                        source_field_b=f"line_items[{idx}].description",
                        source_val_b=f"{inv_item.description} ({inv_item.quantity:g} {inv_item.uom})",
                        highlight_cells=[f"inv-desc{inv_item.line_no}"],
                        cells=[f"inv-desc{inv_item.line_no}"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        recommended_actions=[
                            "Verify part number, line number, or product description against the Buyer PO",
                            "Request revised Commercial Invoice with matching PO line / part identifier",
                        ],
                    )
                )
                continue

            inv_item.po_line_ref = po_item.line_no

            # 6. RULE-V01-PO-PRICE-VARIANCE (CRITICAL) — B2/A6 compares against approved amendment baseline
            has_price_finding = False
            has_qty_finding = False
            price_diff = inv_item.unit_price_usd - po_item.unit_price_usd
            if abs(price_diff) >= 0.005:
                has_price_finding = True
                pct_diff = (price_diff / po_item.unit_price_usd) * 100 if po_item.unit_price_usd else 0.0
                total_impact = price_diff * inv_item.quantity
                sign = "+" if total_impact >= 0 else "-"
                impact_str = f"{sign}${abs(total_impact):,.2f}"
                p_sign = "+" if price_diff >= 0 else "-"
                base_unit = getattr(po_item, "base_unit_price_usd", None)
                has_amend_delta = base_unit is not None and abs(base_unit - po_item.unit_price_usd) >= 0.005
                if has_amend_delta and base_unit:
                    base_pct = ((inv_item.unit_price_usd - base_unit) / base_unit) * 100.0
                    desc = (
                        f"Commercial Invoice bills ${inv_item.unit_price_usd:.2f}/{inv_item.uom} vs. "
                        f"approved PO amendment ${po_item.unit_price_usd:.2f}/{inv_item.uom} "
                        f"({p_sign}${abs(price_diff):.2f}, {pct_diff:+.1f}%); "
                        f"base PO was ${base_unit:.2f} ({base_pct:+.1f}%). "
                        "Buyer review can clarify whether to accept the variance or request an invoice correction."
                    )
                    src_a_val = f"${po_item.unit_price_usd:.2f} (approved; base ${base_unit:.2f})"
                else:
                    desc = (
                        f"Commercial Invoice bills ${inv_item.unit_price_usd:.2f}/{inv_item.uom} vs. "
                        f"Buyer PO ${po_item.unit_price_usd:.2f}/{inv_item.uom} ({pct_diff:+.1f}%). "
                        "Buyer review can clarify whether to accept the variance or request an invoice correction."
                    )
                    src_a_val = f"${po_item.unit_price_usd:.2f}"
                price_impact = (
                    "An invoice price above the agreed PO price may need correction or a buyer decision before payment or entry."
                    if price_diff > 0
                    else f"Invoice price is below the agreed PO price ({impact_str} USD across {inv_item.quantity:g} {inv_item.uom}) and may need buyer confirmation."
                )
                findings.append(
                    DiscrepancyItem(
                        id=f"DISC-PRICE-{inv_item.line_no}",
                        rule_id="RULE-V01-PO-PRICE-VARIANCE",
                        category="COMMERCIAL_VARIANCE",
                        severity="CRITICAL",
                        sev="crit",
                        title=f"Line #{inv_item.line_no}: Unit Price Variance vs. Buyer PO ({pct_diff:+.1f}%)",
                        description=desc,
                        body=desc,
                        impact=price_impact,
                        fix="If revised price was agreed: Accept Variance & attach PO Amendment. Otherwise request corrected invoice at PO rate.",
                        source_doc_a="Buyer PO",
                        source_field_a=f"line_items[{idx}].unit_price_usd",
                        source_val_a=src_a_val,
                        source_doc_b="Commercial Invoice",
                        source_field_b=f"line_items[{idx}].unit_price_usd",
                        source_val_b=f"${inv_item.unit_price_usd:.2f}",
                        highlight_cells=[f"po-price{inv_item.line_no}", f"inv-rate{inv_item.line_no}"],
                        cells=[f"po-price{inv_item.line_no}", f"inv-rate{inv_item.line_no}"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        financial_impact_note=f"Net invoice impact: {impact_str} USD across {inv_item.quantity:g} {inv_item.uom}",
                        recommended_actions=[
                            "If revised price was agreed: Accept Variance & attach Buyer PO Amendment / Email",
                            "If billing typo: Request Revised Tally Invoice at PO rate",
                        ],
                    )
                )

            # 7. B1 RULE-V05-PO-OVERSHIPMENT vs RULE-V02-PO-QTY-TOLERANCE
            no_overship = bool(getattr(po, "no_overshipment_allowed", False))
            if no_overship and po_item.quantity > 0 and inv_item.quantity > po_item.quantity + 1e-6:
                has_qty_finding = True
                qty_over = inv_item.quantity - po_item.quantity
                qty_over_pct = (qty_over / po_item.quantity) * 100.0
                over_sev = config.get_overshipment_no_increase_severity()
                desc_over = (
                    f"Commercial Invoice bills {_fmt_qty(inv_item.quantity)} {inv_item.uom} vs. "
                    f"PO authorized quantity {_fmt_qty(po_item.quantity)} {inv_item.uom} "
                    f"(+{_fmt_qty(qty_over)}, +{qty_over_pct:.1f}%). "
                    "PO specifies no over-shipment permitted beyond the authorized PO quantity."
                )
                findings.append(
                    DiscrepancyItem(
                        id=f"DISC-OVERSHIP-{inv_item.line_no}",
                        rule_id="RULE-V05-PO-OVERSHIPMENT",
                        category="COMMERCIAL_VARIANCE",
                        severity=over_sev,
                        sev=_sev_short(over_sev),
                        title=f"Line #{inv_item.line_no}: Over-Shipment Beyond PO Limit (+{_fmt_qty(qty_over)} {inv_item.uom}, +{qty_over_pct:.1f}%)",
                        description=desc_over,
                        body=desc_over,
                        impact="Shipping beyond a no-overshipment PO limit can require supplier quantity correction or an explicit buyer amendment before entry or payment.",
                        fix="Reduce billed/shipped quantity to the PO-authorized cap or obtain a written buyer amendment approving the excess quantity.",
                        source_doc_a="Buyer PO",
                        source_field_a=f"line_items[{idx}].quantity",
                        source_val_a=f"{_fmt_qty(po_item.quantity)} {po_item.uom} (max; no over-shipment)",
                        source_doc_b="Commercial Invoice",
                        source_field_b=f"line_items[{idx}].quantity",
                        source_val_b=f"{_fmt_qty(inv_item.quantity)} {inv_item.uom}",
                        highlight_cells=[f"po-open{inv_item.line_no}", f"inv-qty{inv_item.line_no}"],
                        cells=[f"po-open{inv_item.line_no}", f"inv-qty{inv_item.line_no}"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        recommended_actions=[
                            "Confirm whether buyer authorized excess units via written PO amendment",
                            "If unapproved, request corrected invoice and packing adjustment within PO limit",
                        ],
                    )
                )
            else:
                tol_source = getattr(po, "quantity_tolerance_source", None)
                qty_disc, qty_pass = _check_quantity_tolerance(
                    inv_item=inv_item,
                    po_item=po_item,
                    tolerance_pct=po.quantity_tolerance_pct,
                    idx=idx,
                    tolerance_source=tol_source,
                )
                if qty_disc is not None:
                    has_qty_finding = True
                    findings.append(qty_disc)
                elif qty_pass:
                    passed_checks.append(qty_pass)

            if not has_price_finding and abs(price_diff) < 0.005:
                passed_checks.append(
                    f"Line #{inv_item.line_no} unit price (${inv_item.unit_price_usd:.2f}/{inv_item.uom}) matches Buyer PO"
                )

            # A6 / B3. RULE-V06-LINE-TOTAL-VS-PO (compares against open line value or expected value at PO rate)
            calc_line_total = round(inv_item.quantity * inv_item.unit_price_usd, 2)
            math_valid = abs(calc_line_total - inv_item.total_usd) <= 0.05
            open_line_val = getattr(po_item, "open_line_value_usd", None)
            if open_line_val is not None and float(open_line_val) > 0:
                po_baseline_total = float(open_line_val)
            elif getattr(po_item, "open_balance", None) is not None and float(po_item.open_balance or 0) > 0:
                po_baseline_total = round(float(po_item.open_balance) * po_item.unit_price_usd, 2)
            else:
                po_baseline_total = float(po_item.total_usd)
            expected_val_at_po_rate = round(inv_item.quantity * po_item.unit_price_usd, 2)
            exceeds_without_valid_qty = (
                has_price_finding
                or has_qty_finding
                or abs(inv_item.total_usd - expected_val_at_po_rate) > 0.05
            )
            if (
                math_valid
                and po_baseline_total > 0
                and inv_item.total_usd > po_baseline_total + 0.05
                and exceeds_without_valid_qty
            ):
                val_diff = inv_item.total_usd - po_baseline_total
                val_pct = (val_diff / po_baseline_total) * 100.0
                val_sev = config.get_total_value_variance_severity()
                base_tot = getattr(po_item, "base_total_usd", None)
                base_note = (
                    f" Base PO line value was ${base_tot:,.2f}."
                    if base_tot is not None and abs(base_tot - po_baseline_total) >= 0.05
                    else ""
                )
                exp_note = (
                    f" Expected value at approved PO unit rate (${po_item.unit_price_usd:.2f} × {_fmt_qty(inv_item.quantity)}) is ${expected_val_at_po_rate:,.2f}."
                    if abs(expected_val_at_po_rate - po_baseline_total) >= 0.05
                    else ""
                )
                if has_price_finding and has_qty_finding:
                    derived_suffix = " — derived from the two above"
                    derived_prefix = (
                        "Derived from the unit price and quantity variances above (not an independent error): "
                    )
                    derived_impact = (
                        "Derived mathematical consequence of the unit price and quantity variances above; "
                        "resolving unit price and quantity reconciles line total."
                    )
                elif has_price_finding or has_qty_finding:
                    derived_suffix = " — derived from the price/quantity variance above" if has_price_finding else " — derived from variance above"
                    derived_prefix = "Derived from the line variance above: "
                    derived_impact = (
                        "Derived consequence of the line variance above and may require buyer commercial approval."
                    )
                else:
                    derived_suffix = ""
                    derived_prefix = ""
                    derived_impact = (
                        "Invoice total above the approved PO commitment may require buyer commercial approval."
                    )
                desc_val = (
                    f"{derived_prefix}Invoice line #{inv_item.line_no} total is ${inv_item.total_usd:,.2f} vs. "
                    f"approved PO open line value ${po_baseline_total:,.2f} (+${val_diff:,.2f}, +{val_pct:.1f}%)."
                    f"{exp_note}{base_note}"
                )
                findings.append(
                    DiscrepancyItem(
                        id=f"DISC-VALUE-{inv_item.line_no}",
                        rule_id="RULE-V06-LINE-TOTAL-VS-PO",
                        category="COMMERCIAL_VARIANCE",
                        severity=val_sev,
                        sev=_sev_short(val_sev),
                        title=f"Line #{inv_item.line_no}: Line Value Exceeds Approved PO (+${val_diff:,.2f}, +{val_pct:.1f}%){derived_suffix}",
                        description=desc_val,
                        body=desc_val,
                        impact=derived_impact,
                        fix="Reconcile invoice rate/quantity to approved PO commitment or record buyer sign-off for the increased total value.",
                        source_doc_a="Buyer PO",
                        source_field_a=f"line_items[{idx}].total_usd",
                        source_val_a=f"${po_baseline_total:,.2f}",
                        source_doc_b="Commercial Invoice",
                        source_field_b=f"line_items[{idx}].total_usd",
                        source_val_b=f"${inv_item.total_usd:,.2f}",
                        highlight_cells=[f"po-total{inv_item.line_no}", f"inv-amt{inv_item.line_no}"],
                        cells=[f"po-total{inv_item.line_no}", f"inv-amt{inv_item.line_no}"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        recommended_actions=[
                            "Verify total payable commitment against approved PO / amendment",
                            "Request supplier invoice adjustment or record explicit buyer exception",
                        ],
                    )
                )

            # =========================================================================
            # TIER 3: COMPLIANCE ADVISORIES (HSN/HTS Root & Indian Export GST Route)
            # =========================================================================

            # 8. RULE-C01-WCO-HS6-DIVERGENCE (default ADVISORY via HS_ROOT_MISMATCH_SEVERITY)
            inv_hsn_root = _clean_digits(inv_item.hsn_code)[:6]
            po_hts_root = _clean_digits(po_item.hts_code)[:6]
            if inv_hsn_root and po_hts_root and inv_hsn_root != po_hts_root:
                hs_severity = config.get_hs_root_mismatch_severity()
                hs_sev = _sev_short(hs_severity)
                hs_impact = (
                    "Invoice and PO tariff roots differ. Many importers' brokers assign the final HTS "
                    "at entry from their own parts list, so treat this as informational and confirm with your broker."
                )
                desc = (
                    f"Commercial Invoice HSN ({inv_item.hsn_code}) and Buyer PO HTS ({po_item.hts_code}) "
                    f"differ at the 6-digit root ({inv_hsn_root} vs {po_hts_root}). {hs_impact}"
                )
                findings.append(
                    DiscrepancyItem(
                        id=f"DISC-HS-{inv_item.line_no}",
                        rule_id="RULE-C01-WCO-HS6-DIVERGENCE",
                        category="COMPLIANCE_ADVISORY",
                        severity=hs_severity,
                        sev=hs_sev,
                        title=f"Line #{inv_item.line_no}: 6-Digit HS Root Divergence (Invoice {inv_hsn_root} vs. PO {po_hts_root})",
                        description=desc,
                        body=desc,
                        impact=hs_impact,
                        fix="Treat as informational and confirm the final HTS classification with your licensed US Customs Broker.",
                        source_doc_a="Buyer PO (Commercial Ref)",
                        source_field_a=f"line_items[{idx}].hts_code",
                        source_val_a=po_item.hts_code,
                        source_doc_b="Commercial Invoice (Supplier HSN)",
                        source_field_b=f"line_items[{idx}].hsn_code",
                        source_val_b=inv_item.hsn_code,
                        highlight_cells=[f"po-hts{inv_item.line_no}", f"inv-hsn{inv_item.line_no}"],
                        cells=[f"po-hts{inv_item.line_no}", f"inv-hsn{inv_item.line_no}"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        recommended_actions=[
                            "Treat as informational and confirm final HTS classification with your licensed US Customs Broker",
                        ],
                    )
                )
            elif inv_hsn_root and po_hts_root:
                passed_checks.append(
                    f"Line #{inv_item.line_no} 6-digit HS root aligns ({inv_hsn_root})"
                )

        # B3. RULE-C10-PARTNO-MISSING (ADVISORY) — PO lines carry SKU/part numbers absent on Invoice
        if po_uses_part_numbers and missing_inv_part_lines:
            part_sev = config.get_partno_missing_severity()
            line_refs = ", ".join(f"#{l.line_no}" for l in missing_inv_part_lines)
            po_skus = ", ".join(
                (getattr(p, "part_number", None) or p.sku)
                for p in po.line_items
                if (getattr(p, "part_number", None) or p.sku)
            )
            desc_pn = "The invoice does not show the buyer's part number on these lines. Please add it so lines can be matched automatically."
            hl_pn = [f"inv-desc{l.line_no}" for l in missing_inv_part_lines] + [
                f"po-hts{p.line_no}" for p in po.line_items
            ]
            findings.append(
                DiscrepancyItem(
                    id="DISC-PARTNO-MISSING",
                    rule_id="RULE-C10-PARTNO-MISSING",
                    category="COMPLIANCE_ADVISORY",
                    severity=part_sev,
                    sev=_sev_short(part_sev),
                    title=f"Buyer Part Numbers Missing on Commercial Invoice (Lines {line_refs})",
                    description=desc_pn,
                    body=desc_pn,
                    impact="Without buyer part numbers on the invoice, line matching relies on descriptions and can require buyer confirmation.",
                    fix="Please add the buyer's part number / SKU column to the Commercial Invoice so lines can be matched automatically.",
                    source_doc_a="Buyer PO",
                    source_field_a="line_items.part_number",
                    source_val_a=po_skus or "Part numbers declared",
                    source_doc_b="Commercial Invoice",
                    source_field_b="line_items.part_number",
                    source_val_b=f"Missing on lines {line_refs}",
                    highlight_cells=hl_pn,
                    cells=hl_pn,
                    locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                    recommended_actions=[
                        "Request supplier to include buyer part numbers / SKUs on the Commercial Invoice",
                    ],
                )
            )
        elif po_uses_part_numbers and inv.line_items:
            passed_checks.append("Buyer part numbers declared on all Commercial Invoice lines")

        # A3 Header Total Fallback when any invoice line was unmatched
        if unmatched_inv_lines:
            inv_total_val = inv.total_invoice_value_usd or sum(l.total_usd for l in inv.line_items)
            po_total_val = po.total_po_value_usd or sum(l.total_usd for l in po.line_items)
            if inv_total_val > 0 and po_total_val > 0:
                tot_diff = inv_total_val - po_total_val
                tot_pct = (tot_diff / po_total_val) * 100.0
                t_sign = "+" if tot_diff >= 0 else "-"
                tot_sev = config.get_unmatched_total_compare_severity()
                desc_tot = (
                    f"Because line-level PO matching did not succeed for all lines, PortGate compared header totals only: "
                    f"Invoice total ${inv_total_val:,.2f} vs. approved PO total ${po_total_val:,.2f} "
                    f"({t_sign}${abs(tot_diff):,.2f}, {tot_pct:+.1f}%). "
                    "Not evaluated: line-level price, quantity and value checks need a matched line."
                )
                findings.append(
                    DiscrepancyItem(
                        id="DISC-UNMATCHED-TOTAL",
                        rule_id="RULE-V07-UNMATCHED-TOTAL-COMPARE",
                        category="COMMERCIAL_VARIANCE",
                        severity=tot_sev,
                        sev=_sev_short(tot_sev),
                        title=f"Header Total Comparison (Unmatched Line Fallback): ${inv_total_val:,.2f} vs. Approved PO ${po_total_val:,.2f} ({tot_pct:+.1f}%)",
                        description=desc_tot,
                        body=desc_tot,
                        impact="Header total comparison is only a fallback when line matching fails; individual line prices and quantities remain unevaluated.",
                        fix="Resolve the line matching gap so line-level unit price, quantity, and value checks can execute.",
                        source_doc_a="Buyer PO",
                        source_field_a="total_po_value_usd",
                        source_val_a=f"${po_total_val:,.2f}",
                        source_doc_b="Commercial Invoice",
                        source_field_b="total_invoice_value_usd",
                        source_val_b=f"${inv_total_val:,.2f}",
                        highlight_cells=["po-total", "inv-total"],
                        cells=["po-total", "inv-total"],
                        locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                        recommended_actions=[
                            "Confirm PO line mapping and part numbers so line checks can run",
                        ],
                    )
                )

        # 8. RULE-V03-INCOTERM-VALUATION (WARNING / COMMERCIAL_VARIANCE)
        po_inco_raw = getattr(po, "incoterm", None) or getattr(po, "incoterms", None) or ""
        inv_inco_raw = getattr(inv, "incoterm", None) or getattr(inv, "incoterms", None) or ""
        po_inco_code = _extract_incoterm_code(po_inco_raw)
        inv_inco_code = _extract_incoterm_code(inv_inco_raw)

        if po_inco_code and inv_inco_code and po_inco_code != inv_inco_code:
            desc_inco = (
                f"Buyer PO specifies {po_inco_code} while Commercial Invoice declares {inv_inco_code}. "
                "Incoterms affect how freight and insurance are separated on commercial invoices and entry worksheets. "
                "Confirm whether the Incoterm change was commercially agreed."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-INCOTERM",
                    rule_id="RULE-V03-INCOTERM-VALUATION",
                    category="COMMERCIAL_VARIANCE",
                    severity="WARNING",
                    sev="warn",
                    title="Incoterm Valuation Conflict (PO vs. Commercial Invoice)",
                    description=desc_inco,
                    body=desc_inco,
                    impact="Incoterm differences between the PO and invoice can affect customs valuation calculations and may require broker review.",
                    fix="Reconcile delivery terms: regenerate Commercial Invoice to match contract PO term, or execute an authorized PO Amendment.",
                    source_doc_a="Buyer PO",
                    source_field_a="incoterms",
                    source_val_a=str(po_inco_raw),
                    source_doc_b="Commercial Invoice",
                    source_field_b="incoterms",
                    source_val_b=str(inv_inco_raw),
                    highlight_cells=["po-incoterm", "inv-incoterm"],
                    cells=["po-incoterm", "inv-incoterm"],
                    locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                    recommended_actions=[
                        "Confirm agreed shipping Incoterm in buyer contract",
                        "Regenerate Commercial Invoice with PO Incoterm or execute formal PO Amendment",
                    ],
                )
            )

        # B7. RULE-C06-CIF-FREIGHT-NOT-ITEMIZED (ADVISORY / COMPLIANCE_ADVISORY)
        if inv_inco_code in ("CIF", "CIP", "CFR", "CPT"):
            stmt = (getattr(inv, "freight_insurance_statement", None) or "").strip()
            stmt_l = stmt.lower()
            freight_val = getattr(inv, "freight_usd", None) or 0.0
            ins_val = getattr(inv, "insurance_usd", None) or 0.0
            explicitly_unitemized = any(
                kw in stmt_l
                for kw in ("not separately itemized", "not itemized", "not stated", "included", "unitemized")
            )
            if explicitly_unitemized or (freight_val <= 0 and ins_val <= 0):
                b7_sev = config.get_cif_freight_unitemized_severity()
                desc_b7 = (
                    f"Commercial Invoice uses {inv_inco_code} ({inv_inco_raw}) without separately itemizing international freight"
                    + (" and insurance" if inv_inco_code in ("CIF", "CIP") else "")
                    + ". Confirm freight and insurance deductions with your customs broker so dutiable value can be verified."
                )
                findings.append(
                    DiscrepancyItem(
                        id="DISC-CIF-FREIGHT",
                        rule_id="RULE-C06-CIF-FREIGHT-NOT-ITEMIZED",
                        category="COMPLIANCE_ADVISORY",
                        severity=b7_sev,
                        sev=_sev_short(b7_sev),
                        title=f"{inv_inco_code} Invoice Without Itemized Freight / Insurance",
                        description=desc_b7,
                        body=desc_b7,
                        impact="When freight and insurance are not itemized on a CIF/CIP/CFR/CPT invoice, customs brokers may need separate breakouts to determine dutiable value.",
                        fix="Ask the supplier or forwarder to itemize ocean/air freight and marine insurance charges, or confirm dutiable basis with your broker.",
                        source_doc_a="Commercial Invoice",
                        source_field_a="incoterms",
                        source_val_a=str(inv_inco_raw),
                        source_doc_b="Commercial Invoice",
                        source_field_b="freight_insurance_statement",
                        source_val_b=stmt or "Not separately itemized",
                        highlight_cells=["inv-incoterm"],
                        cells=["inv-incoterm"],
                        locs=[["inv", "Commercial Invoice"]],
                        recommended_actions=[
                            "Request separate freight and insurance breakdown if claiming FOB/FCA customs valuation deductions",
                        ],
                    )
                )

        # 8b. RULE-V04-CURRENCY-CONSISTENCY (WARNING / COMMERCIAL_VARIANCE)
        po_curr = (getattr(po, "currency", None) or "USD").upper().strip()
        inv_curr = (getattr(inv, "currency", None) or "USD").upper().strip()
        if po_curr and inv_curr and po_curr != inv_curr:
            desc_curr = (
                f"Currency mismatch detected: Buyer PO specifies {po_curr} while Commercial Invoice declares {inv_curr}. "
                "Differing currencies can cause valuation and exchange-rate discrepancies during entry review."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-CURRENCY-MISMATCH",
                    rule_id="RULE-V04-CURRENCY-CONSISTENCY",
                    category="COMMERCIAL_VARIANCE",
                    severity="WARNING",
                    sev="warn",
                    title=f"Currency Mismatch ({po_curr} vs. {inv_curr})",
                    description=desc_curr,
                    body=desc_curr,
                    impact="Currency mismatches can cause valuation reconciliation errors and processing delays.",
                    fix=f"Reconcile invoicing currency to agree with contract PO currency ({po_curr}).",
                    source_doc_a="Buyer PO",
                    source_field_a="currency",
                    source_val_a=po_curr,
                    source_doc_b="Commercial Invoice",
                    source_field_b="currency",
                    source_val_b=inv_curr,
                    highlight_cells=["po-currency", "inv-currency"],
                    cells=["po-currency", "inv-currency"],
                    locs=[["inv", "Commercial Invoice"], ["po", "Buyer PO"]],
                    recommended_actions=[
                        f"Reissue Commercial Invoice denominated in agreed contract currency ({po_curr})",
                        "Verify foreign exchange rate conversion clause in purchase agreement",
                    ],
                )
            )

        # B4. RULE-C04-AMENDMENT-NOT-REFERENCED (ADVISORY / COMPLIANCE_ADVISORY)
        po_amendments = getattr(po, "amendments", None) or []
        if po_amendments:
            latest_amend = po_amendments[-1]
            inv_amend_ref = (getattr(inv, "po_amendment_ref", None) or "").strip()
            unreferenced = (
                not inv_amend_ref
                or inv_amend_ref.lower() in ("not stated", "none", "n/a", "na", "-")
                or latest_amend.amendment_ref.upper() not in inv_amend_ref.upper()
            )
            if unreferenced:
                b4_sev = config.get_po_amendment_unreferenced_severity()
                date_part = f" ({latest_amend.approval_date})" if latest_amend.approval_date else ""
                desc_b4 = (
                    f"Buyer PO '{po.po_number}' carries approved amendment '{latest_amend.amendment_ref}'{date_part}, "
                    f"which is not referenced on the Commercial Invoice ('{inv_amend_ref or 'Not stated'}'). "
                    "Referencing the approved amendment on the invoice can help AP and customs reviewers trace updated terms."
                )
                findings.append(
                    DiscrepancyItem(
                        id="DISC-AMENDMENT-REF",
                        rule_id="RULE-C04-AMENDMENT-NOT-REFERENCED",
                        category="COMPLIANCE_ADVISORY",
                        severity=b4_sev,
                        sev=_sev_short(b4_sev),
                        title=f"Approved PO Amendment '{latest_amend.amendment_ref}' Not Referenced on Invoice",
                        description=desc_b4,
                        body=desc_b4,
                        impact="Omitting the PO amendment reference can create manual trace work when comparing amended pricing or terms.",
                        fix=f"Add PO amendment reference '{latest_amend.amendment_ref}' to the Commercial Invoice header if applicable.",
                        source_doc_a="Buyer PO",
                        source_field_a="amendments",
                        source_val_a=f"{latest_amend.amendment_ref}{date_part}",
                        source_doc_b="Commercial Invoice",
                        source_field_b="po_amendment_ref",
                        source_val_b=inv_amend_ref or "Not stated",
                        highlight_cells=["po-number", "inv-po-ref"],
                        cells=["po-number", "inv-po-ref"],
                        locs=[["po", "Buyer PO"], ["inv", "Commercial Invoice"]],
                        recommended_actions=[
                            f"Confirm supplier is billing under amendment {latest_amend.amendment_ref} and cite it on the invoice",
                        ],
                    )
                )

        # B6. RULE-C05-PACKING-CONFIG-VS-PO (ADVISORY / COMPLIANCE_ADVISORY)
        pack_diffs: List[str] = []
        po_pcs_ctn = getattr(po, "pcs_per_carton", None)
        po_ctns_pal = getattr(po, "cartons_per_pallet", None)
        po_ispm = getattr(po, "ispm15_required", False)

        pl_allocs = getattr(pl, "carton_allocations", None) or []
        if po_pcs_ctn and po_pcs_ctn > 0:
            mismatch_groups = [
                f"{g.cartons} ctns @ {g.pcs_per_carton:g} PCS/ctn (range {g.carton_range})"
                for g in pl_allocs
                if g.pcs_per_carton is not None and g.pcs_per_carton > 0 and abs(g.pcs_per_carton - po_pcs_ctn) > 0.05
            ]
            if mismatch_groups:
                pack_diffs.append(
                    f"pieces per carton differs ({'; '.join(mismatch_groups)} vs. PO {po_pcs_ctn:g} PCS/ctn)"
                )

        pl_pallets = getattr(pl, "pallet_count", None)
        if po_ctns_pal and po_ctns_pal > 0 and pl_pallets and pl_pallets > 0 and pl.total_cartons > 0:
            actual_ctns_per_pallet = pl.total_cartons / pl_pallets
            if abs(actual_ctns_per_pallet - po_ctns_pal) > 0.05:
                pack_diffs.append(
                    f"cartons per pallet averages {actual_ctns_per_pallet:.1f} ({pl.total_cartons}/{pl_pallets}) vs. PO {po_ctns_pal:g}"
                )

        if po_ispm and pl_pallets and pl_pallets > 0 and getattr(pl, "ispm15_stated", None) is False:
            pack_diffs.append("ISPM 15 heat-treatment mark is required by PO but not stated on the Packing List")

        if pack_diffs:
            b6_sev = config.get_packing_config_mismatch_severity()
            desc_b6 = (
                f"Packing List configuration differs from Buyer PO packing specification: {'; '.join(pack_diffs)}. "
                "Verify warehouse receiving and palletization compatibility before dispatch."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-PACKING-CONFIG",
                    rule_id="RULE-C05-PACKING-CONFIG-VS-PO",
                    category="COMPLIANCE_ADVISORY",
                    severity=b6_sev,
                    sev=_sev_short(b6_sev),
                    title="Packing Configuration Differs From PO Terms",
                    description=desc_b6,
                    body=desc_b6,
                    impact="Changes in carton pack density or pallet ti-hi can affect warehouse receiving slots, labeling, or freight cube assumptions.",
                    fix="Confirm mixed carton pack counts and palletization plan with receiving warehouse, or repack to PO spec.",
                    source_doc_a="Buyer PO",
                    source_field_a="packing_terms",
                    source_val_a=f"{po_pcs_ctn or '?'} PCS/ctn, {po_ctns_pal or '?'} ctns/pallet",
                    source_doc_b="Packing List",
                    source_field_b="carton_allocations",
                    source_val_b="; ".join(pack_diffs),
                    highlight_cells=["pl-cartons"],
                    cells=["pl-cartons"],
                    locs=[["po", "Buyer PO"], ["pl", "Packing List"]],
                    recommended_actions=[
                        "Notify destination warehouse of non-standard carton/pallet pack density",
                    ],
                )
            )

        # B8. RULE-C07-REQUIRED-DOCS-CHECKLIST (ADVISORY / COMPLIANCE_ADVISORY)
        _catchall_doc_re = re.compile(
            r"(applicable authorities|required by applicable|any export\s*/\s*import|any other doc|such other doc|required by law|other required data)",
            re.IGNORECASE,
        )
        _bol_re = re.compile(r"\b(bill of lading|air waybill|sea waybill|b/l|awb)\b", re.IGNORECASE)
        req_docs = [
            d.strip()
            for d in (getattr(po, "required_documents", None) or [])
            if str(d).strip() and not _catchall_doc_re.search(str(d))
        ]
        if req_docs:
            present_raw = list(getattr(packet, "present_documents", None) or [])
            present_raw.extend(["commercial invoice", "packing list", "buyer po"])
            present_norm = " | ".join(re.sub(r"[^a-z0-9]+", " ", str(p).lower()).strip() for p in present_raw)

            def _is_doc_present(req: str) -> bool:
                r = re.sub(r"[^a-z0-9]+", " ", req.lower()).strip()
                if not r:
                    return True
                if r in present_norm:
                    return True
                if "invoice" in r and "commercial invoice" in present_norm:
                    return True
                if "packing" in r and "packing list" in present_norm:
                    return True
                return False

            def _format_missing_doc_label(doc: str) -> str:
                if _bol_re.search(doc):
                    return f"{doc} (typically issued after loading)"
                return doc

            missing_docs_raw = [d for d in req_docs if not _is_doc_present(d)]
            if missing_docs_raw:
                missing_docs = [_format_missing_doc_label(d) for d in missing_docs_raw]
                b8_sev = config.get_required_docs_missing_severity()
                missing_list = ", ".join(missing_docs)
                desc_b8 = (
                    f"Required by PO but not in this packet: {missing_list}. "
                    "Obtain missing pre-shipment documents prior to entry handoff; "
                    "carrier transport documents such as a bill of lading are typically issued after loading."
                )
                findings.append(
                    DiscrepancyItem(
                        id="DISC-REQUIRED-DOCS",
                        rule_id="RULE-C07-REQUIRED-DOCS-CHECKLIST",
                        category="COMPLIANCE_ADVISORY",
                        severity=b8_sev,
                        sev=_sev_short(b8_sev),
                        title="PO Required Documents Not Included in Packet",
                        description=desc_b8,
                        body=desc_b8,
                        impact="Missing pre-shipment supporting documents may need follow-up prior to cargo release; bills of lading are typically issued after vessel/flight loading.",
                        fix=f"Collect and attach pre-shipment documents ({', '.join(missing_docs_raw)}) when available.",
                        source_doc_a="Buyer PO",
                        source_field_a="required_documents",
                        source_val_a=", ".join(req_docs),
                        source_doc_b="Uploaded Packet",
                        source_field_b="present_documents",
                        source_val_b=f"Missing: {missing_list}",
                        highlight_cells=["po-docs"],
                        cells=["po-docs"],
                        locs=[["po", "Buyer PO"]],
                        recommended_actions=[
                            f"Confirm pre-shipment availability for missing documents ({missing_list})",
                        ],
                    )
                )

    # B9. RULE-C02-EXPORT-GST-ROUTE (CRITICAL hard conflict — supplier-only export GST treatment check)
    exp_iso = (getattr(inv, "exporter_country_iso", None) or "").upper().strip()
    is_indian_context = inv.export_tax_route == "LUT_BOND" or exp_iso in ("IN", "") or bool(inv.exporter_gstin)
    has_igst_paid = inv.export_tax_route == "IGST_PAYMENT" or bool(getattr(inv, "igst_amount_usd", 0) and inv.igst_amount_usd > 0)
    has_lut_arn = bool(inv.lut_arn_number and inv.lut_arn_number.strip())
    if is_indian_context and not has_lut_arn and not has_igst_paid:
        desc_lut = (
            "Invoice doesn't state the GST treatment of the export (LUT ARN or IGST paid). "
            "Only the supplier can supply this."
        )
        findings.append(
            DiscrepancyItem(
                id="DISC-LUT-ARN",
                rule_id="RULE-C02-EXPORT-GST-ROUTE",
                category="DETERMINISTIC_CONFLICT",
                severity="CRITICAL",
                sev="crit",
                cells=["inv-lut"],
                locs=[["inv", "Commercial Invoice"]],
                body=desc_lut,
                impact="Indian export GST treatment (LUT ARN or IGST payment) is unstated; blocks reconciliation unless the supplier updates the invoice or the buyer records an explicit sign-off with a reason.",
                fix="Supplier can add the FY LUT ARN or state IGST paid on the Commercial Invoice header.",
                title="Missing Export GST Treatment (LUT ARN or IGST Paid)",
                description=desc_lut,
                source_doc_a="Commercial Invoice",
                source_field_a="export_tax_route",
                source_val_a="Not stated" if inv.export_tax_route == "UNKNOWN" else "LUT declared (ARN missing)",
                source_doc_b="Commercial Invoice",
                source_field_b="lut_arn_number",
                source_val_b="MISSING",
                highlight_cells=["inv-lut"],
                recommended_actions=[
                    "Supplier: Add valid FY LUT ARN or IGST payment note on Commercial Invoice and re-upload",
                    "Or Buyer: Record an explicit sign-off with a written reason if handled offline",
                ],
            )
        )

    # 10. RULE-C03-CBP-VAGUE-CARGO-DESC (WARNING; linked with unmatched-line finding on A5)
    for idx, inv_item in enumerate(inv.line_items):
        if po is not None and inv_item.line_no in unmatched_inv_lines:
            continue  # A5: already linked inside DISC-UNEXPECTED-LINE-{line_no}
        raw_desc = (inv_item.description or "").strip()
        if _is_vague_description(raw_desc):
            desc_vague = (
                f"Commercial Invoice line #{inv_item.line_no} cargo description '{raw_desc}' is generic. "
                "Generic commodity descriptions can delay manifest screening and entry classification review. "
                "Specific product identity, construction, and material composition help your broker confirm classification."
            )
            findings.append(
                DiscrepancyItem(
                    id=f"DISC-DESC-VAGUE-{inv_item.line_no}",
                    rule_id="RULE-C03-CBP-VAGUE-CARGO-DESC",
                    category="COMPLIANCE_ADVISORY",
                    severity="WARNING",
                    sev="warn",
                    title=f"Line #{inv_item.line_no}: Vague Commodity Description",
                    description=desc_vague,
                    body=desc_vague,
                    impact="Generic cargo descriptions can cause manifest queries, document rework, or an exam request.",
                    fix="Amend cargo description on invoice to include specific material composition (e.g. '100% Combed Cotton Knitted T-Shirt').",
                    source_doc_a="Commercial Invoice",
                    source_field_a=f"line_items[{idx}].description",
                    source_val_a=raw_desc,
                    source_doc_b=f"Cargo Description Specificity Check ({CBP_VAGUE_DESCRIPTIONS_VERSION})",
                    source_field_b="acceptable_description_rule",
                    source_val_b="Requires specific product type + material",
                    highlight_cells=[f"inv-desc{inv_item.line_no}"],
                    cells=[f"inv-desc{inv_item.line_no}"],
                    locs=[["inv", "Commercial Invoice"]],
                    recommended_actions=[
                        "Update Commercial Invoice description with specific product identity and material composition",
                        "Align description with Buyer PO product specification",
                    ],
                )
            )

    # B10. Optional (OFF by default): RULE-C08-COPIED-PRIOR-DESCRIPTION
    legacy_note = (getattr(inv, "legacy_description_note", None) or "").strip()
    if config.is_copied_prior_desc_rule_enabled() and legacy_note:
        if any(kw in legacy_note.lower() for kw in ("copied", "prior filing", "legacy")):
            b10_sev = config.get_copied_prior_desc_severity()
            desc_b10 = (
                f"Invoice includes note indicating description was reused from a prior filing ('{legacy_note}'). "
                "Verify the current shipment description reflects actual goods shipped."
            )
            findings.append(
                DiscrepancyItem(
                    id="DISC-COPIED-DESC",
                    rule_id="RULE-C08-COPIED-PRIOR-DESCRIPTION",
                    category="COMPLIANCE_ADVISORY",
                    severity=b10_sev,
                    sev=_sev_short(b10_sev),
                    title="Invoice Notes Cargo Description Copied from Prior Filing",
                    description=desc_b10,
                    body=desc_b10,
                    impact="Reusing legacy cargo descriptions can carry over inaccurate commodity details.",
                    fix="Confirm current commodity description against shipped engineering/part specs.",
                    source_doc_a="Commercial Invoice",
                    source_field_a="legacy_description_note",
                    source_val_a=legacy_note,
                    source_doc_b="Current PO Spec",
                    source_field_b="line_items",
                    source_val_b="Check against current shipment",
                    highlight_cells=["inv-desc1"],
                    cells=["inv-desc1"],
                    locs=[["inv", "Commercial Invoice"]],
                    recommended_actions=["Verify commodity wording is not stale copy-paste"],
                )
            )

    # Attach verified EvidenceSnippets cleanly by rule + matched line IDs, and mark PortGate summary (A1/A3)
    evidence_pool = [
        ev for ev in (getattr(packet, "evidence_snippets", None) or [])
        if getattr(ev, "verified", True)
    ]
    for f in findings:
        if not getattr(f, "portgate_summary", None):
            f.portgate_summary = f.description or f.body or f.title
    if evidence_pool:
        _attach_evidence_to_findings(findings, evidence_pool, inv=inv, po=po, pl=pl)

    # Compile Passed Checks (rule-driven, no invented facts)
    if not any(d.id.startswith("DISC-MATH") for d in findings) and inv.line_items:
        passed_checks.append("Commercial Invoice line arithmetic (Qty × Rate = Total) verified")
    if not any(d.id == "DISC-LUT-ARN" for d in findings) and inv.export_tax_route == "LUT_BOND" and inv.lut_arn_number:
        passed_checks.append(f"Export GST LUT/Bond ARN declared: {inv.lut_arn_number}")
    if po:
        po_curr = (getattr(po, "currency", None) or "").upper().strip()
        inv_curr = (getattr(inv, "currency", None) or "").upper().strip()
        if po_curr and inv_curr and po_curr == inv_curr:
            passed_checks.append(f"Currency {po_curr} consistent across all documents")

        has_inco_disc = any(d.id == "DISC-INCOTERM" for d in findings)
        if not has_inco_disc and po.incoterms:
            passed_checks.append(f"Incoterms {po.incoterms} agreed on Buyer PO")

    pol_val = (getattr(packet, "port_of_loading", None) or "").strip()
    if not pol_val and getattr(packet, "corridor", None) and "->" in packet.corridor:
        pol_val = packet.corridor.split("->")[0].strip()
    if pol_val:
        passed_checks.append(f"Port of loading declared: {pol_val}")

    dedup_passed = list(dict.fromkeys(passed_checks))
    return findings, dedup_passed


def _attach_evidence_to_findings(
    findings: List[DiscrepancyItem],
    evidence_pool: List[EvidenceSnippet],
    inv: Optional[CommercialInvoice] = None,
    po: Optional[BuyerPO] = None,
    pl: Optional[PackingList] = None,
) -> None:
    """
    A3 Deterministic finding-to-evidence mapper.
    Maps each finding ONLY to verbatim document snippets for the exact document(s),
    row type (line vs header total vs table header), and matched line IDs that caused it.
    Never matches across unrelated lines.
    """
    inv_by_line = {it.line_no: (idx, it) for idx, it in enumerate(inv.line_items)} if inv else {}
    po_by_line = {it.line_no: (idx, it) for idx, it in enumerate(po.line_items)} if po else {}
    pl_by_line = {it.line_no: (idx, it) for idx, it in enumerate(pl.items)} if pl else {}

    def _ev_line(ev: EvidenceSnippet) -> Optional[int]:
        if getattr(ev, "line", None) is not None:
            return int(ev.line)
        m = re.search(r"\[(\d+)\]", ev.field or "")
        if m:
            idx = int(m.group(1))
            if ev.doc == "inv" and inv and idx < len(inv.line_items):
                return inv.line_items[idx].line_no
            if ev.doc == "po" and po and idx < len(po.line_items):
                return po.line_items[idx].line_no
            if ev.doc == "pl" and pl and idx < len(pl.items):
                return pl.items[idx].line_no
            return idx + 1
        return None

    def _select(
        *,
        doc: Optional[str] = None,
        line: Optional[int] = None,
        field_contains: Optional[tuple[str, ...]] = None,
        exclude_field_contains: Optional[tuple[str, ...]] = None,
    ) -> List[EvidenceSnippet]:
        out: List[EvidenceSnippet] = []
        for ev in evidence_pool:
            if doc and ev.doc != doc:
                continue
            fld = (ev.field or "").lower()
            if field_contains and not any(tok in fld for tok in field_contains):
                continue
            if exclude_field_contains and any(tok in fld for tok in exclude_field_contains):
                continue
            if line is not None and _ev_line(ev) != line:
                continue
            out.append(ev)
        return out

    def _inv_line_evidence(inv_line_no: int) -> List[EvidenceSnippet]:
        rows = _select(doc="inv", line=inv_line_no, field_contains=("row",), exclude_field_contains=("weights",))
        if rows:
            return rows
        return _select(doc="inv", line=inv_line_no, exclude_field_contains=("weights", "total"))

    def _inv_weight_evidence(inv_line_no: int) -> List[EvidenceSnippet]:
        wrows = _select(doc="inv", line=inv_line_no, field_contains=("weights_row", "weights"))
        return wrows or _inv_line_evidence(inv_line_no)

    def _po_line_evidence(po_line_no: int) -> List[EvidenceSnippet]:
        rows = _select(doc="po", line=po_line_no, field_contains=("row",))
        return rows or _select(doc="po", line=po_line_no)

    def _pl_line_evidence(pl_line_no: int) -> List[EvidenceSnippet]:
        rows = _select(doc="pl", line=pl_line_no, field_contains=("row", "weights"))
        return rows or _select(doc="pl", line=pl_line_no)

    def _dedup(items: List[EvidenceSnippet], limit: int = 6) -> List[EvidenceSnippet]:
        seen: set[tuple[str, int, str]] = set()
        res: List[EvidenceSnippet] = []
        for ev in items:
            key = (ev.doc, int(ev.page or 1), (ev.snippet or "").strip())
            if key in seen or not key[2]:
                continue
            seen.add(key)
            res.append(ev)
            if len(res) >= limit:
                break
        return res

    wt_tol = config.get_weight_xdoc_epsilon_kg()

    for f in findings:
        rid = f.rule_id or ""
        fid = f.id or ""
        matched: List[EvidenceSnippet] = []

        # Extract line number from finding ID/field if line-specific
        m_id = re.search(r"-(\d+)$", fid)
        m_src = re.search(r"Line #(\d+)", f.source_field_a or f.title or "")
        line_num = int(m_id.group(1)) if m_id else (int(m_src.group(1)) if m_src else None)

        if rid == "RULE-D01-CARTON-SYNC":
            # Invoice carton total row + PL carton total row + per-line carton mismatch rows
            matched.extend(_select(doc="inv", field_contains=("cartons_total_row", "weights_total_row", "total_cartons")))
            matched.extend(_select(doc="pl", field_contains=("cartons_total_row", "weights_total_row", "total_cartons")))
            if inv and pl:
                for inv_it in inv.line_items:
                    pl_it = _match_pl_line_to_inv(inv_it, pl.items)
                    if (
                        pl_it is not None
                        and inv_it.carton_count is not None
                        and inv_it.carton_count > 0
                        and pl_it.carton_count > 0
                        and int(inv_it.carton_count) != int(pl_it.carton_count)
                    ):
                        matched.extend(_inv_weight_evidence(inv_it.line_no))
                        matched.extend(_pl_line_evidence(pl_it.line_no))

        elif rid in ("RULE-D02-WEIGHT-PHYSICS", "RULE-D02B-WEIGHT-EQUALITY"):
            target_doc = "pl" if "packing list" in (f.source_doc_a or "").lower() else "inv"
            if line_num is not None:
                if target_doc == "inv":
                    matched.extend(_inv_weight_evidence(line_num))
                else:
                    matched.extend(_pl_line_evidence(line_num))
            else:
                matched.extend(_select(doc=target_doc, field_contains=("weights_total_row", "total_gross_weight", "total_net_weight")))

        elif rid == "RULE-D03-GROSS-WT-SYNC":
            matched.extend(_select(doc="inv", field_contains=("weights_total_row", "total_gross_weight")))
            matched.extend(_select(doc="pl", field_contains=("weights_total_row", "total_gross_weight")))

        elif rid == "RULE-D07-WEIGHT-XDOC":
            if inv and pl:
                for inv_it in inv.line_items:
                    pl_it = _match_pl_line_to_inv(inv_it, pl.items)
                    if pl_it is None:
                        continue
                    net_diff = (
                        inv_it.net_weight_kg is not None
                        and pl_it.net_weight_kg is not None
                        and abs(inv_it.net_weight_kg - pl_it.net_weight_kg) > wt_tol
                    )
                    gross_diff = (
                        inv_it.gross_weight_kg is not None
                        and pl_it.gross_weight_kg is not None
                        and abs(inv_it.gross_weight_kg - pl_it.gross_weight_kg) > wt_tol
                    )
                    if net_diff or gross_diff:
                        matched.extend(_inv_weight_evidence(inv_it.line_no))
                        matched.extend(_pl_line_evidence(pl_it.line_no))
            matched.extend(_select(doc="inv", field_contains=("weights_total_row",)))
            matched.extend(_select(doc="pl", field_contains=("weights_total_row",)))

        elif rid in (
            "RULE-V01-PO-PRICE-VARIANCE",
            "RULE-V02-PO-QTY-TOLERANCE",
            "RULE-V05-PO-OVERSHIPMENT",
            "RULE-V06-LINE-TOTAL-VS-PO",
            "RULE-C01-WCO-HS6-DIVERGENCE",
        ) and line_num is not None:
            matched.extend(_inv_line_evidence(line_num))
            inv_pair = inv_by_line.get(line_num)
            po_lno = inv_pair[1].po_line_ref if inv_pair else None
            if po_lno is not None:
                matched.extend(_po_line_evidence(po_lno))
                matched.extend(_select(doc="po", line=po_lno, field_contains=("amend",)))
                if not _select(doc="po", line=po_lno, field_contains=("amend",)):
                    matched.extend(_select(doc="po", field_contains=("amend", "tolerance")))

        elif rid == "RULE-D04-UOM-CONSISTENCY" and line_num is not None:
            matched.extend(_inv_line_evidence(line_num))
            inv_pair = inv_by_line.get(line_num)
            if inv_pair and pl:
                pl_it = _match_pl_line_to_inv(inv_pair[1], pl.items)
                if pl_it is not None:
                    matched.extend(_pl_line_evidence(pl_it.line_no))

        elif rid in ("RULE-D05-LINE-TOTAL-ARITHMETIC", "RULE-C03-CBP-VAGUE-CARGO-DESC", "RULE-C00-UNORDERED-ITEM") and line_num is not None:
            matched.extend(_inv_line_evidence(line_num))

        elif rid == "RULE-C09-PL-NO-LINE-QTY":
            matched.extend(_select(doc="pl", field_contains=("table_header_row", "header")))

        elif rid == "RULE-C10-PARTNO-MISSING":
            matched.extend(_select(doc="inv", field_contains=("table_header_row",)))
            for p_it in (po.line_items if po else []):
                if getattr(p_it, "part_number", None):
                    matched.extend(_po_line_evidence(p_it.line_no))
            for i_it in (inv.line_items if inv else []):
                if not (getattr(i_it, "part_number", None) or "").strip():
                    matched.extend(_inv_line_evidence(i_it.line_no))

        elif rid == "RULE-V03-INCOTERM-VALUATION":
            matched.extend(_select(field_contains=("incoterm",)))
        elif rid == "RULE-V04-CURRENCY-CONSISTENCY":
            matched.extend(_select(field_contains=("currency",)))
        elif rid == "RULE-C02-EXPORT-GST-ROUTE":
            matched.extend(_select(doc="inv", field_contains=("lut", "gst", "tax")))
        elif rid == "RULE-C04-AMENDMENT-NOT-REFERENCED":
            matched.extend(_select(field_contains=("amend",)))
        elif rid == "RULE-C05-PACKING-CONFIG-VS-PO":
            matched.extend(_select(field_contains=("packing", "pcs_per_carton", "pallet", "alloc", "ispm")))
        elif rid == "RULE-C06-CIF-FREIGHT-NOT-ITEMIZED":
            matched.extend(_select(doc="inv", field_contains=("freight", "incoterm")))
        elif rid == "RULE-C07-REQUIRED-DOCS-CHECKLIST":
            matched.extend(_select(doc="po", field_contains=("required_doc", "documents")))
        elif rid == "RULE-C08-COPIED-PRIOR-DESCRIPTION":
            matched.extend(_select(doc="inv", field_contains=("legacy", "copied")))
        elif rid == "RULE-C01-PO-REFERENCE-MISMATCH":
            matched.extend(_select(field_contains=("po_number", "buyer_po_ref")))
        elif rid == "RULE-C02-SUPPLIER-IDENTITY-MISMATCH":
            matched.extend(_select(field_contains=("exporter_name", "supplier")))
        elif rid == "RULE-D06-HEADER-LINE-SUM-SYNC":
            matched.extend(_select(doc="inv", field_contains=("total", "invoice_total")))

        f.evidence = _dedup(matched, limit=6)


def run_deterministic_audit(
    packet: ShipmentPacket,
    session_token: str = "",
    revision_number: int = 1,
) -> AuditResponse:
    """
    Backwards-compatible convenience function combining linting and serialization.
    """
    from app.services.serializer import build_audit_response

    findings, passed_checks = run_deterministic_lint(packet)
    return build_audit_response(
        packet=packet,
        findings=findings,
        passed_checks=passed_checks,
        session_token=session_token,
        revision_number=revision_number,
    )

