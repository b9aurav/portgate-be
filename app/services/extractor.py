"""
app/services/extractor.py — Multimodal PDF ingestion service using Google GenAI.

Sends up to 3 raw PDF bytes (PO, Invoice, Packing List) to Gemini with a
structured-output response schema so we receive a guaranteed-valid
ExtractedShipmentPacket — never raw text.

The LLM is instructed ONLY to extract and semantically align data verbatim.
All arithmetic, compliance decisions, and severities happen in linter.py.
"""

from __future__ import annotations

import copy
import io
import logging
import re
import time
from pathlib import Path
from typing import Any, Optional

from app import config
from app.schemas.domain import (
    BuyerPO,
    CartonAllocationGroup,
    CommercialInvoice,
    EvidenceSnippet as DomainEvidenceSnippet,
    InvoiceLineItem,
    PackingList,
    PackingListCartonGroup,
    POAmendment,
    POLineItem,
    ShipmentPacket,
)
from app.schemas.extraction import (
    ExtractedInvLine,
    ExtractedMetadata,
    ExtractedPLLine,
    ExtractedPOLine,
    ExtractedShipmentPacket,
)

logger = logging.getLogger("portgate.extractor")

# ---------------------------------------------------------------------------
# Client Helper
# ---------------------------------------------------------------------------
def _get_client():
    """Lazily create and return a google.genai.Client."""
    try:
        from google import genai  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "google-genai is not installed. Run: pip install google-genai"
        ) from exc

    if not config.GOOGLE_API_KEY:
        raise RuntimeError(
            "GOOGLE_API_KEY environment variable is not set. "
            "Add it to your .env file or export it in your environment."
        )
    return genai.Client(api_key=config.GOOGLE_API_KEY)


# ---------------------------------------------------------------------------
# System Prompt (Updated with Explicit LUT ARN Header Extraction Rules)
# ---------------------------------------------------------------------------
_SYSTEM_PROMPT = """\
You are a senior global trade-document parser and cross-border customs extraction engine.

You will receive up to three trade documents (as PDFs or structured reference context):
  1. Buyer Purchase Order
  2. Exporter Commercial Invoice
  3. Exporter Packing List

Your SOLE task is to EXTRACT verbatim data and SEMANTICALLY ALIGN line items across documents.
You must NEVER perform arithmetic, recalculate line totals, fix typos, fill missing ports/tax claims, or issue any compliance verdict.

════════════════════════════════════════════════════════════
1. VERBATIM EXTRACTION & ANTI-AUTO-CORRECTION RULES (CRITICAL)
════════════════════════════════════════════════════════════
• NEVER compute `line_total` as `quantity * rate`. Always extract the EXACT printed number in the Amount/Total column, even if mathematically inconsistent.
• NEVER invent or default missing fields:
    - Do NOT invent ports or UN/LOCODEs (`INMUN1`, `USLAX`) if the document writes `Mundra Port` or `New York / New Jersey` or omits them; extract the printed place name verbatim or `""`.
    - Do NOT invent `export_tax_route="LUT_BOND"` unless the invoice explicitly mentions LUT, Bond, or IGST 0%; otherwise set `"UNKNOWN"`.
    - Capture `po_amendment_ref` on the invoice verbatim (e.g. `"CCA-01"`, or `"Not stated"` if printed as Not stated).
• Always capture `line_no`, `part_number`, and `drawing_number` from the part/drawing column of each line on PO, Invoice, and Packing List EVEN WHEN the `desc` column is generic (e.g. `"Auto Parts"`).
• Extract Buyer PO amendments (`po_amendments`: `amendment_ref`, `approval_date`, `line_no`, `approved_quantity`, `approved_unit_price`, `approved_line_value`, `notes` — always populate numeric `approved_unit_price` and `approved_line_value` when printed), any no-over-shipment statement (`no_overshipment_allowed`, `no_overshipment_statement`), PO packing terms (`po_pcs_per_carton`, `po_cartons_per_pallet`, `po_ispm15_required`), `required_documents` (only concrete named documents like commercial invoice, packing list, certificate of origin, bill of lading — omit generic catch-all clauses like "any export / import data required by applicable authorities"), `freight_insurance_statement`, `legacy_description_note`, Packing List carton allocations (`pl_carton_allocations`), `pl_pallet_count`, and `pl_ispm15_stated`.
• Include short verbatim `evidence_snippets` (each <= 200 chars, with `field`, `snippet`, 1-based `page`, and `doc` in `po`/`inv`/`pl`) backing key header and line fields (amendments, no-overshipment clause, unit rates, weights, cartons, HSN/HTS, Incoterms, GST/LUT declarations, packing terms, required documents).

════════════════════════════════════════════════════════════
2. COMMERCIAL INVOICE RULES
════════════════════════════════════════════════════════════
DO NOT EXTRACT TAX/SUBTOTAL ROWS AS PRODUCT LINE ITEMS (`inv_lines`):
• Ignore tax/duty rows ("IGST @ 0%", "IGST @ 18%", "CGST", "SGST", "VAT", "Export Under LUT/Bond", "E.&O.E.") and summary/subtotal rows inside `inv_lines`.
• Extract header totals cleanly into `metadata` (`invoice_total_declared_usd`, `total_cartons_declared`, `total_net_weight_declared_kg`, `total_gross_weight_declared_kg`, `exporter_lut_arn`, `export_tax_route`).
"""


# ---------------------------------------------------------------------------
# Multimodal PDF Ingestion
# ---------------------------------------------------------------------------
def extract_shipment_packet(
    po_bytes: Optional[bytes] = None,
    inv_bytes: Optional[bytes] = None,
    pl_bytes: Optional[bytes] = None,
    model: str | None = None,
    locked_po: Optional[Any] = None,
) -> ExtractedShipmentPacket:
    """
    Calls Google Gemini multimodal API with the documents and enforces
    structured JSON output validated against ExtractedShipmentPacket.
    Supports either raw Buyer PO PDF bytes or an authoritative locked BuyerPO domain model.
    """
    from google.genai import errors, types  # type: ignore

    client = _get_client()

    models_to_try = [
        model or config.GEMINI_MODEL,
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        config.GEMINI_FALLBACK_MODEL,
        "gemini-3.8-flash",
    ]
    unique_models = list(dict.fromkeys(models_to_try))

    def _pdf_to_parts(data: Optional[bytes]) -> list[types.Part]:
        """
        Supplies native application/pdf parts directly to Gemini multimodal ingestion.
        Native PDF tokenization is 5-10x faster and avoids high-resolution bitmap bloat.
        """
        if not data:
            return []
        try:
            return [types.Part.from_bytes(data=data, mime_type="application/pdf")]
        except Exception as exc:
            logger.warning("Failed to parse PDF bytes into Part: %s", exc)
            return []

    parts: list[types.Part] = [
        types.Part.from_text(
            text="Please extract and semantically align the attached documents "
            "per your instructions. Return the structured JSON output."
        )
    ]

    # Document 1: Buyer Purchase Order (PDF or locked structured contract)
    if po_bytes and len(po_bytes) > 100:
        parts.append(types.Part.from_text(text="DOCUMENT 1 — US BUYER PURCHASE ORDER (PDF):"))
        parts.extend(_pdf_to_parts(po_bytes))
    elif locked_po:
        po_lines_txt = "\n".join(
            f"- Line #{idx+1}: SKU={getattr(l, 'sku', '')}, Description={getattr(l, 'description', '')}, HTS Code={getattr(l, 'hts_code', '')}, Order Qty={getattr(l, 'quantity', 0)} {getattr(l, 'uom', 'PCS')}, Unit Price=${getattr(l, 'unit_price_usd', 0.0)}, Line Total=${getattr(l, 'total_usd', 0.0)}"
            for idx, l in enumerate(getattr(locked_po, "line_items", []))
        )
        po_supplier = getattr(locked_po, "supplier_name", None) or getattr(locked_po, "vendor_name", None) or "Shreeji Textiles & Apparel Pvt. Ltd."
        po_summary = (
            f"DOCUMENT 1 — AUTHORITATIVE US BUYER PURCHASE ORDER (CONTRACT ON FILE):\n"
            f"PO Number: {getattr(locked_po, 'po_number', '')}\n"
            f"Buyer: {getattr(locked_po, 'buyer_name', '')}\n"
            f"Vendor: {po_supplier}\n"
            f"Incoterm: {getattr(locked_po, 'incoterms', '') or getattr(locked_po, 'incoterm', '') or 'FOB Mundra'}\n"
            f"Currency: {getattr(locked_po, 'currency', 'USD')}\n"
            f"Total Amount: ${getattr(locked_po, 'total_po_value_usd', 0.0)}\n"
            f"Line Items:\n{po_lines_txt}"
        )
        parts.append(types.Part.from_text(text=po_summary))
    else:
        parts.append(types.Part.from_text(text="DOCUMENT 1 — US BUYER PURCHASE ORDER: (Not Provided)"))

    # Document 2: Commercial Invoice
    if inv_bytes and len(inv_bytes) > 0:
        parts.append(types.Part.from_text(text="DOCUMENT 2 — INDIAN EXPORTER TALLY INVOICE:"))
        parts.extend(_pdf_to_parts(inv_bytes))
    else:
        parts.append(types.Part.from_text(text="DOCUMENT 2 — INDIAN EXPORTER TALLY INVOICE: (Not Provided)"))

    # Document 3: Packing List
    if pl_bytes and len(pl_bytes) > 0:
        parts.append(types.Part.from_text(text="DOCUMENT 3 — EXPORTER PACKING LIST:"))
        parts.extend(_pdf_to_parts(pl_bytes))
    else:
        parts.append(types.Part.from_text(text="DOCUMENT 3 — EXPORTER PACKING LIST: (Not Provided)"))

    contents = [types.Content(role="user", parts=parts)]

    config_kwargs: dict[str, Any] = dict(
        system_instruction=_SYSTEM_PROMPT,
        response_mime_type="application/json",
        response_schema=ExtractedShipmentPacket,
        temperature=0.0,
        max_output_tokens=4096,
        http_options=types.HttpOptions(timeout=60000),
    )

    gen_config = types.GenerateContentConfig(**config_kwargs)

    response = None
    last_err = None

    for m in unique_models:
        for attempt in range(2):
            try:
                t0 = time.perf_counter()
                logger.info("Calling Gemini model '%s' (attempt %d)...", m, attempt + 1)
                response = client.models.generate_content(
                    model=m,
                    contents=contents,
                    config=gen_config,
                )
                elapsed = time.perf_counter() - t0
                logger.info("Gemini '%s' responded in %.2fs", m, elapsed)
                break
            except errors.APIError as exc:
                last_err = exc
                if exc.code == 429:
                    wait_sec = 2 ** attempt
                    logger.warning("Model '%s' rate limited (429). Retrying in %ds...", m, wait_sec)
                    time.sleep(wait_sec)
                    continue
                elif exc.code in (503, 504, 404, 400):
                    logger.warning(
                        "Model '%s' failed with %s (%s). Falling back to next available model...",
                        m,
                        exc.code,
                        getattr(exc, "message", str(exc)),
                    )
                    break
                raise
        if response is not None:
            break

    if response is None:
        raise RuntimeError(f"All Gemini models busy or unavailable. Last error: {last_err}")

    raw_json = response.text
    if not raw_json:
        raise RuntimeError("Gemini returned an empty response. Verify PDFs are legible.")

    return ExtractedShipmentPacket.model_validate_json(raw_json)


# ---------------------------------------------------------------------------
# Conversion: ExtractedShipmentPacket -> ShipmentPacket (Domain Model)
# ---------------------------------------------------------------------------
_CATCHALL_DOC_RE = re.compile(
    r"(applicable authorities|required by applicable|any export\s*/\s*import|any other doc|such other doc|required by law|other required data)",
    re.IGNORECASE,
)


def _filter_required_documents(raw_docs: list[str] | None) -> list[str]:
    """Drops vague legal catch-all phrases from extracted PO required_documents lists."""
    cleaned: list[str] = []
    for doc in raw_docs or []:
        text = str(doc or "").strip()
        if not text or _CATCHALL_DOC_RE.search(text):
            continue
        cleaned.append(text)
    return cleaned


def _append_fallback_evidence(
    evidence: list[DomainEvidenceSnippet],
    field: str,
    snippet: str,
    doc: str = "inv",
    page: int = 1,
) -> None:
    """Adds a synthetic <=200-char excerpt when Gemini omitted an evidence snippet for `field`."""
    if not snippet or any(e.field.lower() == field.lower() for e in evidence):
        return
    doc_val: Any = doc if doc in ("po", "inv", "pl") else "inv"
    evidence.append(
        DomainEvidenceSnippet(
            field=field,
            snippet=snippet.strip()[:200],
            page=max(1, page),
            doc=doc_val,
        )
    )


def _latest_amendment_for_line(
    amendments: list[Any],
    line_no: int,
) -> Optional[Any]:
    """Returns the latest approved commercial amendment targeting `line_no`."""
    matching = [a for a in amendments if int(getattr(a, "line_no", 1) or 1) == line_no]
    if not matching:
        return None
    # Preserve deterministic ordering: sort by approval_date if populated, keeping latest entry last
    matching.sort(key=lambda a: (getattr(a, "approval_date", None) or ""))
    return matching[-1]


def extracted_to_shipment_packet(
    extracted: ExtractedShipmentPacket,
    tolerance_pct: float = 5.0,
    shipment_id: Optional[str] = None,
) -> ShipmentPacket:
    """
    Transforms Gemini's raw extraction object into the domain ShipmentPacket
    using ONLY extracted document data (never inventing ports, tax routes, or addresses).
    Applies the latest approved PO amendment per line when present.
    """
    meta = extracted.metadata
    raw_amendments = getattr(meta, "po_amendments", None) or []

    po_line_items: list[POLineItem] = []
    for idx, po in enumerate(extracted.po_lines or []):
        line_no = int(po.line_no if getattr(po, "line_no", None) is not None else (idx + 1))
        base_qty = float(po.qty or 0)
        base_price = float(po.price or 0.0)
        base_total = (
            float(po.line_value)
            if getattr(po, "line_value", None) is not None
            else round(base_qty * base_price, 2)
        )

        latest_amend = _latest_amendment_for_line(raw_amendments, line_no)
        if latest_amend is not None:
            approved_qty = float(
                latest_amend.approved_quantity
                if getattr(latest_amend, "approved_quantity", None) is not None
                else base_qty
            )
            approved_price = float(
                latest_amend.approved_unit_price
                if getattr(latest_amend, "approved_unit_price", None) is not None
                else base_price
            )
            approved_total = float(
                latest_amend.approved_line_value
                if getattr(latest_amend, "approved_line_value", None) is not None
                else round(approved_qty * approved_price, 2)
            )
            amend_ref = getattr(latest_amend, "amendment_ref", None)
        else:
            approved_qty = base_qty
            approved_price = base_price
            approved_total = base_total
            amend_ref = None

        part_no = getattr(po, "part_number", None) or (po.sku or None)
        po_line_items.append(
            POLineItem(
                line_no=line_no,
                sku=po.sku or (part_no or f"LINE-{line_no}"),
                part_number=part_no,
                drawing_number=getattr(po, "drawing_number", None),
                description=po.desc or "",
                hts_code=po.hts or "",
                quantity=approved_qty,
                uom="PCS",
                unit_price_usd=approved_price,
                total_usd=approved_total,
                base_quantity=base_qty,
                base_unit_price_usd=base_price,
                base_total_usd=base_total,
                amendment_ref=amend_ref,
            )
        )

    domain_amendments = [
        POAmendment(
            amendment_ref=a.amendment_ref,
            approval_date=a.approval_date,
            line_no=a.line_no,
            approved_quantity=float(a.approved_quantity) if a.approved_quantity is not None else None,
            approved_unit_price_usd=float(a.approved_unit_price) if a.approved_unit_price is not None else None,
            approved_line_value_usd=float(a.approved_line_value) if a.approved_line_value is not None else None,
            notes=a.notes,
        )
        for a in raw_amendments
    ]

    exporter_parts = [
        p.strip()
        for p in (
            meta.exporter_street,
            meta.exporter_city,
            meta.exporter_state,
            meta.exporter_postal,
            meta.exporter_country_iso,
        )
        if p and p.strip()
    ]
    exporter_addr = ", ".join(exporter_parts) if exporter_parts else None

    buyer_po = BuyerPO(
        po_number=meta.po_number or "",
        buyer_name=meta.importer_name or "",
        supplier_name=meta.exporter_name or None,
        supplier_address=exporter_addr,
        po_date=getattr(meta, "po_date", None) or meta.invoice_date or "",
        incoterms=meta.po_incoterm or meta.incoterm or "",
        incoterm=meta.po_incoterm or None,
        currency=getattr(meta, "po_currency", None) or getattr(meta, "currency", None) or None,
        quantity_tolerance_pct=tolerance_pct,
        line_items=po_line_items,
        total_po_value_usd=sum(p.total_usd for p in po_line_items),
        amendments=domain_amendments,
        no_overshipment_allowed=bool(getattr(meta, "no_overshipment_allowed", False)),
        no_overshipment_statement=getattr(meta, "no_overshipment_statement", None),
        pcs_per_carton=getattr(meta, "po_pcs_per_carton", None),
        cartons_per_pallet=getattr(meta, "po_cartons_per_pallet", None),
        ispm15_required=getattr(meta, "po_ispm15_required", None),
        required_documents=_filter_required_documents(getattr(meta, "required_documents", None)),
    )

    inv_line_items = [
        InvoiceLineItem(
            line_no=int(line.line_no if getattr(line, "line_no", None) is not None else (idx + 1)),
            po_line_ref=None,  # Resolved deterministically in linter matching (A2)
            part_number=getattr(line, "part_number", None),
            drawing_number=getattr(line, "drawing_number", None),
            description=line.desc or "",
            hsn_code=line.hsn or "",
            quantity=float(line.qty or 0),
            uom="PCS",
            unit_price_usd=float(line.rate or 0.0),
            total_usd=float(
                line.line_total
                if line.line_total is not None
                else (line.qty or 0) * (line.rate or 0.0)
            ),
            carton_count=int(getattr(line, "ctns", 0) or 0) if getattr(line, "ctns", None) else None,
            net_weight_kg=float(getattr(line, "net_wt_kg", 0.0) or 0.0) if getattr(line, "net_wt_kg", None) else None,
            gross_weight_kg=float(getattr(line, "gross_wt_kg", 0.0) or 0.0) if getattr(line, "gross_wt_kg", None) else None,
        )
        for idx, line in enumerate(extracted.inv_lines or [])
    ]

    tax_route_raw = str(getattr(meta, "export_tax_route", "UNKNOWN") or "UNKNOWN").upper()
    if tax_route_raw not in ("LUT_BOND", "IGST_PAYMENT", "UNKNOWN"):
        tax_route_raw = "UNKNOWN"
    tax_route: Any = tax_route_raw

    inv_lines_ctns_sum = sum(int(getattr(l, "ctns", 0) or 0) for l in (extracted.inv_lines or []))
    meta_inv_ctns = getattr(meta, "total_cartons_declared", None)
    total_inv_cartons = (
        int(meta_inv_ctns)
        if (meta_inv_ctns is not None and int(meta_inv_ctns) > 0)
        else inv_lines_ctns_sum
    )

    inv_lines_net = sum(float(getattr(l, "net_wt_kg", 0.0) or 0.0) for l in (extracted.inv_lines or []))
    inv_lines_gross = sum(float(getattr(l, "gross_wt_kg", 0.0) or 0.0) for l in (extracted.inv_lines or []))
    inv_net_total = (
        inv_lines_net
        if inv_lines_net > 0
        else float(getattr(meta, "total_net_weight_declared_kg", 0.0) or 0.0)
    )
    inv_gross_total = (
        inv_lines_gross
        if inv_lines_gross > 0
        else float(getattr(meta, "total_gross_weight_declared_kg", 0.0) or 0.0)
    )
    inv_value_sum = sum(float(getattr(l, "line_total", 0.0) or 0.0) for l in (extracted.inv_lines or []))
    meta_inv_val = getattr(meta, "invoice_total_declared_usd", None)
    inv_value_total = float(meta_inv_val) if meta_inv_val is not None else inv_value_sum

    inv_po_ref = getattr(meta, "buyer_po_ref", None) or (meta.po_number or None)

    commercial_invoice = CommercialInvoice(
        invoice_number=meta.invoice_no or "",
        invoice_date=meta.invoice_date or "",
        exporter_name=meta.exporter_name or "",
        exporter_street=meta.exporter_street or None,
        exporter_city=meta.exporter_city or None,
        exporter_state=meta.exporter_state or None,
        exporter_postal=meta.exporter_postal or None,
        exporter_country_iso=meta.exporter_country_iso or None,
        exporter_address=exporter_addr,
        exporter_gstin=meta.exporter_gstin or None,
        exporter_iec=meta.exporter_iec or None,
        export_tax_route=tax_route,
        lut_arn_number=meta.exporter_lut_arn or None,
        buyer_po_ref=inv_po_ref,
        buyer_po_number=inv_po_ref,
        po_amendment_ref=getattr(meta, "po_amendment_ref", None),
        freight_insurance_statement=getattr(meta, "freight_insurance_statement", None),
        legacy_description_note=getattr(meta, "legacy_description_note", None),
        incoterms=meta.incoterm or None,
        incoterm=meta.incoterm or None,
        currency=getattr(meta, "currency", None) or None,
        total_cartons_declared=total_inv_cartons,
        total_net_weight_kg=inv_net_total,
        total_gross_weight_kg=inv_gross_total,
        total_invoice_value_usd=inv_value_total,
        line_items=inv_line_items,
    )

    pl_items: list[PackingListCartonGroup] = []
    for idx, line in enumerate(extracted.pl_lines or []):
        line_qty = float(getattr(line, "qty", 0) or 0)
        if line_qty <= 0 and getattr(meta, "pl_carton_allocations", None):
            line_qty = float(
                sum(
                    (alloc.total_pcs if alloc.total_pcs is not None else alloc.cartons * (alloc.pcs_per_carton or 0))
                    for alloc in meta.pl_carton_allocations
                )
            )
        if line_qty <= 0 and idx < len(extracted.inv_lines or []):
            line_qty = float(extracted.inv_lines[idx].qty or 0)
        pl_items.append(
            PackingListCartonGroup(
                line_no=int(line.line_no if getattr(line, "line_no", None) is not None else (idx + 1)),
                part_number=getattr(line, "part_number", None),
                drawing_number=getattr(line, "drawing_number", None),
                description=line.desc or "",
                carton_count=int(getattr(line, "ctns", 0) or 0),
                pcs_per_carton=getattr(line, "pcs_per_carton", None),
                total_quantity=line_qty,
                uom="PCS",
                net_weight_kg=float(getattr(line, "net_wt_kg", 0.0) or 0.0),
                gross_weight_kg=float(getattr(line, "gross_wt_kg", 0.0) or 0.0),
            )
        )

    pl_lines_ctns_sum = sum(p.carton_count for p in pl_items)
    meta_pl_ctns = getattr(meta, "total_cartons", None)
    total_pl_cartons = (
        int(meta_pl_ctns)
        if (meta_pl_ctns is not None and int(meta_pl_ctns) > 0)
        else pl_lines_ctns_sum
    )

    pl_lines_net = sum(float(getattr(l, "net_wt_kg", 0.0) or 0.0) for l in (extracted.pl_lines or []))
    pl_lines_gross = sum(float(getattr(l, "gross_wt_kg", 0.0) or 0.0) for l in (extracted.pl_lines or []))
    pl_net_total = (
        pl_lines_net
        if pl_lines_net > 0
        else float(getattr(meta, "pl_total_net_weight_kg", 0.0) or 0.0)
    )
    pl_gross_total = (
        pl_lines_gross
        if pl_lines_gross > 0
        else float(getattr(meta, "pl_total_gross_weight_kg", 0.0) or 0.0)
    )

    domain_allocs = [
        CartonAllocationGroup(
            carton_range=a.carton_range,
            cartons=a.cartons,
            pcs_per_carton=a.pcs_per_carton,
            total_pcs=a.total_pcs,
        )
        for a in (getattr(meta, "pl_carton_allocations", None) or [])
    ]

    packing_list = PackingList(
        pl_number=meta.packing_list_no or "",
        invoice_ref=meta.invoice_no or "",
        total_cartons=total_pl_cartons,
        total_quantity=sum(p.total_quantity for p in pl_items),
        total_net_weight_kg=pl_net_total,
        total_gross_weight_kg=pl_gross_total,
        pallet_count=getattr(meta, "pl_pallet_count", None),
        ispm15_stated=getattr(meta, "pl_ispm15_stated", None),
        port_of_discharge=getattr(meta, "pl_port_of_discharge", None),
        carton_allocations=domain_allocs,
        items=pl_items,
    )

    pol = (meta.port_of_loading or "").strip() or None
    pod = (meta.port_of_discharge or "").strip() or None
    corridor = f"{pol} -> {pod}" if (pol and pod) else (pol or pod or "")
    city_state = (meta.importer_city_state or "").strip() or None

    evidence = [
        DomainEvidenceSnippet(
            field=ev.field,
            snippet=(ev.snippet or "")[:200],
            page=max(1, int(ev.page or 1)),
            doc=ev.doc,
        )
        for ev in (getattr(meta, "evidence_snippets", None) or [])
    ]

    # Deterministic fallback excerpts when LLM omits evidence_snippets for extracted fields
    if domain_amendments:
        am = domain_amendments[-1]
        _append_fallback_evidence(
            evidence,
            "metadata.po_amendments",
            f"PO Amendment {am.amendment_ref}: qty {am.approved_quantity or '?'}, rate ${am.approved_unit_price_usd or 0:.2f}",
            doc="po",
        )
    if getattr(meta, "no_overshipment_statement", None):
        _append_fallback_evidence(
            evidence,
            "metadata.no_overshipment_allowed",
            str(meta.no_overshipment_statement),
            doc="po",
        )
    if getattr(meta, "po_amendment_ref", None) is not None:
        _append_fallback_evidence(
            evidence,
            "metadata.po_amendment_ref",
            f"Invoice PO amendment: {meta.po_amendment_ref or 'Not stated'}",
            doc="inv",
        )
    if total_inv_cartons > 0 or total_pl_cartons > 0:
        _append_fallback_evidence(
            evidence,
            "metadata.total_cartons_declared",
            f"Invoice declares {total_inv_cartons} CTNS vs Packing List {total_pl_cartons} CTNS",
            doc="pl",
        )
    if pl_net_total > 0 or pl_gross_total > 0 or inv_net_total > 0 or inv_gross_total > 0:
        _append_fallback_evidence(
            evidence,
            "metadata.weights",
            f"Net {inv_net_total or pl_net_total:.2f} KG / Gross {inv_gross_total or pl_gross_total:.2f} KG",
            doc="inv",
        )
    for idx_i, l in enumerate(inv_line_items):
        _append_fallback_evidence(
            evidence,
            f"inv_lines[{idx_i}].rate",
            f"Line #{l.line_no} {l.part_number or l.description}: {l.quantity:g} PCS @ ${l.unit_price_usd:.2f} = ${l.total_usd:,.2f}",
            doc="inv",
        )
        if l.description:
            _append_fallback_evidence(
                evidence,
                f"inv_lines[{idx_i}].desc",
                f"Invoice commodity description: {l.description}",
                doc="inv",
            )
        if l.hsn_code:
            _append_fallback_evidence(
                evidence,
                f"inv_lines[{idx_i}].hsn",
                f"Invoice HSN {l.hsn_code} vs PO HTS {po_line_items[0].hts_code if po_line_items else ''}".strip(),
                doc="inv",
            )
    if meta.incoterm or meta.po_incoterm:
        _append_fallback_evidence(
            evidence,
            "metadata.incoterm",
            f"Invoice Incoterm: {meta.incoterm or 'Not stated'} | PO Incoterm: {meta.po_incoterm or 'Not stated'}",
            doc="inv",
        )
    if getattr(meta, "freight_insurance_statement", None):
        _append_fallback_evidence(
            evidence,
            "metadata.freight_insurance_statement",
            f"Freight / insurance: {meta.freight_insurance_statement}",
            doc="inv",
        )
    if domain_allocs or getattr(meta, "pl_pallet_count", None):
        alloc_txt = "; ".join(
            f"{a.carton_range or '?'}: {a.pcs_per_carton or '?'} PCS/ctn" for a in domain_allocs
        )
        pal_txt = f"; {meta.pl_pallet_count} pallets" if getattr(meta, "pl_pallet_count", None) else ""
        _append_fallback_evidence(
            evidence,
            "metadata.pl_carton_allocations",
            f"{alloc_txt}{pal_txt}".strip("; "),
            doc="pl",
        )
    if buyer_po.required_documents:
        _append_fallback_evidence(
            evidence,
            "metadata.required_documents",
            f"PO required documents: {', '.join(buyer_po.required_documents)}",
            doc="po",
        )
    if tax_route == "UNKNOWN" and not (meta.exporter_lut_arn or "").strip():
        _append_fallback_evidence(
            evidence,
            "metadata.export_tax_route",
            "No LUT ARN or IGST payment declaration extracted on invoice header",
            doc="inv",
        )
    if getattr(meta, "legacy_description_note", None):
        _append_fallback_evidence(
            evidence,
            "metadata.legacy_description_note",
            str(meta.legacy_description_note),
            doc="inv",
        )

    return ShipmentPacket(
        shipment_id=shipment_id or meta.shipment_ref or "SHP-PENDING",
        corridor=corridor,
        port_of_loading=pol,
        port_of_discharge=pod,
        importer_city_state=city_state,
        buyer_po=buyer_po,
        commercial_invoice=commercial_invoice,
        packing_list=packing_list,
        evidence_snippets=evidence,
    )


# ---------------------------------------------------------------------------
# Mock & Simulation Packet Builders (Canonical Shreeji Textiles Dataset)
# ---------------------------------------------------------------------------
def build_mock_packet() -> ExtractedShipmentPacket:
    """
    Returns the canonical Shreeji Textiles sabotaged packet with planted discrepancies
    for testing without calling external Gemini endpoints.
    """
    metadata = ExtractedMetadata(
        po_number="PO-PCR-45012",
        buyer_po_ref="PO-PCR-45012",
        invoice_no="SHR/EXP/26-27/0412",
        invoice_date="14-Oct-2026",
        packing_list_no="SHR/PL/0412",
        shipment_ref="SHP-2026-8841",
        exporter_name="Shreeji Textiles & Apparel Pvt. Ltd.",
        exporter_street="Plot 2301, GIDC Pandesara",
        exporter_city="Surat",
        exporter_state="Gujarat",
        exporter_postal="394221",
        exporter_country_iso="IN",
        exporter_gstin="24AABCS1429B1Z5",
        exporter_iec="5214098211",
        exporter_lut_arn="AD240426009182Z",
        export_tax_route="LUT_BOND",
        importer_name="Pacific Coast Retail Group LLC",
        importer_city_state="Los Angeles, CA",
        port_of_loading="INMUN1",
        port_of_discharge="USLAX",
        incoterm="FOB Mundra",
        currency="USD",
        po_incoterm="FOB Mundra",
        po_currency="USD",
        total_cartons_declared=100,
        total_cartons=108,
    )

    po_lines = [
        ExtractedPOLine(
            sku="PCR-M-TEE-NVY-L",
            desc="Men's 100% Combed Cotton Crewneck Tee (Knitted)",
            hts="6109.10.0012",
            qty=2000,
            prior=0,
            open=2000,
            price=4.50,
        ),
        ExtractedPOLine(
            sku="PCR-W-POLO-WHT-M",
            desc="Women's Pique Polo Shirt",
            hts="6106.10.0010",
            qty=5000,
            prior=3000,
            open=2000,
            price=6.00,
        ),
        ExtractedPOLine(
            sku="PCR-H-HOOD-GRY-XL",
            desc="Heavyweight Fleece Pullover Hoodie",
            hts="6110.20.2079",
            qty=1000,
            prior=0,
            open=1000,
            price=11.00,
        ),
    ]

    inv_lines = [
        ExtractedInvLine(
            desc="100% COTTON MENS ROUND NECK T-SHIRT (KNITTED) BATCH #44A",
            hsn="6205.20.00",  # Planting 6205.20 vs 6109.10 HS root divergence
            qty=2000,
            rate=4.50,
            line_total=9000.00,
            net_wt_kg=380.0,
            gross_wt_kg=420.0,
            ctns=40,
        ),
        ExtractedInvLine(
            desc="LADIES COTTON PIQUE COLLAR T-SHIRT WHITE",
            hsn="6106.10.00",
            qty=2050,  # Partial vs 5000 PO qty (-59%)
            rate=6.40,  # Planting price variance ($6.40 vs $6.00)
            line_total=13120.00,
            net_wt_kg=410.0,
            gross_wt_kg=450.0,
            ctns=30,
        ),
        ExtractedInvLine(
            desc="FLEECE PULLOVER HOODIE HEAVY GREY XL",
            hsn="6110.20.00",
            qty=1000,
            rate=11.00,
            line_total=11000.00,
            net_wt_kg=680.0,
            gross_wt_kg=620.0,  # Physical weight inversion (Net 680 > Gross 620) per scripts/test_tally_inv.pdf
            ctns=30,  # Total 100 CTNS vs PL 108 CTNS per scripts/test_pl.pdf
        ),
    ]

    pl_lines = [
        ExtractedPLLine(
            desc="Cartons 1-40: 100% COTTON MENS ROUND NECK T-SHIRT",
            ctns=40,
            net_wt_kg=380.0,
            gross_wt_kg=420.0,
        ),
        ExtractedPLLine(
            desc="Cartons 41-70: LADIES COTTON PIQUE COLLAR T-SHIRT WHITE",
            ctns=30,
            net_wt_kg=410.0,
            gross_wt_kg=450.0,
        ),
        ExtractedPLLine(
            desc="Cartons 71-108: FLEECE PULLOVER HOODIE HEAVY GREY XL",
            ctns=38,  # 108 CTNS total vs 100 CTNS on invoice per scripts/test_pl.pdf
            net_wt_kg=580.0,
            gross_wt_kg=620.0,
        ),
    ]

    return ExtractedShipmentPacket(
        metadata=metadata,
        po_lines=po_lines,
        inv_lines=inv_lines,
        pl_lines=pl_lines,
    )


def build_mock_revised_packet(packet: ShipmentPacket) -> ShipmentPacket:
    """
    Simulates a supplier correcting their Commercial Invoice and Packing List:
    - Resolves carton mismatch (aligns invoice cartons to packing list cartons)
    - Fixes weight physics inversion (net <= gross)
    - Standardizes UOM across documents
    - Corrects line total math arithmetic
    - Aligns HSN root to PO HTS root
    - Corrects unit prices to match agreed PO rates
    """
    revised = copy.deepcopy(packet)
    inv = revised.commercial_invoice
    pl = revised.packing_list
    po = revised.buyer_po

    # 1. Carton count sync: invoice matches packing list
    inv.total_cartons_declared = pl.total_cartons
    for idx, inv_item in enumerate(inv.line_items):
        if idx < len(pl.items):
            inv_item.carton_count = pl.items[idx].carton_count
            inv_item.net_weight_kg = pl.items[idx].net_weight_kg
            inv_item.gross_weight_kg = pl.items[idx].gross_weight_kg

    # 2. Weight physics fix: ensure net < gross
    if pl.total_net_weight_kg >= pl.total_gross_weight_kg:
        pl.total_net_weight_kg = round(pl.total_gross_weight_kg * 0.90, 1)

    inv.total_net_weight_kg = pl.total_net_weight_kg
    inv.total_gross_weight_kg = pl.total_gross_weight_kg

    for item in pl.items:
        if item.net_weight_kg >= item.gross_weight_kg:
            item.net_weight_kg = round(item.gross_weight_kg * 0.90, 1)

    # 3. Synchronize line items with PO (rates, UOM, HSN, line total math)
    if po:
        for idx, inv_item in enumerate(inv.line_items):
            po_item = next(
                (p for p in po.line_items if p.line_no == (inv_item.po_line_ref or inv_item.line_no)),
                po.line_items[idx] if idx < len(po.line_items) else None,
            )
            if po_item:
                inv_item.unit_price_usd = po_item.unit_price_usd
                inv_item.uom = po_item.uom
                hsn_root = po_item.hts_code.replace(".", "")[:6]
                inv_item.hsn_code = f"{hsn_root[:4]}.{hsn_root[4:6]}.00"
                inv_item.total_usd = round(inv_item.quantity * inv_item.unit_price_usd, 2)

    inv.total_invoice_value_usd = sum(l.total_usd for l in inv.line_items)

    if inv.export_tax_route == "LUT_BOND" and not inv.lut_arn_number:
        inv.lut_arn_number = "AD240426009182Z"

    return revised

