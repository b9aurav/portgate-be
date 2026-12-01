from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class EvidenceSnippet(BaseModel):
    """Short verbatim snippet extracted from a source document to evidence a field."""

    field: str = Field(description="Dot-path or key of the extracted field, e.g. metadata.incoterm or inv_lines[0].rate")
    snippet: str = Field(max_length=200, description="Short verbatim quote from the document (<=200 chars)")
    page: int = Field(default=1, ge=1, description="1-based page number where the value appears")
    doc: Literal["po", "inv", "pl"] = Field(default="inv", description="Source document code: po, inv, or pl")
    line: Optional[int] = Field(default=None, description="1-based line number if tied to a line row")
    line_label: Optional[str] = Field(default=None, description="Human label of the row, e.g. 'Line #2' or 'Total row'")


class ExtractedPOAmendment(BaseModel):
    """Approved commercial change / amendment recorded on the Buyer PO."""

    amendment_ref: str = Field(description="Amendment reference, e.g. CCA-01")
    approval_date: Optional[str] = Field(default=None, description="Approval date as printed, e.g. 2026-11-02")
    line_no: int = Field(default=1, description="PO line number this amendment applies to")
    approved_quantity: Optional[int] = Field(default=None, description="Approved quantity in PCS")
    approved_unit_price: Optional[float] = Field(default=None, description="Approved unit price in USD")
    approved_line_value: Optional[float] = Field(default=None, description="Approved extended line value in USD")
    notes: Optional[str] = Field(default=None, description="Short verbatim summary of amendment terms")


class ExtractedCartonAllocation(BaseModel):
    """Packing configuration group from Packing List (e.g., cartons 001-200 at 56 PCS/ctn)."""

    carton_range: Optional[str] = Field(default=None, description="Carton range label, e.g. 001-200")
    cartons: int = Field(default=0, description="Number of cartons in this allocation group")
    pcs_per_carton: Optional[int] = Field(default=None, description="Pieces packed per carton in this group")
    total_pcs: Optional[int] = Field(default=None, description="Total pieces in this carton range")


class ExtractedPOLine(BaseModel):
    """One line item from the US Buyer Purchase Order."""

    line_no: Optional[int] = Field(default=None, description="Line number as printed on the Buyer PO (e.g. 1 for 001)")
    sku: str = Field(default="", description="Buyer SKU or part number code if printed, e.g. RPAF-OFY-2207")
    part_number: Optional[str] = Field(default=None, description="Buyer part number printed in part column, e.g. RPAF-OFY-2207")
    drawing_number: Optional[str] = Field(default=None, description="Engineering drawing number and revision, e.g. DPI-TRN-2207 Rev C")
    desc: str = Field(default="", description="Full English description of the goods")
    hts: str = Field(
        default="",
        description="HS / HTS code reference as printed on the PO (e.g. 6109.10.0012 or 870899). Return empty string if not printed.",
    )
    qty: int = Field(default=0, description="Base/original PO quantity in pieces")
    prior: int = Field(
        default=0,
        description="Quantity already shipped before this shipment (0 if first shipment)",
    )
    open: int = Field(
        default=0,
        description="Open/remaining PO balance = qty - prior",
    )
    price: float = Field(default=0.0, description="Base/original PO unit price in USD")
    line_value: Optional[float] = Field(default=None, description="Base PO extended line value in USD")
    source_text: Optional[str] = Field(default=None, description="Verbatim table row text from PO PDF for this line")
    source_page: Optional[int] = Field(default=1, description="1-based PDF page where this line appears")


class ExtractedInvLine(BaseModel):
    """
    One line item from the Exporter Commercial Invoice.

    Extraction rules for the LLM:
    - IGNORE rows that are pure domestic tax noise ('IGST @ 0%', 'CGST', 'SGST', 'Export Under LUT/Bond', 'ARN', 'E.&O.E.').
    - IGNORE sub-totals and tax amount rows.
    - Always capture `line_no`, `part_number`, and `drawing_number` from the line/part/drawing columns even if `desc` is generic (e.g. 'Auto Parts').
    - Capture exact HSN/HS code printed in the HSN column — do NOT infer or copy PO code.
    - line_total must be exact printed Amount/Line Value (do NOT compute qty * rate).
    """

    line_no: Optional[int] = Field(default=None, description="Line number printed on invoice (e.g. 1 for 001)")
    part_number: Optional[str] = Field(default=None, description="Part number / SKU printed on the invoice line (even when desc is generic)")
    drawing_number: Optional[str] = Field(default=None, description="Drawing number / revision printed on the invoice line")
    desc: str = Field(default="", description="Description of goods exactly as printed")
    hsn: str = Field(
        default="",
        description="HS / HSN / SAC code as printed in the invoice HS column. Do NOT correct or infer.",
    )
    qty: int = Field(default=0, description="Quantity in pieces")
    rate: float = Field(default=0.0, description="Unit price / rate in USD")
    line_total: float = Field(
        default=0.0,
        description="Printed line amount (USD, excluding tax)",
    )
    net_wt_kg: float = Field(
        default=0.0,
        description="Net weight in KG for this line (or from Weight Statement)",
    )
    gross_wt_kg: float = Field(
        default=0.0,
        description="Gross weight in KG for this line (or from Weight Statement)",
    )
    ctns: int = Field(default=0, description="Number of cartons for this line item")
    source_text: Optional[str] = Field(default=None, description="Verbatim table row text from Invoice PDF for this line")
    weight_source_text: Optional[str] = Field(default=None, description="Verbatim weight statement row text from Invoice PDF for this line")
    source_page: Optional[int] = Field(default=1, description="1-based PDF page where this line appears")


class ExtractedPLLine(BaseModel):
    """One line item / carton group from the Exporter Packing List."""

    line_no: Optional[int] = Field(default=None, description="Line number printed on the packing list")
    part_number: Optional[str] = Field(default=None, description="Part number printed on the packing list line")
    drawing_number: Optional[str] = Field(default=None, description="Drawing number printed on the packing list line")
    desc: str = Field(default="", description="Description of goods")
    qty: int = Field(default=0, description="Packed quantity in pieces")
    ctns: int = Field(default=0, description="Number of cartons")
    pcs_per_carton: Optional[int] = Field(default=None, description="Uniform pieces per carton if stated")
    net_wt_kg: float = Field(default=0.0, description="Net weight in KG")
    gross_wt_kg: float = Field(default=0.0, description="Gross weight in KG")
    source_text: Optional[str] = Field(default=None, description="Verbatim table row text from Packing List PDF for this line")
    source_page: Optional[int] = Field(default=1, description="1-based PDF page where this line appears")


class ExtractedMetadata(BaseModel):
    """Document-level header fields extracted verbatim from the three documents."""

    po_number: str = Field(default="", description="Buyer PO number")
    buyer_po_ref: Optional[str] = Field(
        default=None,
        description="Buyer PO reference explicitly printed on Commercial Invoice",
    )
    po_date: Optional[str] = Field(default=None, description="Buyer PO date as printed")
    po_status: Optional[str] = Field(default=None, description="Buyer PO status if printed, e.g. 'Partially Received'")
    po_tolerance_pct: Optional[float] = Field(default=None, description="Explicit numeric quantity tolerance percentage printed on Buyer PO, e.g. 5.0")
    po_tolerance_statement: Optional[str] = Field(default=None, description="Verbatim tolerance note from Buyer PO if printed")
    po_amendment_ref: Optional[str] = Field(
        default=None,
        description="PO amendment reference printed on the Commercial Invoice (e.g. 'CCA-01' or 'Not stated' if printed as Not stated).",
    )
    po_amendments: List[ExtractedPOAmendment] = Field(
        default_factory=list,
        description="Approved commercial changes / amendments declared on the Buyer PO",
    )
    no_overshipment_allowed: bool = Field(
        default=False,
        description="True when PO explicitly states no over-shipment / no quantity increase permitted.",
    )
    no_overshipment_statement: Optional[str] = Field(
        default=None,
        description="Verbatim no-overshipment statement from PO if present.",
    )
    po_pcs_per_carton: Optional[int] = Field(default=None, description="PO-specified pieces per carton, e.g. 50")
    po_cartons_per_pallet: Optional[int] = Field(default=None, description="PO-specified cartons per pallet, e.g. 10")
    po_ispm15_required: Optional[bool] = Field(default=None, description="True if PO specifies ISPM 15 mark required")
    required_documents: List[str] = Field(
        default_factory=list,
        description="Documents explicitly required by Buyer PO, e.g. ['commercial invoice', 'packing list', 'certificate of origin', 'bill of lading']",
    )

    invoice_no: str = Field(default="", description="Commercial invoice number")
    invoice_date: str = Field(default="", description="Invoice date as printed")
    packing_list_no: str = Field(default="", description="Packing list document number")
    shipment_ref: str = Field(default="", description="Shipment reference or booking ref if printed")
    po_shipment_ref: Optional[str] = Field(default=None, description="Shipment reference printed on Buyer PO")
    inv_shipment_ref: Optional[str] = Field(default=None, description="Shipment reference printed on Commercial Invoice")
    pl_shipment_ref: Optional[str] = Field(default=None, description="Shipment reference printed on Packing List")
    total_cartons_declared: Optional[int] = Field(
        default=None,
        description="Total cartons explicitly printed on Commercial Invoice header/summary",
    )
    total_net_weight_declared_kg: Optional[float] = Field(
        default=None,
        description="Total declared net weight (KG) printed on Commercial Invoice",
    )
    total_gross_weight_declared_kg: Optional[float] = Field(
        default=None,
        description="Total declared gross weight (KG) printed on Commercial Invoice",
    )
    invoice_total_declared_usd: Optional[float] = Field(
        default=None,
        description="Invoice total value in USD as printed on invoice",
    )
    freight_insurance_statement: Optional[str] = Field(
        default=None,
        description="Verbatim freight / insurance itemization line on invoice, e.g. 'Not separately itemized'",
    )
    legacy_description_note: Optional[str] = Field(
        default=None,
        description="Cargo description note on invoice if printed (e.g. 'Legacy ACE cargo description copied from prior filing...')",
    )

    total_cartons: Optional[int] = Field(
        default=None,
        description="Total cartons explicitly printed on Packing List header/summary",
    )
    pl_pallet_count: Optional[int] = Field(
        default=None,
        description="Total pallet count declared on Packing List, e.g. 17",
    )
    pl_ispm15_stated: Optional[bool] = Field(
        default=None,
        description="True if Packing List states ISPM 15 wood packaging compliance",
    )
    pl_carton_allocations: List[ExtractedCartonAllocation] = Field(
        default_factory=list,
        description="Explicit per-carton breakdown ranges on Packing List (e.g. 001-200 at 56 PCS each)",
    )
    pl_total_net_weight_kg: Optional[float] = Field(default=None, description="Packing List total net weight in KG")
    pl_total_gross_weight_kg: Optional[float] = Field(default=None, description="Packing List total gross weight in KG")

    # Exporter / Shipper (extracted verbatim — empty if not printed)
    exporter_name: str = Field(default="", description="Exporter company name")
    exporter_street: str = Field(default="", description="Street / plot address line")
    exporter_city: str = Field(default="", description="Exporter city")
    exporter_state: str = Field(default="", description="Exporter state")
    exporter_postal: str = Field(default="", description="Exporter postal code")
    exporter_country_iso: str = Field(default="", description="2-letter ISO country code if India/printed, e.g. IN")
    exporter_gstin: str = Field(default="", description="Indian GSTIN if printed on invoice. Empty string if absent.")
    exporter_iec: str = Field(default="", description="Indian IEC if printed on invoice. Empty string if absent.")
    exporter_lut_arn: str = Field(default="", description="LUT/Bond ARN if explicitly printed on invoice. Empty string if absent.")
    export_tax_route: Literal["LUT_BOND", "IGST_PAYMENT", "UNKNOWN"] = Field(
        default="UNKNOWN",
        description="Only 'LUT_BOND' if invoice explicitly mentions LUT/Bond/IGST 0%; 'IGST_PAYMENT' if IGST paid; 'UNKNOWN' when invoice states neither.",
    )

    # Importer / Buyer
    importer_name: str = Field(default="", description="Importer / Buyer company name")
    importer_city_state: str = Field(default="", description="Importer city/state")

    # Logistics (extracted verbatim — NEVER invent UN/LOCODEs or default ports)
    port_of_loading: str = Field(default="", description="Port of loading as printed on documents")
    port_of_discharge: str = Field(default="", description="Port of discharge as printed on documents")
    pl_port_of_discharge: Optional[str] = Field(default=None, description="Port of discharge explicitly printed on Packing List")
    incoterm: str = Field(default="", description="Incoterm as printed on Commercial Invoice")
    currency: str = Field(default="", description="ISO 4217 currency printed on Commercial Invoice")
    po_incoterm: str = Field(default="", description="Incoterm as printed on Buyer PO")
    po_currency: str = Field(default="", description="Currency as printed on Buyer PO")

    evidence_snippets: List[EvidenceSnippet] = Field(
        default_factory=list,
        description="Short verbatim evidence snippets (<=200 chars each, plus page number) backing extracted fields.",
    )


class ExtractedShipmentPacket(BaseModel):
    """Top-level structured output populated from the three trade PDFs."""

    metadata: ExtractedMetadata
    po_lines: List[ExtractedPOLine] = Field(default_factory=list)
    inv_lines: List[ExtractedInvLine] = Field(default_factory=list)
    pl_lines: List[ExtractedPLLine] = Field(default_factory=list)

