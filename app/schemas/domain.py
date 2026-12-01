from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field

FindingCategory = Literal[
    "DETERMINISTIC_CONFLICT",  # Hard math / internal document conflict (e.g., Invoice vs PL cartons)
    "COMMERCIAL_VARIANCE",     # Commercial difference vs Buyer PO (e.g., unit price or split-shipment qty)
    "COMPLIANCE_ADVISORY",     # Conditional regulatory or classification check (e.g., HSN/HTS root or LUT route)
]

SeverityLevel = Literal["CRITICAL", "WARNING", "ADVISORY", "INFO"]

ResolutionState = Literal[
    "UNRESOLVED",
    "REVISION_REQUESTED",
    "ACCEPTED_EXCEPTION",
    "ESCALATED_TO_BROKER",
    "CLEARED_BY_REVISION",
    "CLEARED_IN_REVISION",
]

AuditOverallStatus = Literal[
    "ACTION_REQUIRED",
    "CLEARED_WITH_EXCEPTIONS",
    "VERIFIED_CLEAN",
]


class EvidenceSnippet(BaseModel):
    """Short verbatim evidence snippet backed by page number and document source."""

    field: str
    snippet: str = Field(max_length=200)
    page: int = 1
    doc: Literal["po", "inv", "pl"] = "inv"
    line: Optional[int] = None
    line_label: Optional[str] = None
    verified: bool = True


class ConfirmedLineMatch(BaseModel):
    """Buyer confirmation binding an invoice line to a PO line when part numbers are omitted."""

    invoice_line_no: int
    po_line_no: int
    po_sku: Optional[str] = None
    confirmed_by: str = "Buyer"
    confirmed_at: str = ""
    reason_chip: str = "Same item, supplier omits part number"
    note: Optional[str] = None


class POAmendment(BaseModel):
    """Approved commercial amendment attached to BuyerPO."""

    amendment_ref: str
    approval_date: Optional[str] = None
    line_no: int = 1
    approved_quantity: Optional[float] = None
    approved_unit_price_usd: Optional[float] = None
    approved_line_value_usd: Optional[float] = None
    notes: Optional[str] = None


class CartonAllocationGroup(BaseModel):
    """Per-carton-range packing breakdown on Packing List."""

    carton_range: Optional[str] = None
    cartons: int = 0
    pcs_per_carton: Optional[int] = None
    total_pcs: Optional[int] = None


class POLineItem(BaseModel):
    line_no: int
    sku: str = ""
    part_number: Optional[str] = None
    drawing_number: Optional[str] = None
    description: str
    hts_code: str = Field(default="", description="HS / HTS code on Buyer PO")
    quantity: float
    prior_shipped: float = 0.0
    open_balance: Optional[float] = None
    open_line_value_usd: Optional[float] = None
    uom: str = "PCS"
    unit_price_usd: float
    total_usd: float
    base_quantity: Optional[float] = None
    base_unit_price_usd: Optional[float] = None
    base_total_usd: Optional[float] = None
    amendment_ref: Optional[str] = None


class BuyerPO(BaseModel):
    po_number: str
    buyer_name: str = ""
    supplier_name: Optional[str] = None
    vendor_name: Optional[str] = None
    supplier_address: Optional[str] = None
    po_date: str = ""
    po_status: Optional[str] = None
    shipment_ref: Optional[str] = None
    incoterms: str = ""
    incoterm: Optional[str] = None
    currency: Optional[str] = None
    quantity_tolerance_pct: float = 5.0
    quantity_tolerance_source: str = "Configured default (+/- 5%)"
    tolerance_statement: Optional[str] = None
    line_items: List[POLineItem] = Field(default_factory=list)
    total_po_value_usd: float = 0.0
    amendments: List[POAmendment] = Field(default_factory=list)
    no_overshipment_allowed: bool = False
    no_overshipment_statement: Optional[str] = None
    pcs_per_carton: Optional[int] = None
    cartons_per_pallet: Optional[int] = None
    ispm15_required: Optional[bool] = None
    required_documents: List[str] = Field(default_factory=list)


class InvoiceLineItem(BaseModel):
    line_no: int
    po_line_ref: Optional[int] = None
    part_number: Optional[str] = None
    drawing_number: Optional[str] = None
    description: str
    hsn_code: str = Field(default="", description="HSN/HS code on Commercial Invoice")
    quantity: float
    uom: str = "PCS"
    unit_price_usd: float
    total_usd: float
    match_confidence: Literal["HIGH", "MEDIUM", "REVIEW_REQUIRED"] = "HIGH"
    match_method: Optional[str] = None
    carton_count: Optional[int] = None
    net_weight_kg: Optional[float] = None
    gross_weight_kg: Optional[float] = None


class CommercialInvoice(BaseModel):
    invoice_number: str
    invoice_date: str = ""
    exporter_name: str = ""
    exporter_street: Optional[str] = None
    exporter_city: Optional[str] = None
    exporter_state: Optional[str] = None
    exporter_postal: Optional[str] = None
    exporter_country_iso: Optional[str] = None
    exporter_address: Optional[str] = None
    exporter_gstin: Optional[str] = None
    exporter_iec: Optional[str] = None
    export_tax_route: Literal["LUT_BOND", "IGST_PAYMENT", "UNKNOWN"] = "UNKNOWN"
    lut_arn_number: Optional[str] = None
    igst_amount_usd: Optional[float] = 0.0
    buyer_po_ref: Optional[str] = None
    buyer_po_number: Optional[str] = None
    po_amendment_ref: Optional[str] = None
    freight_insurance_statement: Optional[str] = None
    legacy_description_note: Optional[str] = None
    incoterms: Optional[str] = None
    incoterm: Optional[str] = None
    currency: Optional[str] = None
    total_cartons_declared: int = 0
    total_net_weight_kg: float = 0.0
    total_gross_weight_kg: float = 0.0
    total_invoice_value_usd: float = 0.0
    shipment_ref: Optional[str] = None
    line_items: List[InvoiceLineItem] = Field(default_factory=list)


class PackingListCartonGroup(BaseModel):
    line_no: int
    part_number: Optional[str] = None
    drawing_number: Optional[str] = None
    description: str
    carton_count: int
    pcs_per_carton: Optional[int] = None
    total_quantity: float
    uom: str = "PCS"
    net_weight_kg: float
    gross_weight_kg: float


class PackingList(BaseModel):
    pl_number: str
    invoice_ref: str = ""
    shipment_ref: Optional[str] = None
    total_cartons: int = 0
    total_quantity: float = 0.0
    total_net_weight_kg: float = 0.0
    total_gross_weight_kg: float = 0.0
    pallet_count: Optional[int] = None
    ispm15_stated: Optional[bool] = None
    port_of_discharge: Optional[str] = None
    carton_allocations: List[CartonAllocationGroup] = Field(default_factory=list)
    items: List[PackingListCartonGroup] = Field(default_factory=list)


class ShipmentPacket(BaseModel):
    shipment_id: str = ""
    document_shipment_ref: Optional[str] = None
    portgate_id: Optional[str] = None
    is_demo_fixture: bool = False
    corridor: str = ""
    port_of_loading: Optional[str] = None
    port_of_discharge: Optional[str] = None
    importer_city_state: Optional[str] = None
    buyer_po: Optional[BuyerPO] = None
    commercial_invoice: CommercialInvoice
    packing_list: PackingList
    evidence_snippets: List[EvidenceSnippet] = Field(default_factory=list)
    confirmed_line_matches: List[ConfirmedLineMatch] = Field(default_factory=list)
    scanned_documents: List[str] = Field(default_factory=list)

