from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field

from app.schemas.domain import (
    AuditOverallStatus,
    ConfirmedLineMatch,
    EvidenceSnippet,
    FindingCategory,
    ResolutionState,
    SeverityLevel,
    ShipmentPacket,
)


class DiscrepancyItem(BaseModel):
    """
    Unified discrepancy model holding core rule violation data,
    buyer/supplier resolution tracking, and UI DocumentViewer compatibility attributes.
    """

    id: str
    rule_id: str
    category: FindingCategory
    severity: SeverityLevel
    title: str
    description: str
    source_doc_a: str
    source_field_a: str
    source_val_a: str
    source_doc_b: str
    source_field_b: str
    source_val_b: str
    highlight_cells: List[str] = Field(default_factory=list)
    financial_impact_note: Optional[str] = None
    recommended_actions: List[str] = Field(default_factory=list)
    resolution_state: ResolutionState = "UNRESOLVED"
    resolution_reason_chip: Optional[str] = None
    resolution_note: Optional[str] = None
    resolved_by: Optional[str] = None
    resolved_at: Optional[str] = None

    # UI / DocumentViewer compatibility fields
    sev: Optional[str] = None
    cells: Optional[List[str]] = None
    locs: Optional[List[List[str]]] = None
    body: Optional[str] = None
    impact: Optional[str] = None
    fix: Optional[str] = None
    portgate_summary: Optional[str] = None
    evidence: List[EvidenceSnippet] = Field(default_factory=list)
    unverified_data: bool = False
    unverified_fields: List[str] = Field(default_factory=list)


class ReviewFieldDetail(BaseModel):
    """Structured detail for a missing or needs-review extracted field (C1 / B2)."""

    field: str
    document: str
    doc_key: Literal["po", "inv", "pl"] = "inv"
    line: Optional[int] = None
    label: str
    extracted_value: str
    reason: str
    evidence: Optional[EvidenceSnippet] = None
    highlight_cell: Optional[str] = None
    matched_po_line_no: Optional[int] = None
    matched_po_sku: Optional[str] = None
    match_options: List[Dict[str, Any]] = Field(default_factory=list)
    can_confirm_match: bool = False
    confirmed: bool = False


class AuditSummary(BaseModel):
    status: AuditOverallStatus
    audit_mode: Literal["3_WAY_FULL", "2_WAY_INVOICE_PL"] = "3_WAY_FULL"
    ruleset_version: str = "IN-US-2026.4"
    total_findings: int = 0
    deterministic_conflicts: int = 0
    commercial_variances: int = 0
    compliance_advisories: int = 0
    unresolved_count: int = 0
    critical_count: Optional[int] = 0
    warning_count: Optional[int] = 0
    passed_count: Optional[int] = 0


class AuditResponse(BaseModel):
    """
    Root response model matching both backend domain specifications
    and the Next.js frontend contract.
    """

    # Core Structured Fields
    session_token: str = ""
    revision_number: int = 1
    packet: ShipmentPacket
    summary: AuditSummary
    discrepancies: List[DiscrepancyItem] = Field(default_factory=list)

    # Flattened UI Compatibility Fields (consumed directly by DocumentViewer & AuditSidebar)
    shipment_ref: str = ""
    portgate_id: str = ""
    is_demo_fixture: bool = False
    is_offline_sample: bool = False
    mid_code: str = ""
    metadata: Optional[Dict[str, Any]] = None
    po_lines: List[Dict[str, Any]] = Field(default_factory=list)
    inv_lines: List[Dict[str, Any]] = Field(default_factory=list)
    weights: Dict[str, Any] = Field(default_factory=dict)
    cartons: Dict[str, Any] = Field(default_factory=dict)
    items: List[DiscrepancyItem] = Field(default_factory=list)
    passed: List[str] = Field(default_factory=list)
    updated_at: Optional[str] = None
    auto_resolved_in_latest_rev: List[str] = Field(default_factory=list)
    decision_trail: List[Dict[str, Any]] = Field(default_factory=list)
    link_expires_at: Optional[str] = None
    link_revoked: bool = False
    reopened_for_revision: bool = False
    extraction_confidence_pct: float = 99.4
    low_confidence_fields: List[str] = Field(default_factory=list)
    review_fields: List[ReviewFieldDetail] = Field(default_factory=list)
    confirmed_line_matches: List[ConfirmedLineMatch] = Field(default_factory=list)
    scanned_documents: List[str] = Field(default_factory=list)
    supplier_token_hash: Optional[str] = None
    supplier_token: Optional[str] = None


class ShipmentListItem(BaseModel):
    """Summary item for the multi-shipment dashboard queue."""

    session_token: str
    shipment_id: str
    corridor: str
    po_number: str
    invoice_number: str
    exporter_name: str
    buyer_name: str
    total_invoice_usd: float
    revision_number: int
    status: str  # "ACTION_REQUIRED", "BUYER_REVIEW", "AWAITING_SUPPLIER_REVISION", "CLEARED_WITH_EXCEPTIONS", "VERIFIED_CLEAN"
    unresolved_count: int
    deterministic_conflict_count: int
    commercial_variance_count: int
    compliance_advisory_count: int
    updated_at: str


class PatchResolutionRequest(BaseModel):
    """Payload for PATCH /api/links/{token}/discrepancies/{discrepancy_id}."""

    resolution_state: ResolutionState
    resolution_reason_chip: Optional[str] = None
    resolution_note: Optional[str] = None
    actor_role: Literal["SUPPLIER_PORTAL", "BUYER_WORKBENCH"] = "BUYER_WORKBENCH"


class ConfirmMatchRequest(BaseModel):
    """Payload for POST /api/shipments/{token}/confirm-match (B2)."""

    invoice_line_no: int = Field(ge=1)
    po_line_no: int = Field(ge=1)
    reason_chip: Optional[str] = None
    note: Optional[str] = None

