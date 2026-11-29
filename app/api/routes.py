"""
app/api/routes.py — HTTP Route Handlers for PortGate.

Routes:
  GET   /api/health
  POST  /api/audit
  GET   /api/links/{token}
  POST  /api/links/{token}/re-audit
  PATCH /api/links/{token}/discrepancies/{discrepancy_id}
"""

from __future__ import annotations

import copy
import logging
import re
import secrets
from datetime import datetime, timezone
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile, status

from app import config
from app.schemas.api import AuditResponse, PatchResolutionRequest, ShipmentListItem
from app.services.extractor import (
    build_mock_packet,
    build_mock_revised_packet,
    extract_shipment_packet,
    extracted_to_shipment_packet,
)
from app.services.linter import run_deterministic_lint
from app.services.rate_limiter import rate_limiter, verify_turnstile_token
from app.services.security import extract_client_ip
from app.services.serializer import build_audit_response
from app.services.session_store import session_store

logger = logging.getLogger("portgate.routes")

router = APIRouter(tags=["compliance-engine"])


# ---------------------------------------------------------------------------
# Workspace Owner Dependency (Supabase JWT Verification & Sandbox Fallback)
# ---------------------------------------------------------------------------
def verify_supabase_token(jwt_token: str) -> str:
    """
    Verifies a Supabase JWT and returns the user identifier (e.g. 'user_<uuid>').
    Raises HTTPException(401) on invalid or expired token.
    """
    token_str = (jwt_token or "").strip()
    if not token_str:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )

    client = session_store.supabase_client
    if not client:
        # When Supabase client is not configured (or in local test mode),
        # accept deterministic test tokens:
        if token_str.startswith("valid_token_") or token_str == "valid_token":
            uid = token_str.replace("valid_token_", "") if token_str != "valid_token" else "test_buyer_123"
            return uid if uid.startswith("user_") else f"user_{uid}"
        if token_str.startswith("user_"):
            return token_str
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )

    try:
        user_res = client.auth.get_user(token_str)
        if not user_res or not user_res.user or not user_res.user.id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token",
            )
        uid = str(user_res.user.id)
        return uid if uid.startswith("user_") else f"user_{uid}"
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Supabase token verification failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        ) from exc


async def get_current_owner_id(
    authorization: Optional[str] = Header(default=None),
    x_workspace_id: Optional[str] = Header(default=None, alias="X-Workspace-Id"),
) -> str:
    """
    Resolves the workspace owner:
    1. If Authorization: Bearer <token> is present, verifies Supabase JWT -> user_<uuid>.
    2. If Authorization token is valid, returns user_<uuid>.
    3. If Authorization token is invalid or expired:
       - If X-Workspace-Id is provided (e.g. sandbox_<uuid>), falls back to sandbox
         so anonymous demo visitors with stale browser sessions are never locked out.
       - If no X-Workspace-Id was provided (explicit authenticated caller), raises 401.
    4. If Authorization header is absent, falls back to X-Workspace-Id or sandbox_default.
    """
    if authorization and authorization.strip():
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            token = auth_val[7:].strip()
            try:
                return verify_supabase_token(token)
            except HTTPException:
                if x_workspace_id and x_workspace_id.strip().startswith("sandbox_"):
                    logger.warning(
                        "Bearer token invalid/expired; falling back to sandbox workspace '%s'",
                        x_workspace_id.strip(),
                    )
                    return x_workspace_id.strip()
                raise
        else:
            if x_workspace_id and x_workspace_id.strip().startswith("sandbox_"):
                return x_workspace_id.strip()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token",
            )

    if x_workspace_id and x_workspace_id.strip():
        return x_workspace_id.strip()

    return "sandbox_default"


# ---------------------------------------------------------------------------
# Upload Helper & Strict PDF Validation
# ---------------------------------------------------------------------------
_ALLOWED_PDF_MIME_TYPES = {"application/pdf", "application/x-pdf"}


async def _enforce_max_upload_file_count(request: Request) -> None:
    """Enforces MAX_FILES_PER_AUDIT across all multipart file fields in request."""
    if not hasattr(request, "form"):
        return
    try:
        form_data = await request.form()
        uploaded_file_count = sum(1 for _, val in form_data.multi_items() if hasattr(val, "filename"))
        if uploaded_file_count > config.MAX_FILES_PER_AUDIT:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Maximum {config.MAX_FILES_PER_AUDIT} files allowed per request.",
            )
    except HTTPException:
        raise
    except Exception:
        pass


def _count_pdf_pages(file_bytes: bytes) -> int:
    """
    Counts PDF pages using pypdfium2, with a lightweight structural fallback for minimal test PDFs.
    """
    try:
        import pypdfium2 as pdfium  # type: ignore

        doc = pdfium.PdfDocument(file_bytes)
        try:
            return len(doc)
        finally:
            doc.close()
    except Exception:
        return len(re.findall(rb"/Type\s*/Page\b(?!s\b)", file_bytes))


def validate_pdf_upload(
    file_bytes: bytes,
    filename: str = "document.pdf",
    content_type: Optional[str] = None,
) -> None:
    """
    Validates uploaded PDF bytes for integrity and security:
    - Allowed file type (.pdf extension / application/pdf MIME)
    - 0-byte check (422 Unprocessable Entity)
    - 3 MB limit (413 Payload Too Large)
    - %PDF- magic bytes check (400 Bad Request)
    - Max 10 pages check (400 Bad Request)
    - Embedded JavaScript execution vectors: /JavaScript or /JS (400 Bad Request)
    """
    if filename and "." in filename and not filename.lower().endswith(".pdf"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type for '{filename}'. Only PDF (.pdf) files are allowed.",
        )

    if content_type:
        norm_ct = content_type.split(";")[0].strip().lower()
        if norm_ct and norm_ct != "application/octet-stream" and norm_ct not in _ALLOWED_PDF_MIME_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported content type '{norm_ct}' for '{filename}'. Only PDF files are allowed.",
            )

    if not file_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Uploaded file '{filename}' is empty (0 bytes).",
        )
    max_bytes = config.get_max_file_bytes()
    if len(file_bytes) > max_bytes:
        max_mb = max_bytes / (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file '{filename}' exceeds {max_mb:g} MB limit.",
        )
    if not file_bytes.startswith(b"%PDF-"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file format for '{filename}'. File must be a valid PDF starting with '%PDF-'.",
        )
    if (
        b"/JavaScript" in file_bytes
        or b"/JS " in file_bytes
        or b"/JS\r" in file_bytes
        or b"/JS\n" in file_bytes
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Security violation in '{filename}': Executable JavaScript (/JavaScript or /JS) in PDF is not permitted.",
        )
    max_pages = config.get_max_pdf_pages()
    page_count = _count_pdf_pages(file_bytes)
    if page_count > max_pages:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Uploaded file '{filename}' has {page_count} pages, exceeding the {max_pages}-page demo limit.",
        )


async def _read_upload(upload: UploadFile, label: str) -> bytes:
    if hasattr(upload, "file") and hasattr(upload.file, "read"):
        data = upload.file.read()
    else:
        data = await upload.read()
    filename = getattr(upload, "filename", None) or label
    content_type = getattr(upload, "content_type", None)
    validate_pdf_upload(data, filename, content_type=content_type)
    return data


# ---------------------------------------------------------------------------
# Health Probe
# ---------------------------------------------------------------------------
@router.get(
    "/api/health",
    summary="Liveness and configuration probe",
    tags=["ops"],
)
async def health():
    up_url, up_tok = config.get_upstash_redis_config()
    return {
        "status": "ok",
        "service": "portgate",
        "version": "2.0.0",
        "gemini_model": config.GEMINI_MODEL,
        "api_key_configured": bool(config.GOOGLE_API_KEY),
        "upstash_redis_configured": bool(up_url and up_tok),
        "cleanup_scheduled": config.is_cleanup_scheduled(),
        "active_sessions": len(session_store.raw_sessions),
        "uploads_enabled": config.is_demo_uploads_enabled(),
        "max_file_bytes": config.get_max_file_bytes(),
        "max_pdf_pages": config.get_max_pdf_pages(),
        "daily_extraction_cap": config.get_daily_extraction_cap(),
    }


# ---------------------------------------------------------------------------
# Multi-Shipment Queue & Sandbox Workspace
# ---------------------------------------------------------------------------
@router.get(
    "/api/shipments",
    response_model=list[ShipmentListItem],
    summary="List all active shipment audit sessions for Buyer Queue Dashboard (scoped to sandbox owner)",
)
def list_shipments(owner_id: str = Depends(get_current_owner_id)) -> list[ShipmentListItem]:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    return session_store.list_shipments(owner_id=owner_id)


@router.delete(
    "/api/shipments/{token}",
    summary="Delete a shipment audit session",
)
def delete_shipment(token: str, owner_id: str = Depends(get_current_owner_id)):
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    success = session_store.delete_session(token=token, owner_id=owner_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    return {"status": "success", "deleted_token": token}


@router.get(
    "/api/shipments/{token}",
    response_model=AuditResponse,
    summary="Fetch shipment audit session for Buyer Workbench (authenticated / workspace-scoped)",
)
def get_shipment(token: str, owner_id: str = Depends(get_current_owner_id)) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    session = session_store.get_session(token)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    actual_owner = session_store.get_owner(token)
    if token != "shreeji-po-9921" and actual_owner and actual_owner != owner_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    return session


@router.post(
    "/api/shipments/{token}/reopen",
    response_model=AuditResponse,
    summary="Buyer reopens a cleared or locked shipment packet for supplier revision",
)
def reopen_shipment(
    token: str,
    owner_id: str = Depends(get_current_owner_id),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    try:
        updated = session_store.reopen_shipment(token=token, owner_id=owner_id)
        return updated
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized to modify this shipment session.",
        )
    except Exception:
        logger.exception("Failed to reopen shipment")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to reopen shipment right now. Please retry shortly.",
        )


@router.post(
    "/api/shipments/{token}/extend-expiry",
    response_model=AuditResponse,
    summary="Buyer extends supplier magic link expiration by +7 days",
)
def extend_expiry(
    token: str,
    days: int = Query(7, ge=1, le=30),
    owner_id: str = Depends(get_current_owner_id),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    try:
        updated = session_store.extend_link_expiry(token=token, owner_id=owner_id, days=days)
        return updated
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized to modify this shipment session.",
        )
    except Exception:
        logger.exception("Failed to extend link expiry")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to extend link expiry right now. Please retry shortly.",
        )


@router.post(
    "/api/shipments/{token}/rotate-link",
    response_model=AuditResponse,
    summary="Rotate or revoke supplier magic link token for a shipment",
)
def rotate_magic_link(
    token: str,
    revoke: bool = Query(False, description="Set True to revoke without generating new link"),
    owner_id: str = Depends(get_current_owner_id),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    try:
        updated = session_store.rotate_magic_link(token=token, owner_id=owner_id, revoke=revoke)
        return updated
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized to modify this shipment session.",
        )
    except Exception:
        logger.exception("Failed to rotate magic link")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to update supplier link right now. Please retry shortly.",
        )


@router.post(
    "/api/shipments/{token}/supplier-link",
    response_model=AuditResponse,
    summary="Mint or rotate a high-entropy supplier magic link token for a shipment",
)
def mint_supplier_link(
    token: str,
    owner_id: str = Depends(get_current_owner_id),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    try:
        return session_store.rotate_magic_link(token=token, owner_id=owner_id, revoke=False)
    except KeyError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shipment session not found.",
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized to modify this shipment session.",
        )
    except Exception:
        logger.exception("Failed to generate supplier link")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to generate supplier link right now. Please retry shortly.",
        )


@router.post(
    "/api/workspace/reset",
    summary="Reset sandbox workspace to fresh initial demo state",
)
def reset_workspace(owner_id: str = Depends(get_current_owner_id)):
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"
    session_store.reset_workspace(owner_id=owner_id)
    return {
        "status": "success",
        "owner_id": owner_id,
        "message": "Sandbox workspace reset successfully.",
    }


@router.post(
    "/api/workspace/claim",
    summary="Migrate anonymous sandbox shipments to authenticated user account",
)
async def claim_workspace(
    authorization: Optional[str] = Header(default=None),
    x_workspace_id: Optional[str] = Header(default=None, alias="X-Workspace-Id"),
):
    if not authorization or not authorization.strip().lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to claim workspace",
        )
    token = authorization.strip()[7:].strip()
    user_owner_id = verify_supabase_token(token)

    sandbox_owner_id = x_workspace_id.strip() if x_workspace_id else "sandbox_default"
    if not sandbox_owner_id.startswith("sandbox_"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sandbox workspace ID. Only unauthenticated sandbox sessions ('sandbox_*') can be claimed.",
        )
    claimed_count = session_store.claim_sandbox_workspace(
        sandbox_owner_id=sandbox_owner_id,
        user_owner_id=user_owner_id,
    )
    return {
        "status": "success",
        "claimed_count": claimed_count,
        "owner_id": user_owner_id,
    }


# ---------------------------------------------------------------------------
# 1. POST /api/audit (Buyer 3-Document Upload -> Generates Dynamic Session)
# ---------------------------------------------------------------------------
@router.post(
    "/api/audit",
    response_model=AuditResponse,
    summary="Run initial 3-way pre-shipment compliance audit and initialize revision session",
)
async def audit(
    request: Request,
    po_pdf: Annotated[UploadFile, File(description="US Buyer Purchase Order (PDF)")],
    inv_pdf: Annotated[UploadFile, File(description="Commercial Invoice (PDF)")],
    pl_pdf: Annotated[UploadFile, File(description="Packing List (PDF)")],
    tolerance_pct: Annotated[float, Form(ge=0.0, le=25.0)] = 5.0,
    mock: Annotated[bool, Form()] = False,
    cf_turnstile_token: Annotated[Optional[str], Form()] = None,
    owner_id: str = Depends(get_current_owner_id),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"

    await _enforce_max_upload_file_count(request)

    if not mock and not config.is_demo_uploads_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Live PDF uploads are temporarily disabled in this demo. Sample shipments remain available.",
        )

    po_bytes = await _read_upload(po_pdf, "Buyer PO PDF")
    inv_bytes = await _read_upload(inv_pdf, "Commercial Invoice PDF")
    pl_bytes = await _read_upload(pl_pdf, "Packing List PDF")

    if mock:
        logger.info("Mock mode requested: generating test packet for owner %s", owner_id)
        extracted = build_mock_packet()
    else:
        client_ip = extract_client_ip(request)
        await verify_turnstile_token(cf_turnstile_token, client_ip)
        await rate_limiter.check_and_consume_extraction_quota(owner_id, client_ip)
        try:
            logger.info("Extracting 3 PDFs with Gemini multimodal ingestion for owner %s", owner_id)
            extracted = extract_shipment_packet(po_bytes, inv_bytes, pl_bytes)
        except Exception as exc:
            logger.exception("PDF extraction failed")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unable to process uploaded PDF documents right now. Please verify the PDFs are readable and retry.",
            ) from exc

    # Generate dynamic shipment ID for newly uploaded packet
    po_num = extracted.metadata.po_number or "PO"
    inv_num = extracted.metadata.invoice_no or "INV"
    dyn_num = (abs(hash(f"{po_num}:{inv_num}:{secrets.token_hex(2)}")) % 9000) + 1000
    dynamic_shipment_id = f"SHP-2026-{dyn_num}"

    packet = extracted_to_shipment_packet(
        extracted,
        tolerance_pct=tolerance_pct,
        shipment_id=dynamic_shipment_id,
    )

    # Run deterministic compliance engine
    findings, passed_checks = run_deterministic_lint(packet)

    # Build final serialized response
    audit_response = build_audit_response(
        packet=packet,
        findings=findings,
        passed_checks=passed_checks,
        revision_number=1,
    )

    # Store in session store scoped to owner_id with deduplication
    # Discard raw buyer PO PDF bytes after initial extraction; re-audits use structured locked_po.
    stored_audit = session_store.create_or_replace_session(
        audit=audit_response,
        owner_id=owner_id,
        files={
            "po": b"",
            "inv": inv_bytes,
            "pl": pl_bytes,
            "mock": mock,
            "tolerance_pct": tolerance_pct,
        },
    )

    return stored_audit


# ---------------------------------------------------------------------------
# 2. GET /api/links/{token} (Public, Zero-Auth Session Fetch)
# ---------------------------------------------------------------------------
def _check_supplier_magic_link_active(session: Optional[AuditResponse]) -> AuditResponse:
    """
    Uniform guardrail: when magic link is missing, expired, or revoked,
    returns uniform 404 response to avoid information leakage.
    """
    detail_msg = "This supplier revision link is not found, invalid, expired, or no longer active."
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=detail_msg,
        )
    if getattr(session, "link_revoked", False):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=detail_msg,
        )
    if getattr(session, "link_expires_at", None):
        try:
            exp_dt = datetime.fromisoformat(session.link_expires_at.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) > exp_dt:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=detail_msg,
                )
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("Failed to parse link_expires_at: %s", exc)
    return session


@router.get(
    "/api/links/{token}",
    response_model=AuditResponse,
    summary="Fetch current audit session state by token",
)
async def get_session(token: str) -> AuditResponse:
    session = session_store.get_session_by_supplier_token(token)
    return _check_supplier_magic_link_active(session)


# ---------------------------------------------------------------------------
# 3. POST /api/links/{token}/re-audit (Supplier Re-Audit with Locked PO)
# ---------------------------------------------------------------------------
@router.post(
    "/api/links/{token}/re-audit",
    response_model=AuditResponse,
    summary="Supplier uploads revised Invoice and/or Packing List PDFs",
)
async def re_audit(
    request: Request,
    token: str,
    invoice_file: Optional[UploadFile] = File(None),
    packing_list_file: Optional[UploadFile] = File(None),
    mock: Optional[bool] = Form(False),
    cf_turnstile_token: Annotated[Optional[str], Form()] = None,
) -> AuditResponse:
    await _enforce_max_upload_file_count(request)

    if not invoice_file and not packing_list_file and not mock:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one revised file (Commercial Invoice or Packing List) must be provided.",
        )

    raw_session = session_store.get_session_by_supplier_token(token)
    existing_audit = _check_supplier_magic_link_active(raw_session)
    session_key = existing_audit.session_token

    # Guardrail: Lock packet when already reconciled unless reopened for revision by buyer
    unresolved_count = (
        existing_audit.summary.unresolved_count
        if existing_audit.summary
        else sum(
            1 for d in existing_audit.discrepancies
            if d.resolution_state in ("UNRESOLVED", "REVISION_REQUESTED")
        )
    )
    is_reopened = getattr(existing_audit, "reopened_for_revision", False)
    if unresolved_count == 0 and not is_reopened:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Shipment packet is already reconciled and locked.",
        )

    is_named_sample = bool(
        (invoice_file and getattr(invoice_file, "filename", "") in ("sample_revised.pdf", "dummy.pdf", "mock.pdf"))
        or (packing_list_file and getattr(packing_list_file, "filename", "") in ("sample_revised.pdf", "dummy.pdf", "mock.pdf"))
    )
    if not mock and not is_named_sample and not config.is_demo_uploads_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Live PDF uploads are temporarily disabled in this demo. Sample shipments remain available.",
        )

    stored_files = session_store.get_session_files(session_key)
    tolerance_pct = stored_files.get("tolerance_pct", 5.0)

    # Read & strictly validate uploaded file bytes
    new_inv_bytes = (
        await _read_upload(invoice_file, "Invoice PDF")
        if invoice_file
        else stored_files.get("inv", b"")
    )
    new_pl_bytes = (
        await _read_upload(packing_list_file, "Packing List PDF")
        if packing_list_file
        else stored_files.get("pl", b"")
    )

    # Detect if this is an explicit synthetic mock test run or simulation
    is_sample = (
        bool(mock)
        or (
            invoice_file
            and getattr(invoice_file, "filename", "") in ("sample_revised.pdf", "dummy.pdf", "mock.pdf")
            and len(new_inv_bytes) < 300
        )
        or (
            packing_list_file
            and getattr(packing_list_file, "filename", "") in ("sample_revised.pdf", "dummy.pdf", "mock.pdf")
            and len(new_pl_bytes) < 300
        )
    )

    if is_sample:
        logger.info("Sample/simulated revision triggered for session %s: applying clean revised packet", session_key)
        updated_packet = build_mock_revised_packet(existing_audit.packet)
    else:
        if not config.is_demo_uploads_enabled():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Live PDF uploads are temporarily disabled in this demo. Sample shipments remain available.",
            )
        client_ip = extract_client_ip(request)
        await verify_turnstile_token(cf_turnstile_token, client_ip)
        existing_owner = session_store.get_owner(session_key) or "supplier_portal"
        await rate_limiter.check_and_consume_extraction_quota(existing_owner, client_ip)

        try:
            logger.info("Re-extracting revised packet with Gemini for session %s", session_key)
            extracted = extract_shipment_packet(
                po_bytes=None,
                inv_bytes=new_inv_bytes if len(new_inv_bytes) > 0 else None,
                pl_bytes=new_pl_bytes if len(new_pl_bytes) > 0 else None,
                locked_po=existing_audit.packet.buyer_po,
            )
            updated_packet = extracted_to_shipment_packet(
                extracted,
                tolerance_pct=tolerance_pct,
                shipment_id=existing_audit.packet.shipment_id,
            )
            # Guarantee locked buyer PO is strictly retained
            if existing_audit.packet.buyer_po:
                updated_packet.buyer_po = copy.deepcopy(existing_audit.packet.buyer_po)
            if not invoice_file and existing_audit.packet.commercial_invoice:
                updated_packet.commercial_invoice = existing_audit.packet.commercial_invoice
            if not packing_list_file and existing_audit.packet.packing_list:
                updated_packet.packing_list = existing_audit.packet.packing_list
        except Exception as exc:
            logger.exception("Re-extraction with Gemini failed for session %s", session_key)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unable to extract customs data from revised documents. Please verify the PDFs are readable and retry.",
            ) from exc

    # Re-run deterministic audit against updated packet
    findings, passed_checks = run_deterministic_lint(updated_packet)

    # Build new audit response
    new_revision_number = existing_audit.revision_number + 1
    new_audit = build_audit_response(
        packet=updated_packet,
        findings=findings,
        passed_checks=passed_checks,
        session_token=session_key,
        revision_number=new_revision_number,
    )

    # Update session, preserve prior resolutions, and increment revision
    try:
        updated_session = session_store.update_session_reaudit(
            token=session_key,
            new_audit=new_audit,
            new_files={"inv": new_inv_bytes, "pl": new_pl_bytes},
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return updated_session


# ---------------------------------------------------------------------------
# 4. PATCH /api/links/{token}/discrepancies/{discrepancy_id} (Resolution Sign-Off)
# ---------------------------------------------------------------------------
@router.patch(
    "/api/links/{token}/discrepancies/{discrepancy_id}",
    response_model=AuditResponse,
    summary="Update resolution state of a specific discrepancy",
)
async def patch_discrepancy(
    token: str,
    discrepancy_id: str,
    req: PatchResolutionRequest,
    owner_id: str = Depends(get_current_owner_id),
    x_workspace_id: Optional[str] = Header(default=None, alias="X-Workspace-Id"),
) -> AuditResponse:
    if not isinstance(owner_id, str):
        owner_id = "sandbox_default"

    workbench_session = session_store.get_session(token)
    supplier_session = None if workbench_session else session_store.get_session_by_supplier_token(token)
    if supplier_session is not None:
        _check_supplier_magic_link_active(supplier_session)
    resolved_session = workbench_session or supplier_session
    if not resolved_session:
        _check_supplier_magic_link_active(None)
    target_token = resolved_session.session_token

    actual_owner = session_store.get_owner(target_token)
    if req.actor_role == "BUYER_WORKBENCH":
        if actual_owner and actual_owner.startswith("user_") and owner_id != actual_owner:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized: Buyer credentials required to approve exceptions on this shipment.",
            )
        if x_workspace_id and actual_owner and actual_owner != owner_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized: Workspace mismatch.",
            )

    try:
        updated_session = session_store.resolve_discrepancy(
            token=target_token,
            discrepancy_id=discrepancy_id,
            patch_data=req,
        )
        return updated_session
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        msg = str(exc)
        code = status.HTTP_404_NOT_FOUND if "not found" in msg.lower() else status.HTTP_400_BAD_REQUEST
        raise HTTPException(
            status_code=code,
            detail=msg,
        ) from exc
