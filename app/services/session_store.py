"""
app/services/session_store.py — Multi-Tenant Supabase & Sandbox Session Store.

Encapsulates:
- Supabase PostgreSQL persistence (table: public.shipments)
- Per-browser sandbox isolation via `owner_id` (e.g. "sandbox_<uuid>")
- Lazy-cloned demo seeding per new sandbox
- Deduplication / upserting by (owner_id, po_invoice_key)
- Re-audit revision incrementing & resolution state preservation
- Graceful local JSON/in-memory fallback when Supabase is not configured
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from app import config
from app.schemas.api import AuditResponse, ConfirmMatchRequest, PatchResolutionRequest, ShipmentListItem
from app.schemas.domain import ConfirmedLineMatch
from app.services.security import is_session_or_capability_token, sanitize_display_portgate_id

logger = logging.getLogger("portgate.sessions")


def _deduplicate_decision_trail(trail: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Ensures each discrepancy clearance is recorded only once per actual resolution event,
    preventing duplicate entries across subsequent revision re-audits.
    Collapses consecutive identical administrative actions (REOPEN, REVOKE, EXTEND_EXPIRY).
    Preserves the earliest/original resolution event when deduplicating.
    """
    if not trail:
        return []
    seen_ids = set()
    seen_disc_cleared = set()
    cleaned_rev = []
    last_admin_action: Optional[str] = None

    # Process from oldest to newest (trail has newest first at index 0)
    for entry in reversed(trail):
        entry_id = entry.get("id")
        if entry_id and entry_id in seen_ids:
            continue
        if entry_id:
            seen_ids.add(entry_id)

        disc_id = entry.get("discrepancy_id")
        action = entry.get("action")

        # Deduplicate redundant clearance entries for the same discrepancy
        if disc_id and (action == "CLEARED_BY_REVISION" or action == "CLEARED_IN_REVISION"):
            if disc_id in seen_disc_cleared:
                continue
            seen_disc_cleared.add(disc_id)

        # Normalize and collapse consecutive identical administrative actions
        norm_action = None
        if action in ("REOPEN_FOR_REVISION", "REOPEN") or disc_id == "REOPEN_SHIPMENT":
            norm_action = "REOPEN"
        elif action in ("REVOKED", "REVOKE") or disc_id == "MAGIC_LINK_REVOKED":
            norm_action = "REVOKE"
        elif action in ("EXTEND_EXPIRY", "EXTEND") or disc_id == "MAGIC_LINK_EXTENDED":
            norm_action = "EXTEND_EXPIRY"

        if norm_action:
            if norm_action == last_admin_action:
                continue
            last_admin_action = norm_action
        else:
            last_admin_action = None

        cleaned_rev.append(entry)

    return list(reversed(cleaned_rev))


def _append_decision_entry(trail: List[Dict[str, Any]], entry: Dict[str, Any]) -> Dict[str, Any]:
    """
    Appends a new decision log entry to trail with a cryptographic chained hash.
    Since newest entries are at index 0, prev_entry_hash is obtained from the most
    recent prior entry (trail[0]) or 'GENESIS_ROOT'.
    """
    prev_hash = "GENESIS_ROOT"
    if trail and isinstance(trail, list) and len(trail) > 0:
        prev_hash = trail[0].get("entry_hash") or "GENESIS_ROOT"

    timestamp = entry.get("timestamp", "")
    actor = entry.get("actor_name", "")
    action = entry.get("action", "")
    sig_raw = f"{prev_hash}::{timestamp}::{actor}::{action}".encode()
    entry_hash = hashlib.sha256(sig_raw).hexdigest()[:16]

    entry["prev_entry_hash"] = prev_hash
    entry["entry_hash"] = entry_hash
    trail.insert(0, entry)
    return entry


def _hash_token(raw_token: str) -> str:
    """Computes SHA-256 hex digest for storing capability tokens securely."""
    return hashlib.sha256((raw_token or "").encode()).hexdigest()


def _is_session_expired(updated_at_str: Optional[str], retention_hours: int) -> bool:
    """Returns True if updated_at is older than retention_hours."""
    if not updated_at_str:
        return False
    try:
        updated_dt = datetime.fromisoformat(updated_at_str.replace("Z", "+00:00"))
        if updated_dt.tzinfo is None:
            updated_dt = updated_dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - updated_dt > timedelta(hours=retention_hours)
    except Exception:
        return False


def _sanitize_public_session(session: AuditResponse, include_supplier_token: Optional[str] = None) -> AuditResponse:
    """Returns a deep copy with internal token hash stripped, display ID sanitized, and optional ephemeral supplier_token attached."""
    clean = session.model_copy(deep=True)
    clean.supplier_token_hash = None
    clean.supplier_token = include_supplier_token
    meta_pg = clean.metadata.get("portgate_id") if isinstance(clean.metadata, dict) else None
    pkt = getattr(clean, "packet", None)
    safe_pg_id = sanitize_display_portgate_id(
        getattr(clean, "portgate_id", None),
        getattr(pkt, "portgate_id", None) if pkt else None,
        meta_pg if isinstance(meta_pg, str) else None,
        getattr(clean, "shipment_ref", None),
        getattr(pkt, "shipment_id", None) if pkt else None,
        fallback_seed=clean.session_token,
    )
    clean.portgate_id = safe_pg_id
    if isinstance(clean.metadata, dict):
        clean.metadata["portgate_id"] = safe_pg_id
    if pkt is not None:
        pkt.portgate_id = safe_pg_id
        if is_session_or_capability_token(getattr(pkt, "shipment_id", None)):
            pkt.shipment_id = safe_pg_id
    if is_session_or_capability_token(getattr(clean, "shipment_ref", None)):
        clean.shipment_ref = safe_pg_id
    return clean


def derive_audit_status(
    discrepancies: List[Any],
    low_confidence_fields: Optional[List[str]] = None,
) -> Tuple[int, str]:
    """
    Unified Single Source of Truth for queue and session status computation.
    Evaluates active unresolved blocking items and extraction check fields:
    - ACTION_REQUIRED: Critical conflicts present or extraction fields need review (fail closed).
    - AWAITING_SUPPLIER_REVISION: At least one item was rejected/flagged for supplier revision.
    - BUYER_REVIEW: No deterministic conflicts; only commercial variances or non-advisory warnings need buyer triage.
    - CLEARED_WITH_EXCEPTIONS: All blocking discrepancies resolved/signed off with authorized waivers.
    - VERIFIED_CLEAN: 0 blocking discrepancies (advisories may remain informational without blocking Docs Reconciled).
    """
    non_advisory_items = [
        d
        for d in discrepancies
        if getattr(d, "severity", "") != "ADVISORY" and getattr(d, "sev", "") != "adv"
    ]
    unresolved_items = [
        d
        for d in non_advisory_items
        if getattr(d, "resolution_state", "UNRESOLVED") in ("UNRESOLVED", "REVISION_REQUESTED")
    ]
    unresolved_count = len(unresolved_items)
    det_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "DETERMINISTIC_CONFLICT")
    com_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "COMMERCIAL_VARIANCE")
    adv_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "COMPLIANCE_ADVISORY")

    if low_confidence_fields and len(low_confidence_fields) > 0:
        return unresolved_count, "ACTION_REQUIRED"

    has_exceptions = any(
        getattr(d, "resolution_state", "") in ("ACCEPTED_EXCEPTION", "ESCALATED_TO_BROKER")
        for d in non_advisory_items
    )
    if unresolved_count == 0:
        status_str = "CLEARED_WITH_EXCEPTIONS" if has_exceptions else "VERIFIED_CLEAN"
    elif any(getattr(d, "resolution_state", "") == "REVISION_REQUESTED" for d in non_advisory_items):
        status_str = "AWAITING_SUPPLIER_REVISION"
    elif det_count == 0 and (com_count > 0 or adv_count > 0):
        status_str = "BUYER_REVIEW"
    else:
        status_str = "ACTION_REQUIRED"

    return unresolved_count, status_str


class SessionStore:
    """
    Multi-tenant session store managing pre-shipment audit packets in Supabase
    PostgreSQL with per-browser sandbox isolation (owner_id) and graceful local fallback.
    """

    def __init__(self, persist_dir: Optional[Path] = None) -> None:
        self._sessions: Dict[str, AuditResponse] = {}
        self._owners: Dict[str, str] = {}  # session_token -> owner_id
        self._files: Dict[str, Dict[str, Any]] = {}
        self._persist_dir = persist_dir or config.SESSIONS_PERSIST_DIR
        self._persist_file = self._persist_dir / "sessions_store.json"
        self._seed_lock = threading.Lock()

        # Initialize Supabase client if enabled
        self._supabase = None
        if config.SUPABASE_ENABLED:
            try:
                from supabase import create_client
                self._supabase = create_client(config.SUPABASE_URL, config.SUPABASE_KEY)
                logger.info("Supabase client initialized successfully at %s", config.SUPABASE_URL)
            except Exception as exc:
                logger.warning("Failed to initialize Supabase client (%s). Falling back to local store.", exc)
                self._supabase = None
        else:
            logger.info("Supabase persistence not configured; using local JSON fallback.")

        # If Supabase is disabled or unavailable, load persisted local sessions (no global sandbox_default seeding)
        if not self._supabase:
            self._load_from_disk()

    @property
    def raw_sessions(self) -> Dict[str, AuditResponse]:
        """Provides backward compatibility for health probe session count."""
        return self._sessions

    @property
    def supabase_client(self):
        """Returns the underlying Supabase client (or None if unconfigured/mocked)."""
        return self._supabase

    # -------------------------------------------------------------------------
    # Local JSON Fallback Persistence
    # -------------------------------------------------------------------------
    def _save_to_disk(self) -> None:
        """Persists in-memory sessions to local JSON file when running without Supabase."""
        try:
            self._persist_dir.mkdir(parents=True, exist_ok=True)
            dump_data = {
                tok: {
                    "audit": session.model_dump(mode="json"),
                    "owner_id": self._owners.get(tok, "sandbox_default"),
                }
                for tok, session in self._sessions.items()
            }
            self._persist_file.write_text(json.dumps(dump_data, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.warning("Failed to persist sessions to disk: %s", exc)

    def _load_from_disk(self) -> bool:
        """Loads sessions from local JSON file if present."""
        if not self._persist_file.exists():
            return False
        try:
            raw = self._persist_file.read_text(encoding="utf-8")
            if not raw.strip():
                return False
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False
            for tok, item in data.items():
                if isinstance(item, dict) and "audit" in item:
                    s_dict = item["audit"]
                    owner = item.get("owner_id", "sandbox_default")
                else:
                    s_dict = item
                    owner = "sandbox_default"
                self._sessions[tok] = AuditResponse.model_validate(s_dict)
                self._owners[tok] = owner

            logger.info("Loaded %d sessions from disk (%s)", len(self._sessions), self._persist_file)
            return len(self._sessions) > 0
        except Exception as exc:
            logger.warning("Failed to load sessions from %s: %s", self._persist_file, exc)
            return False

    # -------------------------------------------------------------------------
    # 0. 24-Hour Auto-Delete Retention Cleanup
    # -------------------------------------------------------------------------
    def purge_expired_sessions(self, retention_hours: Optional[int] = None) -> int:
        """
        Deletes uploaded files and extracted audit sessions older than retention_hours (default 24h).
        Preserves system rate-limit counters.
        """
        hours = retention_hours if retention_hours is not None else config.get_retention_hours()
        cutoff_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
        cutoff_dt_str = cutoff_dt.isoformat()
        removed = 0

        # 1. Purge in-memory cache
        expired_tokens = [
            tok
            for tok, s in list(self._sessions.items())
            if self._owners.get(tok) != "__system_ratelimit__"
            and _is_session_expired(getattr(s, "updated_at", None), hours)
        ]
        for tok in expired_tokens:
            self._sessions.pop(tok, None)
            self._owners.pop(tok, None)
            self._files.pop(tok, None)
            removed += 1

        # Purge any orphaned file buffers older than retention window
        for tok, file_dict in list(self._files.items()):
            stored_at = file_dict.get("_stored_at") if isinstance(file_dict, dict) else None
            if stored_at and _is_session_expired(stored_at, hours):
                self._files.pop(tok, None)

        # 2. Purge Supabase rows older than retention_hours
        if self._supabase:
            try:
                self._supabase.table("shipments").delete().lt("updated_at", cutoff_dt_str).neq(
                    "owner_id", "__system_ratelimit__"
                ).execute()
            except Exception as exc:
                logger.warning("Supabase purge_expired_sessions failed: %s", exc)

        if removed > 0 and not self._supabase:
            self._save_to_disk()

        return removed

    # -------------------------------------------------------------------------
    # 1. Lazy-Clone Demo Shipments per New Sandbox (owner_id)
    # -------------------------------------------------------------------------
    def ensure_workspace_seeded(self, owner_id: str) -> None:
        """
        When list_shipments is requested for an authenticated/valid owner_id with 0 rows,
        automatically clones the canonical demo shipment for that owner_id
        with workspace-unique cryptographic session_token and hashed supplier capability token.
        """
        owner_id = (owner_id or "").strip()
        if not owner_id or owner_id == "sandbox_default":
            raise ValueError("Valid non-default workspace owner_id is required.")

        with self._seed_lock:
            # Check if already seeded in Supabase
            if self._supabase:
                try:
                    res = (
                        self._supabase.table("shipments")
                        .select("session_token")
                        .eq("owner_id", owner_id)
                        .limit(1)
                        .execute()
                    )
                    if res.data and len(res.data) > 0:
                        return
                except Exception as exc:
                    logger.warning("Supabase check in ensure_workspace_seeded failed: %s", exc)

            # Check in local cache
            if any(oid == owner_id for oid in self._owners.values()):
                return

            # Generate fresh seed shipment with deterministic workspace-unique token & random supplier token hash
            try:
                from app.services.extractor import build_mock_packet, extracted_to_shipment_packet
                from app.services.linter import run_deterministic_audit

                seed_hash = hashlib.sha256(f"{owner_id}:canonical_seed".encode()).hexdigest()[:16]
                fresh_token = f"shp_{seed_hash}"
                display_portgate_id = sanitize_display_portgate_id(fallback_seed=f"{owner_id}:canonical_seed")
                raw_supplier_token = f"sup_{secrets.token_urlsafe(32)}"
                now_iso = datetime.now(timezone.utc).isoformat()
                packet = extracted_to_shipment_packet(
                    build_mock_packet(),
                    portgate_id=display_portgate_id,
                    is_demo_fixture=True,
                )
                seed_audit = run_deterministic_audit(
                    packet=packet,
                    session_token=fresh_token,
                    revision_number=1,
                )
                seed_audit.updated_at = now_iso
                seed_audit.supplier_token_hash = _hash_token(raw_supplier_token)
                seed_audit.supplier_token = None

                po_num = packet.buyer_po.po_number if packet.buyer_po else "PO-PCR-45012"
                inv_num = (
                    packet.commercial_invoice.invoice_number
                    if packet.commercial_invoice
                    else "SHR/EXP/26-27/0412"
                )
                po_invoice_key = f"{po_num}::{inv_num}"

                # Persist to Supabase if available (upsert prevents duplicate key collisions)
                if self._supabase:
                    row = {
                        "session_token": fresh_token,
                        "owner_id": owner_id,
                        "po_invoice_key": po_invoice_key,
                        "audit_payload": seed_audit.model_dump(mode="json"),
                        "updated_at": now_iso,
                    }
                    self._supabase.table("shipments").upsert(row).execute()
                    logger.info("Seeded sandbox workspace '%s' in Supabase with token %s", owner_id, fresh_token)

                # Update cache
                self._sessions[fresh_token] = seed_audit
                self._owners[fresh_token] = owner_id
                self._files[fresh_token] = {
                    "po": b"",
                    "inv": b"",
                    "pl": b"",
                    "mock": True,
                    "tolerance_pct": 5.0,
                }
                if not self._supabase:
                    self._save_to_disk()
            except Exception as exc:
                logger.exception("Failed to seed sandbox workspace for owner %s: %s", owner_id, exc)

    # -------------------------------------------------------------------------
    # 2. Upsert by (owner_id, po_invoice_key) on New Audit
    # -------------------------------------------------------------------------
    def create_or_replace_session(
        self,
        audit: AuditResponse,
        owner_id: str,
        files: Optional[Dict[str, Any]] = None,
    ) -> AuditResponse:
        """
        Creates or updates a session scoped to owner_id.
        If an existing row matches (owner_id, po_invoice_key), reuses its session_token
        and resets to revision 1 (overwriting cleanly instead of creating queue duplicates).
        """
        owner_id = (owner_id or "").strip()
        if not owner_id or owner_id == "sandbox_default":
            raise ValueError("Valid non-default workspace owner_id is required.")

        po_num = "PO"
        inv_num = "INV"
        if audit.packet:
            if audit.packet.buyer_po and audit.packet.buyer_po.po_number:
                po_num = audit.packet.buyer_po.po_number
            if audit.packet.commercial_invoice and audit.packet.commercial_invoice.invoice_number:
                inv_num = audit.packet.commercial_invoice.invoice_number
        elif audit.metadata:
            po_num = audit.metadata.po_number or "PO"
            inv_num = audit.metadata.invoice_no or "INV"

        po_invoice_key = f"{po_num}::{inv_num}"
        existing_token: Optional[str] = None

        # Check in Supabase
        if self._supabase:
            try:
                res = (
                    self._supabase.table("shipments")
                    .select("session_token")
                    .eq("owner_id", owner_id)
                    .eq("po_invoice_key", po_invoice_key)
                    .limit(1)
                    .execute()
                )
                if res.data and len(res.data) > 0:
                    existing_token = res.data[0]["session_token"]
            except Exception as exc:
                logger.warning("Supabase query in create_or_replace_session failed: %s", exc)

        # Fallback check in local memory
        if not existing_token:
            for tok, s in self._sessions.items():
                if self._owners.get(tok) == owner_id:
                    s_po = ""
                    s_inv = ""
                    if s.packet:
                        if s.packet.buyer_po and s.packet.buyer_po.po_number:
                            s_po = s.packet.buyer_po.po_number
                        if s.packet.commercial_invoice and s.packet.commercial_invoice.invoice_number:
                            s_inv = s.packet.commercial_invoice.invoice_number
                    elif s.metadata:
                        s_po = s.metadata.get("po_number", "")
                        s_inv = s.metadata.get("invoice_no", "")
                    if f"{s_po}::{s_inv}" == po_invoice_key:
                        existing_token = tok
                        break

        session_token = existing_token or f"shp_{secrets.token_urlsafe(32)}"
        raw_supplier_token = f"sup_{secrets.token_urlsafe(32)}"
        now_iso = datetime.now(timezone.utc).isoformat()

        audit.session_token = session_token
        audit.revision_number = 1
        audit.updated_at = now_iso
        audit.supplier_token_hash = _hash_token(raw_supplier_token)
        audit.supplier_token = None  # Never persist plaintext capability token

        if files:
            file_entry = dict(files)
            file_entry["_stored_at"] = now_iso
            self._files[session_token] = file_entry
        else:
            self._files[session_token] = {"_stored_at": now_iso}

        self.purge_expired_sessions()

        # Persist to Supabase
        if self._supabase:
            try:
                row = {
                    "session_token": session_token,
                    "owner_id": owner_id,
                    "po_invoice_key": po_invoice_key,
                    "audit_payload": audit.model_dump(mode="json"),
                    "updated_at": now_iso,
                }
                self._supabase.table("shipments").upsert(row).execute()
                logger.info(
                    "Upserted shipment %s (owner=%s, key=%s) in Supabase",
                    session_token,
                    owner_id,
                    po_invoice_key,
                )
            except Exception as exc:
                logger.exception("Supabase upsert failed: %s", exc)

        # Update cache
        self._sessions[session_token] = audit
        self._owners[session_token] = owner_id
        if not self._supabase:
            self._save_to_disk()

        return _sanitize_public_session(audit, include_supplier_token=raw_supplier_token)

    def create_session(
        self,
        audit: AuditResponse,
        files: Optional[Dict[str, Any]] = None,
        token: Optional[str] = None,
        owner_id: str = "sandbox_default",
    ) -> str:
        """Backward-compatible helper returning session_token string."""
        if token:
            audit.session_token = token
        res = self.create_or_replace_session(audit=audit, owner_id=owner_id, files=files)
        return res.session_token

    # -------------------------------------------------------------------------
    # 3. List Shipments Scoped to owner_id
    # -------------------------------------------------------------------------
    def list_shipments(self, owner_id: str) -> List[ShipmentListItem]:
        """
        Generates multi-shipment summary objects for the Queue Dashboard table,
        strictly scoped to owner_id. Sorts unresolved shipments first, then newest updated_at.
        """
        owner_id = (owner_id or "").strip()
        if not owner_id or owner_id == "sandbox_default":
            raise ValueError("Valid non-default workspace owner_id is required.")
        self.purge_expired_sessions()
        self.ensure_workspace_seeded(owner_id)

        rows: List[Dict[str, Any]] = []

        # 1. Fetch from Supabase if active
        if self._supabase:
            try:
                res = (
                    self._supabase.table("shipments")
                    .select("session_token, owner_id, po_invoice_key, audit_payload, updated_at")
                    .eq("owner_id", owner_id)
                    .order("updated_at", desc=True)
                    .execute()
                )
                raw_rows = res.data or []

                # Deduplicate by po_invoice_key (keeps newest, self-heals any legacy duplicate rows)
                seen_keys: set[str] = set()
                deduped_rows: List[Dict[str, Any]] = []
                duplicate_tokens_to_prune: List[str] = []

                for r in raw_rows:
                    key = r.get("po_invoice_key")
                    if key and key in seen_keys:
                        duplicate_tokens_to_prune.append(r["session_token"])
                        continue
                    if key:
                        seen_keys.add(key)
                    deduped_rows.append(r)

                if duplicate_tokens_to_prune:
                    for dup_tok in duplicate_tokens_to_prune:
                        try:
                            self._supabase.table("shipments").delete().eq("session_token", dup_tok).execute()
                            logger.info("Self-healed duplicate seed row %s for owner %s", dup_tok, owner_id)
                        except Exception as exc:
                            logger.warning("Failed to prune duplicate legacy token %s: %s", dup_tok, exc)

                rows = deduped_rows
            except Exception as exc:
                logger.warning("Supabase list_shipments query failed (%s). Falling back to local cache.", exc)
                rows = []

        # 2. Map Supabase rows to ShipmentListItem
        results: List[ShipmentListItem] = []
        if rows:
            for r in rows:
                tok = r["session_token"]
                payload = r.get("audit_payload") or {}
                # Update memory cache
                try:
                    s = AuditResponse.model_validate(payload)
                    self._sessions[tok] = s
                    self._owners[tok] = owner_id
                except Exception as exc:
                    logger.warning("Failed to validate audit_payload for %s: %s", tok, exc)
                    continue

                item = self._build_shipment_list_item(tok, s)
                results.append(item)
        else:
            # Fallback to in-memory / local storage
            seen_local_keys: set[str] = set()
            for tok, s in self._sessions.items():
                if self._owners.get(tok) == owner_id:
                    po = s.packet.buyer_po.po_number if s.packet and s.packet.buyer_po else ""
                    inv = s.packet.commercial_invoice.invoice_number if s.packet and s.packet.commercial_invoice else ""
                    key = f"{po}::{inv}"
                    if key in seen_local_keys:
                        continue
                    seen_local_keys.add(key)
                    results.append(self._build_shipment_list_item(tok, s))

        # Sort: unresolved shipments first, then newest updated_at first
        results.sort(key=lambda x: str(x.updated_at), reverse=True)
        results.sort(key=lambda x: 0 if x.unresolved_count > 0 else 1)
        return results

    def _build_shipment_list_item(self, token: str, s: AuditResponse) -> ShipmentListItem:
        """Converts an AuditResponse model into a clean ShipmentListItem."""
        packet = s.packet
        meta = s.metadata or {}

        unresolved_items = [
            d for d in s.discrepancies if getattr(d, "resolution_state", "UNRESOLVED") in ("UNRESOLVED", "REVISION_REQUESTED")
        ]
        det_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "DETERMINISTIC_CONFLICT")
        com_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "COMMERCIAL_VARIANCE")
        adv_count = sum(1 for d in unresolved_items if getattr(d, "category", "") == "COMPLIANCE_ADVISORY")
        unresolved_count, status_str = derive_audit_status(
            s.discrepancies, getattr(s, "low_confidence_fields", None)
        )

        shipment_id = sanitize_display_portgate_id(
            packet.shipment_id if packet else None,
            s.shipment_ref,
            s.portgate_id,
            fallback_seed=token,
        )
        corridor = (
            packet.corridor
            if packet and packet.corridor
            else (
                f"{meta.get('port_of_loading')} -> {meta.get('port_of_discharge')}"
                if meta.get("port_of_loading") and meta.get("port_of_discharge")
                else "Not stated"
            )
        )
        po_number = (
            packet.buyer_po.po_number
            if packet and packet.buyer_po
            else meta.get("po_number", "Not stated")
        )
        invoice_number = (
            packet.commercial_invoice.invoice_number
            if packet and packet.commercial_invoice
            else meta.get("invoice_no", "Not stated")
        )
        exporter_name = (
            packet.commercial_invoice.exporter_name
            if packet and packet.commercial_invoice
            else meta.get("exporter_name", "Not stated")
        )
        buyer_name = (
            packet.buyer_po.buyer_name
            if packet and packet.buyer_po
            else meta.get("importer_name", "Not stated")
        )
        total_usd = float(
            packet.commercial_invoice.total_invoice_value_usd
            if packet and packet.commercial_invoice
            else 0.0
        )
        updated_at = s.updated_at or meta.get("invoice_date", datetime.now(timezone.utc).isoformat())

        return ShipmentListItem(
            session_token=token,
            shipment_id=shipment_id,
            corridor=corridor,
            po_number=po_number,
            invoice_number=invoice_number,
            exporter_name=exporter_name,
            buyer_name=buyer_name,
            total_invoice_usd=total_usd,
            revision_number=s.revision_number,
            status=status_str,
            unresolved_count=unresolved_count,
            deterministic_conflict_count=det_count,
            commercial_variance_count=com_count,
            compliance_advisory_count=adv_count,
            updated_at=updated_at,
        )

    # -------------------------------------------------------------------------
    # 4. Token-Scoped Operations (Workbench & Zero-Login Supplier Portal)
    # -------------------------------------------------------------------------
    def get_session(self, token: str) -> Optional[AuditResponse]:
        """
        Fetches the current AuditResponse by buyer session_token.
        Enforces retention expiry for all sessions and rejects reserved offline sample tokens.
        """
        tok_clean = (token or "").strip()
        if not tok_clean or tok_clean in ("shp_sample_shreeji", "offline_sample") or tok_clean.startswith("offline_"):
            return None
        retention_hours = config.get_retention_hours()

        # 1. Query Supabase
        if self._supabase:
            try:
                res = (
                    self._supabase.table("shipments")
                    .select("*")
                    .eq("session_token", token)
                    .limit(1)
                    .execute()
                )
                if res.data and len(res.data) > 0:
                    row = res.data[0]
                    if row.get("owner_id") == "__system_ratelimit__":
                        return None
                    session = AuditResponse.model_validate(row["audit_payload"])
                    if _is_session_expired(getattr(session, "updated_at", None), retention_hours):
                        self.delete_session(token)
                        return None
                    self._sessions[token] = session
                    self._owners[token] = row["owner_id"]
                    session.decision_trail = _deduplicate_decision_trail(getattr(session, "decision_trail", []) or [])
                    return _sanitize_public_session(session)
            except Exception as exc:
                logger.warning("Supabase get_session failed for token %s: %s", token, exc)

        # 2. Check local memory
        if token in self._sessions:
            if self._owners.get(token) == "__system_ratelimit__":
                return None
            session = self._sessions[token]
            if _is_session_expired(getattr(session, "updated_at", None), retention_hours):
                self.delete_session(token)
                return None
            if getattr(session, "decision_trail", None):
                session.decision_trail = _deduplicate_decision_trail(session.decision_trail)
            return _sanitize_public_session(session)

        # 3. Check local disk cache fallback
        self._load_from_disk()
        if token in self._sessions:
            session = self._sessions[token]
            if _is_session_expired(getattr(session, "updated_at", None), retention_hours):
                self.delete_session(token)
                return None
            if getattr(session, "decision_trail", None):
                session.decision_trail = _deduplicate_decision_trail(session.decision_trail)
            return _sanitize_public_session(session)

        return None

    def get_session_by_supplier_token(self, raw_token: str) -> Optional[AuditResponse]:
        """
        Fetches the AuditResponse for a public supplier magic link capability token.
        Strictly compares SHA-256(raw_token) against stored supplier_token_hash.
        GET calls have ZERO DB write side effects.
        """
        raw_token = (raw_token or "").strip()
        if not raw_token:
            return None

        token_hash = _hash_token(raw_token)
        retention_hours = config.get_retention_hours()

        # 1. Check Supabase by hashed supplier token
        if self._supabase:
            try:
                res = (
                    self._supabase.table("shipments")
                    .select("*")
                    .eq("audit_payload->>supplier_token_hash", token_hash)
                    .limit(1)
                    .execute()
                )
                if res.data and len(res.data) > 0:
                    row = res.data[0]
                    tok = row["session_token"]
                    session = AuditResponse.model_validate(row["audit_payload"])
                    stored_hash = getattr(session, "supplier_token_hash", None) or ""
                    if not stored_hash or not hmac.compare_digest(stored_hash, token_hash):
                        return None
                    if _is_session_expired(getattr(session, "updated_at", None), retention_hours):
                        return None
                    self._sessions[tok] = session
                    self._owners[tok] = row["owner_id"]
                    session.decision_trail = _deduplicate_decision_trail(getattr(session, "decision_trail", []) or [])
                    return _sanitize_public_session(session)
            except Exception as exc:
                logger.warning("Supabase supplier token lookup failed: %s", exc)

        # 2. Check local memory cache with constant-time hash comparison
        for tok, session in list(self._sessions.items()):
            stored_hash = getattr(session, "supplier_token_hash", None) or ""
            if stored_hash and hmac.compare_digest(stored_hash, token_hash):
                if _is_session_expired(getattr(session, "updated_at", None), retention_hours):
                    return None
                if getattr(session, "decision_trail", None):
                    session.decision_trail = _deduplicate_decision_trail(session.decision_trail)
                return _sanitize_public_session(session)

        return None

    def _get_raw_session_internal(self, token: str) -> Optional[AuditResponse]:
        """Internal helper returning the mutable stored AuditResponse (including supplier_token_hash)."""
        if token in self._sessions:
            return self._sessions[token]
        if self._supabase:
            try:
                res = (
                    self._supabase.table("shipments")
                    .select("*")
                    .eq("session_token", token)
                    .limit(1)
                    .execute()
                )
                if res.data and len(res.data) > 0:
                    row = res.data[0]
                    session = AuditResponse.model_validate(row["audit_payload"])
                    self._sessions[token] = session
                    self._owners[token] = row["owner_id"]
                    return session
            except Exception as exc:
                logger.warning("Supabase internal lookup failed for %s: %s", token, exc)
        return None

    def get_session_files(self, token: str) -> Dict[str, Any]:
        """Returns the stored uploaded file bytes and metadata for the session."""
        return self._files.setdefault(token, {})

    def get_owner(self, token: str) -> Optional[str]:
        """Returns the owner_id associated with a session token."""
        return self._owners.get(token)

    def update_session_reaudit(
        self,
        token: str,
        new_audit: AuditResponse,
        new_files: Optional[Dict[str, Any]] = None,
        is_simulated: bool = False,
    ) -> AuditResponse:
        """
        Applies a revised audit against an existing session:
        1. Checks lock guardrail (rejects if already cleared)
        2. Preserves prior buyer sign-offs (ACCEPTED_EXCEPTION, ESCALATED_TO_BROKER)
        3. Identifies fixed items and flags them as CLEARED_BY_REVISION
        4. Increments revision number and updates Supabase while keeping original owner_id
        """
        old_audit = self._get_raw_session_internal(token)
        if old_audit:
            unresolved = (
                old_audit.summary.unresolved_count
                if old_audit.summary
                else sum(
                    1 for d in old_audit.discrepancies
                    if d.resolution_state in ("UNRESOLVED", "REVISION_REQUESTED")
                )
            )
            is_reopened = getattr(old_audit, "reopened_for_revision", False)
            if unresolved == 0 and not is_reopened:
                raise ValueError("Shipment packet is already reconciled and locked")

        old_revision = old_audit.revision_number if old_audit else 1
        new_revision = old_revision + 1

        new_audit.session_token = token
        new_audit.revision_number = new_revision
        new_audit.reopened_for_revision = False
        new_audit.updated_at = datetime.now(timezone.utc).isoformat()
        new_audit.supplier_token = None

        # Preserve security metadata & stable non-token PortGate display ID from previous revision
        if old_audit:
            if getattr(old_audit, "link_expires_at", None):
                new_audit.link_expires_at = old_audit.link_expires_at
            if getattr(old_audit, "link_revoked", None) is not None:
                new_audit.link_revoked = old_audit.link_revoked
            if getattr(old_audit, "supplier_token_hash", None):
                new_audit.supplier_token_hash = old_audit.supplier_token_hash

            old_meta_pg = old_audit.metadata.get("portgate_id") if isinstance(old_audit.metadata, dict) else None
            old_pkt = getattr(old_audit, "packet", None)
            new_meta_pg = new_audit.metadata.get("portgate_id") if isinstance(new_audit.metadata, dict) else None
            preserved_pg = sanitize_display_portgate_id(
                getattr(old_audit, "portgate_id", None),
                getattr(old_pkt, "portgate_id", None) if old_pkt else None,
                old_meta_pg if isinstance(old_meta_pg, str) else None,
                getattr(new_audit, "portgate_id", None),
                getattr(new_audit.packet, "portgate_id", None) if new_audit.packet else None,
                new_meta_pg if isinstance(new_meta_pg, str) else None,
                fallback_seed=token,
            )
            new_audit.portgate_id = preserved_pg
            if isinstance(new_audit.metadata, dict):
                new_audit.metadata["portgate_id"] = preserved_pg
            if new_audit.packet is not None:
                new_audit.packet.portgate_id = preserved_pg

        # Identity guardrail: if the revised document references a different PO or supplier,
        # it is an invalid document upload for this session. Do NOT auto-resolve prior conflicts.
        has_identity_mismatch = any(
            getattr(d, "id", "") in ("DISC-PO-MISMATCH", "DISC-SUPPLIER-MISMATCH")
            or "WRONG SHIPMENT DOCUMENT" in (getattr(d, "title", "") or "").upper()
            for d in new_audit.discrepancies
        )

        auto_resolved_ids: list[str] = []
        newly_resolved_items: list[Any] = []
        carried_forward_items: list[Any] = []

        # Preserve Buyer Sign-Offs across revisions and track auto-resolved items
        if old_audit:
            for new_d in new_audit.discrepancies:
                for old_d in old_audit.discrepancies:
                    if (old_d.id == new_d.id or old_d.rule_id == new_d.rule_id) and old_d.resolution_state in (
                        "ACCEPTED_EXCEPTION",
                        "ESCALATED_TO_BROKER",
                    ):
                        new_d.resolution_state = old_d.resolution_state
                        new_d.resolution_reason_chip = old_d.resolution_reason_chip
                        new_d.resolution_note = old_d.resolution_note
                        new_d.resolved_by = old_d.resolved_by
                        new_d.resolved_at = old_d.resolved_at
                        break

            # Identify discrepancies from previous revision:
            for old_d in old_audit.discrepancies:
                is_still_triggered = any(
                    new_d.id == old_d.id or new_d.rule_id == old_d.rule_id
                    for new_d in new_audit.discrepancies
                )

                if old_d.resolution_state in ("CLEARED_BY_REVISION", "CLEARED_IN_REVISION"):
                    # ALREADY cleared in a prior revision: preserve in items without duplicate logging
                    if not is_still_triggered:
                        carried_forward_items.append(old_d.model_copy(deep=True))
                elif has_identity_mismatch:
                    # Uploaded an alien PO / supplier doc: Prior discrepancies cannot be cleared!
                    # Carry them forward in their existing unresolved state so they stay visible.
                    if not is_still_triggered:
                        unresolved_old = old_d.model_copy(deep=True)
                        carried_forward_items.append(unresolved_old)
                elif not is_still_triggered and old_d.resolution_state in ("UNRESOLVED", "REVISION_REQUESTED"):
                    # Truly NEWLY FIXED in THIS revision!
                    auto_resolved_ids.append(old_d.id)
                    fixed_item = old_d.model_copy(deep=True)
                    fixed_item.resolution_state = "CLEARED_BY_REVISION"
                    fixed_item.resolution_reason_chip = f"Reconciled by Supplier Upload (Rev v{new_revision})"
                    fixed_item.resolved_by = f"Supplier Upload (Rev v{new_revision})"
                    fixed_item.resolved_at = datetime.now(timezone.utc).strftime("%H:%M:%S")

                    rule_key = (old_d.rule_id or old_d.id or "").upper()
                    if "CARTON" in rule_key:
                        inv_ctns = sum(new_audit.cartons.get("inv", [])) if isinstance(new_audit.cartons, dict) else 0
                        pl_ctns = sum(new_audit.cartons.get("pl", [])) if isinstance(new_audit.cartons, dict) else 0
                        if inv_ctns and pl_ctns:
                            fixed_item.resolution_note = f"Fixed in Rev v{new_revision} ({inv_ctns} CTNS = {pl_ctns} CTNS)"
                        else:
                            fixed_item.resolution_note = f"Fixed in Rev v{new_revision}: Total carton count reconciled"
                    elif "WEIGHT" in rule_key:
                        fixed_item.resolution_note = f"Fixed in Rev v{new_revision}: Tare & gross weights re-weighed (Net <= Gross verified)"
                    elif "MATH" in rule_key or "PRICE" in rule_key:
                        fixed_item.resolution_note = f"Fixed in Rev v{new_revision}: Unit rates and extended line arithmetic reconciled"
                    elif "HSN" in rule_key or "HS" in rule_key:
                        fixed_item.resolution_note = f"Fixed in Rev v{new_revision}: 6-digit HS root harmonized with Buyer PO schedule"
                    else:
                        fixed_item.resolution_note = f"Fixed in Rev v{new_revision}: Re-audited and reconciled in revised documents"

                    newly_resolved_items.append(fixed_item)

            all_fixed = newly_resolved_items + carried_forward_items
            existing_disc_ids = {d.id for d in new_audit.discrepancies}
            for item in all_fixed:
                if item.id not in existing_disc_ids:
                    new_audit.discrepancies.append(item)
                    existing_disc_ids.add(item.id)

            for it in new_audit.items:
                for d in new_audit.discrepancies:
                    if it.id == d.id:
                        it.resolution_state = d.resolution_state
                        it.resolution_reason_chip = d.resolution_reason_chip
                        it.resolution_note = d.resolution_note
                        it.resolved_by = d.resolved_by
                        it.resolved_at = d.resolved_at
                        break

            item_ids = {it.id for it in new_audit.items}
            for auto_item in all_fixed:
                if auto_item.id not in item_ids:
                    new_audit.items.append(auto_item)

        # Preserve decision_trail
        if old_audit and getattr(old_audit, "decision_trail", None):
            new_audit.decision_trail = list(old_audit.decision_trail)
        else:
            new_audit.decision_trail = []

        now_sec = datetime.now(timezone.utc).strftime("%H:%M:%S")

        if has_identity_mismatch:
            _append_decision_entry(new_audit.decision_trail, {
                "id": f"DEC-INVALID-UPLOAD-v{new_revision}",
                "discrepancy_id": "UPLOAD_INVALID_DOC",
                "title": f"Mismatched Document Upload Flagged (Rev v{new_revision})",
                "previous_state": "REVISION_REQUESTED",
                "new_state": "REJECTED_MISMATCH",
                "action": "REJECTED_MISMATCH",
                "reason_chip": "Wrong Document Uploaded",
                "note": "Uploaded Commercial Invoice references a different Purchase Order or Exporter than locked baseline. Conflict auto-clearance suspended.",
                "actor_role": "GATEKEEPER",
                "actor_name": "PortGate Pre-Entry Gatekeeper",
                "timestamp": now_sec,
            })

        for fixed_item in newly_resolved_items:
            _append_decision_entry(new_audit.decision_trail, {
                "id": f"DEC-{fixed_item.id}-v{new_revision}",
                "discrepancy_id": fixed_item.id,
                "title": fixed_item.title,
                "previous_state": "UNRESOLVED",
                "new_state": "CLEARED_BY_REVISION",
                "action": "CLEARED_BY_REVISION",
                "reason_chip": fixed_item.resolution_reason_chip or f"Reconciled by Supplier Upload (Rev v{new_revision})",
                "note": fixed_item.resolution_note,
                "actor_role": "SUPPLIER_PORTAL",
                "actor_name": f"Supplier Upload (Rev v{new_revision})",
                "timestamp": fixed_item.resolved_at or now_sec,
            })

        # Explicit upload ledger entry in decision_trail
        if is_simulated:
            _append_decision_entry(new_audit.decision_trail, {
                "id": f"DEC-UPLOAD-v{new_revision}",
                "discrepancy_id": "REVISION_UPLOAD",
                "title": f"Simulated supplier revision (demo) (Rev v{new_revision})",
                "previous_state": "REVISION_REQUESTED",
                "new_state": "ACTION_REQUIRED" if has_identity_mismatch else "CLEARED_BY_REVISION",
                "action": (
                    f"SIMULATED_REVISION (Rev v{new_revision}) — {len(auto_resolved_ids)} conflict(s) reconciled in demo"
                ),
                "reason_chip": "Simulated supplier revision (demo)",
                "note": (
                    f"Simulated supplier revision (demo) applied Rev v{new_revision} seeded documents and re-ran "
                    f"deterministic audit rules ({len(auto_resolved_ids)} finding(s) reconciled)."
                ),
                "actor_role": "SUPPLIER_PORTAL",
                "actor_name": f"Simulated supplier revision (demo) (Rev v{new_revision})",
                "timestamp": now_sec,
            })
        else:
            doc_count = len([k for k in (new_files or {}).keys() if k in ("po", "inv", "pl") and (new_files or {})[k]])
            doc_count_str = f"{doc_count} revised document(s)" if doc_count > 0 else "revised document(s)"
            _append_decision_entry(new_audit.decision_trail, {
                "id": f"DEC-UPLOAD-v{new_revision}",
                "discrepancy_id": "REVISION_UPLOAD",
                "title": f"Supplier Revised Packet Upload (Rev v{new_revision})",
                "previous_state": "REVISION_REQUESTED",
                "new_state": "ACTION_REQUIRED" if has_identity_mismatch else "CLEARED_BY_REVISION",
                "action": (
                    f"Uploaded Revision v{new_revision} — Identity Mismatch Detected (0 conflicts reconciled)"
                    if has_identity_mismatch
                    else f"Uploaded Revision v{new_revision} — {len(auto_resolved_ids)} conflict(s) reconciled (SHA-256 verified)"
                ),
                "reason_chip": "Document Identity Mismatch" if has_identity_mismatch else "Supplier Portal Upload",
                "note": (
                    f"Supplier uploaded {doc_count_str} via zero-login link. Document header mismatch with locked PO was detected; prior conflicts remain active."
                    if has_identity_mismatch
                    else f"Supplier uploaded {doc_count_str} via zero-login link. Verified SHA-256 signatures and automatically reconciled {len(auto_resolved_ids)} discrepancy item(s)."
                ),
                "actor_role": "SUPPLIER_PORTAL",
                "actor_name": "Supplier Portal Upload (Zero-Login Magic Link)",
                "timestamp": now_sec,
            })

        new_audit.decision_trail = _deduplicate_decision_trail(new_audit.decision_trail)

        new_audit.auto_resolved_in_latest_rev = auto_resolved_ids

        unresolved, status_str = derive_audit_status(
            new_audit.discrepancies, getattr(new_audit, "low_confidence_fields", None)
        )
        new_audit.summary.unresolved_count = unresolved
        new_audit.summary.status = status_str

        if new_files:
            stored = self._files.setdefault(token, {})
            stored.update(new_files)
            stored["_stored_at"] = new_audit.updated_at

        owner_id = self._owners.get(token, "sandbox_default")

        # Persist to Supabase
        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": new_audit.model_dump(mode="json"),
                    "updated_at": new_audit.updated_at,
                }).eq("session_token", token).execute()
                logger.info("Updated re-audit in Supabase for %s (rev v%d)", token, new_revision)
            except Exception as exc:
                logger.exception("Supabase update_session_reaudit failed: %s", exc)

        self._sessions[token] = new_audit
        if not self._supabase:
            self._save_to_disk()

        return _sanitize_public_session(new_audit)

    def resolve_discrepancy(
        self,
        token: str,
        discrepancy_id: str,
        patch_data: PatchResolutionRequest,
    ) -> AuditResponse:
        """
        Updates the resolution state of a specific discrepancy inside the session
        and commits to Supabase.
        """
        session = self._get_raw_session_internal(token)
        if not session:
            raise KeyError(f"Audit session '{token}' not found.")

        if patch_data.actor_role == "SUPPLIER_PORTAL" and patch_data.resolution_state == "ACCEPTED_EXCEPTION":
            raise PermissionError("Suppliers cannot approve commercial exceptions or waivers for their own documents.")

        if discrepancy_id == "DISC-LUT-ARN":
            if patch_data.resolution_state == "ESCALATED_TO_BROKER":
                raise ValueError(
                    "Missing LUT ARN is an Indian export-tax reference only the supplier can fix and cannot be escalated to a US Customs Broker."
                )
            if patch_data.resolution_state == "ACCEPTED_EXCEPTION" and not (patch_data.resolution_note and patch_data.resolution_note.strip()):
                raise ValueError("Explicit sign-off reason is required to waive Missing LUT ARN.")

        actor_name = (
            "US Buyer Import Specialist"
            if patch_data.actor_role == "BUYER_WORKBENCH"
            else "Supplier Logistics Team"
        )
        timestamp = datetime.now(timezone.utc).strftime("%H:%M:%S")

        found = False
        prior_state = "UNRESOLVED"
        for disc in session.discrepancies:
            if disc.id == discrepancy_id:
                prior_state = disc.resolution_state or "UNRESOLVED"
                disc.resolution_state = patch_data.resolution_state
                disc.resolution_reason_chip = patch_data.resolution_reason_chip
                disc.resolution_note = patch_data.resolution_note
                disc.resolved_by = actor_name
                disc.resolved_at = timestamp
                found = True
                break

        for it in session.items:
            if it.id == discrepancy_id:
                it.resolution_state = patch_data.resolution_state
                it.resolution_reason_chip = patch_data.resolution_reason_chip
                it.resolution_note = patch_data.resolution_note
                it.resolved_by = actor_name
                it.resolved_at = timestamp
                found = True
                break

        if not found:
            raise ValueError(f"Discrepancy '{discrepancy_id}' not found in audit session.")

        # Record decision into permanent audit trail
        if not hasattr(session, "decision_trail") or session.decision_trail is None:
            session.decision_trail = []

        action_type = (
            "ACCEPT_VARIANCE"
            if patch_data.resolution_state == "ACCEPTED_EXCEPTION"
            else (
                "ESCALATE_BROKER"
                if patch_data.resolution_state == "ESCALATED_TO_BROKER"
                else "REQUEST_REVISION"
            )
        )
        target_title = next(
            (d.title for d in session.discrepancies if d.id == discrepancy_id),
            discrepancy_id,
        )
        log_entry = {
            "id": f"DEC-{int(datetime.now(timezone.utc).timestamp())}-{secrets.token_hex(2)}",
            "discrepancy_id": discrepancy_id,
            "title": target_title,
            "previous_state": prior_state,
            "new_state": patch_data.resolution_state,
            "action": action_type,
            "reason_chip": patch_data.resolution_reason_chip or "",
            "note": patch_data.resolution_note,
            "actor_role": patch_data.actor_role,
            "actor_name": actor_name,
            "timestamp": timestamp,
        }
        _append_decision_entry(session.decision_trail, log_entry)

        # Recompute unresolved count and overall status
        unresolved, status_str = derive_audit_status(
            session.discrepancies, getattr(session, "low_confidence_fields", None)
        )
        session.summary.unresolved_count = unresolved
        session.summary.status = status_str
        session.updated_at = datetime.now(timezone.utc).isoformat()

        # Update Supabase
        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": session.model_dump(mode="json"),
                    "updated_at": session.updated_at,
                }).eq("session_token", token).execute()
                logger.info("Updated resolution in Supabase for %s / %s", token, discrepancy_id)
            except Exception as exc:
                logger.exception("Supabase resolve_discrepancy failed: %s", exc)

        self._sessions[token] = session
        if not self._supabase:
            self._save_to_disk()

        return _sanitize_public_session(session)

    # -------------------------------------------------------------------------
    # 4a-bis. Buyer Confirm Line Match (B2)
    # -------------------------------------------------------------------------
    def confirm_line_match(
        self,
        token: str,
        owner_id: str,
        req: ConfirmMatchRequest,
    ) -> AuditResponse:
        """
        Records a buyer line-match confirmation on the shipment record, appends an
        audit trail entry (actor 'Buyer'), re-runs deterministic rules, and persists
        the updated session (preserving prior discrepancy resolutions).
        """
        session = self._get_raw_session_internal(token)
        if not session:
            raise KeyError(f"Session '{token}' not found")

        actual_owner = self._owners.get(token)
        if actual_owner and actual_owner != owner_id:
            raise PermissionError("Unauthorized to modify this shipment session")

        packet = session.packet.model_copy(deep=True)
        po = packet.buyer_po
        inv = packet.commercial_invoice
        if po is None:
            raise ValueError("Cannot confirm PO line match without a Buyer PO.")

        inv_item = next((it for it in inv.line_items if it.line_no == req.invoice_line_no), None)
        po_item = next((p for p in po.line_items if p.line_no == req.po_line_no), None)
        if inv_item is None:
            raise ValueError(f"Invoice line #{req.invoice_line_no} not found.")
        if po_item is None:
            raise ValueError(f"Buyer PO line #{req.po_line_no} not found.")

        po_sku = getattr(po_item, "part_number", None) or po_item.sku or f"Line #{po_item.line_no}"
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        timestamp = now_dt.strftime("%H:%M:%S UTC")
        reason_chip = (req.reason_chip or "").strip() or "Same item, supplier omits part number"

        existing_confs = [
            c for c in (getattr(packet, "confirmed_line_matches", None) or [])
            if c.invoice_line_no != req.invoice_line_no
        ]
        existing_confs.append(
            ConfirmedLineMatch(
                invoice_line_no=req.invoice_line_no,
                po_line_no=req.po_line_no,
                po_sku=po_sku,
                confirmed_by="Buyer",
                confirmed_at=now_iso,
                reason_chip=reason_chip,
                note=req.note,
            )
        )
        packet.confirmed_line_matches = existing_confs

        # Re-run deterministic rules with updated line match confirmations
        from app.services.linter import run_deterministic_lint
        from app.services.serializer import build_audit_response

        findings, passed_checks = run_deterministic_lint(packet)

        # Preserve prior discrepancy resolution states across rule re-run
        old_by_id = {d.id: d for d in (session.discrepancies or [])}
        for f in findings:
            prior = old_by_id.get(f.id)
            if prior and prior.resolution_state != "UNRESOLVED":
                f.resolution_state = prior.resolution_state
                f.resolution_reason_chip = prior.resolution_reason_chip
                f.resolution_note = prior.resolution_note
                f.resolved_by = prior.resolved_by
                f.resolved_at = prior.resolved_at
        # Also carry over any historical CLEARED_BY_REVISION items from previous revisions
        new_ids = {f.id for f in findings}
        for old_d in (session.discrepancies or []):
            if old_d.id not in new_ids and old_d.resolution_state in ("CLEARED_BY_REVISION", "CLEARED_IN_REVISION"):
                findings.append(old_d.model_copy(deep=True))

        trail = list(getattr(session, "decision_trail", None) or [])
        log_entry = {
            "id": f"DEC-MATCH-{req.invoice_line_no}-{int(now_dt.timestamp())}-{secrets.token_hex(2)}",
            "discrepancy_id": f"LINE-MATCH-{req.invoice_line_no}",
            "title": f"Confirmed Invoice Line #{req.invoice_line_no} -> PO Line {po_sku}",
            "previous_state": "REVIEW_REQUIRED",
            "new_state": "CONFIRMED",
            "action": "CONFIRM_MATCH",
            "reason_chip": reason_chip,
            "note": req.note or f"Invoice line #{req.invoice_line_no} ({inv_item.description[:60]}) confirmed against PO line #{po_item.line_no} ({po_sku}).",
            "actor_role": "BUYER_WORKBENCH",
            "actor_name": "Buyer",
            "timestamp": timestamp,
            "invoice_line_no": req.invoice_line_no,
            "po_line_no": req.po_line_no,
            "po_sku": po_sku,
        }
        _append_decision_entry(trail, log_entry)

        rebuilt = build_audit_response(
            packet=packet,
            findings=findings,
            passed_checks=passed_checks,
            session_token=token,
            revision_number=session.revision_number,
        )
        rebuilt.decision_trail = _deduplicate_decision_trail(trail)
        rebuilt.supplier_token_hash = session.supplier_token_hash
        rebuilt.link_expires_at = session.link_expires_at
        rebuilt.link_revoked = session.link_revoked
        rebuilt.reopened_for_revision = session.reopened_for_revision
        rebuilt.auto_resolved_in_latest_rev = list(getattr(session, "auto_resolved_in_latest_rev", None) or [])
        rebuilt.updated_at = now_iso

        unresolved, status_str = derive_audit_status(
            rebuilt.discrepancies, getattr(rebuilt, "low_confidence_fields", None)
        )
        rebuilt.summary.unresolved_count = unresolved
        rebuilt.summary.status = status_str

        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": rebuilt.model_dump(mode="json"),
                    "updated_at": now_iso,
                }).eq("session_token", token).execute()
            except Exception as exc:
                logger.exception("Supabase confirm_line_match failed: %s", exc)

        self._sessions[token] = rebuilt
        if not self._supabase:
            self._save_to_disk()

        return _sanitize_public_session(rebuilt)

    # -------------------------------------------------------------------------
    # 4b. Magic Link Security: Rotate or Revoke Link
    # -------------------------------------------------------------------------
    def rotate_magic_link(
        self,
        token: str,
        owner_id: Optional[str] = None,
        revoke: bool = False,
    ) -> AuditResponse:
        """
        Rotates or revokes the supplier magic link capability token for a session.
        Stores only SHA-256(supplier_token) in DB while keeping buyer's session_token stable.
        Returns AuditResponse with ephemeral supplier_token once when rotating.
        """
        session = self._get_raw_session_internal(token)
        if not session:
            raise KeyError(f"Session '{token}' not found")

        # Verify owner permission if provided
        actual_owner = self._owners.get(token)
        if owner_id and actual_owner and actual_owner != owner_id:
            raise PermissionError("Unauthorized to modify this shipment session")

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        if revoke:
            if getattr(session, "link_revoked", False):
                logger.info("rotate_magic_link (revoke) idempotent no-op for %s: link is already revoked", token)
                return _sanitize_public_session(session)

            session.link_revoked = True
            session.updated_at = now_iso
            if not getattr(session, "decision_trail", None):
                session.decision_trail = []
            _append_decision_entry(session.decision_trail, {
                "id": f"DEC-REVOKE-{secrets.token_urlsafe(6)}",
                "discrepancy_id": "MAGIC_LINK_REVOKED",
                "title": "Supplier Magic Link Revoked",
                "previous_state": "ACTIVE",
                "new_state": "REVOKED",
                "action": "REVOKED",
                "reason_chip": "Security Guardrail",
                "note": "Buyer explicitly revoked supplier upload magic link access.",
                "actor_role": "BUYER_ADMIN",
                "actor_name": "Compliance Admin",
                "timestamp": now.strftime("%H:%M:%S"),
            })

            session.decision_trail = _deduplicate_decision_trail(session.decision_trail)

            if self._supabase:
                try:
                    self._supabase.table("shipments").update({
                        "audit_payload": session.model_dump(mode="json"),
                        "updated_at": now_iso,
                    }).eq("session_token", token).execute()
                except Exception as exc:
                    logger.warning("Supabase update for rotate_magic_link (revoke) failed: %s", exc)

            self._sessions[token] = session
            if not self._supabase:
                self._save_to_disk()
            return _sanitize_public_session(session)

        # Rotate / Mint high-entropy supplier capability token (stored hashed)
        raw_supplier_token = f"sup_{secrets.token_urlsafe(32)}"
        new_expires_at = (now + timedelta(days=7)).isoformat()

        session.supplier_token_hash = _hash_token(raw_supplier_token)
        session.supplier_token = None
        session.link_revoked = False
        session.link_expires_at = new_expires_at
        session.updated_at = now_iso

        if not getattr(session, "decision_trail", None):
            session.decision_trail = []
        _append_decision_entry(session.decision_trail, {
            "id": f"DEC-ROTATE-{secrets.token_urlsafe(6)}",
            "discrepancy_id": "MAGIC_LINK_ROTATED",
            "title": "Supplier Magic Link Rotated",
            "previous_state": "ROTATED",
            "new_state": "ACTIVE",
            "action": "ROTATED",
            "reason_chip": "Security Guardrail",
            "note": f"Buyer generated/rotated supplier magic link (Expires in 7 days: {new_expires_at[:10]}). Previous token invalidated.",
            "actor_role": "BUYER_ADMIN",
            "actor_name": "Compliance Admin",
            "timestamp": now.strftime("%H:%M:%S"),
        })

        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": session.model_dump(mode="json"),
                    "updated_at": now_iso,
                }).eq("session_token", token).execute()
            except Exception as exc:
                logger.warning("Supabase rotate_magic_link failed: %s", exc)

        self._sessions[token] = session
        if not self._supabase:
            self._save_to_disk()

        return _sanitize_public_session(session, include_supplier_token=raw_supplier_token)

    # -------------------------------------------------------------------------
    # 4c. Reopen Locked / Cleared Shipment Packet for Revision
    # -------------------------------------------------------------------------
    def reopen_shipment(
        self,
        token: str,
        owner_id: Optional[str] = None,
    ) -> AuditResponse:
        """
        Manually reopens a locked or cleared shipment packet for supplier revision.
        - Extends link expiration by +7 days and unrevokes magic link.
        - Resets resolved discrepancies to REVISION_REQUESTED so unresolved_count > 0.
        - Updates overall status and logs a cryptographic chained decision trail entry.
        """
        session = self._get_raw_session_internal(token)
        if not session:
            raise KeyError(f"Session '{token}' not found")

        actual_owner = self._owners.get(token)
        if owner_id and actual_owner and actual_owner != owner_id:
            raise PermissionError("Unauthorized to modify this shipment session")

        # Idempotency check: if session is already reopened or the most recent admin entry is already a REOPEN
        trail = getattr(session, "decision_trail", []) or []
        is_already_reopened = getattr(session, "reopened_for_revision", False)
        most_recent_action = trail[0].get("action") if trail else None
        most_recent_disc_id = trail[0].get("discrepancy_id") if trail else None
        is_recent_reopen = most_recent_action in ("REOPEN_FOR_REVISION", "REOPEN") or most_recent_disc_id == "REOPEN_SHIPMENT"

        if is_already_reopened or is_recent_reopen:
            logger.info("reopen_shipment idempotent no-op for %s: already reopened", token)
            return _sanitize_public_session(session)

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        session.link_revoked = False
        session.link_expires_at = (now + timedelta(days=7)).isoformat()
        session.reopened_for_revision = True
        session.updated_at = now_iso

        if not getattr(session, "decision_trail", None):
            session.decision_trail = []

        # Items previously marked as CLEARED_BY_REVISION / CLEARED_IN_REVISION or resolved
        # (ACCEPTED_EXCEPTION, ESCALATED_TO_BROKER) remain strictly in their historical state.
        # We do NOT reset them to REVISION_REQUESTED so resolved history is preserved cleanly.

        unresolved = sum(
            1 for d in session.discrepancies if d.resolution_state in ("UNRESOLVED", "REVISION_REQUESTED")
        )
        session.summary.unresolved_count = unresolved
        session.summary.status = "AWAITING_SUPPLIER_REVISION"

        _append_decision_entry(session.decision_trail, {
            "id": f"DEC-REOPEN-{secrets.token_urlsafe(6)}",
            "discrepancy_id": "REOPEN_SHIPMENT",
            "title": "Packet Reopened for Supplier Revision",
            "previous_state": "RECONCILED",
            "new_state": "REOPENED_FOR_REVISION",
            "action": "REOPEN_FOR_REVISION",
            "reason_chip": "Buyer Action",
            "note": "Packet manually reopened for supplier revision by Buyer.",
            "actor_role": "BUYER_ADMIN",
            "actor_name": "Compliance Admin",
            "timestamp": now.strftime("%H:%M:%S"),
        })

        session.decision_trail = _deduplicate_decision_trail(session.decision_trail)

        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": session.model_dump(mode="json"),
                    "updated_at": now_iso,
                }).eq("session_token", token).execute()
            except Exception as exc:
                logger.warning("Supabase update for reopen_shipment failed: %s", exc)

        self._sessions[token] = session
        if not self._supabase:
            self._save_to_disk()
        return _sanitize_public_session(session)

    # -------------------------------------------------------------------------
    # 4d. Extend Magic Link Expiration
    # -------------------------------------------------------------------------
    def extend_link_expiry(
        self,
        token: str,
        owner_id: Optional[str] = None,
        days: int = 7,
    ) -> AuditResponse:
        """
        Extends the supplier magic link expiration by +days (default 7).
        Clamps the maximum allowed expiration window to now + 14 days max.
        Idempotent: if current expiration is already within 1 hour of the target/clamped
        timestamp, does not advance further and does not append duplicate logs.
        """
        session = self._get_raw_session_internal(token)
        if not session:
            raise KeyError(f"Session '{token}' not found")

        actual_owner = self._owners.get(token)
        if owner_id and actual_owner and actual_owner != owner_id:
            raise PermissionError("Unauthorized to modify this shipment session")

        now = datetime.now(timezone.utc)
        max_allowed_dt = now + timedelta(days=14)
        base_time = now
        if session.link_expires_at:
            try:
                exp_dt = datetime.fromisoformat(session.link_expires_at.replace("Z", "+00:00"))
                if exp_dt > now:
                    base_time = exp_dt
            except Exception:
                base_time = now

        target_dt = min(base_time + timedelta(days=days), max_allowed_dt)

        if session.link_expires_at:
            try:
                current_exp = datetime.fromisoformat(session.link_expires_at.replace("Z", "+00:00"))
                # If current_exp is already within 1 hour of target_dt, or already clamped at max allowed:
                if abs((current_exp - target_dt).total_seconds()) < 3600 or (current_exp >= max_allowed_dt - timedelta(hours=1)):
                    logger.info(
                        "extend_link_expiry idempotent no-op for %s: current_exp %s is already at max allowed target %s",
                        token,
                        current_exp.isoformat(),
                        target_dt.isoformat(),
                    )
                    return _sanitize_public_session(session)
            except Exception as exc:
                logger.warning("Failed to parse link_expires_at: %s", exc)

        new_expires_at = target_dt.isoformat()
        session.link_expires_at = new_expires_at
        session.link_revoked = False
        session.updated_at = now.isoformat()

        if not getattr(session, "decision_trail", None):
            session.decision_trail = []

        _append_decision_entry(session.decision_trail, {
            "id": f"DEC-EXTEND-{secrets.token_urlsafe(6)}",
            "discrepancy_id": "MAGIC_LINK_EXTENDED",
            "title": f"Supplier Link Expiry Extended (+{days} Days)",
            "previous_state": "ACTIVE",
            "new_state": "ACTIVE",
            "action": "EXTEND_EXPIRY",
            "reason_chip": "Security Guardrail",
            "note": f"Supplier link expiration extended by +{days} days (Clamped to {new_expires_at[:10]}).",
            "actor_role": "BUYER_ADMIN",
            "actor_name": "Compliance Admin",
            "timestamp": now.strftime("%H:%M:%S"),
        })

        session.decision_trail = _deduplicate_decision_trail(session.decision_trail)

        if self._supabase:
            try:
                self._supabase.table("shipments").update({
                    "audit_payload": session.model_dump(mode="json"),
                    "updated_at": session.updated_at,
                }).eq("session_token", token).execute()
            except Exception as exc:
                logger.warning("Supabase update for extend_link_expiry failed: %s", exc)

        self._sessions[token] = session
        if not self._supabase:
            self._save_to_disk()
        return _sanitize_public_session(session)

    # -------------------------------------------------------------------------
    # 5. Delete & Reset Workspace
    # -------------------------------------------------------------------------
    def delete_session(self, token: str, owner_id: Optional[str] = None) -> bool:
        """
        Deletes a session from Supabase and in-memory cache, optionally checking owner_id.
        """
        if owner_id:
            actual_owner = self._owners.get(token)
            if actual_owner and actual_owner != owner_id:
                return False

        deleted = False

        if self._supabase:
            try:
                query = self._supabase.table("shipments").delete().eq("session_token", token)
                if owner_id:
                    query = query.eq("owner_id", owner_id)
                res = query.execute()
                deleted = bool(res.data and len(res.data) > 0)
                logger.info("Deleted session %s in Supabase (result=%s)", token, deleted)
            except Exception as exc:
                logger.warning("Supabase delete failed: %s", exc)

        if token in self._sessions:
            if self._supabase and not deleted:
                return False
            del self._sessions[token]
            deleted = True
        if token in self._owners:
            del self._owners[token]
        if token in self._files:
            del self._files[token]

        if not self._supabase and deleted:
            self._save_to_disk()

        return deleted

    def reset_workspace(self, owner_id: str) -> None:
        """
        Deletes all rows belonging to owner_id and immediately re-seeds
        a fresh demo shipment for this sandbox.
        """
        owner_id = (owner_id or "").strip()
        if not owner_id or owner_id == "sandbox_default":
            raise ValueError("Valid non-default workspace owner_id is required.")

        if self._supabase:
            try:
                self._supabase.table("shipments").delete().eq("owner_id", owner_id).execute()
                logger.info("Cleared all shipments for owner %s in Supabase", owner_id)
            except Exception as exc:
                logger.warning("Supabase reset_workspace failed: %s", exc)

        # Clear in-memory
        tokens_to_del = [tok for tok, oid in self._owners.items() if oid == owner_id]
        for tok in tokens_to_del:
            self._sessions.pop(tok, None)
            self._owners.pop(tok, None)
            self._files.pop(tok, None)

        if not self._supabase:
            self._save_to_disk()

        # Re-seed clean demo packet for this sandbox
        self.ensure_workspace_seeded(owner_id)

    # -------------------------------------------------------------------------
    # 6. Claim Workspace Migration (Sandbox -> Authenticated Account)
    # -------------------------------------------------------------------------
    def claim_sandbox_workspace(self, sandbox_owner_id: str, user_owner_id: str) -> int:
        """
        Migrates all shipments from an anonymous sandbox into an authenticated user's workspace.
        Deduplicates against existing shipments in the user's account by po_invoice_key.
        Returns the number of claimed shipments.
        """
        sandbox_owner_id = sandbox_owner_id.strip() if sandbox_owner_id else ""
        user_owner_id = user_owner_id.strip() if user_owner_id else ""

        if not sandbox_owner_id.startswith("sandbox_") or sandbox_owner_id == user_owner_id:
            return 0

        claimed_count = 0

        # 1. If Supabase is active
        if self._supabase:
            try:
                sandbox_res = (
                    self._supabase.table("shipments")
                    .select("session_token, po_invoice_key")
                    .eq("owner_id", sandbox_owner_id)
                    .execute()
                )
                sandbox_rows = sandbox_res.data or []

                user_res = (
                    self._supabase.table("shipments")
                    .select("po_invoice_key")
                    .eq("owner_id", user_owner_id)
                    .execute()
                )
                user_keys = {
                    r["po_invoice_key"] for r in (user_res.data or []) if r.get("po_invoice_key")
                }

                for s_row in sandbox_rows:
                    tok = s_row["session_token"]
                    key = s_row.get("po_invoice_key")

                    if key and key in user_keys:
                        # User already has this shipment; delete duplicate sandbox row
                        self._supabase.table("shipments").delete().eq("session_token", tok).execute()
                        self._sessions.pop(tok, None)
                        self._owners.pop(tok, None)
                        self._files.pop(tok, None)
                    else:
                        now_iso = datetime.now(timezone.utc).isoformat()
                        self._supabase.table("shipments").update({
                            "owner_id": user_owner_id,
                            "updated_at": now_iso,
                        }).eq("session_token", tok).execute()
                        if key:
                            user_keys.add(key)
                        self._owners[tok] = user_owner_id
                        claimed_count += 1
            except Exception as exc:
                logger.exception("Supabase claim_sandbox_workspace failed: %s", exc)

        # 2. Local in-memory cache sync & fallback mode
        user_mem_keys = set()
        for tok, session in self._sessions.items():
            if self._owners.get(tok) == user_owner_id:
                po = ""
                inv = ""
                if session.packet:
                    if session.packet.buyer_po and session.packet.buyer_po.po_number:
                        po = session.packet.buyer_po.po_number
                    if session.packet.commercial_invoice and session.packet.commercial_invoice.invoice_number:
                        inv = session.packet.commercial_invoice.invoice_number
                elif session.metadata:
                    po = session.metadata.po_number or ""
                    inv = session.metadata.invoice_no or ""
                if po and inv:
                    user_mem_keys.add(f"{po}::{inv}")

        sandbox_tokens = [tok for tok, oid in list(self._owners.items()) if oid == sandbox_owner_id]
        for tok in sandbox_tokens:
            session = self._sessions.get(tok)
            if not session:
                continue
            po = ""
            inv = ""
            if session.packet:
                if session.packet.buyer_po and session.packet.buyer_po.po_number:
                    po = session.packet.buyer_po.po_number
                if session.packet.commercial_invoice and session.packet.commercial_invoice.invoice_number:
                    inv = session.packet.commercial_invoice.invoice_number
            elif session.metadata:
                po = session.metadata.po_number or ""
                inv = session.metadata.invoice_no or ""
            key = f"{po}::{inv}" if (po and inv) else ""

            if key and key in user_mem_keys:
                self._sessions.pop(tok, None)
                self._owners.pop(tok, None)
                self._files.pop(tok, None)
            else:
                self._owners[tok] = user_owner_id
                if key:
                    user_mem_keys.add(key)
                if not self._supabase:
                    claimed_count += 1

        if not self._supabase:
            self._save_to_disk()

        logger.info(
            "Claimed %d shipments from sandbox '%s' into account '%s'",
            claimed_count,
            sandbox_owner_id,
            user_owner_id,
        )
        return claimed_count


# Global singleton instance
session_store = SessionStore()
MAGIC_LINK_SESSIONS = session_store.raw_sessions
