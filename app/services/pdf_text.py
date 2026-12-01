"""
app/services/pdf_text.py — Deterministic PDF text-layer extraction & verbatim quote verifier.

Uses already-installed pypdfium2 to verify that every extracted EvidenceSnippet
appears verbatim (whitespace-normalized) in the source PDF's text layer.
Never invents text; drops unverified excerpts and flags scanned (image-only) PDFs.
"""

from __future__ import annotations

import logging
import re
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("portgate.pdf_text")

_WS_RE = re.compile(r"\s+")


def normalize_ws(text: str) -> str:
    """Collapses consecutive whitespace into single spaces and trims ends."""
    return _WS_RE.sub(" ", text or "").strip()


def extract_pdf_pages_text(pdf_bytes: Optional[bytes]) -> Tuple[List[str], bool]:
    """
    Extracts per-page text strings from raw PDF bytes using pypdfium2.
    Returns (pages_text, is_scanned) where is_scanned is True when the PDF has
    >= 1 page and zero extractable text across all pages.
    Returns ([], False) when pdf_bytes is None/empty or unreadable as a PDF.
    """
    if not pdf_bytes:
        return [], False

    try:
        import pypdfium2 as pdfium  # type: ignore

        doc = pdfium.PdfDocument(pdf_bytes)
        pages: List[str] = []
        try:
            for idx in range(len(doc)):
                page = doc[idx]
                textpage = page.get_textpage()
                try:
                    raw = textpage.get_text_bounded() or ""
                finally:
                    textpage.close()
                    page.close()
                pages.append(raw)
        finally:
            doc.close()
    except Exception as exc:
        logger.debug("Unable to read PDF text layer (%s); skipping text verification", exc)
        return [], False

    if not pages:
        return [], False

    has_any_text = any(bool(normalize_ws(p)) for p in pages)
    if not has_any_text:
        return pages, True
    return pages, False


def find_verified_page(
    quote: str,
    pages_text: List[str],
    preferred_page: int = 1,
) -> Optional[int]:
    """
    Returns the 1-based page number if normalized `quote` appears verbatim in `pages_text`,
    checking `preferred_page` first, then any page. Returns None if not found or empty.
    """
    norm_quote = normalize_ws(quote)
    if not norm_quote or not pages_text:
        return None

    # Check preferred page first
    if 1 <= preferred_page <= len(pages_text):
        if norm_quote in normalize_ws(pages_text[preferred_page - 1]):
            return preferred_page

    for idx, page_txt in enumerate(pages_text):
        if norm_quote in normalize_ws(page_txt):
            return idx + 1

    return None


def verify_evidence_against_text_layers(
    evidence_snippets: List[object],
    doc_pages: Dict[str, List[str]],
    scanned_docs: Optional[set[str]] = None,
) -> Tuple[List[object], List[str]]:
    """
    Filters `evidence_snippets` deterministically against `doc_pages` (`{"po": [...], "inv": [...], "pl": [...]}`).
    - Any doc listed in `scanned_docs` (or having >= 1 empty page and zero extractable text)
      has its snippets dropped and is included in the returned `scanned_list`.
    - For docs present in `doc_pages` with a text layer, snippets are kept ONLY if
      normalize_ws(snippet) is a verbatim substring of the page text; page numbers
      are snapped to the actual matching page. Unverified snippets are dropped.
    - For docs NOT in `doc_pages` (e.g. locked PO during single-doc re-audit where raw PO
      bytes were discarded), existing snippets for that doc are preserved unchanged.
    """
    detected_scanned: List[str] = sorted(scanned_docs or set())
    for doc_key, pages in doc_pages.items():
        if pages and not any(bool(normalize_ws(p)) for p in pages):
            if doc_key not in detected_scanned:
                detected_scanned.append(doc_key)

    scanned_set = set(detected_scanned)
    verified: List[object] = []

    for ev in evidence_snippets:
        doc_key = getattr(ev, "doc", "inv")
        snippet = getattr(ev, "snippet", "") or ""
        page_num = int(getattr(ev, "page", 1) or 1)

        if doc_key in scanned_set:
            continue

        if doc_key in doc_pages:
            pages = doc_pages[doc_key]
            if not pages:
                # Non-empty PDF bytes could not be parsed as text-bearing PDF -> do not trust fake snippets
                continue
            matched_page = find_verified_page(snippet, pages, preferred_page=page_num)
            if matched_page is None:
                continue
            ev_copy = ev.model_copy(update={"page": matched_page, "verified": True}) if hasattr(ev, "model_copy") else ev
            verified.append(ev_copy)
        else:
            verified.append(ev)

    return verified, detected_scanned
