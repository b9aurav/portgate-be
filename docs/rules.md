# PortGate Deterministic Rule Reference

PortGate evaluates extracted shipment packets (`BuyerPO`, `CommercialInvoice`, `PackingList`) using pure deterministic Python rules in `app/services/linter.py`. The LLM is used only for document field extraction, never for rule evaluation.

## Finding Framework

- **`DETERMINISTIC_CONFLICT` (Hard Conflict / Supplier Must Fix):** Objective mismatches across documents, physical impossibilities, arithmetic errors, missing mandatory customs/export tax declarations, or unmatched lines. Unresolved non-advisory findings block `"Docs Reconciled"` (`VERIFIED_CLEAN`).
- **`COMMERCIAL_VARIANCE` (Buyer Decision):** Deviations between Invoice and authoritative Buyer PO (or latest approved PO amendment) for price, quantity, over-shipment cap, total line value, Incoterms, or currency. Buyer may approve with a written exception or request a supplier revision.
- **`COMPLIANCE_ADVISORY` (Informational Advisory):** Non-blocking signals (HS-6 root divergence, unreferenced PO amendment, packing configuration differences, unitemized CIF/CIP/CFR/CPT freight/insurance, missing PO-required packet docs, or optional copied-description notes). Default `ADVISORY` severity never blocks `"Docs Reconciled"`.

---

## Tier 0 — Fail-Closed Header & Line Integrity Checks

| Rule ID | Finding ID | Category | Default Severity | Config Constant / Env | Trigger & Notes |
| --- | --- | --- | --- | --- | --- |
| `RULE-D00-FAIL-CLOSED-MANDATORY` | `DISC-MISSING-REQUIRED` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when cartons, net weight, gross weight, or line items are missing or `<= 0` on Invoice, PL, or PO. |
| `RULE-D06-HEADER-LINE-SUM-SYNC` | `DISC-INVOICE-TOTAL-SUM` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when `abs(sum(inv.line_items.total_usd) - inv.total_invoice_value_usd) > 0.05`. |
| `RULE-C01-PO-REFERENCE-MISMATCH` | `DISC-PO-MISMATCH` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when Invoice `buyer_po_ref` disagrees with locked `po.po_number` (alphanumeric-normalized). |
| `RULE-C02-SUPPLIER-IDENTITY-MISMATCH` | `DISC-SUPPLIER-MISMATCH` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when Invoice `exporter_name` shares no non-noise company tokens with `po.supplier_name`. |
| `RULE-C00-UNORDERED-ITEM` | `DISC-UNEXPECTED-LINE-{line_no}` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Line fails PO matching order (`part_number -> line_no -> exact normalized description -> 1-line fallback`). Links generic description notes if present. Line-level price/qty/value checks are skipped (`"Not evaluated: price, quantity and value checks need a matched line"`). |
| `RULE-V07-UNMATCHED-TOTAL-COMPARE` | `DISC-UNMATCHED-TOTAL` | `COMMERCIAL_VARIANCE` | `WARNING` | `UNMATCHED_TOTAL_COMPARE_SEVERITY` | Header-level fallback when at least one invoice line is unmatched: compares `total_invoice_value_usd` vs approved `total_po_value_usd`. |

---

## Tier 1 — Invoice ↔ Packing List & Arithmetic Conflicts

| Rule ID | Finding ID | Category | Default Severity | Config Constant / Env | Trigger & Notes |
| --- | --- | --- | --- | --- | --- |
| `RULE-D01-CARTON-SYNC` | `DISC-CARTONS` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when `inv.total_cartons_declared != pl.total_cartons`, citing per-line carton differences (`Inv vs. PL`) where matched. |
| `RULE-D02-WEIGHT-PHYSICS` | `DISC-WEIGHT-INV` (`DISC-WEIGHT-INV-{doc}-{line_no}` for additional lines) | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Evaluates every line on both Packing List and Commercial Invoice (plus headers if no line issue on that document); fires when `net_weight_kg > gross_weight_kg`. |
| `RULE-D02B-WEIGHT-EQUALITY` | `DISC-WEIGHT-EQUAL-{doc}-{line_no}` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `WEIGHT_EQUALITY_SEVERITY` | Fires when `gross_weight_kg > 0` and `net_weight_kg == gross_weight_kg` ("Equal net and gross weight is unusual; tare packaging typically adds weight"). |
| `RULE-D03-GROSS-WT-SYNC` | `DISC-GROSS-SYNC` | `DETERMINISTIC_CONFLICT` | `WARNING` | Built-in | Fires when `abs(inv.total_gross_weight_kg - pl.total_gross_weight_kg) > 0.5`. |
| `RULE-D04-UOM-CONSISTENCY` | `DISC-UOM-{line_no}` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Matches each Invoice line to its corresponding Packing List line (`SKU -> line_no -> desc`) and fires when UOM differs. |
| `RULE-D05-LINE-TOTAL-ARITHMETIC` | `DISC-MATH-{line_no}` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires when `abs(round(qty * unit_price_usd, 2) - total_usd) > 0.05`. |
| `RULE-D07-WEIGHT-XDOC` | `DISC-WEIGHT-XDOC` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | `WEIGHT_XDOC_EPSILON_KG` (`0.5`), `WEIGHT_XDOC_SEVERITY` | Compares matched Invoice ↔ Packing List per-line net/gross weights and header totals (`total_net_weight_kg`, `total_gross_weight_kg`) beyond `WEIGHT_XDOC_EPSILON_KG`. |

---

## Tier 2 — Commercial Variances (Invoice vs. Approved PO Baseline)

When a Buyer PO carries approved amendments (`po.amendments`), the latest approved amendment values serve as the comparison baseline for `quantity`, `unit_price_usd`, and `total_usd`, while base PO figures remain preserved for display.

| Rule ID | Finding ID | Category | Default Severity | Config Constant / Env | Trigger & Notes |
| --- | --- | --- | --- | --- | --- |
| `RULE-V01-PO-PRICE-VARIANCE` | `DISC-PRICE-{line_no}` | `COMMERCIAL_VARIANCE` | `CRITICAL` | Built-in | Fires when `abs(inv.unit_price_usd - po.unit_price_usd) >= 0.005`. Compares against approved amendment price (if present) and cites base PO price too. |
| `RULE-V05-PO-OVERSHIPMENT` | `DISC-OVERSHIP-{line_no}` | `COMMERCIAL_VARIANCE` | `CRITICAL` | `OVERSHIPMENT_NO_INCREASE_SEVERITY` | Fires when `po.no_overshipment_allowed` is `True` and `inv.quantity > po.quantity`, even if variance is within normal `quantity_tolerance_pct`. |
| `RULE-V02-PO-QTY-TOLERANCE` | `DISC-QTY-{line_no}` | `COMMERCIAL_VARIANCE` | `WARNING` | `po.quantity_tolerance_pct` (explicit PO note when stated, else default `5.0`) | Compares Invoice `quantity` against PO `open_balance` (when `> 0`, e.g. partially received POs) or base `quantity`. Fires when not handled by `RULE-V05` and `abs((inv.quantity - compare_qty) / compare_qty * 100) > tolerance_pct`. Emits a passed check citing the tolerance source when within band. |
| `RULE-V06-LINE-TOTAL-VS-PO` | `DISC-VALUE-{line_no}` | `COMMERCIAL_VARIANCE` | `WARNING` | `TOTAL_VALUE_VARIANCE_SEVERITY` | Compares valid Invoice line total against approved PO `open_line_value_usd` (or `open_balance * po.unit_price_usd`). Fires when above open line value AND either unit price/qty triggered a finding or Invoice differs from `inv.quantity * po.unit_price_usd` (so within-tolerance split shipments at PO unit price pass cleanly). Notes expected value at PO rate and `"derived from ..."` tag when caused by price/quantity findings. |
| `RULE-V03-INCOTERM-VALUATION` | `DISC-INCOTERM` | `COMMERCIAL_VARIANCE` | `WARNING` | Built-in | Fires when extracted 3-letter Incoterm codes differ between PO and Invoice. |
| `RULE-V04-CURRENCY-CONSISTENCY` | `DISC-CURRENCY-MISMATCH` | `COMMERCIAL_VARIANCE` | `WARNING` | Built-in | Fires when normalized 3-letter currency codes differ between PO and Invoice. |

---

## Tier 3 — Compliance & Packet Completeness Advisories

| Rule ID | Finding ID | Category | Default Severity | Config Constant / Env | Trigger & Notes |
| --- | --- | --- | --- | --- | --- |
| `RULE-C01-WCO-HS6-DIVERGENCE` | `DISC-HS-{line_no}` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `HS_ROOT_MISMATCH_SEVERITY` | Fires when numeric 6-digit HS/HTS roots differ between Invoice line (`hsn_code`) and matched PO line (`hts_code`). Informational; advises confirming with broker. |
| `RULE-C02-EXPORT-GST-ROUTE` | `DISC-LUT-ARN` | `DETERMINISTIC_CONFLICT` | `CRITICAL` | Built-in | Fires for Indian-origin invoices lacking both LUT ARN and IGST payment details. Never assumes "zero-rated under LUT" unless explicitly extracted; notes only the supplier can provide this (or buyer records an explicit sign-off). |
| `RULE-C03-CBP-VAGUE-CARGO-DESC` | `DISC-DESC-VAGUE-{line_no}` | `COMPLIANCE_ADVISORY` | `WARNING` | `CBP_VAGUE_DESCRIPTIONS` | Fires when a matched line uses a generic commodity description (e.g., `"Auto Parts"`, `"Garments"`). When the line is unmatched (`RULE-C00`), merged into `DISC-UNEXPECTED-LINE-{line_no}` to avoid duplicate findings. |
| `RULE-C04-AMENDMENT-NOT-REFERENCED` | `DISC-AMENDMENT-REF` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `PO_AMENDMENT_UNREFERENCED_SEVERITY` | Fires when `po.amendments` is non-empty and Invoice `po_amendment_ref` omits the latest amendment reference. |
| `RULE-C05-PACKING-CONFIG-VS-PO` | `DISC-PACKING-CONFIG` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `PACKING_CONFIG_MISMATCH_SEVERITY` | Fires when PL carton pack density (`pcs_per_carton`), pallet density (`total_cartons / pallet_count`), or missing ISPM 15 declaration differs from PO packing terms. |
| `RULE-C06-CIF-FREIGHT-NOT-ITEMIZED` | `DISC-CIF-FREIGHT` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `CIF_FREIGHT_UNITEMIZED_SEVERITY` | Fires when Invoice uses `CIF`, `CIP`, `CFR`, or `CPT` without separately itemizing freight and/or insurance values. |
| `RULE-C07-REQUIRED-DOCS-CHECKLIST` | `DISC-REQUIRED-DOCS` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `REQUIRED_DOCS_MISSING_SEVERITY` | Compares `po.required_documents` against `packet.present_documents` (e.g., flags missing `certificate of origin` or `bill of lading`). |
| `RULE-C08-COPIED-PRIOR-DESCRIPTION` | `DISC-COPIED-DESC` | `COMPLIANCE_ADVISORY` | `ADVISORY` (off by default) | `COPIED_PRIOR_DESC_RULE_ENABLED` (`false`), `COPIED_PRIOR_DESC_SEVERITY` | When enabled (`true`), fires if extracted `legacy_description_note` indicates cargo description was copied from a prior filing. |
| `RULE-C09-PL-NO-LINE-QTY` | `DISC-PL-NOQTY` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `PL_NO_QTY_SEVERITY` | Fires when Packing List lines declare carton counts without per-line piece quantities (`total_quantity`, `pcs_per_carton`, or `carton_allocations`). Notes piece counts cannot be cross-checked from PL lines alone. |
| `RULE-C10-PARTNO-MISSING` | `DISC-PARTNO-MISSING` | `COMPLIANCE_ADVISORY` | `ADVISORY` | `PARTNO_MISSING_SEVERITY` | Fires when PO lines carry buyer part numbers (`part_number`) that matched Invoice lines omit. Non-blocking advisory and surfaced on the supplier revision portal as a request to include buyer part numbers. |

---

## Extraction Confidence & Review Fields Gate

- Fields flagged during extraction (`low_confidence_fields` / `review_fields`) prevent `"Docs Reconciled"` (`VERIFIED_CLEAN`) status even if deterministic conflicts are resolved (`status = "ACTION_REQUIRED"`).
- Fuzzy or description-matched line items emit a human-readable review gate item (`Needs your confirmation: invoice line N looks like PO line <SKU> ...`). The buyer can confirm the match or select a different PO line via `POST /api/shipments/{token}/confirm-match`, which stores `confirmed_line_matches` on the packet, logs `CONFIRM_MATCH`, and re-runs deterministic rules.
- Any finding referencing a flagged field is tagged with `unverified_data = True`, `unverified_fields`, and the `"[Based on unverified extracted data] "` prefix.
- Source evidence excerpts are verified against `pypdfium2` text layers of uploaded PDFs (`verify_packet_evidence_against_pdfs`); unverified or synthetic excerpts are discarded and scanned PDFs record `scanned_documents` with no fabricated quotes. PortGate explanatory text is stored separately in `portgate_summary`.
- Simulated supplier revision (`POST /api/links/{token}/simulate-revision` or `mock=True` on `/re-audit`) is strictly gated to `is_demo_fixture = True` packets (`400 Bad Request` for live uploaded packets).
- Shreeji v1 golden packet yields `3` hard conflicts (`DISC-HS-2`, `DISC-WEIGHT-INV`, `DISC-WEIGHT-XDOC`), `2` commercial variances (`DISC-PRICE-2`, `DISC-CARTONS`), and `3` advisories (`DISC-HS-1`, `DISC-PL-NOQTY`, `DISC-PARTNO-MISSING`). Shreeji v2 golden packet yields `0` findings (`VERIFIED_CLEAN`).
