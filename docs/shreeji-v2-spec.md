# Shreeji Textiles Rev v2 Fixture Specification

Synthetic supplier revision (`test_tally_inv_v2.pdf` and `test_pl_v2.pdf`) for Buyer PO `PO-PCR-45012` / Shipment Ref `SHP-2026-8841`.

## Fixes Applied vs Rev v1

| Finding in Rev v1 | Rev v1 Value | Rev v2 Value |
|---|---|---|
| `DISC-HS-1` (HS chapter/heading mismatch) | Invoice Line 1 HSN `6205.20.00` (woven) vs PO `6109.10.0012` (knitted) | Invoice Line 1 HSN `6109.10.00` |
| `DISC-PRICE-2` / `DISC-VALUE-2` | Invoice Line 2 Rate `$6.40` (`$13,120.00`), Total `$33,120.00` | Invoice Line 2 Rate `$6.00` (`2,050 × $6.00 = $12,300.00`), Total `$32,300.00` |
| `DISC-WEIGHT-INV` / `DISC-WEIGHT-XDOC` | Invoice Line 3 Net `680.00 kg` > Gross `620.00 kg` (Total Net `1,470.00 kg`) vs PL `580.00 kg` | Invoice Line 3 Net `580.00 kg` / Gross `620.00 kg` (Total Net `1,370.00 kg` / Gross `1,490.00 kg`), matching PL |
| `DISC-CARTONS` | Invoice Line 3 `30` ctns (Total `100`) vs PL Line 3 `38` ctns (Total `108`) | Invoice Line 3 `38` ctns (Total `108`), matching PL |
| `DISC-PL-NOQTY` | PL declared cartons only without per-line piece quantities | PL includes `Qty (PCS)`: Line 1 `2000`, Line 2 `2050`, Line 3 `1000` (Total `5050`) |
| `DISC-PARTNO-MISSING` / Line-match review gate | Invoice & PL omitted buyer `PCR-*` part numbers | Invoice & PL include SKU / Part No.: `PCR-M-TEE-NVY-L`, `PCR-W-POLO-WHT-M`, `PCR-H-HOOD-GRY-XL` |

## Line Totals Table (Rev v2)

| Line | SKU | PO Open Qty | Shipped Qty | Unit Price | Line Total | Cartons | Net Wt (kg) | Gross Wt (kg) |
|---|---|---|---|---|---|---|---|---|
| 1 | `PCR-M-TEE-NVY-L` | 2,000 | 2,000 | \$4.50 | \$9,000.00 | 40 | 380.00 | 420.00 |
| 2 | `PCR-W-POLO-WHT-M` | 2,000 | 2,050 (+2.5%, within ±5%) | \$6.00 | \$12,300.00 | 30 | 410.00 | 450.00 |
| 3 | `PCR-H-HOOD-GRY-XL` | 1,000 | 1,000 | \$11.00 | \$11,000.00 | 38 | 580.00 | 620.00 |
| **Total** | | **5,000** | **5,050** | | **\$32,300.00** | **108** | **1,370.00** | **1,490.00** |

Generated via `python scripts/make-shreeji-v2-pdfs`. Expected deterministic audit outcome: `0` conflicts, `0` variances, `0` advisories, `0` review fields, `VERIFIED_CLEAN` (`Docs Reconciled · Ready for Broker Handoff`).
