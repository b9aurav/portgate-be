#!/usr/bin/env python3
"""
Regenerates portgate-fe/src/lib/shreejiSampleResponse.json directly from the backend
rule engine and tests/fixtures/shreeji_v1/golden_extraction.json so the frontend offline
snapshot stays byte-aligned with backend rules (zero duplicated frontend rule logic).

Usage:
    python scripts/sync_sample_snapshot.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.services.extractor import build_mock_packet, extracted_to_shipment_packet
from app.services.linter import run_deterministic_audit


def main() -> int:
    extracted = build_mock_packet()
    packet = extracted_to_shipment_packet(
        extracted,
        portgate_id="OFFLINE-SAMPLE",
        is_demo_fixture=True,
    )
    audit = run_deterministic_audit(packet, session_token="", revision_number=1)
    audit.is_offline_sample = True
    audit.updated_at = "2026-10-14T10:32:10+00:00"
    audit.link_expires_at = None

    out_path = ROOT.parent / "portgate-fe" / "src" / "lib" / "shreejiSampleResponse.json"
    out_path.write_text(
        json.dumps(audit.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote backend-generated snapshot to {out_path}")
    print(
        f"Summary: conflicts={audit.summary.deterministic_conflicts}, "
        f"variances={audit.summary.commercial_variances}, "
        f"advisories={audit.summary.compliance_advisories}, "
        f"passed={audit.summary.passed_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
