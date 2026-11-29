#!/usr/bin/env bash
set -euo pipefail

# Lightweight curl smoke checks for PortGate backend protections.
# Usage: API_BASE=http://127.0.0.1:8000 ./scripts/api-smoke.sh

API_BASE="${API_BASE:-http://127.0.0.1:8000}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

printf '%s\n' "%PDF-1.4" "%%EOF" > "$TMP_DIR/tiny.pdf"
printf '%s\n' "NOT_A_PDF" > "$TMP_DIR/fake.txt"

echo "1. Checking /api/health..."
curl -fsS "$API_BASE/api/health" | grep -q '"status":"ok"'
echo "   OK"

echo "2. Checking strict CORS preflight rejection for disallowed origin..."
cors_status=$(curl -s -o /dev/null -w '%{http_code}' -X OPTIONS "$API_BASE/api/health" \
  -H "Origin: https://evil.example" \
  -H "Access-Control-Request-Method: GET")
echo "   Disallowed CORS OPTIONS HTTP status: $cors_status"
test "$cors_status" = "400"

echo "3. Checking uniform 404 on nonexistent supplier token..."
code_404=$(curl -s -o "$TMP_DIR/404.json" -w '%{http_code}' "$API_BASE/api/links/sup_smoke_invalid_token")
echo "   GET /api/links/sup_... -> HTTP $code_404"
test "$code_404" = "404"
! grep -q "sup_smoke_invalid_token" "$TMP_DIR/404.json"

echo "4. Checking non-PDF rejection on POST /api/audit (400)..."
code_bad=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API_BASE/api/audit" \
  -F "po_pdf=@$TMP_DIR/fake.txt;type=text/plain" \
  -F "inv_pdf=@$TMP_DIR/tiny.pdf;type=application/pdf" \
  -F "pl_pdf=@$TMP_DIR/tiny.pdf;type=application/pdf" \
  -F "mock=true")
echo "   POST /api/audit non-PDF -> HTTP $code_bad"
test "$code_bad" = "400" || test "$code_bad" = "503"

echo "5. Checking oversize payload rejection (413)..."
dd if=/dev/zero bs=1048576 count=4 of="$TMP_DIR/big.pdf" status=none
code_big=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API_BASE/api/audit" \
  -F "po_pdf=@$TMP_DIR/big.pdf;type=application/pdf" \
  -F "inv_pdf=@$TMP_DIR/tiny.pdf;type=application/pdf" \
  -F "pl_pdf=@$TMP_DIR/tiny.pdf;type=application/pdf" \
  -F "mock=true")
echo "   POST /api/audit >3MB -> HTTP $code_big"
test "$code_big" = "413" || test "$code_big" = "503"

echo "All smoke checks passed against $API_BASE"
