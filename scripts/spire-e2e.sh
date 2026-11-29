#!/usr/bin/env bash
# Mint JWT-SVIDs with a running SPIRE server and run the end-to-end test.
# Usage: scripts/spire-e2e.sh /path/to/spire-server /path/to/api.sock
set -euo pipefail
srv=$1; sock=$2; out=$(mktemp -d)
"$srv" bundle show -format spiffe -socketPath "$sock" > "$out/bundle.json"
for a in shopping payments; do
  "$srv" jwt mint -spiffeID "spiffe://example.org/agent/$a" -audience spiffe://example.org/tts -ttl 5m -socketPath "$sock" > "$out/$a.jwt"
done
SPIRE_E2E_DIR=$out go test -run TestWithSPIRE -v ./txntoken/
