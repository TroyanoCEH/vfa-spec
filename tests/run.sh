#!/usr/bin/env bash
# VFA conformance suite: valid examples must pass, adversarial cases must all fail.
set -uo pipefail
cd "$(dirname "$0")/.."

V="python3 reference/verify_vfa.py --schema schema/vfa-v0.1.schema.json --assume-signed"
fail=0

echo "=== POSITIVE: conformant attestations (expect PASS) ==="
if $V examples/*.json; then
    echo "positive suite OK"
else
    echo "!! positive suite FAILED"; fail=1
fi

echo
echo "=== NEGATIVE: adversarial attestations (expect every one to FAIL) ==="
if $V tests/negative/*.json; then
    echo "!! negative suite FAILED — a non-conformant attestation was accepted"; fail=1
else
    echo "negative suite OK — all adversarial cases rejected"
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "SUITE PASS"
else
    echo "SUITE FAIL"
fi
exit "$fail"
