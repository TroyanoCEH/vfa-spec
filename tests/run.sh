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
# One at a time: a single rejection must not hide an attestation that was accepted.
accepted=0
for f in tests/negative/*.json; do
    out=$($V "$f" 2>&1); rc=$?
    if [ "$rc" -eq 1 ] && ! grep -q Traceback <<<"$out"; then
        echo "rejected  $f"
    else
        echo "!! ACCEPTED OR CRASHED (exit $rc)  $f"; accepted=1
    fi
done
if [ "$accepted" -eq 0 ]; then
    echo "negative suite OK — all adversarial cases rejected"
else
    echo "!! negative suite FAILED"; fail=1
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "SUITE PASS"
else
    echo "SUITE FAIL"
fi
exit "$fail"
