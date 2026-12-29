#!/usr/bin/env bash
# VFA conformance suite: valid examples must pass, adversarial cases must all fail.
set -uo pipefail
cd "$(dirname "$0")/.."

V="python3 reference/verify_vfa.py --schema schema --assume-signed"
fail=0

echo "=== POSITIVE: conformant attestations (expect PASS) ==="
if $V examples/v0.1/*.json && $V --evidence-dir examples/v0.2/evidence examples/v0.2/*.json; then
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
echo "=== SIGNATURES AND EVIDENCE ==="
if python3 -c 'import cryptography' 2>/dev/null; then
    python3 tests/test_signatures.py || fail=1
else
    echo "!! NOT TESTED: pip install cryptography"; fail=1
fi

echo
echo "=== REAL SIGNATURE ==="
S=examples/signed
if [ -f "$S/juice-shop.dsse.json" ]; then
    python3 reference/verify_vfa.py --schema schema --key "$S/producer.pub" \
        --evidence-dir examples/v0.2/evidence "$S/juice-shop.dsse.json" || fail=1
else
    echo "not present"
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "SUITE PASS"
else
    echo "SUITE FAIL"
fi
exit "$fail"
