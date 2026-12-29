# Changelog

## Unreleased

- First executed `confirmed` example: a flaw in the v0.1.0 verifier itself, fixed in v0.1.1.
- Plain-language guide in Spanish, `README.es.md`.
- First executed example: a DOM XSS in OWASP Juice Shop that reproduces 3 of 3 and is `rejected`, because the project ships it on purpose (R7).
- The test suite verifies the real signature in `examples/signed/` when it is present. The specification does not change.

## 0.2.0 — 2026-12-27

New predicate type. v0.1 attestations are still read, with a warning.

- **Validity and novelty are separate.** A known or already fixed weakness is no longer `rejected`. R7 becomes `intended-behavior`; disclosure status moves to `novelty`.
- **Evidence is bound to the signature** through SHA-256 digests; `--evidence-dir` checks the files.
- **Signatures are verified**, not assumed: Ed25519 over DSSE, with `--key` and `--recipient-key` (L3).
- **A boundary is required** (`from`, `to`), so a claim cannot be narrowed until nothing is crossed.
- **R4 is required for `confirmed`.** R2 and R6 may be declared pending with a reason, which yields `needs_validation`. Both changes come from the first attestation of a real finding.
- New reference signer, `sign_vfa.py`, which refuses to sign non-conformant attestations.
- The predicate type moves to a namespace the project controls.

## 0.1.1 — 2026-12-27

Hardening release. The predicate type is unchanged. Attestations that relied on
the gaps below are no longer conformant.

- L3 can no longer be asserted from inside the predicate; unknown predicate fields are rejected.
- Blind verification requires declared identities for discovery and exploitation (V-3), compared after Unicode normalization.
- R2 and R6 may not be waived as `not_applicable` (R-B).
- Blank methods and rationales are rejected; a performed retest must name its fix and outcome.
- Duplicate JSON keys, negative counts and boolean counts are rejected.
- `--schema` fails closed when `jsonschema` or the schema is unavailable.
- Malformed input is reported as non-conformant instead of crashing the verifier.
- The output states that `--assume-signed` does not verify any signature.
- New warning `W-SUB-1` when the subject digest and `target.version` differ.
