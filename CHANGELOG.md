# Changelog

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
