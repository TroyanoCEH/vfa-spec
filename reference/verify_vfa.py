#!/usr/bin/env python3
"""
VFA reference verifier — Verified Finding Attestation v0.1

Checks the internal consistency of a VFA. It does NOT evaluate whether the
vulnerability is real: it establishes whether the attestation's own claims hold
together, which is the part a recipient can check without reproducing anything.

Usage:
    python3 verify_vfa.py <attestation.json> [more.json ...]
    python3 verify_vfa.py --schema ../schema/vfa-v0.1.schema.json att.json

Exit codes:
    0  all attestations conformant
    1  at least one conformance failure
    2  usage or parse error

Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SPEC_VERSION = "0.1.1"
PREDICATE_TYPE = "https://vfa.dev/VerifiedFinding/v0.1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"

ALL_HYPOTHESES = [
    "nonexistent-referent",     # R1
    "unreachable",              # R2
    "control-mitigates",        # R3
    "environment-artifact",     # R4
    "nondeterministic",         # R5
    "impact-overclaim",         # R6
    "known-or-intended",        # R7
]

# R1, R2, R6 — must always be attempted (Constraints R-A, R-B)
MANDATORY_HYPOTHESES = {"nonexistent-referent", "unreachable", "impact-overclaim"}

# R3, R4, R5, R7 — may be skipped with a rationale (Constraint R-C)
OPTIONAL_HYPOTHESES = set(ALL_HYPOTHESES) - MANDATORY_HYPOTHESES

PREDICATE_FIELDS = {"finding", "target", "reachability", "refutation", "reproduction",
                    "retest", "coverage", "provenance", "verdict"}
OBJECT_FIELDS = PREDICATE_FIELDS - {"verdict"}

HYPOTHESIS_IDS = {h: f"R{i + 1}" for i, h in enumerate(ALL_HYPOTHESES)}


@dataclass
class Result:
    path: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    computed_verdict: str | None = None
    asserted_verdict: str | None = None
    level: str | None = None

    @property
    def ok(self) -> bool:
        return not self.errors

    def err(self, code: str, msg: str) -> None:
        self.errors.append(f"[{code}] {msg}")

    def warn(self, code: str, msg: str) -> None:
        self.warnings.append(f"[{code}] {msg}")


def filled(value: Any) -> bool:
    """True only for a string with visible content; whitespace is not evidence of work."""
    return isinstance(value, str) and bool(canonical_id(value))


def canonical_id(value: Any) -> str:
    """Identity comparison form: NFKC, no invisible characters or whitespace, casefolded."""
    if not isinstance(value, str):
        return ""
    text = unicodedata.normalize("NFKC", value)
    return "".join(c for c in text if unicodedata.category(c)[0] not in "CZ").casefold()


def is_count(value: Any) -> bool:
    """A non-negative integer. JSON booleans are ints in Python and are not counts."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Two parsers may keep different copies of a repeated key, so repeated keys are refused."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


# --------------------------------------------------------------------------
# Structural checks
# --------------------------------------------------------------------------

def check_envelope(doc: dict[str, Any], r: Result) -> dict[str, Any] | None:
    if doc.get("_type") != STATEMENT_TYPE:
        r.err("E-ENV-1", f"_type must be {STATEMENT_TYPE!r}, got {doc.get('_type')!r}")
    if doc.get("predicateType") != PREDICATE_TYPE:
        r.err("E-ENV-2", f"predicateType must be {PREDICATE_TYPE!r}, got {doc.get('predicateType')!r}")

    subjects = doc.get("subject")
    if not isinstance(subjects, list) or not subjects:
        r.err("E-ENV-3", "subject must be a non-empty array")
    else:
        for i, s in enumerate(subjects):
            if not isinstance(s, dict):
                r.err("E-ENV-4", f"subject[{i}] is not an object")
                continue
            if not filled(s.get("name")):
                r.err("E-ENV-4", f"subject[{i}] missing name")
            digest = s.get("digest")
            if not isinstance(digest, dict) or not digest:
                r.err("E-ENV-5", f"subject[{i}] missing digest")

    pred = doc.get("predicate")
    if not isinstance(pred, dict):
        r.err("E-ENV-6", "predicate missing or not an object")
        return None
    for name in sorted(set(pred) - PREDICATE_FIELDS):
        r.err("E-ENV-7", f"unknown predicate field {name!r}")
    for name in sorted(OBJECT_FIELDS & set(pred)):
        if not isinstance(pred[name], dict):
            r.err("E-ENV-8", f"predicate.{name} must be an object")
            return None
    return pred


def check_schema(doc: dict[str, Any], schema_path: Path | None, r: Result) -> None:
    """Optional strict JSON Schema pass. If requested and not possible, it fails closed."""
    if schema_path is None:
        return
    try:
        import jsonschema  # type: ignore
    except ImportError:
        r.err("E-SCHEMA-1", "--schema was requested but jsonschema is not installed "
                            "(pip install jsonschema)")
        return
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        r.err("E-SCHEMA-2", f"could not read schema: {exc}")
        return
    validator = jsonschema.Draft202012Validator(schema)
    for e in sorted(validator.iter_errors(doc), key=lambda x: [str(p) for p in x.path]):
        loc = "/".join(str(p) for p in e.path) or "<root>"
        r.err("E-SCHEMA", f"{loc}: {e.message}")


# --------------------------------------------------------------------------
# Normative constraints
# --------------------------------------------------------------------------

def index_attempts(refutation: dict[str, Any], r: Result) -> dict[str, dict[str, Any]]:
    attempts = refutation.get("attempts")
    if not isinstance(attempts, list):
        r.err("E-REF-1", "refutation.attempts must be an array")
        return {}

    by_hyp: dict[str, dict[str, Any]] = {}
    for i, a in enumerate(attempts):
        if not isinstance(a, dict):
            r.err("E-REF-2", f"refutation.attempts[{i}] is not an object")
            continue
        h = a.get("hypothesis")
        if not isinstance(h, str) or h not in ALL_HYPOTHESES:
            r.err("E-REF-3", f"refutation.attempts[{i}] unknown hypothesis {h!r}")
            continue
        if h in by_hyp:
            r.err("E-REF-4", f"duplicate hypothesis {HYPOTHESIS_IDS[h]} ({h})")
            continue
        by_hyp[h] = a

    # Constraint R-C: every hypothesis accounted for
    for h in ALL_HYPOTHESES:
        if h not in by_hyp:
            r.err("E-RC-1", f"{HYPOTHESIS_IDS[h]} ({h}) not accounted for; "
                            "all seven hypotheses must be present")
    return by_hyp


def check_refutation(by_hyp: dict[str, dict[str, Any]], r: Result) -> None:
    for h, a in by_hyp.items():
        hid = HYPOTHESIS_IDS[h]
        attempted = a.get("attempted")
        if not isinstance(attempted, bool):
            r.err("E-REF-5", f"{hid}: attempted must be a boolean")
            continue

        if attempted:
            if not filled(a.get("method")):
                r.err("E-REF-6", f"{hid}: attempted is true but method is missing")
            outcome = a.get("outcome")
            if outcome not in ("refuted", "survived", "not_applicable"):
                r.err("E-REF-7", f"{hid}: attempted is true but outcome is {outcome!r}")
            if outcome == "not_applicable" and not filled(a.get("rationale")):
                r.err("E-REF-8", f"{hid}: outcome not_applicable requires a rationale")
            if not filled(a.get("evidence_ref")):
                r.warn("W-REF-1", f"{hid}: no evidence_ref supplied")
        else:
            # Constraints R-A / R-B: mandatory hypotheses cannot be skipped
            if h in MANDATORY_HYPOTHESES:
                r.err("E-RA-1", f"{hid} ({h}) is mandatory and MUST be attempted")
            elif not filled(a.get("rationale")):
                r.err("E-RC-2", f"{hid}: not attempted, so a rationale is required")
            if a.get("outcome") is not None:
                r.err("E-REF-9", f"{hid}: attempted is false but an outcome is asserted")

    # Constraints R-A / R-B: a mandatory hypothesis may not be waived as not_applicable
    for h in ALL_HYPOTHESES:
        if h in MANDATORY_HYPOTHESES and by_hyp.get(h, {}).get("outcome") == "not_applicable":
            r.err("E-RA-2", f"{HYPOTHESIS_IDS[h]} ({h}) may not be not_applicable; "
                            "it must be survived or refuted")


def check_reproduction(repro: dict[str, Any], r: Result) -> None:
    attempts = repro.get("attempts")
    successes = repro.get("successes")
    deterministic = repro.get("deterministic")

    if not is_count(attempts) or not is_count(successes):
        r.err("E-REP-1", "reproduction.attempts and .successes must be non-negative integers")
        return
    if successes > attempts:
        r.err("E-REP-2", f"successes ({successes}) exceeds attempts ({attempts})")
    # Constraint P-2
    if successes < attempts and deterministic is True:
        r.err("E-P2-1", "deterministic is true but successes < attempts")


def check_retest(retest: dict[str, Any], r: Result) -> None:
    performed = retest.get("performed")
    if not isinstance(performed, bool):
        r.err("E-RET-1", "retest.performed must be a boolean")
    elif performed:
        if not filled(retest.get("fix_reference")):
            r.err("E-RET-2", "retest.performed is true but fix_reference is missing")
        if retest.get("outcome") not in ("mitigated", "not_mitigated", "partially_mitigated"):
            r.err("E-RET-3", "retest.performed is true but outcome is missing or invalid")


def check_subject(doc: dict[str, Any], target: dict[str, Any], r: Result) -> None:
    """For source targets pinned to a hash, the signed subject should carry that same hash."""
    version = target.get("version")
    if target.get("kind") != "source" or not isinstance(version, str):
        return
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", version):
        return
    digests = {str(d).lower() for s in doc.get("subject") or [] if isinstance(s, dict)
               and isinstance(s.get("digest"), dict) for d in s["digest"].values()}
    if version.lower() not in digests:
        r.warn("W-SUB-1", "subject digest does not match target.version; the signature "
                          "may cover a different target than the finding describes")


def check_target(target: dict[str, Any], by_hyp: dict[str, Any], r: Result) -> None:
    if not isinstance(target.get("default_configuration"), bool):
        r.err("E-T1-2", "target.default_configuration must be a boolean")
    # Constraint T-1
    if target.get("default_configuration") is False:
        a = by_hyp.get("environment-artifact")
        if not a or a.get("attempted") is not True:
            r.err("E-T1-1", "target.default_configuration is false, so R4 "
                            "(environment-artifact) MUST be attempted")


def check_provenance(prov: dict[str, Any], r: Result) -> None:
    phases = prov.get("phases") or {}
    if not isinstance(phases, dict):
        r.err("E-V1-3", "provenance.phases must be an object")
        phases = {}
    machine_like = {
        name for name, p in phases.items()
        if isinstance(p, dict) and p.get("actor") in ("machine", "hybrid")
    }
    # Constraint V-1
    if machine_like and prov.get("ai_assisted") is not True:
        r.err("E-V1-1", f"phases {sorted(machine_like)} declare machine/hybrid work "
                        "but ai_assisted is not true")
    if prov.get("ai_assisted") is True and not phases:
        r.err("E-V1-2", "ai_assisted is true but no phases are declared")

    iv = prov.get("independent_verification") or {}
    if not isinstance(iv, dict):
        r.err("E-V2-3", "provenance.independent_verification must be an object")
        return
    if iv.get("performed") and iv.get("blind") is True:
        verifier = canonical_id(iv.get("verifier"))
        if not verifier:
            r.err("E-V2-1", "blind independent verification requires a verifier identity")
            return
        # Constraint V-2: distinct from, and comparable with, discovery/exploitation actors
        for name in ("discovery", "exploitation"):
            p = phases.get(name)
            p = p if isinstance(p, dict) else {}
            if not filled(p.get("identity")):
                r.err("E-V2-4", f"blind verification is claimed but phases.{name}.identity is "
                                "missing, so distinctness cannot be checked")
            if verifier in {canonical_id(p.get("identity")), canonical_id(p.get("tool"))}:
                r.err("E-V2-2", f"blind verifier {iv.get('verifier')!r} also appears as the "
                                f"{name} generator; blindness is not possible")


def check_severity(finding: dict[str, Any], verdict: str | None, r: Result) -> None:
    # Constraint S-1
    if finding.get("severity") is not None and verdict != "confirmed":
        r.err("E-S1-1", f"severity asserted but verdict is {verdict!r}; "
                        "severity requires a confirmed verdict")


def check_coverage(coverage: dict[str, Any], r: Result) -> None:
    enumerated = coverage.get("units_enumerated")
    examined = coverage.get("units_examined")
    if isinstance(enumerated, int) and isinstance(examined, int):
        if examined > enumerated:
            r.err("E-COV-1", f"units_examined ({examined}) exceeds "
                             f"units_enumerated ({enumerated})")
        elif enumerated > 0:
            ratio = examined / enumerated
            if ratio < 0.5:
                r.warn("W-COV-1", f"coverage ratio {ratio:.0%} "
                                  f"({examined}/{enumerated} units examined)")


# --------------------------------------------------------------------------
# Verdict derivation (Section 6)
# --------------------------------------------------------------------------

def derive_verdict(pred: dict[str, Any], by_hyp: dict[str, dict[str, Any]]) -> str:
    outcomes = {
        h: a.get("outcome")
        for h, a in by_hyp.items()
        if a.get("attempted") is True
    }

    if any(o == "refuted" for o in outcomes.values()):
        return "rejected"

    mandatory_attempted = all(
        by_hyp.get(h, {}).get("attempted") is True for h in MANDATORY_HYPOTHESES
    )
    outcomes_clean = all(o in ("survived", "not_applicable") for o in outcomes.values())
    all_accounted = all(h in by_hyp for h in ALL_HYPOTHESES)

    optional_justified = all(
        by_hyp.get(h, {}).get("attempted") is True or filled(by_hyp.get(h, {}).get("rationale"))
        for h in OPTIONAL_HYPOTHESES
    )

    repro = pred.get("reproduction") or {}
    attempts = repro.get("attempts")
    successes = repro.get("successes")
    repro_ok = (
        is_count(attempts)
        and is_count(successes)
        and attempts >= 3
        and successes == attempts
    )

    if mandatory_attempted and outcomes_clean and all_accounted and optional_justified and repro_ok:
        return "confirmed"
    return "needs_validation"


def derive_level(pred: dict[str, Any], r: Result, signed: bool) -> str:
    """Conformance level. Signature state is supplied by the caller."""
    if not r.ok:
        return "non-conformant"
    if not signed:
        return "unsigned-conformant"
    prov = pred.get("provenance") or {}
    iv = prov.get("independent_verification") or {}
    # L3 needs the recipient's counter-signature, which lives in the envelope.
    # It can never be derived from, or asserted by, the predicate.
    if iv.get("performed") is True and iv.get("blind") is True:
        return "L2"
    return "L1"


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

def verify(path: Path, schema_path: Path | None, assume_signed: bool) -> Result:
    r = Result(path=str(path))
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
    except Exception as exc:  # noqa: BLE001
        r.err("E-PARSE", f"could not parse JSON: {exc}")
        return r

    if not isinstance(doc, dict):
        r.err("E-ENV-0", "document must be a JSON object")
        return r

    # A DSSE envelope wraps the statement in base64 under "payload".
    if "payload" in doc and "signatures" in doc:
        r.warn("W-DSSE-1", "input looks like a DSSE envelope; this reference "
                           "verifier expects the unwrapped in-toto Statement")

    check_schema(doc, schema_path, r)

    pred = check_envelope(doc, r)
    if pred is None:
        return r

    by_hyp = index_attempts(pred.get("refutation") or {}, r)
    check_refutation(by_hyp, r)
    check_reproduction(pred.get("reproduction") or {}, r)
    check_target(pred.get("target") or {}, by_hyp, r)
    check_provenance(pred.get("provenance") or {}, r)

    check_subject(doc, pred.get("target") or {}, r)
    if "coverage" in pred:
        check_coverage(pred["coverage"], r)
    if "retest" in pred:
        check_retest(pred["retest"], r)

    asserted = pred.get("verdict")
    computed = derive_verdict(pred, by_hyp)
    r.asserted_verdict = asserted
    r.computed_verdict = computed

    if asserted != computed:
        r.err("E-VERDICT-1", f"asserted verdict {asserted!r} does not match "
                             f"computed verdict {computed!r}")

    check_severity(pred.get("finding") or {}, computed, r)

    r.level = derive_level(pred, r, signed=assume_signed)
    return r


def render(r: Result, verbose: bool) -> None:
    status = "PASS" if r.ok else "FAIL"
    mark = "✓" if r.ok else "✗"
    print(f"{mark} {status}  {r.path}")
    print(f"    verdict: computed={r.computed_verdict}  asserted={r.asserted_verdict}")
    note = "  (signature assumed, not verified)" if r.level in ("L1", "L2") else ""
    print(f"    level:   {r.level}{note}")
    for e in r.errors:
        print(f"    ERROR   {e}")
    if verbose or r.ok:
        for w in r.warnings:
            print(f"    warn    {w}")
    print()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="verify_vfa",
        description=f"VFA reference verifier (spec v{SPEC_VERSION})",
    )
    ap.add_argument("files", nargs="+", type=Path, help="attestation JSON files")
    ap.add_argument("--schema", type=Path, default=None,
                    help="path to vfa-v0.1.schema.json for strict validation")
    ap.add_argument("--assume-signed", action="store_true",
                    help="treat input as DSSE-verified (levels require a signature)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    schema_path = args.schema
    if schema_path is not None and not schema_path.exists():
        print(f"schema not found: {schema_path}", file=sys.stderr)
        return 2

    failures = 0
    for p in args.files:
        if not p.exists():
            print(f"✗ FAIL  {p}\n    ERROR   [E-IO] file not found\n")
            failures += 1
            continue
        r = verify(p, schema_path, args.assume_signed)
        render(r, args.verbose)
        if not r.ok:
            failures += 1

    total = len(args.files)
    print(f"{total - failures}/{total} conformant")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
