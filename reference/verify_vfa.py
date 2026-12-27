#!/usr/bin/env python3
"""
VFA reference verifier — Verified Finding Attestation v0.2 (also reads v0.1)

Checks the internal consistency of a VFA, its evidence digests and its DSSE
signatures. It does NOT evaluate whether the vulnerability is real.

Usage:
    python3 verify_vfa.py --schema schema att.json
    python3 verify_vfa.py --schema schema --key producer.pub att.dsse.json
    python3 verify_vfa.py --schema schema --key producer.pub --recipient-key maintainer.pub \\
                          --evidence-dir evidence att.dsse.json

--schema takes a schema file, or a directory from which the version is selected.
Signature checks need the 'cryptography' package.

Exit codes: 0 all conformant | 1 at least one failure | 2 usage error

Apache-2.0
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SPEC_VERSION = "0.2.0"
PREDICATE_TYPES = {
    "https://github.com/TroyanoCEH/vfa-spec/VerifiedFinding/v0.2": "v0.2",
    "https://vfa.dev/VerifiedFinding/v0.1": "v0.1",
}
PAYLOAD_TYPE = "application/vnd.in-toto+json"
NOVELTY = ("novel", "known_public", "fixed_upstream", "unknown")
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"

ALL_HYPOTHESES = [
    "nonexistent-referent",     # R1
    "unreachable",              # R2
    "control-mitigates",        # R3
    "environment-artifact",     # R4
    "nondeterministic",         # R5
    "impact-overclaim",         # R6
    "intended-behavior",        # R7 (v0.1: known-or-intended)
]

# R1, R2, R6 — must always be attempted (Constraints R-A, R-B)
MANDATORY_HYPOTHESES = {"nonexistent-referent", "unreachable", "impact-overclaim"}

# v0.2: R2 and R6 may be declared pending (attempted: false with a rationale), which
# rules out "confirmed". R1 may never be pending.
PENDING_ALLOWED_V02 = {"unreachable", "impact-overclaim"}

# v0.2: also needed for "confirmed"
CONFIRMING_V02 = MANDATORY_HYPOTHESES | {"environment-artifact"}

# R3, R4, R5, R7 — may be skipped with a rationale (Constraint R-C)
OPTIONAL_HYPOTHESES = set(ALL_HYPOTHESES) - MANDATORY_HYPOTHESES

PREDICATE_FIELDS = {"finding", "target", "reachability", "refutation", "reproduction",
                    "retest", "coverage", "provenance", "verdict", "novelty", "evidence"}
OBJECT_FIELDS = PREDICATE_FIELDS - {"verdict", "evidence"}
V02_FIELDS = {"novelty", "evidence"}

HYPOTHESIS_IDS = {h: f"R{i + 1}" for i, h in enumerate(ALL_HYPOTHESES)}


@dataclass
class Result:
    path: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    computed_verdict: str | None = None
    asserted_verdict: str | None = None
    level: str | None = None
    version: str | None = None
    signature: str = "none"
    pending: list[str] = field(default_factory=list)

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


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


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
    ptype = doc.get("predicateType")
    r.version = PREDICATE_TYPES.get(ptype) if isinstance(ptype, str) else None
    if r.version is None:
        r.err("E-ENV-2", f"unknown predicateType {ptype!r}")
        return None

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
    allowed = PREDICATE_FIELDS if r.version == "v0.2" else PREDICATE_FIELDS - V02_FIELDS
    for name in sorted(set(pred) - allowed):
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
    if schema_path.is_dir():
        ptype = doc.get("predicateType")
        version = PREDICATE_TYPES.get(ptype) if isinstance(ptype, str) else None
        if version is None:
            return  # reported as E-ENV-2
        schema_path = schema_path / f"vfa-{version}.schema.json"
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
        if r.version == "v0.1":
            h = {"known-or-intended": "intended-behavior", "intended-behavior": None}.get(h, h) \
                if isinstance(h, str) else h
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
            r.pending.append(hid)
            waivable = PENDING_ALLOWED_V02 if r.version == "v0.2" else set()
            if h in MANDATORY_HYPOTHESES - waivable:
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
    digests = {str(d).lower() for s in as_list(doc.get("subject")) if isinstance(s, dict)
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


def check_evidence(pred: dict[str, Any], base: Path | None, r: Result) -> None:
    """Constraints E-1..E-3: every reference resolves to a digest covered by the signature."""
    items = pred.get("evidence")
    if not isinstance(items, list):
        r.err("E-EV-1", "evidence must be an array")
        return
    known: dict[str, dict[str, Any]] = {}
    for i, e in enumerate(items):
        digest = e.get("digest") if isinstance(e, dict) else None
        sha = digest.get("sha256") if isinstance(digest, dict) else None
        if not isinstance(e, dict) or not filled(e.get("id")) or not filled(e.get("name")) \
                or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            r.err("E-EV-2", f"evidence[{i}] needs id, name and a lowercase sha256 digest")
            continue
        if e["id"] in known:
            r.err("E-EV-3", f"duplicate evidence id {e['id']!r}")
        known[e["id"]] = e
        if base is not None:
            root = base.resolve()
            f = (root / e["name"]).resolve()
            if root not in f.parents or not f.is_file():
                r.err("E-EV-6", f"evidence {e['id']!r}: file missing or outside the evidence directory")
            elif hashlib.sha256(f.read_bytes()).hexdigest() != sha:
                r.err("E-EV-7", f"evidence {e['id']!r}: content does not match its digest")
    if base is None and known:
        r.warn("W-EV-2", "evidence files were not checked (use --evidence-dir)")

    refs: list[tuple[str, Any, bool]] = []
    for a in as_list((pred.get("refutation") or {}).get("attempts")):
        if isinstance(a, dict):
            refs.append((f"refutation {a.get('hypothesis')}", a.get("evidence_ref"), a.get("attempted") is True))
    for p in as_list((pred.get("reachability") or {}).get("path")):
        if isinstance(p, dict):
            refs.append((f"path step {p.get('step')}", p.get("evidence_ref"), False))
    refs.append(("reproduction", (pred.get("reproduction") or {}).get("evidence_ref"),
                 pred.get("verdict") == "confirmed"))
    refs.append(("novelty", (pred.get("novelty") or {}).get("evidence_ref"), False))
    used = set()
    for where, ref, required in refs:
        if ref is None:
            if required:
                r.err("E-EV-4", f"{where}: evidence_ref is required")
        elif not isinstance(ref, str) or ref not in known:
            r.err("E-EV-5", f"{where}: evidence_ref {ref!r} does not match any evidence id")
        else:
            used.add(ref)
    for name in sorted(set(known) - used):
        r.warn("W-EV-1", f"evidence {name!r} is not referenced")


def check_boundary(pred: dict[str, Any], r: Result) -> None:
    """Constraint B-1: a weakness lets someone do what they could not do before."""
    b = (pred.get("reachability") or {}).get("boundary")
    if not isinstance(b, dict) or not filled(b.get("from")) or not filled(b.get("to")):
        r.err("E-B-1", "reachability.boundary needs 'from' and 'to'")
    elif canonical_id(b["from"]) == canonical_id(b["to"]):
        r.err("E-B-2", "reachability.boundary: 'from' and 'to' are the same, so nothing is crossed")


def check_novelty(pred: dict[str, Any], r: Result) -> None:
    """Novelty is reported separately and never changes the verdict."""
    n = pred.get("novelty")
    if not isinstance(n, dict):
        r.err("E-N-1", "novelty is required")
        return
    status = n.get("status")
    if status not in NOVELTY:
        r.err("E-N-2", f"novelty.status must be one of {NOVELTY}")
    elif status in ("known_public", "fixed_upstream"):
        refs = n.get("references")
        if not isinstance(refs, list) or not refs or not all(filled(x) for x in refs):
            r.err("E-N-3", f"novelty.status {status!r} requires references")
    elif status == "novel":
        if not filled(n.get("method")) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(n.get("checked_at"))):
            r.err("E-N-4", "novelty.status 'novel' requires the search method and checked_at (YYYY-MM-DD)")
    elif not filled(n.get("rationale")):
        r.err("E-N-5", "novelty.status 'unknown' requires a rationale")


# --------------------------------------------------------------------------
# DSSE (Section 3)
# --------------------------------------------------------------------------

def pae(payload_type: str, body: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def load_key(path: Path) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path}: only Ed25519 keys are supported")
    return key


def raw_key(key: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def open_envelope(env: dict[str, Any], r: Result) -> bytes | None:
    if env.get("payloadType") != PAYLOAD_TYPE:
        r.err("E-DSSE-1", f"payloadType must be {PAYLOAD_TYPE!r}")
        return None
    try:
        return base64.b64decode(env["payload"], validate=True)
    except Exception:  # noqa: BLE001
        r.err("E-DSSE-2", "payload is not valid base64")
        return None


def signed_by(env: dict[str, Any], body: bytes, key: Any) -> bool:
    """keyid is an unauthenticated hint, so every signature is tried and keyid is ignored."""
    from cryptography.exceptions import InvalidSignature
    for sig in env.get("signatures") if isinstance(env.get("signatures"), list) else []:
        try:
            key.verify(base64.b64decode(sig["sig"], validate=True), pae(PAYLOAD_TYPE, body))
            return True
        except (InvalidSignature, ValueError, KeyError, TypeError):
            continue
    return False


# --------------------------------------------------------------------------
# Verdict derivation (Section 6)
# --------------------------------------------------------------------------

def derive_verdict(pred: dict[str, Any], by_hyp: dict[str, dict[str, Any]], version: str | None = "v0.2") -> str:
    outcomes = {
        h: a.get("outcome")
        for h, a in by_hyp.items()
        if a.get("attempted") is True
    }

    if any(o == "refuted" for o in outcomes.values()):
        return "rejected"

    mandatory_attempted = all(
        by_hyp.get(h, {}).get("attempted") is True
        for h in (MANDATORY_HYPOTHESES if version == "v0.1" else CONFIRMING_V02)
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


def derive_level(pred: dict[str, Any], r: Result, producer: bool, recipient: bool) -> str:
    """Conformance level. Signature state comes from the envelope, never from the predicate."""
    if not r.ok:
        return "non-conformant"
    if not producer:
        return "unsigned-conformant"
    iv = (pred.get("provenance") or {}).get("independent_verification") or {}
    if iv.get("performed") is True and iv.get("blind") is True:
        return "L3" if recipient else "L2"
    return "L1"


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

def verify(path: Path, schema_path: Path | None, assume_signed: bool = False, key: Any = None,
           recipient_key: Any = None, evidence_dir: Path | None = None) -> Result:
    r = Result(path=str(path))
    producer = recipient = False
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
        if isinstance(doc, dict) and "payload" in doc:
            env, body = doc, open_envelope(doc, r)
            if body is None:
                return r
            doc = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates)
            if key is not None:
                producer = signed_by(env, body, key)
                r.signature = "verified" if producer else "INVALID"
                if not producer:
                    r.err("E-SIG-1", "no signature verifies with the producer key")
            else:
                r.signature = "present, not checked (use --key)"
            if recipient_key is not None:
                recipient = signed_by(env, body, recipient_key)
                if not recipient:
                    r.err("E-SIG-2", "no signature verifies with the recipient key")
                if key is not None and raw_key(key) == raw_key(recipient_key):
                    r.err("E-SIG-3", "producer and recipient keys are the same")
        elif key is not None or recipient_key is not None:
            r.err("E-SIG-4", "a key was given but the input is not a signed DSSE envelope")
    except Exception as exc:  # noqa: BLE001
        r.err("E-PARSE", f"could not parse JSON: {exc}")
        return r

    if not isinstance(doc, dict):
        r.err("E-ENV-0", "document must be a JSON object")
        return r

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
    if r.version == "v0.1":
        r.warn("W-VER-1", "v0.1 does not bind evidence to the signature; ask for v0.2")
    if r.version == "v0.2":
        check_evidence(pred, evidence_dir, r)
        check_novelty(pred, r)
        check_boundary(pred, r)

    r.asserted_verdict = pred.get("verdict")
    r.computed_verdict = derive_verdict(pred, by_hyp, r.version)
    if r.asserted_verdict != r.computed_verdict:
        r.err("E-VERDICT-1", f"asserted verdict {r.asserted_verdict!r} does not match "
                             f"computed verdict {r.computed_verdict!r}")
    check_severity(pred.get("finding") or {}, r.computed_verdict, r)

    if assume_signed and not producer:
        r.signature = "assumed, not verified"
    r.level = derive_level(pred, r, producer or assume_signed, recipient)
    return r


def render(r: Result, verbose: bool) -> None:
    status = "PASS" if r.ok else "FAIL"
    mark = "✓" if r.ok else "✗"
    print(f"{mark} {status}  {r.path}")
    print(f"    verdict: computed={r.computed_verdict}  asserted={r.asserted_verdict}")
    print(f"    level:   {r.level}  (signature {r.signature})")
    if r.pending:
        print(f"    pending: {', '.join(sorted(r.pending))} not attempted")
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
                    help="schema file, or directory holding vfa-<version>.schema.json")
    ap.add_argument("--key", type=Path, help="producer Ed25519 public key (PEM)")
    ap.add_argument("--recipient-key", type=Path, help="recipient Ed25519 public key (PEM), for L3")
    ap.add_argument("--evidence-dir", type=Path, help="check evidence files against their digests")
    ap.add_argument("--assume-signed", action="store_true",
                    help="testing only: compute the level as if the producer signature were valid")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    if args.assume_signed and args.key:
        ap.error("--assume-signed and --key are mutually exclusive")

    schema_path = args.schema
    if schema_path is not None and not schema_path.exists():
        print(f"schema not found: {schema_path}", file=sys.stderr)
        return 2

    try:
        key = load_key(args.key) if args.key else None
        recipient_key = load_key(args.recipient_key) if args.recipient_key else None
    except ImportError:
        print("signature checks need: pip install cryptography", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"could not load key: {exc}", file=sys.stderr)
        return 2
    if args.evidence_dir and not args.evidence_dir.is_dir():
        print(f"not a directory: {args.evidence_dir}", file=sys.stderr)
        return 2

    failures = 0
    for p in args.files:
        if not p.exists():
            print(f"✗ FAIL  {p}\n    ERROR   [E-IO] file not found\n")
            failures += 1
            continue
        r = verify(p, schema_path, args.assume_signed, key, recipient_key, args.evidence_dir)
        render(r, args.verbose)
        if not r.ok:
            failures += 1

    total = len(args.files)
    print(f"{total - failures}/{total} conformant")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
