# Verified Finding Attestation (VFA)

**Version:** 0.2.0 (Draft)
**Status:** Working Draft — not yet a standard
**Date:** 2026-12-27

---

## Abstract

VFA defines a portable, machine-verifiable attestation that accompanies a security
vulnerability report. It allows a recipient to establish, **without reproducing the
exploit**, whether the reporter performed falsification work on their own finding,
how the finding was reached, what was examined, and which parts of the work were
machine-generated.

VFA does not decide whether a vulnerability is real. It makes the *validation
process* auditable, so that a recipient can triage by evidence of work rather than
by prose plausibility.

---

## 1. Motivation

A security finding generated without validation and a security finding validated
over several hours arrive in the same inbox in the same shape: prose, a payload,
a severity claim. The recipient cannot distinguish them without redoing the work.

This asymmetry is now structural. Generating a plausible finding is cheap;
refuting one is expensive and requires scarce human attention. Several major
open source projects have responded by restricting or closing their intake
channels entirely.

Filtering at intake treats the symptom. VFA addresses the cause: it gives a
reporter who *did* the validation work a way to prove it, and makes the absence
of that work visible rather than invisible.

The design principle is borrowed from email authentication. Spam was not solved
by banning mail. It was reduced by making origin verifiable and letting
recipients set policy on verifiable signals. VFA aims to be that signal layer
for vulnerability reports.

### 1.1 Non-goals

VFA does **not**:

- Determine exploitability. A recipient may still reject a conformant VFA.
- Ban or penalize AI-assisted research. VFA records provenance; it does not
  judge it. A fully machine-generated finding that survives rigorous refutation
  is a good finding.
- Replace CVSS, CWE, SSVC, or any severity or disclosure framework. VFA carries
  those as fields and constrains *when* a severity may be asserted.
- Define a reward, triage SLA, or disclosure timeline.

---

## 2. Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted
as described in RFC 2119.

- **Finding** — a claimed security weakness in a defined target.
- **Attestation (VFA)** — the signed document defined by this specification.
- **Producer** — the party asserting the finding and issuing the VFA.
- **Recipient** — the party receiving the report (maintainer, PSIRT, platform).
- **Refutation attempt** — a bounded test executed with the explicit goal of
  proving the finding false.
- **Blind verifier** — an agent or person who evaluated the finding **without**
  access to the producing agent's reasoning, notes, or intermediate output.
- **Coverage ledger** — a record of which units within the declared scope were
  examined, which were not, and why.

---

## 3. Document format

A VFA is an [in-toto Statement v1](https://in-toto.io/Statement/v1) carrying a
VFA predicate, wrapped in a [DSSE](https://github.com/secure-systems-lab/dsse)
envelope.

```
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "<target identifier>", "digest": { "sha256": "<hex>" } }
  ],
  "predicateType": "https://github.com/TroyanoCEH/vfa-spec/VerifiedFinding/v0.2",
  "predicate": { ... }
}
```

**Rationale.** Reusing in-toto and DSSE means VFA inherits the existing signing,
transparency-log, and key-distribution ecosystem (Sigstore, cosign) already
deployed for SLSA provenance. Producers that already sign artifacts sign VFAs
with the same tooling and no new key management.

The `predicateType` is an identifier under a namespace the project controls. It
will change once, if and when the format is donated to a standards body. The v0.1
identifier used a domain that is not guaranteed to belong to the project;
producers MUST NOT use it for new attestations.

The envelope `payloadType` MUST be `application/vnd.in-toto+json`. The reference
implementation supports Ed25519. `keyid` is an unauthenticated hint and MUST NOT
be used to decide trust: the recipient supplies the key it already trusts. How a
recipient learns which key belongs to a producer is out of scope. A VFA that is schema-valid and logically consistent but unsigned is
**unsigned-conformant** and MUST NOT be assigned a conformance level
(Section 7).

The `subject` MUST identify the target of the finding, not the report. For
source targets the digest SHOULD be the commit hash (key `gitCommit` for a Git
commit, `sha256` for a content hash) and SHOULD equal `target.version`; for deployed targets it
SHOULD be a digest over the normalized target descriptor in
`predicate.target`.

---

## 4. Predicate structure

```
predicate
├── finding          (required)  what is claimed
├── target           (required)  what it was claimed against
├── reachability     (required)  how the weakness is reached
├── refutation       (required)  attempts to prove it false
├── reproduction     (required)  determinism evidence
├── retest           (optional)  post-fix verification
├── coverage         (optional)  what was examined in scope
├── provenance       (required)  who and what produced this
├── novelty          (required)  whether it was already known
├── evidence         (required)  digests of every file relied upon
└── verdict          (required)  confirmed | needs_validation | rejected
```

### 4.1 `finding`

| Field | Req | Description |
|---|---|---|
| `id` | MUST | Producer-local stable identifier. |
| `title` | MUST | One line, factual. |
| `class` | MUST | CWE identifier, e.g. `CWE-89`. |
| `description` | MUST | What the weakness is. |
| `severity` | MAY | See constraint below. |
| `references` | SHOULD | CVE, advisory, prior art. |

**Constraint S-1.** `severity` MUST be absent unless `verdict` is `confirmed`.

This single rule removes the dominant failure mode in unvalidated reports: an
asserted severity creates urgency that the recipient must then spend attention
to deflate. Under VFA, severity is earned by surviving refutation, not claimed
at submission.

### 4.2 `target`

| Field | Req | Description |
|---|---|---|
| `kind` | MUST | `source` \| `binary` \| `service` \| `model` \| `agent` \| `infrastructure`. |
| `identifier` | MUST | Repository URL, endpoint, package coordinate. |
| `version` | MUST | Commit SHA, release tag, build ID, or observation timestamp. |
| `environment` | SHOULD | Configuration under which the finding was observed. |
| `default_configuration` | MUST | Boolean. Whether `environment` is the target's shipped default. |

**Constraint T-1.** If `default_configuration` is `false`, the `refutation`
block MUST include an attempted `environment-artifact` hypothesis
(Section 5, R4).

A finding that only manifests under a non-default configuration is not
necessarily invalid, but the burden of showing it is not a lab artifact falls
on the producer.

### 4.3 `reachability`

| Field | Req | Description |
|---|---|---|
| `attacker_profile` | MUST | `unauthenticated-remote` \| `authenticated-user` \| `privileged-user` \| `local` \| `physical` \| `supply-chain`. |
| `path` | MUST | Ordered steps from the attacker's starting position to the weakness. |
| `boundary` | MUST | `{from, to}`: whose authority the attacker starts with, and whose they reach. |
| `state_change` | MUST | The privilege, data, or state transition the weakness enables. |
| `preconditions` | SHOULD | Conditions required that are not under attacker control. |

`state_change` is mandatory because "this code is unsafe" is not a finding.
A finding asserts that something an attacker could not do becomes possible.

**Constraint B-1.** `boundary.from` and `boundary.to` MUST be different. If they
are the same, no boundary is crossed and there is no finding. This prevents a
claim from being narrowed until it is true but no longer a weakness.

### 4.4 `refutation`

The core of this specification. See Section 5.

| Field | Req | Description |
|---|---|---|
| `attempts` | MUST | Array of refutation attempt objects, one per hypothesis. |
| `blind_verifier` | SHOULD | Identity of the verifier, if refutation was performed blind. |

Each attempt object:

| Field | Req | Description |
|---|---|---|
| `hypothesis` | MUST | One of the canonical identifiers in Section 5. |
| `attempted` | MUST | Boolean. |
| `method` | MUST if attempted | How the hypothesis was tested. |
| `outcome` | MUST if attempted | `refuted` \| `survived` \| `not_applicable`. |
| `evidence_ref` | MUST if attempted | `id` of an entry in `evidence` (Section 4.11). |
| `rationale` | MUST if `not_applicable` | Why the hypothesis does not apply. |

Semantics: `refuted` means the hypothesis was shown TRUE and therefore the
finding is invalid. `survived` means the hypothesis was tested and shown FALSE,
so the finding stands against that challenge.

### 4.5 `reproduction`

| Field | Req | Description |
|---|---|---|
| `attempts` | MUST | Integer, total runs. |
| `successes` | MUST | Integer, runs where the state change occurred. |
| `deterministic` | MUST | Boolean. |
| `method` | SHOULD | How reproduction was driven. |
| `evidence_ref` | MUST if `confirmed` | `id` of the run log in `evidence`. |

**Constraint P-1.** `verdict` MUST NOT be `confirmed` unless
`attempts >= 3` and `successes == attempts`.

**Constraint P-2.** If `successes < attempts`, `deterministic` MUST be `false`.

Flaky findings are not rejected by this specification, but they cannot be
confirmed. They surface as `needs_validation`, which is the honest state.

### 4.6 `retest`

| Field | Req | Description |
|---|---|---|
| `performed` | MUST | Boolean. |
| `fix_reference` | MUST if performed | Patch, commit, or configuration change tested. |
| `outcome` | MUST if performed | `mitigated` \| `not_mitigated` \| `partially_mitigated`. |

### 4.7 `coverage`

| Field | Req | Description |
|---|---|---|
| `scope_digest` | MUST | Digest over the declared scope definition. |
| `units_enumerated` | MUST | Total units in scope (files, endpoints, tools, hosts). |
| `units_examined` | MUST | Units actually examined. |
| `units_skipped` | SHOULD | Array of `{unit, reason}`. |

Coverage is optional per finding but REQUIRED when a VFA is issued as part of a
scoped engagement rather than an opportunistic report. Its purpose is to make
silence explicit: an engagement that examined 12 of 400 endpoints is not
invalid, but the recipient is entitled to know.

### 4.8 `provenance`

| Field | Req | Description |
|---|---|---|
| `ai_assisted` | MUST | Boolean. |
| `phases` | MUST if `ai_assisted` | Per-phase generator declaration. |
| `human_review` | MUST | `{performed: bool, reviewer: string}`. |
| `independent_verification` | SHOULD | `{performed, verifier, blind}`. |

`phases` declares, for each of `discovery`, `exploitation`, `refutation`,
`reporting`, whether the work was `human`, `machine`, or `hybrid`, and names the
model or tool where applicable.

**Constraint V-1.** `provenance.ai_assisted` MUST be `true` if any phase
declares `machine` or `hybrid`.

**Constraint V-2.** If `independent_verification.blind` is `true`, the verifier
MUST NOT be the same identity as any `machine` or `human` generator declared in
`phases` for `discovery` or `exploitation`.

**Constraint V-3.** If `independent_verification.blind` is `true`, `phases` MUST
declare a non-empty `identity` for both `discovery` and `exploitation`. An
omitted identity would make V-2 unverifiable. Identities are compared after
Unicode NFKC normalization, removal of whitespace and invisible characters, and
case folding.

Blindness matters. A verifier that sees the generating agent's reasoning
inherits its errors; this is the mechanism by which confident fabrications pass
self-review.

### 4.9 `verdict`

One of `confirmed`, `needs_validation`, `rejected`. Computed, not asserted —
see Section 6.

### 4.10 `novelty`

Whether a weakness is real and whether it is new are different questions.
`novelty` answers the second and MUST NOT affect `verdict`.

| `status` | Meaning | Also required |
|---|---|---|
| `novel` | Searched and found nothing. | `method`, `checked_at` (YYYY-MM-DD) |
| `known_public` | Already disclosed. | `references` |
| `fixed_upstream` | Fixed in a later version of the target. | `references` |
| `unknown` | Not searched. | `rationale` |

`novel` is a dated statement about a search, not a guarantee.

### 4.11 `evidence`

An array of `{id, name, digest: {sha256}}`, one per file relied upon. `name` is a
path relative to the evidence bundle.

**Constraint E-1.** Every `evidence_ref` MUST equal the `id` of exactly one entry.

**Constraint E-2.** Every attempted hypothesis MUST carry an `evidence_ref`. A
`confirmed` verdict also requires one in `reproduction`.

**Constraint E-3.** When the recipient holds the evidence, each file MUST match
its digest. The digests are inside the signed payload, so evidence cannot be
replaced after signing.

Evidence itself need not be shared to submit a VFA. Names and digests are visible
to anyone who reads the attestation and SHOULD NOT reveal sensitive data.

---

## 5. Canonical refutation hypotheses

A producer attempts to prove their own finding false. Each hypothesis below, if
TRUE, invalidates or materially degrades the finding. The set is deliberately
small and fixed in this version so that verification is mechanical.

| ID | Hypothesis | If true, the finding is... |
|---|---|---|
| **R1** `nonexistent-referent` | The code symbol, endpoint, parameter, file, or configuration key cited does not exist in the target at the stated version. | Fabricated. |
| **R2** `unreachable` | The weakness cannot be reached from the declared `attacker_profile`. | Not exploitable as claimed. |
| **R3** `control-mitigates` | An existing control in the target blocks the path or neutralizes the state change. | Already mitigated. |
| **R4** `environment-artifact` | The behavior results from the test environment, not the target as configured by default. | A lab artifact. |
| **R5** `nondeterministic` | The state change does not occur consistently across runs. | Unreliable. |
| **R6** `impact-overclaim` | The asserted `state_change` does not actually occur; a lesser or no transition occurs. | Overstated. |
| **R7** `intended-behavior` | The behavior is a documented design decision or an accepted risk. | Not a weakness. |

**Constraint R-A.** `R1` MUST be attempted for every finding, with
`outcome` of `survived` or `refuted`. `not_applicable` is not permitted for R1.

R1 is the anti-fabrication gate and it is the cheapest check in the set: it asks
only whether the thing being discussed exists. The dominant class of
machine-generated noise fails here, at near-zero cost to the recipient, because
a producer who cannot cite a line number in a real file cannot produce a
conformant R1.

**Constraint R-B.** `R2` and `R6` MUST be attempted before a finding can be
`confirmed`, with `outcome` of `survived` or `refuted`. `not_applicable` is not
permitted. Until then they MAY be declared pending: `attempted: false` with a
`rationale` stating what has not been observed.

Together R1, R2, and R6 establish: the thing exists, an attacker can get to it,
and reaching it does something. A finding that cannot clear those three is not
a finding.

**Constraint R-C.** Every hypothesis in R1–R7 MUST be present in `attempts`,
with `attempted: false` permitted for every hypothesis except R1, and only where
`rationale` is supplied.

**Constraint R-D.** `R4` MUST be attempted before a finding can be `confirmed`.
Results obtained only with stubs or synthetic inputs are otherwise
`needs_validation`. Verifiers SHOULD list every hypothesis left unattempted.

---

## 6. Verdict derivation

The verdict is a function of the attestation's own contents. A verifier
recomputes it and compares to the asserted value. A mismatch is a conformance
failure.

```
IF any attempt has outcome == "refuted":
    verdict = "rejected"

ELSE IF all of (R1, R2, R4, R6) are attempted
     AND all attempted outcomes are in {"survived", "not_applicable"}
     AND reproduction.attempts >= 3
     AND reproduction.successes == reproduction.attempts
     AND every hypothesis R1..R7 is accounted for per R-C:
    verdict = "confirmed"

ELSE:
    verdict = "needs_validation"
```

Three properties follow, and they are the reason this is mechanically useful:

1. **A verifier never needs to understand the vulnerability.** It checks the
   internal consistency of a dossier. Domain judgment stays with the recipient,
   where it belongs — but it is spent only on findings that already cleared the
   structural bar.
2. **`needs_validation` is not a failure state.** It is the correct, honest
   resting place for incomplete work, and it carries no severity. A producer
   submitting in good faith with partial validation is not punished; they are
   accurately described.
3. **Severity is unreachable without survived refutation** (Constraint S-1),
   so the urgency channel cannot be opened by assertion alone.

---

## 7. Conformance levels

A recipient sets intake policy by level.

| Level | Name | Requirements |
|---|---|---|
| **L1** | Self-attested | Schema-valid, logically consistent per Section 6, DSSE-signed by the producer. |
| **L2** | Independently verified | L1, plus `provenance.independent_verification.performed == true` with `blind == true`, and a verifier identity distinct per Constraint V-2. |
| **L3** | Recipient-reproduced | L2, plus a counter-signature from the recipient over the same payload, with a different key. |

L3 depends on a second signature in the envelope. A verifier MUST NOT derive it
from any field of the predicate, and MUST reject unknown predicate fields.

L3 is terminal: once a recipient counter-signs, the attestation becomes
evidence that the finding was accepted, suitable for advisory records and
audit trails.

A recipient MAY state, for example: *"This project accepts vulnerability
reports at L1 or above."* That sentence is the entire adoption mechanism. It
costs the recipient one line of policy and shifts validation cost back to the
party that can bear it most cheaply.

---

## 8. Threat model for the attestation itself

VFA is an **accountability** instrument, not an integrity oracle. A producer can
lie in a signed VFA. The design assumptions are:

- **Lying is attributable.** A DSSE signature binds false claims to a key. The
  cost of fabrication rises from zero to reputational and, in commercial or
  contractual contexts, contractual.
- **Lying is specific.** Prose allows vagueness; fields do not. Claiming R1
  `survived` requires naming a file and line that either exists or does not.
  Specific falsehoods are cheap for a recipient to spot-check and expensive for
  a producer to defend.
- **Spot-checking is sampling, not reproduction.** A recipient verifying one
  claim in ten imposes a detection probability sufficient to change producer
  behavior, at a fraction of full reproduction cost.
- **Levels degrade gracefully.** L1 is cheap and weak; L3 is expensive and
  strong. Recipients choose their own point on that curve.

VFA does not defend against a producer who generates a complete, internally
consistent, signed fabrication. It raises the cost of doing so above the cost of
doing the work honestly, which is the only equilibrium available.

---

## 9. Relationship to existing work

| Standard | Relationship |
|---|---|
| in-toto / DSSE | VFA is a predicate type. Reuses envelope and signing. |
| SLSA | Complementary. SLSA attests how an artifact was built; VFA attests how a finding about it was validated. |
| OWASP AISVS 1.0 (AC.4) | AISVS requires human review of AI-generated code. VFA supplies the evidence artifact that such review occurred. |
| CVSS / SSVC | Carried as fields. VFA constrains when severity may be asserted, not how it is computed. |
| CSAF / VEX | Downstream. A confirmed VFA can source a VEX statement. |
| OSV | Downstream. A VFA can accompany an OSV record as validation evidence. |

---

## 10. Open questions for v0.3

1. Should R1–R7 be extensible with a registry for domain-specific hypotheses
   (e.g. agentic systems, ML models, OT protocols)?
2. Should `coverage` move into a separate, engagement-level attestation rather
   than per-finding?
3. What is the right transparency-log posture — should VFAs be publishable to
   Rekor before disclosure, given that the attestation leaks target identity?
4. Should L3 counter-signature carry a dispute mechanism for later invalidation?
5. How should a recipient discover and revoke producer keys: Sigstore identities,
   a well-known URL, or both?

---

## Appendix A: Minimal conformant example

See `examples/v0.2/confirmed-path-traversal.json` for a complete L2 attestation and
`examples/v0.2/rejected-fabricated-endpoint.json` for a machine-generated finding
that fails at R1.

## Appendix B: License

This specification is released under CC BY 4.0. The reference implementation is
released under Apache 2.0. VFA is intended for donation to a neutral standards
body; no party holds or will assert exclusive rights over the format.
