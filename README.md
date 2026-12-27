# VFA — Verified Finding Attestation

**A portable, machine-verifiable record that a security finding was actually validated.**

Spec version 0.1.1 (draft) · Specification CC BY 4.0 · Reference implementation Apache 2.0

---

## The problem

A fabricated vulnerability report and a report validated over six hours arrive in
the same inbox looking the same: confident prose, a payload, a severity claim.
The recipient cannot tell them apart without redoing the work.

That asymmetry has become structural. Generating a plausible finding costs
cents. Refuting one costs hours of scarce human attention. Several major open
source projects have restricted or closed their vulnerability intake in response.

Everyone is trying to filter noise at the door. That treats the symptom.

**The cause is that validation leaves no verifiable trace.** A researcher who
did the work has no way to prove it, so their report competes on prose quality
against reports that did none.

## The approach

VFA is a signed attestation that accompanies a report. It records what was
claimed, how it was reached, **which attempts to disprove it were made and
survived**, how many times it reproduced, and which parts were machine-generated.

A recipient runs a verifier and gets an answer in milliseconds — without
reproducing the exploit, without reading the prose, without domain judgment.
The verifier does not decide whether the bug is real. It decides whether the
dossier holds together.

The model is email authentication. Spam was not solved by banning mail. It was
reduced by making origin verifiable and letting recipients set policy on
verifiable signals. VFA aims to be that signal layer for vulnerability reports.

## The core idea: disprove by default

Conventional reporting asks the researcher to argue *for* the finding. VFA asks
them to attack it. Seven canonical hypotheses, each of which would invalidate
the finding if true:

| | Hypothesis | If true, the finding is |
|---|---|---|
| **R1** | The cited symbol, endpoint, or file does not exist | fabricated |
| **R2** | It is unreachable from the stated attacker position | not exploitable |
| **R3** | An existing control already blocks it | already mitigated |
| **R4** | It is an artifact of the test environment | a lab artifact |
| **R5** | It does not reproduce consistently | unreliable |
| **R6** | The claimed state change does not occur | overstated |
| **R7** | It is documented, accepted, or already disclosed | not novel |

R1, R2 and R6 are mandatory. **R1 is the anti-fabrication gate and the cheapest
check in security**: it asks only whether the thing being discussed exists.
Most machine-generated noise dies there at near-zero cost, because a producer
who cannot cite a real line in a real file cannot produce a conformant R1.

Two rules do most of the remaining work:

- **Severity is unreachable without surviving refutation.** You cannot assert
  "critical" at submission. Urgency must be earned.
- **`needs_validation` is a first-class outcome, not a failure.** Honest partial
  work gets described accurately instead of being punished or inflated.

## Quick start

```bash
pip install jsonschema

python3 reference/verify_vfa.py \
    --schema schema/vfa-v0.1.schema.json \
    --assume-signed \
    examples/confirmed-path-traversal.json
```

```
✓ PASS  examples/confirmed-path-traversal.json
    verdict: computed=confirmed  asserted=confirmed
    level:   L2  (signature assumed, not verified)
```

Run the full suite, including the adversarial cases that must all fail:

```bash
./tests/run.sh
```

## What it catches

The negative suite models a producer who lies in the fields rather than in
prose. All of them are caught structurally:

| Case | Caught by |
|---|---|
| Skips the mandatory existence check | `E-RA-1` |
| Asserts severity without a confirmed verdict | `E-S1-1` |
| Claims a flaky finding is deterministic | `E-P2-1` |
| Hides that the work was machine-generated | `E-V1-1` |
| Claims blind verification but self-verified | `E-V2-2` |
| A refutation succeeded but still asserts confirmed | `E-VERDICT-1` |
| Non-default config without testing for lab artifacts | `E-T1-1` |
| Asserts L3 from inside its own predicate | `E-ENV-7` |
| Claims blind verification but hides who did the discovery | `E-V2-4` |
| Disguises the same identity with invisible characters | `E-V2-2` |
| Waives reachability or impact as not applicable | `E-RA-2` |
| Fills a mandatory method with blank space | `E-REF-6` |
| Claims a retest without naming the fix | `E-RET-2` |
| Repeats a key so two parsers read different verdicts | `E-PARSE` |

## Conformance levels

| Level | Meaning |
|---|---|
| **L1** | Self-attested — schema-valid, logically consistent, signed by the producer |
| **L2** | Independently verified — a *blind* verifier, distinct from the generator, performed refutation |
| **L3** | Recipient-reproduced — the recipient counter-signed |

**Adoption costs a recipient one sentence:**

> *This project accepts vulnerability reports at VFA L1 or above.*

That single line shifts validation cost to the party that can bear it most
cheaply, and makes the absence of validation visible instead of invisible.

## Design decisions worth knowing

**Built on in-toto + DSSE.** VFA is a predicate type, not a new envelope. It
inherits Sigstore, cosign, transparency logs, and key distribution already
deployed for SLSA provenance. Producers who sign artifacts today sign VFAs with
the same tooling and no new key management.

**The verifier never needs to understand the vulnerability.** It checks internal
consistency. Domain judgment stays with the recipient — but is spent only on
findings that already cleared the structural bar.

**It is an accountability instrument, not an integrity oracle.** A producer can
lie in a signed VFA. The design raises the cost of lying above the cost of doing
the work: falsehoods become attributable to a key, specific enough to spot-check
cheaply, and sampling at one claim in ten is enough to change behavior. VFA does
not defend against a complete, internally consistent, signed fabrication. It
makes that more expensive than honesty, which is the only equilibrium available.

**It does not penalize AI-assisted research.** It records provenance; it does
not judge it. A fully machine-generated finding that survives rigorous
refutation is a good finding. What VFA removes is the ability to submit
unvalidated output *as if* it were validated.

## Status and intent

This is a working draft seeking critique, not a finished standard. It is
intended for donation to a neutral standards body. No party holds or will
assert exclusive rights over the format.

Open questions for v0.2 are listed at the end of [`SPEC.md`](SPEC.md).

**Most useful critique right now:**

1. Are R1–R7 the right seven? What real finding class escapes them?
2. Is the mandatory set (R1, R2, R6) too strict for low-severity reports, or
   not strict enough?
3. Should `coverage` be per-finding or a separate engagement-level attestation?
4. What breaks when this meets an actual triage queue at volume?

## Repository layout

```
SPEC.md                              normative specification
README.md                            this file
schema/vfa-v0.1.schema.json          JSON Schema (Draft 2020-12)
reference/verify_vfa.py              reference verifier, no required deps
examples/
  confirmed-path-traversal.json      L2, survived all seven hypotheses
  rejected-fabricated-endpoint.json  machine-generated claim, dies at R1
  needs-validation-partial.json      honest partial work, correctly described
tests/
  run.sh                             positive + adversarial suite
  negative/                          adversarial cases that must all fail
```
