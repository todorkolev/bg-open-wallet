---
id: BGOW-001.70
title: >-
  Implement the two encrypted protected-object classes and their OPS-KEYS
  per-object custody
status: Done
assignee: []
created_date: '2026-08-19 08:20'
updated_date: '2026-08-22 03:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.22
  - BGOW-001.72
  - BGOW-001.23
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-evidence.md
  - docs/components/ops-keys.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/evidence
  - infra/key-management
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 70000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver the two narrow encrypted protected-object classes of OPS-EVIDENCE together with the typed OPS-KEYS per-object AEAD custody they require, which does not exist today.
requirement_ids: DAT-001; DAT-003
control_ids: DAT-001-C07; DAT-003-C01–C05
acceptance_ids: ACC-019; ACC-035
component_ids: OPS-EVIDENCE; OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each protected object uses a fresh AES-256-GCM DEK wrapped through typed OPS-KEYS custody, exact run/digest/purpose-bound runner or reviewer SPIFFE mTLS, constant public not-found behavior and private,no-store responses. Plaintext/private values never enter logs, public object paths, archive, cache, temp, backup, export or hold, and restart/restore cannot recreate them
- [x] #2 Physical IPA deletion plus crypto-erasure occurs at the exact later of teardown+31d and last manifest expiry; the reviewer mapping expires and crypto-erases at 180 days. Immutable receipts prove object/ciphertext/wrapped-DEK deletion without retaining the protected value, and early/late/partial deletion, stale capability, cross-purpose access and recovery all fail closed
- [x] #3 The typed OPS-KEYS broker resolves the pattern key syn-evidence-object-{object} and exposes wrap and unwrap with no plaintext key export, refusing reuse and supporting destroy-for-crypto-erasure; a negative control shows each refusal is load-bearing
- [x] #4 A separate protected namespace accepts exactly two classes: the physical iOS IPA and the Apple trust-review workforce identity mapping; every other raw or identity-bearing class rejects
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

BGOW-001.23 attempt 1 returned BLOCKED after verifying that the custody its AC #2
names is absent. Canon is exact —
`baseline/test-profiles/onboarding-synthetic-v1.yaml:6452` requires one random
256-bit DEK per object, AES-256-GCM with a unique 96-bit nonce and artefact
digest, run ID and classification as authenticated data, **wrapped only by typed
OPS-KEYS** — and `docs/components/ops-keys.md:362` names the key
`syn-evidence-object-{object}`, owner OPS-EVIDENCE, domain `evidence`,
`RECORD-AEAD`, fresh key and nonce per object, destroyed on expiry or approved
crypto-erasure.

What exists in `infra/key-management` today:

- `syn-evidence-object-{object}` is a **pattern** key in
  `symmetric_and_ephemeral_catalog`, so `provisionStaticCatalogue()` never
  materialises it and `authorised()` refuses every pattern ID by construction.
- The broker's public surface is `sign`, `mac`, `revoke`, `destroy`, `status`.
  `OpaqueOperation` declares `ENCRYPT` and `DECRYPT` but **no method implements
  either**, and there is no wrap or unwrap at all.
- `KeyCatalogue.pattern(...)` is referenced only from a test.

So the capability must be built before its consumer can exist. Building per-object
key custody inside `infra/evidence` instead would be the hand-built peer this
campaign forbids, and would contradict canon's rule that the typed OPS-KEYS broker
is the sole general cryptographic caller.

**The broker capability and its only consumer are one deliverable**, which is why
they share a task rather than being split again. That is safe here because the
oracle is canonical and external: `:6452` fixes the AEAD construction and
`ops-keys.md:362` fixes the key's identity, lifecycle and erasure semantics. Do not
derive expected values from the implementation.

## Hazard removal the attempt-1 analysis already identified

AC #1's "plaintext never enters temp, export or archive" is removable rather than
guardable: never materialise plaintext outside a bounded in-memory stream, so
there is no path to a temporary file to guard. Logs and cache are **not** removable
that way, because AC #1 names constant public not-found behaviour and
`private,no-store` as the mechanism — implement those as stated rather than
substituting a different mechanism.

## Carried in from BGOW-001.23's review — this task owns `infra/evidence`

BGOW-001.23 passed with no blocking findings, but its reviewer demonstrated one
escape and four smaller gaps. None was blocking there because `:ops-evidence` has
no consumer and no deserializer, so every `StoredEvidence` reachable outside the
module came from `submit`. **This task adds per-object persistence, which is
exactly what makes them live.** Fix them here.

**1. `restore()` performs none of the validation `submit()` does.**
`infra/evidence/src/main/kotlin/bg/openwallet/infra/evidence/EvidenceBatchStore.kt:197-214`
— no batch-class check, no `admit()`, no signature verification, no
content-address recomputation, and `successors[...]` is assigned without the
`PREDECESSOR_ALREADY_SUPERSEDED` check. Demonstrated through the public API alone:
`composition.store(OPERATIONAL_AUDIT).restore(listOf(genuineSyntheticObject))`
leaves an `OPERATIONAL_AUDIT` store holding a `SYNTHETIC_RESULT` object, returned
by `current()`. With friend access the reviewer also forged a `StoredEvidence`
whose address is not the SHA-256 of its payload and whose `supersedes_digest`
equals its own address, making raw octets retrievable via `record()`.

This contradicts `infra/evidence/README.md:46-49` — "There is no check, because
there is no reachable state to check" — and punctures the SHA-256 fixed-point
argument at `README.md:42-45` as a *construction* argument. Once a deserializer
exists the argument fails outright. Either make `restore` enforce what `submit`
enforces, or make the unvalidated path unrepresentable; then correct both README
claims to what is actually true.

**2. A test comment promises more than its body verifies.**
`OpsEvidenceTest.kt:780-788` says "There is no mutation surface at all"; the body
only filters `declaredMethods` by name prefix, and `restore`, `submit` and
`reconcileRetention` all mutate. The narrower conclusion the body does prove — no
*overwrite* — is true. Correct the comment to the claim actually made.

**3. `SUB_SECOND_TIMESTAMP` is a live but untested guard.** Declared
`PublicEvidence.kt:34`, thrown at `:70-72`, unreachable through `admit` because the
RFC 3339 grammar rejects fractional seconds first with `MALFORMED_TIMESTAMP`. It
fires only on the typed surface, which no test exercises. The reviewer confirmed it
works. Add the missing control.

**4. `Dsse.verify` never binds the keyid's version component to the SPKI.**
`Dsse.kt:93` checks only the logical-key prefix; the *test* does the exact binding
at `OpsEvidenceTest.kt:635-638`, so the property is asserted for produced envelopes
but not enforced by the verifier. No consequence at the present call shape, since
DSSE v1 leaves `keyid` unauthenticated and the SPKI arrives out of band — but if
this task introduces any path where the envelope's own keyid selects the key, the
verifier must bind it.

**5. Assert the payload ceiling is unreachable, mechanically.**
`MAXIMUM_PAYLOAD_BYTES = 4096` is repository-owned; the maximum conforming payload
is **834 octets**, independently re-derived by the reviewer from the grammars in
`TypedValues.kt`. Nothing asserts `834 < 4096` in a test, so a future grammar
widening could silently make conforming evidence refusable. Build the
maximal-grammar payload and assert its length is under the bound. Note the figure
hinges on `DISABLED_GATE_PASS` (18) being the longest outcome.

## Two canon gaps to record, not to invent around

Both were narrowed correctly by BGOW-001.23 — each admits strictly *less* than its
criterion allows, which is the safe direction — and both remain gaps:

- **`evidence_type` has no canonical vocabulary or grammar.** Canon names it only
  as a payload member (`onboarding-synthetic-v1.yaml:3649`, `:3699`).
  BGOW-001.23 chose `[A-Z][A-Z0-9_]{2,63}`, matching canon's house style. **Sharp
  detail worth acting on:** canon already contains a 64-character token,
  `CONTROL_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_RECEIPT`, which exactly
  saturates that grammar with **zero headroom**. If any evidence type is ever
  derived from an artefact ID, the grammar breaks on the first longer one.
- **`privacy_classification` has no canonical value for this artefact.**
  BGOW-001.23 admits only `D0`/`D1` and refuses `D2`, because D2's own rule at
  `docs/architecture/security-and-privacy.md:151` — "encryption, strict RBAC,
  limited retention" — cannot be satisfied by an unauthenticated cache-forever
  public object.

## The four REQ-OPS deferrals this task owns — no action required, but know why

`infra/key-management/deferrals.tsv:732-735` assigns REQ-OPS-01..04 to **this task**.
BGOW-001.71 repointed them here after BGOW-001.23 completed without settling them, and
before BGOW-001.72 the gate would have gone red the moment this task reached `Done`.

**BGOW-001.72 has since changed that, and you do not need to touch the ledger.** A
deferral row whose owner has completed is now admitted when the owner's task file records
a full campaign completion: status `Done`, every acceptance-criterion and
Definition-of-Done item checked, and a Final Summary carrying Attempt, Assigned base,
Candidate commit, Reviewed candidate, Review verdict `PASS`, Verification result `PASS`
and Integration commit, with well-formed hex identifiers where candidate, reviewed and
integration agree. The manager writes that record when closing the task; workers never
edit `backlog/`.

So these four rows discharge automatically when this task completes normally. **Do not
edit `deferrals.tsv` or `condition-ledger.tsv`** — both are pinned at 763 rows with
identical identifier sets (`OpsKeysTest.kt:242` and `:263`), so a deletion fails on both
the count and the set equality, and there is no settlement API for you to call.

This note exists because an earlier version of this task file told a worker to "use the
settlement mechanism BGOW-001.72 establishes", which was written before that task's design
was settled and would have sent you looking for something that does not exist.

## Carried in from BGOW-001.66: base64 malleability in `infra/evidence`

BGOW-001.66's attempt-7 review found that permissive base64 decoding let several
distinct byte strings encode the same accepted DSSE envelope — padding stripped from
`payload`, padding stripped from `sig`, and non-zero unused padding bits with the
decoded bytes unchanged were all accepted. That breaks exact-encoding requirements and
undermines content addressing, since a digest over the envelope stops being a digest
over a unique representation.

**The same shape is present in this task's own component**, found by sweeping every
first-party decode site:

`infra/evidence/src/main/kotlin/bg/openwallet/infra/evidence/Dsse.kt:120-123`

```kotlin
private fun decode(value: String): ByteArray = try {
    Base64.getDecoder().decode(value)
} catch (_: IllegalArgumentException) {
    throw DsseRejection(DsseRejectionReason.MALFORMED_BASE64)
}
```

No round-trip, no canonical check — while the file's own comment at `:31-33` asserts
that the signed bytes are "the PAE of the exact **canonical** payload octets". That is
a documented property the decode path does not enforce, which is this repository's
dominant defect shape.

**Establish it by execution before changing anything** — static reasoning opens the
investigation, it does not close it. Feed a valid envelope with its `payload` padding
stripped and confirm whether it is accepted, then fix and re-run.

**The correct pattern already exists in this repository**, so do not invent one:

`services/rp-registry/src/main/kotlin/bg/openwallet/rpreg/Production.kt:193`
```kotlin
Base64.getDecoder().decode(value).also { require(Base64.getEncoder().encodeToString(it) == value) }
```

Apply the property — decoding accepts exactly the canonical encoding of the bytes it
returns — to **every** decode site in `infra/evidence`, not only the cited one.
`TypedValues.kt:49` uses `getUrlDecoder()` and is the same class: padding is not the
issue there, but non-canonical trailing bits are.

Other components carry the same shape and are **out of scope here** — recorded so the
sweep is not lost: `services/pid-provider/Crypto.kt:24` and `Main.kt:151`,
`services/attestation-provider/Crypto.kt:30` and `Main.kt:15`,
`services/wallet-provider/Crypto.kt:22`, `services/rp-registry/Json.kt:16`,
`infra/observability/Ledger.kt:75`. Each needs its own evidence before anyone claims a
defect; none is authorised by this task.

## Attempt 1 review: REWORK — the same completeness rule, applied to one value type but not the other

Confirmed by execution, and to be preserved:

- **`EvidenceBatchStore.restore()` is fixed.** It now applies class and counterpart admission,
  typed admission, content-address recomputation, DSSE verification, and key-version/SPKI
  binding for active evidence values.
- AC #1, AC #3 and AC #4 controls passed: valid runner and reviewer access, exactly two
  protected classes, per-object AES-256-GCM custody, reuse refusal, wrong-AAD refusal and
  destroy behaviour.
- Canonical Base64 round-trips cover **every** production decoder in `infra/evidence` —
  `TypedValues.kt` and the shared DSSE payload/signature decoder — with canonical controls
  passing and non-canonical inputs declined. The pre-change behaviour was recorded first:
  `PRECHANGE accepted_payload=AQ canonical_payload=AQ== recovered=true`.
- Removing all protected-access tuple bindings **simultaneously** failed `rc=1`; removing all
  four broker AAD bindings simultaneously failed `rc=1`.
- `SUB_SECOND_TIMESTAMP`, the exact DSSE keyid-version/SPKI binding and the mechanical
  `834 < 4096` payload assertion all passed.
- Scope clean, SnakeYAML test-only configuration untouched, both ledgers unchanged at 763 rows
  with identical identifier sets. Declared gate `rc=0`. No non-blocking findings.

### B1 — `ProtectedObjectStore.restore()` admits a deletion receipt without validating it

`ProtectedObjectStore.kt:295`. Receipts are staged at `:295-302` using only conflict detection,
and at `:307-311` any matching receipt suppresses the active record **before** its contents,
retention boundary or custody state are checked.

Executed result — a receipt carrying the live object's address but false ciphertext and
wrapped-DEK digests:

- was published by `restore()`;
- suppressed the live encrypted object;
- caused the active record to be reported as refused;
- left its OPS-KEYS custody key `CURRENT` rather than destroyed.

```
FORGED_RECEIPT_PROBE_RC=1
  a deletion receipt suppressed a live object without crypto-erasing its current custody key
```

`ProtectedDeletionReceipt.kt:92-111` is publicly constructible and self-computes its digest
while asserting all deletion flags, so restore data can state that deletion occurred without
any of it having occurred.

### Why this recurred, and the rule for attempt 2

The dispatch named `EvidenceBatchStore.restore()` as the primary item and that entry point was
fixed correctly. **The same rule was not applied to the other value type the module restores** —
receipts — in a store this attempt introduced. That is the fifth occurrence on this campaign of
one entry point applying checks a sibling omits, and the first in newly written code.

> **Every value type that can enter through a restore path is subject to the same checks as
> when it is created.** Enumerate the value types the module admits, not the entry points named
> in a finding, and show each is covered.

Note also the shape of the receipt itself: a record that **asserts its own validity** is the
same defect BGOW-001.72 attempt 1 hit, where evidence a candidate could write for itself was
accepted as proof. A deletion receipt must be verifiable against the state it claims to
describe — the ciphertext and wrapped-DEK digests it names, the retention boundary, and the
custody key's actual status — rather than self-computing a digest over its own assertions.

**Prove it:** a receipt whose digests do not match the object it names must be declined; a
receipt must not suppress a live object whose custody key is still `CURRENT`; and the
conforming deletion path must still work, with its control.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the typed OPS-KEYS broker so it resolves the pattern key syn-evidence-object-{object} through KeyCatalogue.pattern, provisions one fresh per-record AEAD key under the evidence domain and the synthetic evidence object purpose, and exposes wrap and unwrap as opaque operations with no plaintext key export, refusing reuse and refusing every unauthorised SPIFFE identity. Then build the isolated two-class protected store on top of it, with per-object authenticated encryption binding artefact digest, run ID and classification as authenticated data, run and purpose bound SPIFFE mTLS, constant not-found behaviour for absent and unauthorised objects alike, and private no-store responses. Implement deletion and crypto-erasure at the exact later of teardown plus thirty-one days and last manifest expiry for the physical IPA, and at one hundred and eighty days for the reviewer mapping, emitting immutable receipts that prove object, ciphertext and wrapped-DEK deletion without retaining the protected value. Prove every refusal load-bearing by removing it and showing the named control fails, and exercise early, late and partial deletion, stale capability, cross-purpose access, restart, restore and cache, temp, backup, export and hold leakage negatives against the deployed composition.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-70-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 0b74f969a76eaef2dd88ccbaa57ee0a2942ee8df
Candidate commit: ab9f0b9f9d3b13e478148dec46fc8b3dc592ebe9
Reviewed candidate: ab9f0b9f9d3b13e478148dec46fc8b3dc592ebe9
Review verdict: PASS
Verification result: PASS
Integration commit: ab9f0b9f9d3b13e478148dec46fc8b3dc592ebe9
<!-- SECTION:SUMMARY:END -->
