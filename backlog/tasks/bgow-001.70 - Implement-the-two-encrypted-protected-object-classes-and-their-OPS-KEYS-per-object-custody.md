---
id: BGOW-001.70
title: >-
  Implement the two encrypted protected-object classes and their OPS-KEYS
  per-object custody
status: To Do
assignee: []
created_date: '2026-08-19 08:20'
labels:
  - feature
  - implementation
  - security
dependencies:
  - BGOW-001.22
  - BGOW-001.23
milestone: m-0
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
type: task
parent_task_id: BGOW-001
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
- [ ] #1 Each protected object uses a fresh AES-256-GCM DEK wrapped through typed OPS-KEYS custody, exact run/digest/purpose-bound runner or reviewer SPIFFE mTLS, constant public not-found behavior and private,no-store responses. Plaintext/private values never enter logs, public object paths, archive, cache, temp, backup, export or hold, and restart/restore cannot recreate them
- [ ] #2 Physical IPA deletion plus crypto-erasure occurs at the exact later of teardown+31d and last manifest expiry; the reviewer mapping expires and crypto-erases at 180 days. Immutable receipts prove object/ciphertext/wrapped-DEK deletion without retaining the protected value, and early/late/partial deletion, stale capability, cross-purpose access and recovery all fail closed
- [ ] #3 The typed OPS-KEYS broker resolves the pattern key syn-evidence-object-{object} and exposes wrap and unwrap with no plaintext key export, refusing reuse and supporting destroy-for-crypto-erasure; a negative control shows each refusal is load-bearing
- [ ] #4 A separate protected namespace accepts exactly two classes: the physical iOS IPA and the Apple trust-review workforce identity mapping; every other raw or identity-bearing class rejects
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the typed OPS-KEYS broker so it resolves the pattern key syn-evidence-object-{object} through KeyCatalogue.pattern, provisions one fresh per-record AEAD key under the evidence domain and the synthetic evidence object purpose, and exposes wrap and unwrap as opaque operations with no plaintext key export, refusing reuse and refusing every unauthorised SPIFFE identity. Then build the isolated two-class protected store on top of it, with per-object authenticated encryption binding artefact digest, run ID and classification as authenticated data, run and purpose bound SPIFFE mTLS, constant not-found behaviour for absent and unauthorised objects alike, and private no-store responses. Implement deletion and crypto-erasure at the exact later of teardown plus thirty-one days and last manifest expiry for the physical IPA, and at one hundred and eighty days for the reviewer mapping, emitting immutable receipts that prove object, ciphertext and wrapped-DEK deletion without retaining the protected value. Prove every refusal load-bearing by removing it and showing the named control fails, and exercise early, late and partial deletion, stale capability, cross-purpose access, restart, restore and cache, temp, backup, export and hold leakage negatives against the deployed composition.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
