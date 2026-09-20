---
id: BGOW-001.113
title: Implement the TS10 migration object export and import in the wallet cores
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-20 20:17'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.96
  - BGOW-001.11
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.159
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-027.md
  - docs/components/svc-wp.md
  - docs/architecture/data-and-events.md
modified_files:
  - apps/android-wallet
  - apps/ios-wallet
  - services/wallet-provider
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
parent_task_id: BGOW-001
type: task
ordinal: 113000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-027 a wallet exports a synthetic-ts10-migration-v1 object as a standard compact JWE with per-item metadata or full-transfer choice and imports it into a fresh unit that activates fresh keys and triggers reissuance, with no private key, no proprietary member and no silent attribute disclosure.
requirement_ids: WAL-002; WAL-023; WAL-036; SRV-004; SRV-005; DAT-001; SEC-001
acceptance_ids: ACC-022; ACC-038; ACC-043; ACC-066
contract_ids: CTR-001; CTR-024
component_ids: APP-AND; APP-IOS; SVC-WP
journey_ids: J-12
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Export requires a fresh explicit user authorization and produces a compact JWE with PBES2-HS256+A128KW, A128GCM, p2c=600000, a random 16-octet p2s, a 96-bit IV and a 128-bit tag, standard alg, enc, p2c and p2s headers and no proprietary migration member; the profile, schema and digest are bound by an exact local owner lock outside the wire object
- [ ] #2 Device-bound items are always metadata-only. For every non-device-bound item the wallet shows a separate choice and both branches are executed: the metadata and reissue default puts only CredentialInfo in listOfCredentials, and the explicit full transfer puts only the original credential bytes plus format in nonDeviceBoundCredentials; no fabricated empty credential, dual entry or silent attribute disclosure is produced, and each branch has its own test
- [ ] #3 The importer is preconfigured for the exact synthetic profile from verified release configuration and never guesses it from the payload; an unsupported profile, a duplicate or extra field, conflicting entries, an unavailable issuer, an expired credential and a tampered object are refused or left explicitly pending with no automatic downgrade, fabricated completion or identity merge, and each of those six outcomes has its own test
- [ ] #4 The destination wallet validates every full-transfer entry before it is stored locally: issuer identity and authorization, schema, signature, expiry and status are all checked in the destination core, and an entry that fails any of them is never written to local storage. An unavailable issuer or status source leaves an explicit pending state rather than an automatic downgrade, an accepted-on-arrival result or a silent discard, and each of those outcomes has its own test
- [ ] #5 The destination inventory carries one explicit per-item disposition - pending, success or failure - for every imported item, held in the destination wallet core where the item lives: a partial import is never presented as complete, a per-item failure never silently rolls back a successful sibling, and the disposition is readable from the core by the rendering surfaces without being recomputed there
- [ ] #6 Parsing is bounded at 2 MiB, decryption is authenticated before import, there is no plaintext temporary file or backup, and cancel or failure performs forensic cleanup; a residue inspection after cancel, wrong password and failure proves it
- [ ] #7 Vanilla TS10 or other-wallet import and export is not silently accepted and no unmodified TS10 interoperability is claimed; the transactionLog carries no private key, factor, status-refresh token or central identity graph
- [ ] #8 The negative gate that proved migration disabled is replaced by tests of the enabled contract for the FULL profile while the E2E disabled gate stays asserted for an E2E-selected profile
- [ ] #9 This task delivers no surface of its own; its result becomes human-visible as export on one emulator and import into a fresh unit on another in the migration UI task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #10 The Android and iOS wallet cores admit a catalogue snapshot only after verifying the existing release signature and exact embedded digest before parsing, refresh independently of holder, session, presentation or proof use, and atomically commit only a complete matching version. Missing, expired, unknown, conflicting or rolled-back input blocks the affected policy with its typed reason; there is no use-triggered fetch, expired fallback, new signer or authority inferred from a catalogue row.
- [ ] #11 For every FULL migration export, import and destination reissuance, the wallet core writes the required synthetic-ts10-migration-v1 local-history record with its terminal or explicit pending outcome, the same minimisation and user controls as other wallet history, and the encrypted-export boundary. Failures and partial outcomes are recorded rather than omitted, while credential values, private keys, factors and central identity links never enter history. Each record carries the common envelope transactionIdentifier, time, transactionType and transactionResult. Reissuance is CredentialReissuance with the full canonical minimum: provider identifiers, type, name and contact, requested and issued counts and credential types, the user-triggered flag, the registrar URL and the non-completion reason. Export and import use the pinned synthetic-ts10-migration-v1 types, otherwise OtherTransaction with only approved fields, and never an extended pinned type.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement export and import in both wallet cores over the pinned TS10 contract and the DEC-027 representability decision, with the per-item choice, the bounded authenticated parse and forensic cleanup. Prove both non-device-bound branches, all six rejection outcomes and the residue inspection. Issuer reissuance belongs to the following task.

Implement the shared APP-AND and APP-IOS catalogue-admission boundary in the wallet cores before catalogue-dependent UI, payment or predicate flows consume it, with exact signature/digest verification, atomic refresh and the five fail-closed input states. Add the FULL migration history records at the same core boundary so export, import and reissuance outcomes cannot diverge between rendering surfaces.
<!-- SECTION:PLAN:END -->
