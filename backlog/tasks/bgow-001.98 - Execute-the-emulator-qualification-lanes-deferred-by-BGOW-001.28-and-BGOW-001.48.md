---
id: BGOW-001.98
title: >-
  Execute the emulator qualification lanes deferred by BGOW-001.28 and
  BGOW-001.48
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.95
  - BGOW-001.96
  - BGOW-001.97
  - BGOW-001.48
  - BGOW-001.50
  - BGOW-001.54
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - baseline/versions.lock
  - docs/components/app-verifier.md
  - docs/components/ops-platform.md
modified_files:
  - integration/mobile/android-qualification
  - infra/platform
  - infra/key-management
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 98000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: the Android qualification harness executes on the emulator - clean install, in-place upgrade, blocked and below-minimum rejection and allowlisted rollback for both APKs, the declared wallet and verifier journeys, and run-scoped DNS and trust provisioning - producing content-addressed emulator qualification evidence under the input class DEC-030 admits, while the accepted FULL owner lock is written only by BGOW-001.142 against the final bytes, while physical-hardware rows stay unresolved.
requirement_ids: WAL-036; SUP-001; OPS-001; SEC-001; SRV-030
acceptance_ids: ACC-013; ACC-014; ACC-038; ACC-043; ACC-063; ACC-066
contract_ids: CTR-021; CTR-043
component_ids: APP-AND; APP-VERIFIER; OPS-PLATFORM
journey_ids: J-01; J-03; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 This task produces evidence and writes no application source: it reads the tracked apps/android-wallet and apps/verifier bytes to derive the source-input table and executes their built APKs. A finding that requires an application change reopens the owning Android task and this qualification is re-executed afterwards; a repair made inside this candidate is a scope defect
- [ ] #2 The harness runs both APKs through clean install, in-place upgrade, blocked and below-minimum rejection and allowlisted rollback on the emulator, executes the declared wallet and verifier journeys, and provisions run-scoped transport root and split DNS. It also executes the OS claimed-HTTPS gate: transport root in the emulator OS trust store, run split DNS with Private DNS disabled, domain-verifier restart, pm verify-app-links --re-verify and pm get-app-links verified state for the exact host, with Network Security Config alone insufficient, then removes the OS CA, split DNS, domain-verification state and app. The E2E Android and client-qualification ledgers stay byte-identical.
- [ ] #3 The harness records every executed emulator row as content-addressed evidence bound to the exact candidate, source-input/tool/system-image digests, command and result, so no row is a hand-edited PASS. It writes no owner lock; BGOW-001.142 is the sole FULL Android lock writer. No release-run receipt authority exists before BGOW-001.128, so none is claimed. Emulator evidence uses the DEC-030 class and never an E2E physical-row result path. StrongBox, hardware Keystore and other physical rows remain unresolved and cannot accept emulator evidence.
- [ ] #4 The not-executable-at-this-gate source rows stay byte-identical and are interpreted only through the later FULL disposition contract. No Android unresolved row is removed or edited; the infra/iam deferred-condition references to RUNNER and WALLET_HARDWARE_KEY_BOUNDARIES depend on those exact bytes. The parser still fails on an unowned, empty, unsupported or cross-class row.
- [ ] #5 The qualification run is a declared verification command and its evidence is content-addressed; the run records the exact SDK, build-tools, platform-tools, emulator and system-image revisions and digests and the KVM acceleration state
- [ ] #6 A human executes one full install, upgrade, rollback and journey qualification pass on the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Point the existing harness at the emulator lane and execute its applicable install, upgrade, rollback, journey, DNS/trust and OS App Links steps against the current APK source bytes. Record exact pre-run content-addressed evidence without a run receipt or owner lock and preserve every E2E and physical unresolved row; BGOW-001.142 repeats the lane against the final Android bytes and is the only FULL lock writer.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
