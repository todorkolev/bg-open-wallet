---
id: BGOW-001.87
title: >-
  Bring up the complete Tier A composition behind the edge with an all-host
  smoke drive
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.88
  - BGOW-001.100
  - BGOW-001.103
  - BGOW-001.104
  - BGOW-001.105
  - BGOW-001.92
  - BGOW-001.99
  - BGOW-001.133
  - BGOW-001.134
  - BGOW-001.135
  - BGOW-001.136
  - BGOW-001.132
  - BGOW-001.101
  - BGOW-001.102
  - BGOW-001.106
  - BGOW-001.145
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/architecture/deployment.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
modified_files:
  - infra/platform
  - scripts/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 87000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: one documented command brings the whole demo composition up together - edge, DNS, identity, mailbox, every packaged domain service and every web surface - and an all-host smoke drive proves that every declared host resolves, terminates TLS and answers from its own service rather than from a typed not-deployed response.
requirement_ids: OPS-001; SRV-030; SUP-001; GOV-003; DAT-002
acceptance_ids: ACC-013; ACC-014; ACC-043; ACC-058
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-IAM; PKG-TESTKIT; SVC-WP; SVC-PID; SVC-ATTEST; SVC-RPREG; SVC-TRUST; SVC-STATUS; SVC-VAL; SVC-TLOG; SVC-WIT; SVC-INCIDENT; SVC-PREG; SVC-CATALOG; ADP-SUPPORT; ADP-PROVIDER-NOTIF; APP-OPERATOR; APP-SELFCARE; APP-VERIFIER; APP-IOS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One documented command starts the whole composition with the edge, DNS, identity and every packaged service and surface, and one documented command stops it and removes every run-scoped artefact; state surviving teardown fails the drive. This is the BGOW-001.86 bring-up: the units that BGOW-001.89, BGOW-001.153 and the other runtime tasks contribute only as bounded Compose profiles in their own component roots start through it like every other unit.
- [ ] #2 The all-host smoke drive resolves every host on the selected profile's exact allowlist, completes a TLS 1.3 handshake and fetches one live response from the owning service; a typed not-deployed response now fails the drive, and so does an unresolved name or a handshake failure. Under SYNTHETIC_FULL_V1 the one exception at this task is membership.rp.bg-open-wallet.test, whose owner BGOW-001.139 runs after it: while no unit declares that authority it must return exactly the typed not-deployed response, and once a unit declares it the drive requires its live response like every other host; BGOW-001.127 runs the complete live drive over all 37 authorities. Every live response arrives over an edge-to-upstream SPIFFE mTLS hop authorized to the exact upstream SPIFFE ID, and a plaintext, static-credential or wrong-ID hop fails the drive. During the drive one SPIRE rotation rolls every running workload's SVID and trust bundle live, and a workload given a stale bundle or a failed reload leaves readiness until it recovers.
- [ ] #3 With every required runtime packaged and running together for the first time, one cross-service drive completes the sequences no single packaging task could complete on its own: a live Wallet Unit activation and PID issuance with atomic pair activation, one Proof-of-Age epoch, and one revocation whose status cascade and CTR-015 notice both complete. Each sequence names the exact set of running services it crossed, and a sequence whose predecessor service was unavailable fails the drive instead of being recorded as an unavailable-but-passing step
- [ ] #4 Service configuration comes from the composition with synthetic roots, run identifiers and provisioned databases only, egress stays deny-by-default, and the component profile and composition gates stay green. Every sign, MAC, decrypt and key-agreement operation in the drive goes through the running key-broker over SPIFFE mTLS; each running image is inspected, and a PKCS#11 module, private key, JKS or private JWK, static credential or in-process key material fails the drive. The images follow the BGOW-001.81 AC11 execution-unit rule: one image per deduplicated unit, with a distinct process profile, identity, credentials and egress per component. The in-process key-material implementation (at c1cf4ea9, bg.openwallet.infra.keys.TypedKeyBroker) is contained in no running image and reachable from no deployable entry point: a guard added here to the existing make verify path fails if the main sources or compiled main classes of any registered component other than OPS-KEYS reference, construct or reflectively load it, keeps failing for components registered after this task, and within OPS-KEYS relies on the BGOW-001.151 proof that the key-broker entry point cannot reach it. A consumer that still reaches it blocks this task with its exact path named rather than being edited here.
- [ ] #5 A human executes bringing up the whole composition, reaching every declared host by name from a browser and from the emulator (membership.rp.bg-open-wallet.test showing its typed not-deployed response), and observing one live issuance and one live revocation cascade across the running services in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Assemble the composition profiles the component tasks contributed into one bring-up and one teardown, and turn the earlier per-host reachability check into an all-host live-response smoke drive in which a typed not-deployed response is a failure. Add the cross-service issuance and revocation drive here, where every required runtime is a dependency, rather than inside a packaging task whose predecessors are not yet running. Journey execution belongs to the demo scenario task.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
