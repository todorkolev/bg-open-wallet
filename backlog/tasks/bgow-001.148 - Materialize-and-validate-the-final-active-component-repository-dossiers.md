---
id: BGOW-001.148
title: Materialize and validate the final active-component repository dossiers
status: To Do
assignee: []
created_date: '2026-09-11 01:53'
updated_date: '2026-10-01 16:43'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.127
  - BGOW-001.98
  - BGOW-001.144
  - BGOW-001.150
  - BGOW-001.156
references:
  - docs/delivery/work-packages.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/acceptance-criteria.md
  - docs/architecture/deployment.md
  - docs/evidence/README.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/delivery/operations.md
  - docs/architecture/security-and-privacy.md
  - docs/governance/decisions/DEC-009.md
modified_files:
  - adapters/identity-proofing
  - adapters/incident-notifications
  - adapters/identity-matching
  - adapters/provider-notifications
  - adapters/authentic-sources
  - adapters/rp-access-ca
  - adapters/payment-sca
  - adapters/support-reporting
  - apps/android-wallet
  - apps/ios-wallet
  - apps/operator-portal
  - apps/selfcare-portal
  - apps/verifier
  - infra/evidence
  - infra/iam
  - infra/key-management
  - infra/observability
  - infra/platform
  - packages/rp-sdk
  - services/attestation-provider
  - services/catalogue
  - services/incident-orchestration
  - services/pid-provider
  - services/provider-registry
  - services/rp-registry
  - services/status-service
  - services/transparency-service
  - services/trust-publication
  - services/validation-service
  - services/verifier
  - services/witness-service
  - services/wallet-provider
  - packages/contracts/README.md
  - packages/contracts/CHANGELOG.md
  - packages/contracts/LICENSE
  - packages/contracts/NOTICE
  - packages/contracts/SECURITY.md
  - packages/contracts/THREAT_MODEL.md
  - packages/contracts/data-inventory.yaml
  - packages/contracts/VERIFICATION.md
  - packages/contracts/adr
  - packages/contracts/tests
  - packages/policy-model/README.md
  - packages/policy-model/CHANGELOG.md
  - packages/policy-model/LICENSE
  - packages/policy-model/NOTICE
  - packages/policy-model/SECURITY.md
  - packages/policy-model/THREAT_MODEL.md
  - packages/policy-model/data-inventory.yaml
  - packages/policy-model/VERIFICATION.md
  - packages/policy-model/adr
  - packages/policy-model/tests
  - packages/testkit/README.md
  - packages/testkit/CHANGELOG.md
  - packages/testkit/LICENSE
  - packages/testkit/NOTICE
  - packages/testkit/SECURITY.md
  - packages/testkit/THREAT_MODEL.md
  - packages/testkit/data-inventory.yaml
  - packages/testkit/VERIFICATION.md
  - packages/testkit/adr
  - packages/testkit/tests
  - scripts/build
  - Makefile
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/foundation.py
  - packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json
  - packages/testkit/onboarding/oracle/result/run-result.mjs
  - scripts/contracts/test_foundation.py
  - integration/mobile/android-qualification/source-inputs.tsv
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 148000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: materialise the final repository dossier for every one of the 35 SYNTHETIC_FULL_V1-active components after all component implementation writers and before final Android qualification, validate the complete set against the selected registry and shared data-inventory contract, and hand exact current data inventories to the topology seal. The four inactive components remain manifest-only and no product behaviour or canonical document is changed.
Ownership: Producer for the WP-10 root verification files (the scripts/build strict gate, the Makefile wiring, the scripts/contracts ownership allowlist and its test expectations, and the generator-consequence digest pin in packages/testkit/onboarding/oracle/result/run-result.mjs) and for the WP-00 package dossiers, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates; the component-root dossiers only document accepted implementations and carry no component behaviour.
requirement_ids: GOV-003; SUP-001; SEC-001; DAT-001; DAT-003
acceptance_ids: ACC-014; ACC-026; ACC-035; ACC-041; ACC-058
contract_ids: CTR-018; CTR-019; CTR-020; CTR-038
component_ids: all 35 SYNTHETIC_FULL_V1-active component IDs
journey_ids: J-22; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 All and only the 35 active component roots in the effective SYNTHETIC_FULL_V1 registry contain the complete mandatory repository dossier: README.md, COMPONENT.yaml, CHANGELOG.md, LICENSE, NOTICE, SECURITY.md, THREAT_MODEL.md, data-inventory.yaml, VERIFICATION.md, a non-empty adr/ directory and a non-empty tests/ directory. The four inactive roots remain manifest-only with no runtime/build dossier.
- [ ] #2 Each dossier derives current facts from the implemented component and references the canonical docs/components dossier rather than copying normative text. It records owner and backup owner, source/upstream and licence, runtime/toolchain, dependencies/consumers, verification commands and evidence, threat model including multi-observer/collusion exposure, secrets/keys/trust, and every deployment area named by the canonical checklist: Activation, Identity, Artefact, Network, Compute, State, Keys/secrets, Resilience, Telemetry, Security/privacy and Verification. It contains no unresolved placeholder. Its Artefact entry references the external release manifest by component ID and never embeds a self-referential digest of an artefact later built from RC.
- [ ] #3 Every component has the kind-specific interface/source artefact required by the component contract, or an explicit none-with-reason only when no network or event interface exists. Every project-owned HTTP service or adapter has reviewed OpenAPI 3.1 whose paths and methods match the real route registration one-to-one and whose models reference the frozen shared schemas rather than copying them. Every declared CTR and dossier link names an exact versioned artefact that exists, and validation rejects a missing, dangling, wrong-kind, empty, route-inconsistent or version-inconsistent reference.
- [ ] #4 Every active data-inventory.yaml validates against the closed BGOW-001.144 schema and describes the actual final component stores, backups, identifiers/linkability, roles/transfers, retention, deletion verification, legal hold, rights route and teardown surfaces. The set is exactly 35, and an undeclared store, unbounded retention, wrong profile, missing teardown surface or canonical-doc fallback fails.
- [ ] #5 A --require-complete-active selected-profile component gate in scripts/build is wired into make verify and passes over the real repository roots. It proves missing, empty or placeholder file, missing area, dangling interface, nonexistent contract version, route mismatch, schema-invalid inventory, wrong active/inactive set and any non-COMPONENT.yaml file under an inactive root all fail. It also verifies every dossier and referenced artefact is tracked and regular and that COMPONENT.yaml bytes and activation remain unchanged from the accepted topology handoff. To admit the dossiers, scripts/contracts/foundation.py widens COMPONENT_ROOT_TOP_LEVEL_BASENAMES by exactly the canonical dossier basenames README.md, CHANGELOG.md, LICENSE, NOTICE, SECURITY.md, THREAT_MODEL.md, data-inventory.yaml and VERIFICATION.md, keeping its existing entries, and scripts/contracts/ownership_specs.py gains an exact-path claim naming BGOW-001.148 for every package dossier file. scripts/contracts/test_foundation.py extends its exact expected declared-path set by exactly those claims and its allowlist expectations by exactly those basenames, keeping every existing test name and near-miss refusal. These edits and the AC7 generator consequences are the only shared-control edits this task makes, and an unclaimed dossier file still fails.
- [ ] #6 This candidate changes only dossier files, their kind-specific interface/source artefacts and dossier-local tests/ADR material within the 35 declared roots. It does not change product runtime behaviour, COMPONENT.yaml, canonical docs/baseline, shared control/evidence paths or inactive roots; any implementation mismatch discovered here reopens its owning producer instead of being papered over in a dossier. Outside those roots it makes only the AC5 gate, Makefile and scripts/contracts edits, the exhaustive integration/mobile/android-qualification/source-inputs.tsv projection of final tracked Android wallet/verifier paths, modes and content digests, and the AC7 generator consequences.
- [ ] #7 The accepted BGOW-001.144 control plan, schemas, predicate specifications, evaluator anchors, vectors and execution/result contract and the BGOW-001.137 final readiness record remain byte-identical in this candidate; the three package dossiers reference their frozen package artefacts without rewriting them. The accepted handoff records the exact 35-root inventory set and data-inventory digests for BGOW-001.128. One automated full-set gate is part of declared verification, and a human reviewer samples at least one app, service, adapter, package and operations dossier against the actual implementation. Because foundation.py is a generator input, the AC5 widening changes exactly two members of the regenerated packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json: the generator_inputs entry for scripts/contracts/foundation.py, which becomes the raw SHA-256 of the new file, and generator_sha256, which becomes the recomputed generator digest; every other member, every outputs row and every other generated output stays byte-identical. The sealed-lane pin REPRODUCIBILITY_SHA256 in packages/testkit/onboarding/oracle/result/run-result.mjs changes to the raw SHA-256 of the regenerated manifest and no other byte of that file changes; its BGOW-001.03 ownership claim stays unchanged, as scripts/contracts/test_foundation.py asserts. ownership_specs.py and test_foundation.py are not generator inputs, so their edits change no generated byte. The sealed-lane generated-output drift check and python3 -B -m unittest scripts.contracts.test_foundation pass on the exact candidate.
- [ ] #8 This task delivers no product surface of its own; its result becomes human-visible in the final integrated demo and release verification. A human runs the strict dossier gate and inspects at least one app, service, adapter, package and operations dossier against the actual implementation, and the reviewer confirms the result. One automated smoke drive runs the complete 35-active/4-inactive dossier gate and is part of the declared verification.
- [ ] #9 Each active dossier's Verification/Resilience areas contain or reference executable instructions for its applicable entries in the canonical mandatory-runbook catalogue, with exact commands and evidence outputs grounded in the final implementation. The infra/platform/VERIFICATION.md operations dossier also carries the integrated synthetic SEV-1 sequence for compromised issuer/release keys, RP CA compromise, transparency equivocation and mass device vulnerability, linking the responsible component instructions and existing incident timeline/package behavior. Validate the commands and evidence references against the accepted synthetic scenario/incident evidence and cover the runbook entry points in the existing dossier smoke; identify promotion-only institutional/legal/provider actions as gated and never claim they were executed. These implementation runbooks remain within the declared repository dossiers and do not alter canonical docs.
- [ ] #10 Each active dossier's deployment-profile Security/privacy declaration explicitly records tee_required=false for the selected synthetic overlay, its reason and the canonical fail-closed rule applicable to a profile requiring TEE. The strict dossier gate rejects a missing or unexplained declaration. No TEE attestation, assurance or Q-25 hosting rollout is claimed, and frozen COMPONENT.yaml, Compose and data-inventory schema bytes remain unchanged.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Enumerate the effective selected-profile registry after every component writer and before final Android qualification, inspect each final implementation and produce its concise repository dossier and kind-specific referenced artefacts. Add the strict gate in scripts/build and make verify, validate every data inventory against the shared closed schema, compare HTTP interfaces with real route registration, and run the gate over all 39 registry roots. Preserve component manifests, frozen package/control artefacts and final readiness byte-for-byte. Treat any mismatch with real behavior as a producer defect rather than documenting an unimplemented claim. Record the exact 35 inventory digests for the topology-seal handoff.

Update the exhaustive Android source projection after all scoped app dossier files are final. Place component instructions and the cross-component synthetic SEV-1 sequence in the already scoped VERIFICATION.md dossiers, with infra/platform/VERIFICATION.md as the integrated entry point; instructions describe existing implemented behavior and do not add runtime behavior or amend canonical operations policy. Include the explicit synthetic tee_required=false deployment-profile declaration in each dossier's Security/privacy metadata and its strict gate. The FULL processing/field registers are finalized by BGOW-001.137 before readiness freeze and are not rewritten here.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
