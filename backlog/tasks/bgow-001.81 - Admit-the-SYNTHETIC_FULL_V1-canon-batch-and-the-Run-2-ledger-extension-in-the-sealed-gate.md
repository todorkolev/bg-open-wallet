---
id: BGOW-001.81
title: >-
  Admit the exact SYNTHETIC_FULL_V1 component topology and re-derive every
  frozen literal
status: Demo Pending
assignee:
  - bgow-162-implementation-opus55-a1
created_date: '2026-09-08 15:03'
updated_date: '2026-09-28 22:14'
labels:
  - implementation
  - revalidation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.144
  - BGOW-001.02
  - BGOW-001.59
  - BGOW-001.80
  - BGOW-001.160
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/components/README.md
  - docs/components/app-operator.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/components/app-ios.md
  - docs/components/ops-platform.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
modified_files:
  - adapters/identity-matching
  - adapters/payment-sca
  - adapters/provider-notifications
  - apps/operator-portal
  - services/catalogue
  - services/provider-registry
  - adapters/authentic-sources/COMPONENT.yaml
  - adapters/identity-proofing/COMPONENT.yaml
  - adapters/incident-notifications/COMPONENT.yaml
  - adapters/notifications/COMPONENT.yaml
  - adapters/qtsp/COMPONENT.yaml
  - adapters/rp-access-ca/COMPONENT.yaml
  - adapters/rp-registration-ca/COMPONENT.yaml
  - adapters/support-reporting/COMPONENT.yaml
  - apps/android-wallet/COMPONENT.yaml
  - apps/ios-wallet/COMPONENT.yaml
  - apps/selfcare-portal/COMPONENT.yaml
  - apps/verifier/COMPONENT.yaml
  - infra/evidence/COMPONENT.yaml
  - infra/observability/COMPONENT.yaml
  - infra/platform/COMPONENT.yaml
  - packages/contracts/COMPONENT.yaml
  - packages/policy-model/COMPONENT.yaml
  - packages/rp-sdk/COMPONENT.yaml
  - packages/testkit/COMPONENT.yaml
  - services/attestation-provider/COMPONENT.yaml
  - services/incident-orchestration/COMPONENT.yaml
  - services/pid-provider/COMPONENT.yaml
  - services/rp-registry/COMPONENT.yaml
  - services/status-service/COMPONENT.yaml
  - services/transparency-service/COMPONENT.yaml
  - services/trust-publication/COMPONENT.yaml
  - services/validation-service/COMPONENT.yaml
  - services/verifier/COMPONENT.yaml
  - services/wallet-provider/COMPONENT.yaml
  - services/wallet-unit-services/COMPONENT.yaml
  - services/witness-service/COMPONENT.yaml
  - infra/iam/COMPONENT.yaml
  - scripts/build
  - scripts/release
  - scripts/platform
  - integration/qes/disabled-capabilities
  - infra/key-management
  - infra/platform/release
  - infra/platform/local/client-qualification
  - integration/mobile/android-qualification
  - integration/mobile/ios-qualification
  - settings.gradle.kts
  - services/trust-publication
  - adapters/rp-access-ca
  - integration/onboarding/onboarding-composition-v1.jcs.json
  - integration/attestation/attestation-composition-v1.jcs.json
  - >-
    integration/onboarding/src/main/kotlin/bg/openwallet/integration/onboarding/Composition.kt
  - >-
    integration/attestation/src/main/kotlin/bg/openwallet/integration/attestation/Composition.kt
  - >-
    integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/Canon.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/Canon.kt
  - >-
    integration/onboarding/src/test/kotlin/bg/openwallet/integration/onboarding/OnboardingTest.kt
  - >-
    integration/attestation/src/test/kotlin/bg/openwallet/integration/attestation/AttestationE2eTest.kt
  - integration/onboarding/onboarding-obligations.tsv
  - integration/attestation/attestation-obligations.tsv
parent_task_id: BGOW-001
type: task
ordinal: 81000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the repository holds exactly one selected manifest set - the 39 SYNTHETIC_FULL_V1 COMPONENT.yaml files, 35 active with profile_id synthetic-full-v1, execution_overlays ["SYNTHETIC_FULL_V1"] and at least one consumed tracked native-lock row, and 4 inactive with empty arrays - the six components the delta adds or activates are admitted as active manifest/build roots and the selected registry exposes the exact membership consumed by BGOW-001.148, which later materialises all 35 final active-component dossiers, every literal and bijection this topology change invalidates is re-derived in the same candidate, and the lock-index formula becomes profile-conditional so the FULL release/index input set is the set FULL can actually accept, while the parent SYNTHETIC_E2E_V1 rules stay valid for an E2E-selected set.
Ownership: The FULL delta admits no intermediate topology (39 total, 35 active, 4 inactive), so the manifests, the registry, the active-component bijections and every topology oracle move in one candidate. Ledger families this topology change does not invalidate stay with their own component tasks and are named in the acceptance criteria.
requirement_ids: GOV-002; GOV-003; GOV-004; SRV-015; SRV-030; SUP-001; SEC-001; DAT-001
acceptance_ids: ACC-035; ACC-040; ACC-041; ACC-042; ACC-058
contract_ids: CTR-018; CTR-021
component_ids: APP-OPERATOR; SVC-PREG; SVC-CATALOG; ADP-PROVIDER-NOTIF; ADP-SCA; ADP-MATCH; OPS-PLATFORM; OPS-KEYS
journey_ids: J-18; J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Exactly one tracked regular RFC 8785 JCS manifest exists at each of the 39 effective registry paths with profile_id synthetic-full-v1: the 35 active carry execution_overlays ["SYNTHETIC_FULL_V1"] and at least one sorted unique consumed tracked native-lock row, the 4 inactive (ADP-NOTIF, ADP-QTSP, ADP-RP-REGCERT-CA, SVC-WUS) carry two empty arrays, and an unknown, missing, duplicate or mixed-profile manifest is refused
- [x] #2 Each declared native-lock row names a lock the component actually consumes through a defined build path, not merely a lock that exists: the candidate shows, per active component, the build or runtime path that reads the declared lock, and a manifest that lists a lock no build path of that component consumes is refused with its typed reason. The six newly active components have registered, buildable foundation paths in this candidate that resolve already accepted locked dependencies through the repository build; the shared settings registration and each component descriptor agree, and an unregistered descriptor or a claimed but unconsumed lock is refused. New dependency closure, frontend workspace registration and component functionality retain their later owners.
- [x] #3 The selected-profile registry exposes and validates the exact 39 component ID/path/activation rows and the 35-active/4-inactive split needed by the later repository-dossier gate. This task materialises no runtime/build dossier: BGOW-001.148 derives all 35 final active dossiers after the implementation writers and implements the complete gate; the four inactive roots remain manifest-only.
- [x] #4 Exactly these admission-required literals and bijections move in this candidate, each re-derived from the effective registry rather than retyped and each proved to still fail when one manifest is removed: the 38/29/9 registry cardinalities in the registry script and its tests; the disabled-capability topology oracle and its proof line; the composition and component-profile gates; the release-time active-component bijections - the component negative-gate ledger and the component abuse-case applicability map, which must contain exactly the 35 active component identifiers - and the client-qualification and finalization ledger peers that the same active set binds; and the release artifact-set profile/overlay/release-profile bindings and exact artifact-template, identifier, row and family assertions that the selected FULL build invalidates
- [x] #5 The lock-index formula becomes profile-conditional and the FULL-applicable release/index input set is defined in code. For an E2E-selected set the inherited seven-owner-lock, 53-row, 38-manifest formula is unchanged. For a FULL-selected set the applicable input set is the six owner locks at their inherited owner paths, each paired with exactly one schema: key-provider with byte-identical synthetic-key-provider-v1, run-transport with the shared synthetic-run-transport-v1 carrying BGOW-001.144's canon-required CoreDNS member, toolchains with byte-identical toolchains and release-trust with byte-identical trivy-trust-lock, all four retaining their parent profile/overlay/owner constants under the inherited-schema rule; Android qualification and run-context pair with BGOW-001.144's android-qualification-full-v1 and synthetic-release-run-context-full-v1 variants. The FULL owner rows keep producer_task equal to each inherited schema owner_task and separately bind release_acceptance_task to BGOW-001.85 for key-provider/transport, BGOW-001.02/.82 for toolchains and BGOW-001.149 for release-trust; the two FULL variants use BGOW-001.142 and BGOW-001.128 for both. The set also contains the component-manifest schema, 39 manifests and every recognized tracked native lock. Apple development signing is an explicitly not-applicable-under-FULL input naming its missing input, never fabricated or accepted, and its absence rejects no FULL index. The inherited seven-owner 54-row shape applies only where all seven are accepted; tests prove both branches from baseline/test-profiles/synthetic-full-v1.yaml and DEC-030.
- [x] #6 Every check that asserts an absence asserts only the forbidden set, never a frozen full present-set or total count that a later Run 2 task must change; the candidate demonstrates that adding one new module or one new active route does not break any absence oracle it does not own
- [x] #7 The SYNTHETIC_E2E_V1 rules remain valid for an E2E-selected manifest set: the parent profile, its 38/29/9 registry facts, its 53-row index formula and its manifest/overlay rules are scoped to that selection and are not rewritten, and a test proves an E2E-selected set still validates
- [x] #8 The ledger families this topology change does not invalidate stay byte-identical here and are named with their later owners rather than promised: the four-to-five workforce role extension and every IAM condition-catalogue, realm, observation-index, fixture-harness and governance peer belong to the Keycloak task; the authentic-source condition catalogue stays byte-identical to this task's base after BGOW-001.143's source-phrase-only refresh, while its later functional changes and the wallet-provider condition-ledger changes belong to their component tasks; the accessibility ledger, composition, expected-result and owner peers belong to the Android accessibility lane and the final qualification refresh; and every executed qualification row belongs to the emulator-qualification, qualification-refresh and run-context tasks. A change to any of them inside this candidate is a scope defect
- [ ] #9 This task delivers no surface of its own; its result becomes human-visible as the operator portal, provider registry and catalogue surfaces this topology admits in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [x] #10 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, the count of test names is not lower than at the base, and no test is deleted or weakened to reach green
- [x] #11 The release artifact-set tooling supports an explicit FULL-selected inventory derived from the canonical active execution-unit rows and applicable owner locks, including the internal catalog-source worker, operator portal and the admitted IOSWalletCore plus web-rendering deliverable. Profile, overlay and release-profile bindings, artifact identifiers, families, channel/media-type and project-signature bindings describe the selected admitted outputs; row and family counts are derived consequences, not the inherited E2E ceiling or an invented fixed FULL count. The iOS core/web output remains represented without native IPA, simulator, Apple qualification or platform-assurance claims; its packaging does not constrain the bridge choice owned by the iOS tasks. An independent oracle re-derives the inventory and bindings from their inputs, and a valid control plus intended-site negatives prove refusal of missing, duplicate, unexpected, inactive, wrong-profile and misbound rows. Source, SBOM, provenance, byte identity and applicable signing/retention constraints stay enforced. E2E selection retains its exact existing bindings, 21 ordered rows, 20 families and channel/signature rules. This task implements and tests the inventory tooling; producing tasks supply real outputs and BGOW-001.45 verifies their complete exact-C artifact set before acceptance. Under the FULL selection the inventory derives exactly one OCI image row per deduplicated execution-unit name through an explicit unit-to-component mapping: issuer-service (SVC-PID and SVC-ATTEST from BGOW-001.133, ADP-MATCH from BGOW-001.121); adapter-worker (ADP-REG and ADP-IDPROOF from BGOW-001.133, ADP-RP-ACCESS-CA from BGOW-001.135, ADP-SUPPORT and ADP-INCIDENT-NOTIF from BGOW-001.136, ADP-PROVIDER-NOTIF from BGOW-001.105, ADP-SCA from BGOW-001.119); registry-service (SVC-STATUS from BGOW-001.134, SVC-RPREG from BGOW-001.135, SVC-PREG from BGOW-001.103, SVC-CATALOG from BGOW-001.104); catalog-source-worker (BGOW-001.104); assurance-service (SVC-TRUST and SVC-VAL from BGOW-001.134); validation-worker (BGOW-001.134); transparency-log and transparency-witness (BGOW-001.134); verifier-service with the APP-VERIFIER SPA (BGOW-001.135 and BGOW-001.92); wallet-provider (BGOW-001.136); operations-service (OPS-OBS from BGOW-001.153, SVC-INCIDENT from BGOW-001.136); selfcare-service (BGOW-001.89); key-broker (BGOW-001.151); iam-controller and evidence-service (BGOW-001.153); the operator-portal artefacts (BGOW-001.100); and the three platform-extension families extension-abca-keycloak (BGOW-001.154), extension-keycloak-ops-keys-provider (BGOW-001.84) and extension-spire-keymanager (BGOW-001.152). Each component keeps its own Dockerfile and bounded Compose profile with a distinct process profile, identity, credentials and egress inside its unit image; a second image for the same unit, an extra per-component image row or a missing unit is refused.
- [x] #12 The FULL-selected OPS-KEYS catalogue and artefact-binding allowlist gain the separately owned implementation-lock rows required for the demo-membership issuer, generic-membership status and provider-status signers, plus the membership trust-anchor publication where the accepted chain requires it. Every key stays type-, purpose-, owner- and namespace-separated; an absent, extra, unknown, mismatched or cross-purpose-reused row is refused. The E2E-selected 45-key catalogue and nine roots remain exact and unchanged, and BGOW-001.103 and BGOW-001.115 consume the accepted FULL handoff rather than generating a key on demand.
- [x] #13 The selected FULL OPS-KEYS catalogue carries four distinct online RP request-object/JAR signing leaves for membership RP A, membership RP B, the named intermediary and the TS12 PSP/payment-RP registry record. Each leaf has a separate logical ID, owner, purpose and namespace and is distinct from the E2E verifier-request-signer; missing, extra, cross-purpose or cross-actor reuse is refused.
- [x] #14 The FULL trust-publication output publishes the membership issuer chain under its accepted issuer trust chain and, separately, the four RP access-leaf chains issued by ADP-RP-ACCESS-CA, all under the existing selected nine-root trust set. It adds no root, preserves every E2E root and selected E2E byte, and proves that an untrusted, wrong-purpose, wrong-actor or unpublished leaf is refused before an online request is accepted.
- [x] #15 ADP-RP-ACCESS-CA admits a profile-conditional FULL branch for exactly the four actor-specific online leaves declared in AC13, while the E2E-selected single verifier-request-signer branch and its fixtures retain their exact behavior. Issuance and validation bind actor, key ID, purpose, namespace, domain and chain; an unknown actor, an E2E signer on a FULL actor, another FULL actor's leaf, wrong purpose/namespace/domain or an unpublished chain is refused at the adapter boundary.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Write the 39 FULL manifests as one selected set and expose the exact active/inactive membership consumed by the later dossier gate; materialise no runtime/build dossier here, because BGOW-001.148 derives all 35 from the final implementation bytes. Enumerate exactly the literals and active-component bijections that this topology change invalidates and re-derive each from the effective registry, making every oracle profile-aware so an E2E-selected set stays valid. Make the lock-index formula profile-conditional and define the FULL-applicable input set, carrying the Apple development-signing row as an honestly not-applicable input rather than a required one. Restate every absence assertion as a forbidden-set assertion, and leave every ledger family this change does not invalidate to the owner named in the acceptance criteria. Add the FULL release artifact-set branch under the same explicit profile-selection rule: derive the complete admitted output inventory and its bindings from current active execution units and applicable owner locks, supporting the real build outputs supplied by their producing tasks, including the iOS core/web result. Preserve the exact E2E inventory and all applicable integrity, provenance and project-only signing constraints. Demonstrate full inventory correspondence and refusal of a single missing or misbound artifact, without prescribing a new fixed count or an iOS packaging mechanism. Establish the six new components' actual native-lock consumption with their buildable foundation descriptors and matching shared Gradle registration in the same candidate. Use existing accepted dependency coordinates; preserve the unregistered-project refusal and the existing modules. BGOW-001.82 retains new dependency provisioning and BGOW-001.130 preserves and extends these accepted registrations while adding its remaining Android and npm configuration.

Consume the selected-profile component-manifest schema and its schema-validation handoff accepted in BGOW-001.144. This task performs the subsequent explicit FULL topology switch while preserving the E2E-selected branch; it does not regenerate shared contract schemas or their provenance artifacts. Any unexpected producer defect is returned to the declared contract owner rather than bypassing the generated-schema validation.

Extend the selected FULL OPS-KEYS implementation lock and its exact artefact bindings for the provider and generic-membership branches before their consumers run. Treat the new logical IDs as implementation-lock values governed by the FULL own-signer and distinct-key requirements, enumerate the complete selected catalogue in OpsKeysTest, and prove missing, extra, wrong-owner, wrong-purpose, wrong-namespace and cross-purpose-reuse refusals while preserving every E2E-selected catalogue and root byte.

Extend the selected FULL key catalogue and trust publication with four actor-specific online RP request-object signers and their access-CA leaf chains. Keep these leaves separate from verifier signing and every fixture-only identity, issuer and status key, preserve the nine selected trust roots and prove actor, purpose, namespace, chain and publication refusal cases.

Extend the ADP-RP-ACCESS-CA issuing and validation boundary with the same selected-profile split as the FULL key catalogue: admit exactly the four actor-specific leaves on FULL, preserve the E2E single-leaf behavior, and prove actor, key, purpose, namespace, domain, chain and publication separation at the actual hard-coded boundary.

Complete the profile-dependent onboarding and attestation composition closure in the declared JSONs, readers, canon helpers, test entry points and obligation maps. Keep topology activation and scenario-local seam absence as two independent facts. Bind each selected catalogue manifest to its verified bytes and assert its activation shape against the canonical effective-registry expectation; neither a matching digest alone nor the manifest's self-declared execution_overlays is an activation authority. FULL admission must not imply an absent component or a callable scenario seam. Preserve the existing wallet-provider and PID/attestation scenario assertions that matching, catalogue, real-provider and WUS seams are absent under both profiles; do not relax these checks. BGOW-001.121 owns the later onboarding matching-seam change; BGOW-001.104 remains the catalogue functional owner.

Prove both selected profile branches, including positive E2E execution and stale/mixed-profile refusals. Retain the E2E-selected catalogue manifest bytes as an independent literal in the declared test/canon sources and materialise them into a scratch root for the positive E2E case. If new executable entry points are added, update their obligation TSV rows, independent in-file obligation literals and obligations= proof literals together in the same candidate, without removing or weakening any existing obligation. New typed refusals likewise update their independent enum expectations and exercised-reason coverage together.

Every compose.yaml already present at this task's assigned base remains byte-identical: out-of-scope presentation/control-plane integrations digest-pin these scaffolds. New foundation-root scaffolds may still be added within existing scope. All unrelated composition content and non-topology families protected by AC8 remain unchanged. AC12-AC15 stay wholly in this task. The already pinned sealed build image and accepted caches may provide a focused offline development compile loop; that output is not sealed-gate evidence and never replaces the unchanged official make verify gates.

Reopened solely for canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096 and dependency revalidation after BGOW-001.144 reacceptance. After BGOW-001.160 implements the bounded runtime support, the explicit revalidation label requires a distinct empty candidate commit on the exact active base. Revalidate every unchanged AC and DoD for FULL admission, native-lock bijections, lock-index formulas, trust publication and E2E preservation, with new manager checks and a fresh independent exact-candidate review. Bind eligibility to this task's latest historical Done contract; its Description, AC/DoD text and 60-entry source scope stay unchanged. No source edit or fabricated product diff is authorized in revalidation mode. A demonstrated need for source repair returns to the manager for an ordinary revised plan before implementation. Follow the existing A/C/Done protocol, including monotonic attempt and integration of the distinct accepted commit; no candidate-equals-base, direct Done or historical-PASS shortcut.

RP-03 dependency/input revalidation: retain the latest accepted source behavior and every unchanged Description/AC/DoD/scope obligation. The newly accepted BGOW-001.144 binding closure is the current base input, not a transferred old PASS. Use the reviewed revalidation label only for a distinct empty candidate after confirming no task-local source repair is needed, then run every current obligation and obtain fresh independent exact-candidate review. If source repair is needed, return for an ordinary revised plan before writing. Reuse cached toolchain/input bytes only by verified digest; actual execution receipts bind the new candidate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-81-attempt-4
Verification commands: make verify (one aggregate, including verify-build-foundation and scripts/build/run-target.sh verify); git diff --check; focused exact-C controls for the declared AC and task smoke drive
Assigned worker: bgow-162-implementation-opus55-a1 (Claude Opus 5.5, xhigh; verified actual model)
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow-162-implementation-opus55-a1/CRCP-PHASE-A.md
CRCP Phase A SHA-256: eebdbf138003aa1b599cdc4530aa8e5abc3c6011ef4c16adf4ac919ec6d2a72c
Phase A binds P 16905d44b7ec7ed265059a57403450dfef595f87, task-path last commit 0befd871e5fe8969b92cf26d56658cb09c0b5cc5 and next attempt 4; it claims no A identity. Exact-P semantic review passed and dispatch preflight was ready; neither is repeated.
Phase A disposition: RP-03 is a canonical-input revalidation trigger; .144 rebound the six affected .81 pins, which match at P. 57 scoped paths changed under accepted .82/.130/.83/.144; no source repair is needed. Retain historical N1-N4/L1. This checkpoint supersedes the attempt-3 notes; the DNS-count wording remains nonblocking under the .86 derivation.
Revalidation contract: create one distinct empty candidate whose sole parent is A4; no source or test edits. Revalidate every current AC/DoD and report exact-C evidence.
Environment prerequisite E1: Phase A found the required bgow-build-foundation:cb4a5bbd71c31d4d1b7c6358 image, accepted .82 JDK tree and offline caches absent. After A4, run the supported dev-doctor/preflight and a read-only availability/space assessment. Do not provision/build the missing environment until its disk requirement is sized against the available space (about 27 GiB free in Phase A). Continue only checks that do not require the missing toolchain; report the exact blocker if required checks cannot run.

Reopened for RP-03: the deterministic APP-IOS committed-credential replay erratum restores the unchanged CTR-026 and machine-profile single UTC-minute validity rule. Canonical source identities and their affected dependency closure require fresh exact-candidate acceptance; old PASS remains historical only.
Superseded task revision: ae57da690d24b58701842fd1d672f5b28058b859
Superseded task blob SHA256: cd2d2f9a9a2e9f8517120f3bdd384a8264bbb16911b6f102e70486fff5700c6b
Superseded canonical snapshot: 0c5e127de3fa0252cdefa89cae527d64896ef9c6073788d12dfd26c40bbdd229
Superseded task archive: /home/vscode/bgow-scratch/evidence/recovery-20260926/rp03-reopening/BGOW-001.81.superseded.md

Immutable superseded evidence; not current completion:
`````text
Previous implementation notes:
Attempt: 3
Worker branch: codex/bgow-001-81-attempt-3
Verification commands: make verify (including run-target.sh verify and verify-build-foundation); git diff --check; focused current-C registry/native-lock/profile/absence/artifact-inventory/OPS-KEYS/trust-publication/RP-access-CA checks and task smoke drive

Execute the exact reviewed revalidation contract, with the existing Description, all 15 AC, 3 DoD and 60 source-scope entries unchanged. BGOW-001.160 is accepted at 6bffcf6b24e2e4d72e03a416d79930e0d9aa702c and supplies bounded empty-candidate support. Eligibility is the same task's most recent historical Done checkpoint bc2872b6724edc99170f74548c661a3e75f457e1 / accepted candidate bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4, independently checked for unchanged obligations/scope. Historical acceptance never substitutes for fresh checks and independent review.

Remaining delta is revalidation only: create one distinct non-merge EMPTY candidate directly on this actual checkpoint after its SHA is known; no source edit, fabricated diff, equality of candidate/base, old-PASS reuse or direct Done is authorized. Freeze that candidate before expensive checks so clone-based checks bind the committed current candidate. If real repair is needed, report exact evidence and stop for manager replanning to ordinary mode; do not amend source or ledger. The manager's current assessment (to be independently verified) is 39 manifests, 35 active/4 inactive, 35 consumed build paths and profile-aware tooling already implemented. Preserve every intervening accepted product and canonical binding.

Use the isolated warm physical worktree /workspaces/bg-open-wallet/.worktrees/aw-bgow-144-implementation-a3 on a fresh codex/bgow-001-81-attempt-3 branch from this checkpoint; preserve its old .144 branch. All repository Git/build/evidence effects go through docker exec -u vscode in fa2385b377cb with normal existing authentication. No credential transfer, permission bypass, protected path writes or other-agent cleanup. Keep evidence at /home/vscode/bgow-scratch/evidence/BGOW-001.81/3/<agent-id>/ and large scratch under /home/vscode/bgow-scratch. Existing sealed image bgow-build-foundation:f61cb43a3b491e29fbb0fa71 and accepted offline volumes are available; verify actual identities and reuse caches.

User authorizes Codex gpt-5.6-sol with HIGH effort until 2026-09-23T08:00:00Z (Wednesday11:00 Europe/Sofia), then return to Claude Opus5/high after checking quota. Root owns the final full make verify on frozen C; worker proves focused positive/negative/current-AC closure without duplicating that aggregate. Reviewer remains a fresh independent context. No previous candidate-review findings for this revalidation attempt; inspect profile boundaries, actual lock consumption, named absence constraints, explicit unit-to-component mapping, exact E2E invariants and distinct actor/key/purpose/namespace/domain/trust-chain refusals. Downstream .82 retains literal byte-identity of its frozen FULL family against its future assigned base.

Preserved planning and immutable superseded history:

Reopened/planned after canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096, under the user's standing authorization for all needed work. Exactly six package-name corrections preserve API37/min29 and all product/trust/security semantics. Historical PASS is not transferred to a new candidate.
Superseded task contract: d18ea06f45fd4a2239100f602946a29e07bd4d8c:backlog/tasks/bgow-001.81 - Admit-the-SYNTHETIC_FULL_V1-canon-batch-and-the-Run-2-ledger-extension-in-the-sealed-gate.md
Superseded task SHA256: c2e056cedc7a589a534a3b1a528da94d12cf724737cccef901fd705f3ac74e37
Superseded task archive: /home/vscode/bgow-scratch/evidence/canonical-correction/20260922/plan/BGOW-001.81.superseded-d18ea06.md
Superseded canonical input-set digest: 1df902a4e93e5d17f5e7e3a0cc16b367b8f2f9379f24901a965d6f66f4a45eef
Superseded attempt: 2
Next attempt after reviewed planning checkpoint: 3

Immutable superseded evidence; not current completion:
````text
Previous notes:
P15 disposition of P14 B1/N2: this task owns the FULL release artifact-set tooling branch and its profile/template/cardinality integrity alongside the existing lock-index branch. No new canonical fixed count, native iOS channel or omitted APP-IOS family is introduced. The iOS tasks retain their existing core/web bridge choice; exact-C production and full inventory consumption remain BGOW-001.45 responsibilities. The parent E2E selection remains unchanged. This corrects missing internal allocation, not a product, security, architecture or canonical requirement.

P16 resolves P15 F6: settings.gradle.kts is the only newly allocated root file. Reading the existing Gradle catalogue and verification metadata does not require changing them. Actual foundation dependency resolution is required; reading or hashing an unrelated lock is not consumption. The six component roots were already in scope. No new product, dependency or SPA implementation is pulled forward from BGOW-001.82/BGOW-001.130.

Attempt: 2
Worker branch: codex/bgow-001-81-attempt-2
Verification commands: make verify; git diff --check. make verify invokes verify-build-foundation and scripts/build/run-target.sh verify via verify-workload, so collect the nested exact-candidate results without duplicate standalone reruns.
Assigned worker: Claude Opus 5, high effort; fresh context in an adopted isolated worktree. Root manager owns official deterministic gates; worker supplies focused tests and causal regression proofs.
Attempt 1 planning acceptance: f546680ae9f4549dc4d75f1ca00bcd9d721d8f1a, independent Opus 5 high PASS, report SHA256 b0d476465cd04520c4253e57d65e1aadc1f6e7b5c6ca70052ce226a1b55d3c05; all four recovery gaps now have later owners, no blocking findings. make verify-automation and exact-P dispatch preflight passed.
Recovery review nonblocking dispositions at this permitted checkpoint: NB-A retain .159 WP-90 cross-core consistency allocation with existing precedent, no speculative reassignment; NB-B preserve serial execution and bounded .158 ownership edits, optional shared-writer ordering can be evaluated before its own dispatch; NB-C .157 is explicitly a component-local typed refusal preserving generated wire contracts, not a requirement to edit a generated G1 enum. All other review findings retain their campaign-root Notes dispositions.
Scope clarification: scripts/build and integration/qes/disabled-capabilities already cover the .144 topology/oracle handoffs; AC6 requires forbidden-set-only absence checks. Respect every .144 Final Summary constraint and preserve E2E behavior. Canon and ledger contract remain unchanged.

Attempt 1 disposition: candidate c4b417d2e5e310a89b95a98cf357c1212bbaeb41 (parent 672103f75dd1fbd0d8700b7134ec5aa37b315575) is preserved and NOT ACCEPTED before independent candidate review. Manager scope/shape verification passed, but AC12-AC15 are unimplemented and the worker sealed run logged BUILD FAILED in 9m55s at :attest-e2e:attestTest with COMPONENT_BINDING_INVALID; original process exit was not captured, so no official successful gate is claimed. Evidence: /home/vscode/bgow-scratch/evidence/BGOW-001.81/1/manager/candidate-scope.json and /home/vscode/bgow-scratch/evidence/BGOW-001.81/1/bgow-81-implementation-a1/{SUMMARY.md,sealed-verify-run2.log}. One affected-closure pass identified four stale digest pin sites plus two Canon helpers; the two executable test entry points are also scoped for dual-profile regression proof. No other undeclared consumer was found. Missing host JVM tools was refuted as a blocker: the existing pinned image contains Gradle/Kotlin, supports an offline focused development loop, and the original full gate remains mandatory. Next implementation requires a reviewed new plan and monotonic attempt2 checkpoint; preserve candidate1 changes instead of reimplementing them.

Composition-plan review dispositions: B1 admits both obligation TSVs with their executable-test/independent-literal/proof-output closure; B2 and M2 explicitly separate effective-registry activation verification from unchanged scenario-local seam assertions. M1 preserves existing digest-pinned compose scaffolds; M3 supplies the positive E2E specimen inside scoped test/canon sources; m1 preserves typed-refusal completeness; m2 development-loop guidance is accepted without gate-evidence claims. M4 / BGOW-001.144 C6-N1 explicit decision: retain the pre-existing present-anywhere source-literal oracle limitation, which can admit an inert constant decoy; this task does not claim that oracle is site-bound or tamper-proof. Its required actual-behavior/topology regressions and causal probes remain mandatory. Carry this retained limitation into the task Final Summary and final independent review; do not discard it. Reviewer report: /home/vscode/bgow-scratch/evidence/planning/20260920-bgow81-composition-closure/bgow-81-composition-plan-review-p2/report.md, SHA2567adb0e01ccbfcdfdd5d058d655069bed1e510848a3dffd16283e20bbee0d8753. No canonical or acceptance requirement is deferred.

Planning acceptance: b701d429b8db11d6da06a8f2be75316ecf96dd25, independent Opus 5 high PASS for the entire outstanding graph; exact-P report SHA256 f5015ab9d4b471f15cc042b60a69348f1c10aea1fa35b231246f7e2e5120cc4c, full semantic family report SHA256 64a8916e7d3241e7ea35fb027d78b5de82697435c3b577f509714387d0837bc4. Current-P verify-automation (229 tests), diff check and dispatch preflight passed. S1 later attestation gate closure is now allocated to BGOW-001.115/.123. Reuse preserved candidate1 changes, verify their claimed coverage, complete AC12-AC15 and the declared composition closure in one new candidate whose sole parent is this checkpoint; no partial READY or detached unfinished verification.

Dispatch emphasis under unchanged AC4/AC6: replace the onboarding walletMethods/pidMethods equality against full present-set literals with forbidden-set-only assertions; prove a benign new public method or active route is accepted while every still-forbidden scenario seam is rejected. The disabled-capability ADP-SCA/payment branch is profile-conditional with the original E2E refusal preserved. Do not relax the attestation generic/catalogue/matching/real-provider/WUS scenario seams here; their later functional owners change only their own admitted facts.

Nonblocking carry-forward n2: before BGOW-001.86 activation, its own plan must absorb BGOW-001.144's extra IP/URI/email/wildcard SAN and non-ASCII ordering refusal handoff. Other traceability observations require no present contract change. Retain the existing source-literal inert-decoy limitation in the final handoff. Attempt 2 implementation deadline: 2026-09-21T03:30:00Z.

Previous final summary:
Attempt: 2
Assigned base: 4bafef6b7335062225caa7768149c697d4c978e5
Candidate commit: bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4
Reviewed candidate: bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4
Review verdict: PASS
Verification result: PASS
Integration commit: bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4

Delivered the FULL39-component topology (35active/4inactive), six buildable foundation roots that consume their declared native locks, selected-profile index/composition/release tooling and artifact inventory, FULL key catalogue, four actor-specific RP request signers, trust publication and access-CA branches. Preserved the E2E38/29/9 registry,53-row index,45-key catalogue/nine roots and all29 pre-existing compose scaffolds. Forbidden-set-only onboarding checks accept benign added methods while refusing genuine forbidden seams. All15AC and3DoD are satisfied for this task. Dossiers, later component functionality, consumer execution and runtime/human qualification remain with their named owners.

Manager exact-C evidence (bgow-devcontainer fa2385b377cb): /home/vscode/bgow-scratch/evidence/BGOW-001.81/2/manager/candidate-scope.json, official-gates.json and gate-evidence-bindings.json. Scope/shape, one make verify and git diff --check A2 C2 passed. The aggregate includes the required foundation, sealed workload and repository gates; its log directly records all six new foundationTest tasks and BUILD SUCCESSFUL. Log SHA256 dc38cbd31480104887f5fb297fa7f7d3d756f6e3770fd911df5ffef419be4ed3. Bindings record command arguments, candidate tree, environment/toolchain identity, times, exits and log digests. No successful evidence transferred from an older SHA. A2 checkpoint validation passed.

Fresh independent Claude Opus5 high review: /home/vscode/bgow-scratch/evidence/BGOW-001.81/2/review/bgow-81-candidate-review-c2/report.md, SHA256 3e59f32d8ca007e3243c7c8640f787f0d7f2a0819ef55c87f5061736c6981278; clarification triage-n2-n4-n5.md, SHA256 9647bd7037c69651e686447c47dc8905562255929d8c83aaade041678d5fd58f. Final PASS: zero blocking, four residual nonblocking findings; original N5 withdrawn. Independent checks included registry/smoke/compose,381build+42release tests, focused Kotlin checks and intended-site causal control/mutation pairs. No named-test loss or weaker replacement property. Implementer SUMMARY.md/commands/proofs remain under /home/vscode/bgow-scratch/evidence/BGOW-001.81/2/bgow-81-implementation-a2/. Procedural engineering acceptance, not certification or production approval.

All findings and limitations retained:
- N1: the worker actor-admission mutation failed compilation and is NOT guard evidence. The reviewer supplied a compiling mutation with passing control and the intended assertion failure; use its review-proofs/rv logs. Future proof drivers must distinguish compiler failure from the required refusal.
- N2: unused PublicationRefusal.WRONG_NAMESPACE is hygiene on output with no current production consumer. Composition-specific enum/reason closure is preserved; actual catalogue NAMESPACE_REUSE and adapter WRONG_NAMESPACE refusals are exercised. BGOW-001.134 must assess its own declared namespace boundary when wiring services/trust-publication/FullTrustPublication; no safety claim follows from the unused constant.
- N3: catalogueActive is a no-op helper parameter in both composition tests; selection-driven registry and positive E2E proof remain effective. Retained hygiene for later owners of those exact paths (.115/.123/.126), no acceptance repair required.
- N4: the parent-row mutation oracle name and worker narrative are overbroad. Proof covers removal and specific integrity failures, not arbitrary self-consistent edits to all45 trusted parent rows; canon identity cross-check is partial. FULL-delta refusal cases are proved; parent exactness here is actual byte identity. Do not claim general parent-catalogue tamper detection or invent a guard against an actor already able to rewrite trusted repository code.
- N5 withdrawn: teardown profile/overlay strings are required constants of the inherited generated schema; FULL-derived purge rows are correct. Any later schema-profile change belongs to its declared contract producer, not this candidate.
- BGOW-001.144 C6-N1 remains retained: the present-anywhere source-literal oracle may admit an inert constant decoy. No site-bound/tamper-proof claim is made. Required actual-behaviour/topology regressions and causal probes passed.

Manager judgements: J1 accepts separately bound owner/actor/purpose/namespace per logical leaf; both membership RPs retain canonical SVC-VERIFIER ownership, without inventing distinct canonical component owners. Cross-actor/purpose reuse is refused. J2 confirms .119 explicitly owns WAL-032/ACC-050 and the accepted payment JAR leaf; E2E absence remains proved. J3 accepts the concrete catalogue/trust handoff here; .103/.115 later consume it under their committed typed OPS-KEYS custody clauses, and that future execution is not claimed complete.

Successor constraints:
- .103/.115 consume catalogue-full-v1.json and selection-aware KeyCatalogue via their typed broker paths, preserve issuer/status/actor keys and namespaces and never generate an ad hoc signer. .119 consumes the TS12 payment actor leaf. .134 wires selected trust publication under the existing nine roots, retaining RP-access-chain versus signed issuer/status-history separation.
- .82/.130 extend the six accepted foundation registrations without replacing actual lock consumption. .148 derives the35 active dossiers. .45 accepts real artifacts against the derived unit/component map; the current22rows/22families are derived output, not a frozen future ceiling.
- .115/.123 own their committed attestation profile-conditioning closure before introducing functional catalogue/generic/age seams; current scenario absence assertions remain. .121 retains onboarding matching-seam ownership.
- Before .86 activation its own plan must absorb .144's extra IP/URI/email/wildcard SAN and non-ASCII ordering refusals. .85 still owns real CoreDNS image-byte binding. No transport-lock runtime qualification, Apple qualification or human demo was accepted here. No finding discarded.
````

Planning-review F1 disposition: BGOW-001.160 provides the explicit historical-contract-preserving empty-commit revalidation mode before this task. All AC/DoD and source scope are unchanged; every current verification and independent review is fresh. No source mutation is allowed in this mode.

Previous final summary:
Attempt: 3
Assigned base: 020e085962b23580502018c0356bbfe8c03dbc0c
Candidate commit: 6c5e8733613cc94a250a36be06e2201cdc11559a
Reviewed candidate: 6c5e8733613cc94a250a36be06e2201cdc11559a
Review verdict: PASS
Verification result: PASS
Integration commit: 6c5e8733613cc94a250a36be06e2201cdc11559a

Fresh revalidation of every current obligation; distinct empty sole-child commit, no source or test changes. Both trees are 3de278347107d496f38f9f278b60fb86d79709c2. Historical Done bc2872b6724edc99170f74548c661a3e75f457e1 and accepted source bb1586ac6af6cbabde8610ba38c8e06d6ff92ec4 establish eligibility only; no historical acceptance is reused. Canonical maintenance 3ef9bf8510ffca34a5c8013e5b84bd6e2506f096 and accepted .144/.160 are incorporated.

Evidence environment: container fa2385b377cb, /home/vscode/bgow-scratch/evidence/BGOW-001.81/3/. Worker bgow-81-revalidation-codex-a3 and fresh independent reviewer bgow-81-candidate-review-codex-a3 both actually used gpt-5.6-sol/high, verified by AgentWorkers status under the temporary user authorization ending 2026-09-23T08:00Z. Reviewer FINAL-REVIEW.md SHA256 481997a2936abda03984e948021be7cea449434f72d4e98c49e76e32528ecddd: all 15 AC satisfied, zero blocking, four retained non-blocking observations and one accepted limitation, no new findings. Root read the complete report and worker packet before acceptance; all below are retained.

Manager fresh scope gate passed. Official make verify completed 2026-09-22T14:09:09Z, exit 0, log SHA256 d9e17b0d9352ea74f5ffab0a2995ad926e63e6d9a0892c4f25d9c104e04571b4; git diff --check passed. Official record SHA256 93d88c102315a54d9d74b6c2d8ef8e33f3684ff86b94d7c89dbc42925a0a46ad binds exact source, config, submodules, image and unchanged main/candidate. Sealed image bgow-build-foundation:f61cb43a3b491e29fbb0fa71, ID/manifest sha256:7f0604685f4f972dfc0ac843d28905f984ffbf062cfea6f8bd49790da036de73. Gate includes 239 automation, 394 build and 42 release tests, sealed build, synthetic controls and reproducibility. Fresh reviewer independently ran 20 Python controls and 24 Kotlin tasks including actual four-actor access, trust publication and causal mutation checks. Failed reviewer harness invocations remain in the report and are excluded from acceptance.

Current proof: registry39/35/4 with 35 real consuming paths; six admitted buildable roots; FULL/E2E fixed rows52/53; FULL22 artifacts/22 families; E2E21/20 preserved; FULL45 inherited plus7 implementation key rows, four distinct actor leaves, nine unchanged roots and no new roots. All 979 test identifiers and 140 tracked test objects are preserved exactly. Positive selection and independent relevant refusal controls passed.

N1 disposition: the old compilation-failing actor mutant is not guard evidence; only compiling current runtime controls are credited. N2: PublicationRefusal.WRONG_NAMESPACE is declaration-only; present adapter/catalogue namespace boundaries pass. No safety assertion depends on that unused enum. BGOW-001.134 must assess its own trust-publication consumer boundary when wiring services/trust-publication. N3: catalogueActive remains a no-op composition-test helper parameter; selection authority and drift refusals work independently. Retain this Final Summary as the hygiene finding's durable home for the next owner editing those tests; no current acceptance repair is required. N4: parent-row proof covers removal, specific integrity failures and exact byte identity, not coordinated rewriting of trusted repository code. That stronger threat claim is not made. L1: the present-anywhere status source-literal oracle can admit an inert decoy; it is neither site-bound nor tamper-proof. Required behavior and independent causal controls pass; limitation unchanged and accepted. No dropped finding or claimed certification/production qualification.

Successor BGOW-001.82 attempt2: preserve delivered registry/topology, six buildable roots, actual lock consumption, parent E2E behavior and every accepted selected-FULL control-plan/schema/predicate/evaluator/vector/execution-contract byte against its newly assigned base. AC9 requires literal byte identity, not semantic normalization or regeneration. .82 owns pinned Android37.0/JDK21/AGP/Compose/native adoption and hermetic SDK/KVM closure within its reviewed 14-path scope, including two positive-fixture paths; rederive its foundation reproducibility manifest and only the run-result hash when the contract requires. No historical SDK/emulator probe transfers current PASS. Human surface confirmation remains with the named later Tier A owners.
`````
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 4
Assigned base: a9a94edcbf2ee224735246ffd0bd060b27bd7ee2
Candidate commit: abb5d30d2bbf7d909e508c3714c739522655c320
Reviewed candidate: abb5d30d2bbf7d909e508c3714c739522655c320
Review verdict: PASS
Verification result: PASS
Integration commit: abb5d30d2bbf7d909e508c3714c739522655c320
Deferred human-demo ACs: #9

The fresh exact-C revalidation passed all engineering obligations on current canonical inputs. The empty revalidation commit changes no source or tests. AC #9 remains unchecked for the human-run Tier A demonstration and reviewer confirmation; the task is Demo Pending so ordinary engineering may continue. ACs #1–8 and #10–15 and all three DoD items are checked.

The single `tools/dx.sh make verify` run exited 0 from 2026-09-28 20:44:07 to 22:01:44 UTC. Log: `/home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow-162-implementation-opus55-a1/logs/167-exact-c-make-verify.log`, SHA-256 `6261befa4c16d58e0c3932e2cb57f9620241710e12479678d5a8e2280e57b54c`. Post-gate `git diff --check` passed. Worker evidence summary: `/home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow-162-implementation-opus55-a1/SUMMARY.md`.

Independent review: `/home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow81_c4_review/REVIEW.md`, SHA-256 `dd861127de4d6b9947a9cb6e9aada8200a12bbdfc50a5dc8f622046d0af8549d`. Four retained NON-BLOCKING findings repeat prior areas: N1 actor-mutation proof quality; N2 unused publication refusal constant; N3 no-op composition helper; N4 parent-row proof scope. L1 remains the accepted inert-source-literal limitation. None blocks this unchanged candidate; no stronger claim is made.

The gate preserved the 10 GiB reserve: free space was 25,726,251,008 B before, 20,993,658,880 B minimum and 21,231,398,912 B after. Source images and named volumes were preserved; cleanup used only unused regular cache in the old BGOW builder. Recovery locator and 150-entry hash manifest: `/home/user/bgow-scratch/evidence/BGOW-001.81/4/bgow-162-implementation-opus55-a1/ENVIRONMENT-RECOVERY.md` and `EVIDENCE-HASHES.json`.

Successor constraints: BGOW-001.82 and BGOW-001.130 preserve the six accepted buildable foundation registrations and actual native-lock consumption; .82 owns pinned Android/JDK adoption and .130 extends the remaining Android/npm configuration. BGOW-001.148 derives the 35 active dossiers; BGOW-001.45 consumes the derived artifact/component map.
<!-- SECTION:FINAL_SUMMARY:END -->
