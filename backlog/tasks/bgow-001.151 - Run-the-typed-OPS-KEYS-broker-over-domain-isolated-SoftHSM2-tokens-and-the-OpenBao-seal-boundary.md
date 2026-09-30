---
id: BGOW-001.151
title: >-
  Run the typed OPS-KEYS broker over domain-isolated SoftHSM2 tokens and the
  OpenBao seal boundary
status: Rework
assignee:
  - '@bgow-151-implementation-sonnet55-a7'
created_date: '2026-09-11 06:35'
updated_date: '2026-09-30 22:55'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.63
  - BGOW-001.70
  - BGOW-001.166
references:
  - docs/components/ops-keys.md
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
  - baseline/versions.lock
  - docs/requirements/acceptance-criteria.md
  - docs/components/ops-iam.md
  - docs/components/ops-platform.md
modified_files:
  - infra/key-management
  - infra/iam/compose.yaml
  - infra/iam/spire
  - infra/iam/spire-keymanager
  - go.work.sum
parent_task_id: BGOW-001
type: task
ordinal: 83500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the key-broker execution unit runs over digest-pinned, domain-isolated SoftHSM2 tokens as the sole general PKCS#11 caller, with the transport-edge token and the OpenBao seal boundary exactly as OPS-KEYS requires; applications reach keys only through the typed remote broker API, and all nine key-provider runtime tests and 26 producer-independent live provider subresults run against real broker, SoftHSM2, OpenBao and task-local edge boundaries. The same pinned broker image also implements the complete authenticated temporal-input, history, cutover and final-seal capability for seven producer-dependent rows; their live provider results remain explicitly pending until the real .86 signed bootstrap and later artefacts exist. The 33 canonical names/order and their exact later owner sets stay intact; consumer results are PENDING_CONSUMER until their listed owner accepts a live causal result, and BGOW-001.45 refuses incomplete registry closure before engineering acceptance.
requirement_ids: SRV-013; SRV-030; SEC-001; OPS-001; SUP-001
acceptance_ids: ACC-013; ACC-038; ACC-041; ACC-058
contract_ids: CTR-036; CTR-021
component_ids: OPS-KEYS; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The key-broker execution unit (release artifact oci-key-broker) runs as an OCI image under the WP-10 OCI rules and is the sole general PKCS#11 caller. It loads the digest-pinned SoftHSM2 module and holds isolated token profiles for every canonical non-seal domain and for the distinct application/identity, projection, release, transparency-log, three witness and evidence broker domains. Every key is generated from the OS CSPRNG with CKA_EXTRACTABLE=false and has no backup, export or fallback. The transport-tls-edge single-key token and its PIN, delivered 0600 on tmpfs, serve only the BGOW-001.86 edge for TLS 1.3 CertificateVerify. The openbao-seal token is reachable only by the digest-pinned OpenBao 2.6.x through the pinned PKCS#11 plugin, for auto-unseal and wrapping only; a one-use run-scoped manager initializer is destroyed after use, and the placeholder OpenBao binding in infra/iam/compose.yaml is replaced or removed. The manager-side steps - the run-scoped 256-bit OS-CSPRNG seal PIN, the one-use initializer and the 0600 tmpfs secret delivery - are delivered as OPS-KEYS artefacts inside this task's declared paths and driven by this task's own smoke drive; BGOW-001.86 wires them into the WP-10 platform lifecycle, and this task writes no scripts/platform path.
- [ ] #2 Applications reach keys only through a typed remote API: opaque key-ID sign, MAC, decrypt and key-agreement operations over mTLS whose authorization is bound to the verified workload identity accepted in BGOW-001.63. A typed remote client exposes the existing opaque operation interface, and both it and the existing in-process key-material implementation (at c1cf4ea9, bg.openwallet.infra.keys.TypedKeyBroker) implement one extracted opaque operation interface. The interface, its value types and the remote client form a deployable client closure that contains no in-process key-material class; the key-broker unit's image and every class reachable from its entry point exclude the in-process implementation, the remote client never falls back to it, and a test proves both. A guard in this task's declared paths fails if any registered component other than OPS-KEYS gains a main-source or compiled main-class reference to the in-process implementation beyond the six consumers that hold one at c1cf4ea9: ADP-RP-ACCESS-CA, OPS-EVIDENCE, SVC-RPREG, SVC-STATUS, SVC-TRUST and SVC-VAL. This task migrates no consumer: BGOW-001.134 migrates SVC-STATUS, SVC-TRUST and SVC-VAL, BGOW-001.135 migrates SVC-RPREG and ADP-RP-ACCESS-CA, BGOW-001.153 migrates OPS-EVIDENCE, and BGOW-001.87 enforces that no deployable unit contains or reaches the in-process implementation; test source sets and non-deployable integration harnesses may keep using it. A change this task needs outside its declared paths blocks the task with the exact path named before any write.
- [ ] #3 All nine synthetic-key-provider-v1 runtime_test_registry entries run against the real running broker, SoftHSM2 tokens, OpenBao and task-local edge signer, as their exact names require. Keep all 33 canonical negative_oracle_registry names/order and exact later-consumer owner sets in the reviewed Plan matrix. Before this task is accepted, emit candidate-bound live PASS provider subresults for the 26 producer-independent rows, each with attempted escape or positive partition/key-history precondition, expected and actual refusal or observation, content digest, real image and run/profile. A missing, failed, partial, simulated or wrong-reason result among the 26 blocks this task. For exactly rows #05, #06, #08, #18, #20, #28 and #29 emit candidate-bound PENDING_PRODUCER records naming the real missing authenticated input and later live provider owner; do not label those seven live provider PASS. Their broker implementation is nevertheless complete in this task: expose a typed, authenticated normal-SPIFFE interface that durably binds a verified .86 bootstrap JWS and immutable run/profile/root/lock horizon, independently authenticated artefact/key-version/reference maximum-expiry inputs, monotonic ordinary and indefinite release verification-history retention, sequence-zero NEXT prepublication and exact run_start+24h zero-overlap cutover, and exact-time purpose/version-limited final status/trust/time operation followed by durable final private-use seal. Missing, foreign, unverified, replayed, stale or inconsistent inputs fail closed without state advancement; restart preserves each accepted state. The narrow pre-run manager route, available only after the restricted SPIRE-bootstrap credential is destroyed and normal-SPIFFE identity exists, accepts the manager-selected immutable prospective triple before keys/certificates, supports the later exact .85 transport root/edge setup, stages initial CURRENT/zero-NEXT keys and immutable RP-registry/PID-status/trusted-time sequence-zero digests, and performs the one-use bootstrap signature needed to create the JWS. It must not authorize ordinary traffic, NEXT private signing, cutover, final status operation or reference deletion before the JWS is durably written, signature/root/lock/run/profile/horizon verified and the bootstrap private object destroyed/terminal-retired; only then may the sole trust NEXT be staged and the initial trust projection issued at exact run_start. Prove each positive broker transition and its causal negative, durability and reinitialize behavior with task-owned contract tests; explicitly label any controlled test JWS/reference/clock as NON_LIVE_CONTRACT_ONLY, never one of the seven live provider results. A refuse-everything implementation or missing later-input API blocks this task. A row with no later consumer owner becomes LIVE_PASS only when its complete causal refusal is proven here; other rows remain PENDING_CONSUMER until every listed owner accepts its own distinct live result. Hand the nine runtime results, 26 live provider results, seven pending records and contract-test receipts, the exact 33-row matrix and OpenBao/provider image pull receipts to .85/.45, bound to exact candidate, registry manifest, config and layer digests. .85 binds the partial manifest without certifying pending rows; .134 and .45 complete the seven live provider results, and .45 closes all 33 rows before engineering acceptance. For the SPIRE KeyManager plugin dependency closure only, this task may change `infra/iam/spire-keymanager/go.mod`, its OPS-IAM-registered native lock `infra/iam/spire-keymanager/go.sum`, and the OPS-IAM-registered root lock `go.work.sum`, as needed to resolve and verify that module in the root Go workspace. Every changed dependency and added checksum must be supported by the resolved closure and candidate-bound workspace verification. Preserve every checksum row present at the task base in both sum files; do not remove or change unrelated rows, module metadata, locks, or pins. This task must not write `infra/key-management/locks/synthetic-key-provider-v1.lock.json`, which BGOW-001.85 owns.
- [ ] #4 The task declares its token, OpenBao and broker-state teardown surfaces for the BGOW-001.148 inventory, and a token, unseal material or broker state surviving teardown fails the drive. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 A human executes an opaque key-ID signing request through the running broker over mTLS, a refused wrong-workload request and an inspection of the SoftHSM2 tokens and the OpenBao seal showing no exportable key in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The early live startup follows the canonical order: manager seal-token initialization, OpenBao, OPS-KEYS restricted bootstrap mode, pinned SPIRE through the project Go KeyManager plugin and the first broker SVID, then atomic destruction of the run/profile/audience-bound bootstrap credential and disablement of its endpoint before any realm, transport or run-bootstrap operation. The credential permits only spire-upstream-ca CA operations; normal typed operations use verified SPIFFE mTLS. Real positive and missing, expired, revoked or reused bootstrap-credential refusals prove this boundary, with no file, in-process, direct-SPIRE-PKCS11 or workload-socket fallback. All existing normal-operation runtime tests, negatives and teardown acceptance remain mandatory before engineering completion.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Package the existing typed broker as the key-broker OCI unit over digest-pinned SoftHSM2 with one isolated token profile per canonical domain, wire the transport-edge token and the OpenBao seal boundary exactly as OPS-KEYS requires, and add a typed mTLS client bound to the verified workload identity beside the unchanged in-process implementation; the packaging tasks migrate their consumers and BGOW-001.87 enforces the global no-in-process-key-material invariant. Execute all nine real key-provider runtime entries and the 26 producer-independent live provider negative subresults; hand their content-addressed PASS records, the seven explicit PENDING_PRODUCER records, complete temporal-input contract-test receipts and pull receipts to BGOW-001.85; for the SPIRE KeyManager plugin only, resolve its dependency closure in the root Go workspace and change `infra/iam/spire-keymanager/go.mod`, its registered native lock `infra/iam/spire-keymanager/go.sum`, and root `go.work.sum` only as required by that closure. Preserve all checksum rows present at the task base; add only closure-required checksums and do not remove or alter unrelated rows, module metadata, locks, or pins. Retain the resolved module graph and checksum delta as candidate-bound task evidence alongside the existing `make verify` receipt. Do not write `infra/key-management/locks/synthetic-key-provider-v1.lock.json`; BGOW-001.85 owns that implementation lock. The manager-side seal steps stay in this task's own root for BGOW-001.86 to wire into the platform lifecycle; any required change outside scope stops the task with the exact path named.

Selected-profile catalogue: the broker unit, its OCI image and its token/domain provisioning load the key catalogue of the selected execution profile, not only the parent. A SYNTHETIC_E2E_V1-selected start loads exactly the parent `infra/key-management/catalogue.json` and no FULL row. A SYNTHETIC_FULL_V1-selected start loads that parent plus the accepted BGOW-001.81 `infra/key-management/catalogue-full-v1.json` additions through the existing selection-aware `KeyCatalogue` (`KeySelection.SYNTHETIC_FULL_V1`): the seven added key rows (`membership-credential-signer`, `membership-status-signer`, `provider-status-signer`, `browser-intermediary-request-signer`, `membership-rp-a-request-signer`, `membership-rp-b-request-signer`, `payment-rp-request-signer`) and their seven artefact-binding additions, each added key in its own isolated domain and SoftHSM2 token with the same OS-CSPRNG generation, CKA_EXTRACTABLE=false, no backup, export or fallback, and typed purpose/owner rules as every parent key. The running broker, the image and the token provisioning deliver that selection; the runtime-inventory projection and the runtime tests enumerate the selected rows. An absent, extra, unknown or cross-purpose FULL row, and any FULL row under an E2E-selected start, is refused. BGOW-001.103, BGOW-001.115, BGOW-001.117, BGOW-001.119 and BGOW-001.139 consume these rows only through the typed broker and add no broker path; `infra/key-management/locks/synthetic-key-provider-v1.lock.json`, including any catalogue-digest binding, remains BGOW-001.85's.

Deliver the early live identity producer needed by this task's own ordinary typed-operation smoke: manager seal-token initialization, pinned OpenBao, the broker's restricted bootstrap mode, and pinned SPIRE server/agent through the project Go KeyManager plugin in infra/iam/spire and infra/iam/spire-keymanager. The run/profile/audience-bound one-use credential authorizes only spire-upstream-ca CA operations; after the first broker SVID, atomically destroy it and disable the bootstrap endpoint. Then execute normal broker operations only over verified SPIFFE mTLS. Resolve and retain exact SPIRE image/plugin source, pull and build provenance for BGOW-001.152 to consume. This is a real producer implementation, not a claim that the existing IAM scaffolds or in-process G2 material supply it.

Complete the pinned broker's typed normal-SPIFFE temporal-input API in this task's declared paths, not as later .134/.45 source work. After the restricted SPIRE bootstrap credential is destroyed, a narrow manager pre-run route accepts the manager-selected immutable prospective triple before any run key/certificate, supports later .85 transport root/edge setup, stages initial CURRENT and zero NEXT plus immutable RP-registry/PID-status/trusted-time sequence-zero digests, and performs the one-use bootstrap signature; no ordinary traffic or temporal authority follows from that unsigned preparation. After .86 durably writes the canonical JWS, the broker verifies its exact bootstrap signature, independent SPKI/root/lock, run/profile and generated_at<run_start<expires_at bounds, terminal-retires the bootstrap private object and accepts only the matching signed horizon; only then stage the sole trust NEXT and issue initial trust projection sequence zero at exact run_start. Define and implement durable authenticated artefact/key-version/reference ingestion, monotonic maximum referenced expiry, indefinite release public history, NEXT prepublication, exact +24h zero-overlap cutover, and one-shot exact-teardown status/trust/time signer authorization followed by a durable final seal. Guard every transition by verified inputs and the applicable authenticated time source; reject missing/foreign/replayed/inconsistent inputs without advancing state. Ordinary permitted CURRENT operations, valid reference retention, valid NEXT staging/activation and valid final one-shot operation must each be positively possible through the interface. Task-owned tests exercise these positives, causally distinct refusals and restart/reinitialize using explicitly NON_LIVE_CONTRACT_ONLY inputs. They prove implementation capability, not the seven producer-bound live results; no fixture JWS/clock/reference may be reported as a canonical provider PASS. #28/#29 broker authorization/seal checks are distinct from .134's service-level final-set CAS, publication, replay and allocation/issuance checks.

Before this task is accepted, run all nine provider runtime-test entries, all 26 producer-independent live provider subresults and the seven complete positive/negative non-live temporal contract checks in the exact matrix below, including pinned edge TLS 1.3 signing and separate missing-PIN/provider/token/key refusals under infra/key-management. Preserve the focused attempt-3 receipts only as diagnostic provenance until candidate-bound results succeed. Bootstrap-only success cannot defer normal-SVID mTLS, wrong-workload refusal, provider, key-agreement/MAC/decrypt, nonce/lifecycle, partition or task-local teardown failures. Hand the real runtime/pull receipts and typed operation interface to BGOW-001.85 and the early SPIRE/KeyManager producer to BGOW-001.152. Later owners receive the seven exact pending live provider obligations and all exact pending consumer obligations in this matrix; they cannot borrow a `.151` subresult as whole-oracle PASS. No scripts/platform edit or demo-domain service acceptance is claimed here.

The exact inherited negative-oracle owner/subresult matrix below is part of this reviewed task contract. The row number and full name are the canonical `baseline/test-profiles/onboarding-synthetic-v1.yaml` order. The 26 producer-independent rows require the listed live `.151` provider subresult. Rows #05/#06/#08/#18/#20/#28/#29 require a complete `.151` broker capability and NON_LIVE_CONTRACT_ONLY positive/negative tests, but their real producer-bound provider result is PENDING_PRODUCER until the explicitly named later owner accepts it. `none` in the unchanged consumer-owner column means the provider result completes the whole oracle. Each later consumer ID requires a separate accepted causal consumer subresult before that task may pass its own engineering AC. No row may be reassigned or omitted by an evidence producer without a new reviewed task-plan correction.

| # | Exact canonical negative oracle | Mandatory .151 live provider result OR complete capability + pending live provider owner | Required later consumer owner(s) |
|---:|---|---|---|
| 01 | `UNBOUND_OR_MISMATCHED_ARTEFACT_KEY_REFERENCE_REJECTED` | catalogue/key-ID/purpose refusal | BGOW-001.45 |
| 02 | `UNKNOWN_KEY_CLASS_OWNER_OR_DOMAIN_REJECTED` | catalogue admission and broker namespace | none |
| 03 | `TRANSPORT_TLS_EDGE_BROKER_BOUNDARY_OR_NON_EDGE_DIRECT_PKCS11_BOUNDARY_REJECTED` | isolated edge signer and other-token ACL | BGOW-001.86 |
| 04 | `SHARED_WITNESS_IDENTITY_POLICY_CONTROL_OR_ADMIN_DOMAIN_REJECTED` | three separate token/private-object/broker-domain refusals | BGOW-001.153,BGOW-001.156 |
| 05 | `VERIFICATION_MATERIAL_REMOVED_BEFORE_MAX_REFERENCED_ARTEFACT_EXPIRY_REJECTED` | complete authenticated max-reference-expiry ingestion/retention API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134 | BGOW-001.134,BGOW-001.45 |
| 06 | `RELEASE_VERIFICATION_HISTORY_DELETION_REJECTED` | complete indefinite release public-history retention/refusal API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.45 | BGOW-001.45 |
| 07 | `STABLE_ARTEFACT_ID_USED_AS_JOSE_KID_REJECTED` | distinct logical/version IDs exposed by broker | BGOW-001.134,BGOW-001.45 |
| 08 | `UNKNOWN_NOT_PREPUBLISHED_OR_NON_CURRENT_SIGNING_KEY_VERSION_REJECTED` | complete verified NEXT prepublication/CURRENT-only private-sign API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134 | BGOW-001.134,BGOW-001.45 |
| 09 | `WRONG_ARTEFACT_ID_AND_DSSE_PAYLOAD_TYPE_PAIR_REJECTED` | exact key/artefact binding inventory | BGOW-001.153,BGOW-001.45 |
| 10 | `BOOTSTRAP_SPKI_DIGEST_SIGNATURE_OR_RELEASE_BINDING_MISMATCH_REJECTED` | one-use bootstrap key and SPKI projection | BGOW-001.86,BGOW-001.45 |
| 11 | `RUNTIME_INVENTORY_PROJECTION_DRIFT_REJECTED` | key catalogue versus actual SoftHSM token inventory | BGOW-001.156 |
| 12 | `AMBIGUOUS_OR_EXCESS_DECRYPT_OVERLAP_REJECTED` | broker symmetric version policy | none |
| 13 | `PLAINTEXT_OR_PRIVATE_EXPORT_REJECTED` | remote API and CKA_EXTRACTABLE=false | none |
| 14 | `WRONG_CALLER_PURPOSE_DOMAIN_OR_TOKEN_REJECTED` | verified SVID mTLS authorization | none |
| 15 | `DUPLICATE_PUBLIC_KEY_ACROSS_PURPOSES_REJECTED` | real key generation and inventory uniqueness | none |
| 16 | `DETERMINISTIC_RUNTIME_KEY_MATERIAL_REJECTED` | OS-CSPRNG generation and reseed | none |
| 17 | `AES_GCM_NONCE_REUSE_REJECTED` | typed AES-GCM operation/state | none |
| 18 | `DISABLED_EXPIRED_REVOKED_OR_DESTROYED_KEY_REJECTED` | complete authenticated expiry plus disabled/revoked/destroyed/final-seal refusal API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134 | BGOW-001.134 |
| 19 | `ROTATION_WITHOUT_DISTINCT_APPROVAL_REJECTED` | broker must reject unapproved activation | BGOW-001.153,BGOW-001.156 |
| 20 | `OLD_KEY_SIGNING_AFTER_CUTOVER_REJECTED` | complete verified exact +24h zero-overlap cutover API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134 | BGOW-001.134,BGOW-001.156 |
| 21 | `DECRYPT_AFTER_BOUNDED_OVERLAP_REJECTED` | broker decrypt lifetime | none |
| 22 | `RESTORE_OR_PROVIDER_FALLBACK_REJECTED` | provider outage/restart/restore no fallback | BGOW-001.156 |
| 23 | `DIRECT_APPLICATION_OR_WRAPPER_PKCS11_ACCESS_REJECTED` | client image/class closure and hostile wrapper | BGOW-001.156 |
| 24 | `OPENBAO_PLUGIN_GENERAL_SIGNING_ROUTE_REJECTED` | pinned plugin seal-only path | none |
| 25 | `SEAL_INITIALIZER_OR_PLUGIN_TOKEN_PARTITION_ESCAPE_REJECTED` | one-use initializer/plugin/broker partitions | none |
| 26 | `SEAL_PIN_PERSISTENCE_EXPOSURE_OR_NON_0600_TMPFS_DELIVERY_REJECTED` | seal artefact/smoke mount refusal | BGOW-001.86 |
| 27 | `MISSING_WRONG_OR_LOST_SEAL_PIN_REQUIRES_WHOLE_RUN_REBUILD` | OpenBao wrong/missing/lost PIN refusal | BGOW-001.86 |
| 28 | `FINAL_STATUS_TOMBSTONE_MISSING_LATE_RESIGNED_OR_NONIDENTICAL_REJECTED` | complete exact-time status signer purpose/version/final-use authorization API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134; service final-set CAS/replay is separate consumer proof | BGOW-001.134,BGOW-001.156 |
| 29 | `POST_TEARDOWN_STATUS_SIGN_ALLOCATE_ISSUE_OR_REACTIVATE_REJECTED` | complete durable final signer seal and post-final private-use refusal API and non-live positive/refusal tests; PENDING_PRODUCER live provider result: BGOW-001.134; service allocation/issuance/reactivation is separate consumer proof | BGOW-001.134,BGOW-001.156 |
| 30 | `PROJECT_EXTERNAL_C2SP_KEY_OR_PRIVATE_OBJECT_REUSE_REJECTED` | six distinct project/external signer objects in three tokens | BGOW-001.134 |
| 31 | `WRONG_C2SP_KEY_NAME_TYPE_KEY_ID_VERSION_OR_TIMESTAMP_REJECTED` | C2SP key class/ID/version inventory and signing | BGOW-001.134,BGOW-001.45 |
| 32 | `FEWER_THAN_TWO_VALID_WITNESS_DOMAINS_BLOCKS_RELEASE` | three live broker witness signers/partitions only | BGOW-001.45 |
| 33 | `SYNTHETIC_KEY_OR_ROOT_IN_NON_SYNTHETIC_PROFILE_REJECTED` | provider selected-profile startup refusal | BGOW-001.45 |
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded attempt 1 history — preserved verbatim:
`````text

Attempt: 1
Worker branch: codex/bgow-001-151-attempt-1
Verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C

Attempt 1. Manager implements locally in isolated branch codex/bgow-001-151-attempt-1; only independent reviewer is Codex 6 Sol Max. Before work, current infra/key-management has the in-process JCA TypedKeyBroker, catalogue, workload SVID policy and G1 lock admission, but no deployable PKCS#11 broker or Dockerfile. infra/iam/compose.yaml still contains a placeholder OpenBao service. These observations require verification against the exact base.

Verification: task-owned live SoftHSM2/OpenBao/mTLS smoke and all nine runtime tests plus exact negative-oracle registry; existing OPS-KEYS tests with no lost names; make verify on exact candidate; git diff --check; independent exact-C review. Resolve image/module/plugin digests and retain content-addressed receipts outside the source candidate. Check free disk before pulls/builds and keep at least 10 GiB beyond estimated peak.

Scope is only infra/key-management and infra/iam/compose.yaml. No consumer migration and no implementation lock in this task. If a required change falls outside scope, stop before writing that path and record the exact blocker.

Recovery 2026-09-26: no candidate commit or acceptance exists for the interrupted first attempt. Uncommitted source remains preserved in .worktrees/bgow-001-151-a1 and must be reassessed and adopted against a fresh active checkpoint only after the current recovery plan passes independent review. Claude Opus 5.5 xhigh is selected for resumed implementation; its Agent Workers access currently fails with revoked OAuth authentication. This note is not verification evidence.
`````

Superseded attempt: 2
Superseded worker branch: codex/bgow-001-151-attempt-2
Superseded verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/2/crcp-phase-a/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: 3725359fba134d6aa1c34f8da62317aa129bc9162e658dbd9103562067efc99a

The attempt-2 implementation worktree and receipts remain preserved at `/home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-2` and `/home/user/bgow-scratch/evidence/BGOW-001.151/2/`. Initial pre-work found no known contract blocker, but the later bounded exact-contract diagnosis established that required workspace validation consumes root `go.work.sum`, omitted from the prior scope. No candidate C or full task gate was produced. The focused diagnosis could not run its isolated Go test because the container has no Go binary (exit 127), and it performed no toolchain pull. See `/home/user/bgow-scratch/evidence/BGOW-001.151/2/bgow151_continue/READONLY-CONTRACT-DIAGNOSIS.json` (SHA-256 `ff0f242c17a5d06973923433f819df2cdef9079ea12279b45733d05e99343d8d`). The next activation remains attempt 3 after the consolidated plan P passes its required validation and independent review; prepare a fresh CRCP Phase A against that committed contract.

Plan REWORK — B1 (registered module checksum lock omitted by plan), exact P `3a82e7c736967de386d0bed3578b8da241bcbd29`; the review found `infra/iam/spire-keymanager/go.sum` missing from the permitted SPIRE dependency-closure checksums and found the prior nine-row `go.work.sum` deletion unproven. Review: `/home/user/bgow-scratch/evidence/BGOW-001.151/plan-3/bgow151_plan_review/REVIEW.md`, SHA-256 `43be9acfccfa0a72cbbfb48e1e3213ae8f84cf352c04ae88d6fa3c079e9ee6a`. Attempt-2 worktree and receipts remain preserved under `.worktrees/bgow-001.151-attempt-2` and `/home/user/bgow-scratch/evidence/BGOW-001.151/2/`.

Superseded attempt: 3 (contract correction before candidate; WIP and evidence retained)
Superseded worker branch: codex/bgow-001-151-attempt-3
Superseded verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/3/crcp-phase-a/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: db1a663421de7aafe9095738b9f0899373e01bcc5fdf1ce8390070ecfa42cfa4
Superseded base: e5b484d0e302433a6d5885e9d1531b74792704ef
Contract correction proposal: /home/user/bgow-scratch/evidence/BGOW-001.151/3/contract-triage-2214/REPAIR-PACKET.md

Superseded attempt: 4 (temporal-input plan correction before candidate; WIP and evidence retained)
Superseded worker identity: /root/bgow151_continue (native Codex worker)
Superseded worker branch: codex/bgow-001-151-attempt-4
Superseded verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.151 --base A4 --evidence /home/user/bgow-scratch/evidence/BGOW-001.151/4/bgow151_continue; infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A4 --candidate C4
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/4/bgow151_contract_triage/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: afdb71da1145112037e410b1b16cdb15e941afd4ed9f72f7b9b0e7f574d180d5
Superseded base: 6a8c5dd693d285b6c6f053f792c915e924e0507d
Superseded candidate: none; no C, exact-candidate aggregate gate or independent C review exists.
Superseded source worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-4
Superseded evidence root: /home/user/bgow-scratch/evidence/BGOW-001.151/4/
Plan correction R2: /home/user/bgow-scratch/evidence/BGOW-001.151/4/temporal-input-route/PROPOSAL-R2.md
Superseded P2 activation condition (fulfilled): Next attempt: 5, only after new clean P validation, independent exact-P PASS, dispatch preflight and fresh TRIGGERED CRCP Phase A.

Superseded attempt: 5 (actor handoff after preserved WIP; no C5)
Superseded worker identity: /root/bgow151_continue (native Codex worker; same source author)
Superseded worker branch: codex/bgow-001-151-attempt-5
Superseded worker worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-5 (container: /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-5)
Superseded verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.151 --base A5 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/5/bgow151_continue; infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.151 --base A5 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/5/bgow151_continue; automation/bin/swarm verify-candidate BGOW-001.151 --base A5 --candidate C5
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/5/bgow151_exact_p_review/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: b622d59b232c1d640dda15801c417ba59dcfe11c0d49b6bb5b43b7af7b02b9cc
Superseded base: 1eb6d3bc98028be71b18ffac28284f04aa6fa590
Superseded candidate: none; no C5, Phase B, full exact-candidate gate or independent C review.
Superseded A5 handoff: /home/user/bgow-scratch/evidence/BGOW-001.151/5/bgow151_continue/A5-RECOVERY-HANDOFF.json
Superseded A5 handoff SHA-256: d259a5f3f126a35af8c9ca4962e6214513eb819f616ba7567ff347cdd3a32457
Superseded A5 WIP manifest: /home/user/bgow-scratch/evidence/BGOW-001.151/5/bgow151_continue/A5-WIP-MANIFEST.tsv
Superseded A5 WIP manifest SHA-256: 7665e8b23cd5d494e478df4271c151205ed630b7ebe0e903e12427a5fe7cd51f
Superseded A5 WIP: 56 dirty source files preserved in the attempt-5 worktree; focused evidence retained, no PASS transfer.

Superseded attempt: 6 (Go module-store scope stop before any acceptance; candidate C8 and all evidence retained)
Superseded worker identity: bgow-151-implementation-opus55-a6 (Agent Workers Claude Opus 5.5 xhigh; host-authenticated local profile)
Superseded worker branch: codex/bgow-001-151-attempt-6
Superseded source worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-6 (container: /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-6)
Superseded verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.151 --base A6 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6; infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.151 --base A6 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6; automation/bin/swarm verify-candidate BGOW-001.151 --base A6 --candidate C6
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/6/bgow151_exact_p_review/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: 5321806d77968ede8b88194e7d51b526be69c26e98dbf0172a3c766e5c6d8a6a
Superseded base: 7450616a124d3a433c7c5d94031e964bceb1c1bb
Superseded candidate: 1ee871e04054f737990b2c0a78319a5454b2e850 (C8, sole commit on A6, tree 922d0a5f7635c2a7c4802661335a38ca5b83e0b4, branch codex/bgow-001-151-attempt-6). Unintegrated: exact-C unit 38/38, five images, smoke and source-security receipts exist; Go module-store provision, make verify, verify-candidate and the independent exact-C review are not passed or not run. No PASS transfers to any later candidate.
Superseded evidence root: /home/user/bgow-scratch/evidence/BGOW-001.151/6/
Go closure scope stop: the Go store repair needs scripts/build/provision-go-dependencies.sh and scripts/build/provision_go_dependencies.py, outside this task's declared scope (receipt /home/user/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6/container-mirror-16/exact-c8-gate/RECEIPT-go-closure.json, SHA-256 68acf8e6ed7b08b9bbbdaaad5df6105233ea95e3ae21bca5809248a910fd0aec). Repair task: BGOW-001.166. Route analysis: /home/user/bgow-scratch/evidence/BGOW-001.151/6/go-store-recovery-plan/GO-RECOVERY-ROUTE.md (SHA-256 36209fab99f54c58046845e87f14c62e5f372f8250cb04315bfec97ddce02084).
Carry into attempt 7: go.work.sum equals go.work.sum.proposed (SHA-256 c1ae3806d5d323f7fe5eba0a0f76a1d8e52e79cb06fab08b44c73eafd8dda4ae; 29 rows, the 12 base rows kept, 17 go.mod rows added, none removed); the frozen C8 diff is re-applied as one new commit on the new checkpoint; every candidate-bound gate reruns on that exact commit.
Superseded P activation condition (fulfilled): Next attempt: 7, only after BGOW-001.166 is Done, new clean P validation, independent exact-P PASS, dispatch preflight and fresh TRIGGERED CRCP Phase A.

Superseded attempt: 7 (aggregate gate failure before acceptance; candidate C9 retained unintegrated with all seals, logs and images)
Superseded worker identity: bgow-151-implementation-sonnet55-a7 (Agent Workers Claude Sonnet 5.5 xhigh; host-authenticated local profile)
Superseded worker branch: codex/bgow-001-151-attempt-7
Superseded source worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-7 (container: /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-7)
Superseded verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.151 --base A7 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/7/bgow-151-implementation-sonnet55-a7; python3 -B /home/vscode/bgow-scratch/evidence/BGOW-001.151/7/dispatch-p-11a4984f/CHECK-C9-PORT.py --base A7 --candidate C9 --declared-wiring WIRING-PATHS; infra/key-management/smoke.sh EVIDENCE C9; make provision-go-dependencies (expect state=provisioned for bgow-b10-go-2e700261af026e1b0832b05a, then state=existing); make verify; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.151 --base A7 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/7/bgow-151-implementation-sonnet55-a7; automation/bin/swarm verify-candidate BGOW-001.151 --base A7 --candidate C9
Superseded execution environment: pinned CLI prefix /home/vscode/bgow-scratch/toolchains/bgow-166-agent-clis/bin first on PATH, VIRTUAL_ENV=/workspaces/bg-open-wallet/.venv, empty DOCKER_CONFIG for pulls and builds (credential helper exits 255); every container command via docker exec -u vscode --workdir <worktree> fa2385b377cb.
Superseded candidate construction: C9 is one non-merge commit directly on A7: (a) the mechanical C8 port (A6..C8 tree delta, 67 paths, C8 1ee871e04054f737990b2c0a78319a5454b2e850), (b) go.work.sum byte-identical to go.work.sum.proposed, (c) the A6 parent-binding literals in infra/key-management/smoke.sh, prepare_registry_manifest.py, registry_smoke.py and emit_registry.py replaced by the real A7 SHA and the word A7 (8 lines, nothing else), (d) the authored FULL-selected catalogue wiring required by the Plan. The wiring paths are declared (WIRING-PATHS, recorded in Phase B), stay inside the declared scope, never touch go.work.sum, infra/iam/spire-keymanager/go.mod|go.sum or the BGOW-001.85 lock, and are checked by CHECK-C9-PORT.py separately from the mechanical port. Nothing transfers from C8 or BGOW-001.166; every candidate-bound gate, the general review and the source-security review rerun on exact C9.
Superseded authored wiring obligations: the broker takes an explicit build/deployment profile selection and refuses to start on a missing or unknown one (no default to the parent; DEC-030 select_at BUILD_AND_DEPLOYMENT, runtime_fallback PROHIBITED) with a causal test; E2E loads exactly the parent and no FULL row; FULL loads the parent plus the seven BGOW-001.81 key rows and seven artefact bindings, each key in its own domain/token; the runtime inventory and runtime tests enumerate the selected rows; absent, extra, unknown or cross-purpose FULL rows are refused; the seven new domains appear in the teardown declaration for BGOW-001.148 and BGOW-001.128; the 33-row registry emission stays independent and the five FULL oracle names are counted only if actually exercised, never as registry rows or live PASS.
Go sum delta: against A7 go.work.sum (11 rows, SHA-256 a583812dcca89132e954cfcd7be6f8d41c221e3db75db62129a1f364f04e79bf) C9 has 29 rows = 11 kept + 18 added (17 go.mod rows and the genproto zip row), none removed; against C8 it adds the 17 go.mod rows. The carried line above, 12 base rows, counts C8 rows.
Go sum proposed: SHA-256 c1ae3806d5d323f7fe5eba0a0f76a1d8e52e79cb06fab08b44c73eafd8dda4ae at /home/vscode/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6/exact-c8-go-fixproof/go.work.sum.proposed (host: /home/user/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6/container-mirror-16/exact-c8-go-fixproof/go.work.sum.proposed). Provision first: manifest 2e700261af026e1b0832b05a3e16ead21b6d34ba23d6deb9bff91327bd954633, 2421 recorded digests over 4806 objects, before make verify.
Superseded reviews carried: exact-P review /home/user/bgow-scratch/evidence/BGOW-001.151/7/current-plan-review-p2/REVIEW.md (SHA-256 db8fa8a77da909e41b8ac9c8edd33d153570b1d0d1d601096144877852cefd42) closed B1 and carries NB-1..NB-12; the heavy gates are admitted stage by stage after a fresh per-stage forecast and the full make verify is not admitted by this checkpoint.
Superseded human demo: AC #5 remains the pending human demo for the single final walkthrough and does not block ordinary engineering; the automated twin runs in smoke.sh.
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/7/dispatch-p-11a4984f/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: f290f0d1dc66b0ee9e2e9abbef22fc1a0341508344abfaebf999bd6d275f88af
Superseded base: f760e1510b4c515f1b76e333721153403cbdf29c
Superseded candidate: d77df226ae9d0bd20a977b3418aa94d2d030e055 (sole commit on A7, tree d9945987e9fdbd2605fafbb35721fe8ac2f1659d, branch codex/bgow-001-151-attempt-7, 67 paths). Unintegrated and protected. Native results: pre-candidate 0, port check 0, git diff --check 0, make provision-go-dependencies 0 then 0 (provisioned, existing), exact-C unit 39/39, five images 0, smoke 0 (9 runtime + 26 provider live rows + 7 PENDING_PRODUCER), verify-candidate PASS (evidence /home/user/bgow-scratch/evidence/BGOW-001.151/7/verify-candidate-c9, SHA256SUMS-run 34fb08aac1193ada611dea5697950eda8eae86961c631ac02dc9a0ae2726c9d1). S8 full make verify: native exit 2, never a PASS. No PASS transfers to any later candidate.
Superseded evidence root: /home/user/bgow-scratch/evidence/BGOW-001.151/7/bgow-151-implementation-sonnet55-a7/ (seals SHA256SUMS-seal-s5.txt f3327baa6e7075c4a4608e31fdb37fdb7cc1644e93189dd4e176bb91f296cf8e, -s7 ae1031d3b8af7031aeb0485c30f5bf33c18809ff566f7af06cff77015fffc915, -s8 f1fef134e520a8767aeba56622ff35e9cc1fc3c64ced56e75870a0d78de3ea60, review packet 8541a3ca7ad0d17098c37419093c20daacc37684b27b74eafd05fcc1bda32a37; the S8 failure receipt s8-make-verify/FINAL-RECEIPT.json 84087856572b36de16a7b565e2220383d15400dad36f5401c7bccbe2a42b3e71; invalid and superseded diagnosis histories preserved).
S8 failure cause (reproduced on a disposable shared clone at exact C9): C9 removed the placeholder openbao service from infra/iam/compose.yaml; scripts/release/finalization.py validate_compose_image_resolution, a consumer outside this task scope reached by verify-synthetic-e2e, scripts.platform.test_synthetic_e2e and scripts.release.test_finalization, requires keycloak, openbao, edge, spire and guacamole services (FINALIZATION_IMAGE_COMPONENT_ABSENT: openbao). One in-scope digest-pinned openbao service with pull_policy never passes all eight consumer commands; each causal negative fails for its own rule (controls-r3 of the rework preparation).
Carry into attempt 8: A8-F1 replace the openbao placeholder by one pinned pull_policy never service instead of removing it; A8-F2 run the consumer-closure matrix of direct unit/validator commands on the staged tree before any heavy stage (never a recursive make aggregate on an unchanged candidate); A8-F3 preserve the five C9 image identities (no rebuild unless ordered; input-equality proof); A8-F4 rebind the four candidate-parent literals from A7 to A8; A8-F5 verify-workload, sbom, provenance and verify-reproducibility have never run on this line. Carried unchanged: H1-H5, G1-G14, A7-F1..F9, NB-1..NB-12, C8-N1..N8. Bounded triage: five of seven attempts ended on an ownership or boundary overlap with a consumer outside the declared scope; the contract is proportionate, achievable and unchanged; no canonical change and no weakened acceptance is proposed.

Attempt: 8
Worker identity: bgow-151-implementation-sonnet55-a7 (the same Agent Workers Claude Sonnet 5.5 xhigh writer; continuation/repair; host-authenticated local profile)
Worker branch: codex/bgow-001-151-attempt-8
Expected worker worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-8 (container: /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-8)
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.151 --base A8 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/8/bgow-151-implementation-sonnet55-a7; bash /home/user/bgow-scratch/evidence/BGOW-001.151/8/rework-preparation/consumer-controls.sh EVIDENCE/consumer-controls STAGED_TREE_COMMIT (positive and causal-negative compose-consumer matrix, before any heavy stage); python3 -B /home/user/bgow-scratch/evidence/BGOW-001.151/8/rework-preparation/CHECK-C10-PORT.py --base A8 --candidate C10 --declared-wiring WIRING-PATHS; python3 -B /home/user/bgow-scratch/evidence/BGOW-001.151/8/rework-preparation/image-input-equality.py --reference C9 --candidate C10; infra/key-management/smoke.sh EVIDENCE C10; make provision-go-dependencies (expect state=existing for bgow-b10-go-2e700261af026e1b0832b05a); make verify; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.151 --base A8 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.151/8/bgow-151-implementation-sonnet55-a7; automation/bin/swarm verify-candidate BGOW-001.151 --base A8 --candidate C10
Execution environment: pinned CLI prefix /home/vscode/bgow-scratch/toolchains/bgow-166-agent-clis/bin first on PATH, VIRTUAL_ENV=/workspaces/bg-open-wallet/.venv, empty DOCKER_CONFIG for pulls and builds (credential helper exits 255); every container command via docker exec -u vscode --workdir <worktree> fa2385b377cb; heavy stages only after ROOT admits each with a fresh forecast and joint-reserve check.
Candidate construction: C10 is one non-merge commit directly on A8: (a) the mechanical C9 port (A7..C9 tree delta, 67 paths, C9 d77df226ae9d0bd20a977b3418aa94d2d030e055), (b) the A7 parent-binding literals in infra/key-management/smoke.sh, prepare_registry_manifest.py, registry_smoke.py and emit_registry.py replaced by the real A8 SHA and the word A8 (8 lines, nothing else), (c) exactly one authored wiring path, infra/iam/compose.yaml (WIRING-PATHS, recorded in Phase B), checked by CHECK-C10-PORT.py separately from the mechanical port. Nothing transfers from C9, C8 or BGOW-001.166; every candidate-bound gate, the general review and the source-security review rerun on exact C10.
Repair obligations: infra/iam/compose.yaml keeps one openbao service that replaces the placeholder: image ghcr.io/openbao/openbao@sha256:e29524ba7c3f20d01f562c481e3eccbad6c91df45a2f2531433da4951e408cff (the pin of infra/key-management/Dockerfile.openbao), pull_policy never, no build, no secret, the same hardening as the other placeholders, a header comment that the file is a pin-placement fixture and the running seal is the real pinned OpenBao with the PKCS#11 plugin and the SoftHSM2 seal token driven by the OPS-KEYS smoke; no edit of scripts/ (scripts/release/finalization.py is outside the scope), of go.work.sum, of spire-keymanager go.mod/go.sum, of the BGOW-001.85 lock, of the 33-row registry or of the FULL model/live provenance; the five C9 images keep their identities (input-equality proof, no rebuild unless ROOT orders it).
Reviews carried: exact-P review /home/user/bgow-scratch/evidence/BGOW-001.151/7/current-plan-review-p2/REVIEW.md (SHA-256 db8fa8a77da909e41b8ac9c8edd33d153570b1d0d1d601096144877852cefd42) closed B1 and carries NB-1..NB-12; no independent review of C9 or C10 exists; the heavy gates are admitted stage by stage after a fresh per-stage forecast and the full make verify is not admitted by this checkpoint.
Human demo: AC #5 remains the pending human demo for the single final walkthrough and does not block ordinary engineering; the automated twin runs in smoke.sh.
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/8/rework-preparation/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 91ada8c207f082e14c7cc03f88ed27e194dac25e20fc2d72f2672bc7c22fab83
<!-- SECTION:NOTES:END -->
