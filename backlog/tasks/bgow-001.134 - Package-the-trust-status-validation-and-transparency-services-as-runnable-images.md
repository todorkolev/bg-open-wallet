---
id: BGOW-001.134
title: >-
  Package the trust, status, validation and transparency services as runnable
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-10-04 22:58'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.86
  - BGOW-001.130
  - BGOW-001.19
  - BGOW-001.20
  - BGOW-001.37
  - BGOW-001.08
  - BGOW-001.152
  - BGOW-001.168
  - BGOW-001.169
  - BGOW-001.171
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-trust.md
  - docs/components/svc-status.md
  - docs/components/svc-val.md
  - docs/architecture/deployment.md
  - docs/components/svc-tlog.md
  - docs/components/svc-wit.md
modified_files:
  - services/trust-publication
  - services/status-service
  - services/validation-service
  - services/transparency-service
  - services/witness-service
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 134000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: SVC-TRUST, SVC-STATUS, SVC-VAL, SVC-TLOG and SVC-WIT each run from a built image with an entry point, a health endpoint and a routed host, publishing and serving the signed trust, status, validation and transparency artefacts that wallets, verifiers and portals read use-independently.
requirement_ids: SRV-009; SRV-010; SRV-011; SRV-016; SRV-018; SRV-019; SRV-030; DAT-002; OPS-001
acceptance_ids: ACC-012; ACC-013; ACC-030; ACC-032; ACC-064
contract_ids: CTR-009; CTR-010; CTR-011; CTR-013; CTR-014; CTR-021
component_ids: SVC-TRUST; SVC-STATUS; SVC-VAL; SVC-TLOG; SVC-WIT
journey_ids: J-03; J-04; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each of the five components keeps its own Dockerfile and bounded Compose profile, runs from its canonical deduplicated execution-unit image (SVC-TRUST and SVC-VAL in the assurance-service image with the separately minimized validation-worker image, SVC-STATUS as a registry-service profile, and SVC-TLOG and SVC-WIT in the transparency-log and transparency-witness Go images, whose crypto.Signer adapter reaches their own broker domains), each with its own process profile, identity, credentials and egress, has a start command, a health endpoint and a routed host, and serves its declared CTR-009, CTR-010, CTR-011, CTR-013 and CTR-014 routes over HTTPS at its .test name. Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Migration: the SVC-STATUS, SVC-TRUST and SVC-VAL main sources that reference the in-process key-material implementation at c1cf4ea9 - services/status-service Crypto.kt, services/trust-publication Crypto.kt and services/validation-service ValidationService.kt - switch to the BGOW-001.151 opaque interface and typed remote client, the images carry only the BGOW-001.151 client closure, and a test proves that no main source or compiled main class of these three components references the in-process implementation; their test source sets may keep using it. A routed host or .test name here means an authority, or an authority/path mapping, on the selected profile's exact HTTPS DNS authority list that BGOW-001.86 serves; a component with no public surface on that list is reached only over SPIFFE mTLS inside the composition and is never given an invented authority.
- [ ] #2 Trust, status and time projections publish immediate changes and the unchanged heartbeat within their pinned intervals from the running services, consumers refresh use-independently, and a stale or unknown projection fails closed; the no-phone-home property is asserted against the running composition
- [ ] #3 A smoke drive calls each health endpoint through the edge, reads one signed trust projection, one status list and one typed validation result, and is part of the declared verification
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the typed verifier result and the offline freshness decision these services produce in the verifier portal live task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 For exactly these selected FULL controls - DAT-001-C08 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.134/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #6 Before this task’s engineering acceptance, produce separate content-addressed live consumer results for the BGOW-001.151 Plan matrix rows #05 VERIFICATION_MATERIAL_REMOVED_BEFORE_MAX_REFERENCED_ARTEFACT_EXPIRY_REJECTED (status/trust public history), #07 STABLE_ARTEFACT_ID_USED_AS_JOSE_KID_REJECTED, #08 UNKNOWN_NOT_PREPUBLISHED_OR_NON_CURRENT_SIGNING_KEY_VERSION_REJECTED, #18 DISABLED_EXPIRED_REVOKED_OR_DESTROYED_KEY_REJECTED (final sealed custody), #20 OLD_KEY_SIGNING_AFTER_CUTOVER_REJECTED, #28 FINAL_STATUS_TOMBSTONE_MISSING_LATE_RESIGNED_OR_NONIDENTICAL_REJECTED, #29 POST_TEARDOWN_STATUS_SIGN_ALLOCATE_ISSUE_OR_REACTIVATE_REJECTED, #30 PROJECT_EXTERNAL_C2SP_KEY_OR_PRIVATE_OBJECT_REUSE_REJECTED and #31 WRONG_C2SP_KEY_NAME_TYPE_KEY_ID_VERSION_OR_TIMESTAMP_REJECTED. Use the actual running remote-broker-backed SVC-STATUS/SVC-TRUST and SVC-WIT components with real broker/SoftHSM/OpenBao, durable stores, verified bootstrap-bound >24h/≤30d disposable run and controlled test clock; no simulated signer/service or accepted-run cutover. Prove intact publication and witness verification first. Then show premature history loss, wrong JOSE kid, noncurrent/unknown history, final private operation, old-key post-+24h signing, missing/late/nonidentical final set, post-final signing/allocation/issuance/reactivation, project/external object reuse, and wrong C2SP name/type/key ID/version/timestamp each refuse at the named consumer and leave the current head and stored final bytes unchanged. Final status preparation/CAS must be complete, durable and fetchable, with byte-identical replay. Hand exact candidate/run/profile/result digests and refusal traces to BGOW-001.156 and BGOW-001.45; a fixture-only or broker-only result fails this criterion. In addition to these distinct service-consumer results, before acceptance produce six separate live **broker-provider** results for pending matrix rows #05/#08/#18/#20/#28/#29. Use the .86-produced verified bootstrap JWS and signed >24h/≤30d horizon, authenticated status/trust artefact-reference expiries, real SoftHSM/OpenBao and the CURRENT accepted upstream producer set: the BGOW-001.151 broker image lineage as re-emitted by BGOW-001.168 and again by BGOW-001.169 (the .171 registry supersedes the .169 one, which superseded .168) and the BGOW-001.85 lock bindings, immutable for this task. Positive controls must exercise legitimate retained history, CURRENT/NEXT staging and exact +24h successor use, ordinary/final signer use and durable final seal; causal negatives must prove premature history removal, unknown/not-prepublished/noncurrent or disabled/expired/revoked/destroyed use, old-key sign after cutover, invalid purpose/version/exact-time final status sign or re-sign, and post-final broker private use each refuse without state change. #28 broker purpose/version/time authorization and #29 broker seal are separate from the complete service final-set CAS, publication, stored-byte replay and allocation/issuance/reactivation consumer results. Bind each provider record to this candidate, disposable run/profile, verified .86 inputs and that CURRENT accepted upstream producer set (the BGOW-001.171 re-emitted registry digest, the .169 manifest digest it supersedes, then the .168 manifest, which superseded the .151 manifest, and the .85 manifest, whose registry binding is the superseded .168 set and stays historical evidence); NON_LIVE_CONTRACT_ONLY tests, fixtures or service refusals cannot count. A missing or wrong-reason provider result blocks this task. This task never repairs, rebuilds, relocks or rebinds that producer set and no record mixes a past pin with the current set; a producer defect blocks acceptance and invokes manager-led producer-chain repair and relock.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the missing Dockerfiles, entry points and health endpoints, route each through the edge, and prove publication, refresh and typed validation against the running composition with a smoke drive that also asserts the no-phone-home property.

Execute the accepted BGOW-001.144 FULL controls for DAT-001-C08 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Wire the accepted BGOW-001.81 services/trust-publication/FullTrustPublication without weakening its structural closure: the published root set stays projected from the verified run bootstrap at the inherited nine-root cardinality and active trust-domain order, and X509_UNDER_PUBLISHED_ROOT stays separate from SIGNED_TRUST_PROJECTION_KEY_HISTORY, so an RP-access chain and a signed issuer or status key history are never published through each other's path. Assess this task's own declared namespace boundary against that wiring and record the result either way: if the service's publication inputs make PublicationRefusal.WRONG_NAMESPACE reachable, prove the refusal; if they do not, record it as an unreached constant. No safety claim follows from the constant, and this handoff adds no new security obligation or scope.

Provide the already-declared CTR-010 authenticated private immediate association INVALID/cascade lifecycle operation to BGOW-001.133 over the selected workload identity boundary, with verifiable durable all-unexpired-reference invalidation and status-publication outbox commit. Preserve idempotency and exact association binding; this private lifecycle operation is distinct from the public padded prior-generation retirement route's cutover+120s gate. Record the exact candidate/runtime operation and commit-verification handoff for .133's committed-unclaimed terminal negative drive. Existing status core cascade/outbox semantics and this task's source scope/AC1 remain unchanged.

After the existing remote-client migration and bounded service bring-up, exercise the nine assigned negative consumer rows #05/#07/#08/#18/#20/#28–#31 in AC6. Use a separate real-service disposable run with the verified horizon for finalization and +24h cutover, preserving the accepted campaign run for .47. Each row gets a positive control, causal mutation, exact refusal, unchanged durable/public state and candidate-bound result. The witness C2SP checks run through the deployed verifier and distinct broker objects; the existing Go fixtures are only prior semantic coverage. Pass accepted row results to .156/.45; do not defer an assigned row after this task is accepted.

Resolve the six .151 PENDING_PRODUCER rows #05/#08/#18/#20/#28/#29 against the real .86-signed disposable run, using the complete broker temporal-input interface already shipped in the CURRENT accepted upstream producer set (the .151 broker image as re-emitted by BGOW-001.168 and again by BGOW-001.169, whose registry supersedes .168's). Record independent positive and causal broker-provider outcomes, not the same record as the service consumer outcomes. Verify exact binding to the CURRENT accepted upstream producer set (the BGOW-001.169 re-emitted registry digest, which supersedes the .168 one, and the .85 matrix/manifest, whose registry binding is the superseded .168 set and stays historical evidence); do not repair provider source under this task's service scope or substitute the earlier non-live contract checks. A provider defect blocks acceptance and invokes manager-led producer-chain repair/relock.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Oracle-route rule (BGOW-001.169 AC 7): the BGOW-001.169 canonical certificate oracle guards exact verifier literals of MdocEngine.kt validateMdocCertificatePath, Primitives.kt x5c and certificate-time rules, WalletAttestationEngine.kt nested status-expiry rule and PadesEngine.kt validateSyntheticChain, never builder code. If an edit in this task legitimately changes one of those literals, the manager's plan commit for this task declares infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/CanonCertificateOracle.kt among its modified_files for the literal re-pointing and an independent review covers that change; the oracle is test-only and not in the broker image, so no consumer rebuild of the broker image or registry occurs, and a drifted guard is never a permanent technical BLOCKED.
<!-- SECTION:PLAN:END -->
