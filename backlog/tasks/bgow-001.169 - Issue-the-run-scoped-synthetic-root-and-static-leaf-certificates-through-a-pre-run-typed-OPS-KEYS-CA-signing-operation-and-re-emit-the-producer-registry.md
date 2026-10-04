---
id: BGOW-001.169
title: >-
  Issue the run-scoped synthetic root and static-leaf certificates through a
  pre-run typed OPS-KEYS CA-signing operation and re-emit the producer registry
status: To Do
assignee: []
created_date: '2026-10-04 14:46'
updated_date: '2026-10-04 14:46'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.151
  - BGOW-001.168
references:
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/synthetic-full-v1.md
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
modified_files:
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/OpaqueKeyOperations.kt
  - infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/BrokerRpc.kt
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/Pkcs11KeyBroker.kt
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/TemporalRunState.kt
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/TransportRoot.kt
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/OwnerLockProducer.kt
  - >-
    infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/RunCertificatePlan.kt
  - infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/OpsKeysTest.kt
  - >-
    infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/TemporalContractTest.kt
  - >-
    infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/BrokerRpcTest.kt
  - >-
    infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/LiveTemporalContractSmoke.kt
  - >-
    infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/RunCertificateTest.kt
  - infra/key-management/Dockerfile
  - infra/key-management/runtime_smoke.py
  - infra/key-management/temporal_contract_smoke.py
  - infra/key-management/smoke.sh
  - infra/key-management/registry_smoke.py
  - infra/key-management/prepare_registry_manifest.py
  - infra/key-management/emit_registry.py
  - infra/key-management/test_registry_pins.py
  - infra/key-management/README.md
parent_task_id: BGOW-001
type: task
ordinal: 85500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: before the signed run horizon the typed OPS-KEYS broker lets the manager, once per certificate and only inside the preparation gap, obtain the real certificates of the seven token-held CA keys (wp-wua-root-ca, pid-mdoc-iaca, pid-jwt-root-ca, poa-mdoc-iaca, status-root-ca, rp-access-ca, device-signing-ca) and of the ten static leaf keys directly under them, each signed by the non-extractable token key, so that BGOW-001.86 assembles its nine-root bootstrap, key-history certificate digests and initial trust projection from real run material instead of the task-local rows of the BGOW-001.151 live evidence. The broker image is rebuilt and the producer registry re-emitted as the CURRENT accepted upstream producer set. spire-upstream-ca and transport-tls-root-ca are unchanged.
requirement_ids: SRV-030; SEC-001; OPS-001
acceptance_ids: ACC-013; ACC-058
contract_ids: CTR-036; CTR-021
component_ids: OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 **One pre-run CA-signing operation, minimal.** Add exactly one typed normal-SPIFFE operation, wire op 29 (`signRunCertificate`: subject logical key id, subject SPKI DER, caller-built TBSCertificate DER; result the complete certificate DER), to TemporalRunOperations, RemoteKeyBrokerClient, BrokerRpcServer and Pkcs11KeyBroker. It is accepted only for `spiffe://bg-open-wallet.test/ops-platform`, only in TemporalPhase.PREPARED (after op 13 and before op 14 on that broker) and only while the pre-run kernel clock is not after the prospective generated_at (the beginGenesis rule). Every other identity, phase, clock reading, key or domain is refused with the existing reason (WRONG_IDENTITY, UNVERIFIED_RUN_HORIZON, TEMPORAL_REPLAY, MISSED_EXACT_TIME, WRONG_DOMAIN, UNKNOWN_KEY, WRONG_OPERATION) and no state change. Ordinary signing (op 1) stays refused until a verified run and a signed anchor at or after run_start (TemporalRunState.requireOrdinaryPrivateUse is not relaxed); no time, validity or issuer is a trusted request field; spire-upstream-ca, transport-tls-root-ca, every online signer and every key outside the plan of AC 2 are refused as issuer or subject.
- [ ] #2 **Fixed plan and custody-only validation; no consumer profile in the broker.** One immutable plan names exactly seven self-issued roots and ten leaf subjects with issuer and domain: wp-ka-signer and wp-wia-signer under wp-wua-root-ca, pid-mdoc-document-signer and pid-sd-jwt-signer under their two PID roots, poa-mdoc-document-signer under poa-mdoc-iaca (all same-domain), ka-status-signer, pid-status-signer, poa-status-signer and wia-status-signer under status-root-ca (issuer domain status-trust, four other leaf tokens) and verifier-request-signer under rp-access-ca (issuer domain rp-access, leaf token verifier-request). The broker validates only custody invariants of the submitted TBS: X.509 v3, ecdsa-with-SHA256, issuer name equal to the issuing key's own root subject, subject public key equal to the broker's own token key (root or same-domain leaf) or to the supplied uncompressed on-curve P-256 SPKI that is distinct from every key the broker holds (cross-domain leaf), BasicConstraints CA:true pathlen 0 with keyCertSign and cRLSign for a root and CA:false with digitalSignature for a leaf, positive serial of at least 128 bits, and validity inside [prospective run_start, prospective expires_at + 31 d], at most 61 d, equal to the row's exact canon interval where canon defines one. It signs once through the existing token path, verifies the result under the issuer SPKI and returns the DER; the private key never leaves the token. The exact profile of each of the seventeen certificates is derived, never invented: baseline `onboarding-synthetic-v1.yaml` 4421-4440 (direct P-256 profile), 2212-2235 (mdoc IACA 31 d and document signer 30 d capped), 4512 and 4930-4931 and 7558 (status root and four leaves exactly run_start to teardown+31 d), 4043-4044 and 4650-4655 (RP access leaf), ops-keys.md 117-119 and baseline 7655 (every other CA: notBefore run_start, notAfter at most teardown+31 d, at most 61 d, no narrower value defined; the canon maximum teardown+31 d is used and independently confirmed), plus the profile the accepted verifier of the same domain requires (RpAccessCa.kt 60-68 and 491-570 critical binding extensions, SyntheticSigningAuthority.kt 137-165, the mdoc path enforcement of BGOW-001.79). A value or extension that cannot be derived, or that needs an edit outside this task's scope, stops the task with an exact BLOCKED naming it; no fixture, Python or openssl substitute is produced.
- [ ] #3 **Manager-side TBS builder.** A JDK-only manager-side entry (a mode of OwnerLockProducer.kt over a new RunCertificatePlan.kt that is shared with the broker validator, not copied into any other image) builds the TBS of the seventeen certificates from the plan, the prospective horizon and the SPKIs returned by op 18, with the same DER helpers as the transport root and a CSPRNG serial, so BGOW-001.86 drives wire ops 13, 18, 29 from its existing manager framing. For verifier-request-signer only, the builder also takes the registry-fixture binding fields (rp_id, service_id, service_instance_id, intended_use, policy_version, allowed_attributes_sha256) from BGOW-001.86; they are known before the bootstrap and the binding digest covers the allowed attributes, not any projection, so the order has no cycle. The builder adds no dependency and holds no private key.
- [ ] #4 **Durable one-use and restart.** The subject id is burned durably in TemporalRunState before the token signs and its certificate digest committed after (the genesis map pattern); a repeated request, a crash-interrupted request and a request after restart are refused TEMPORAL_REPLAY without signing; accepted issuances survive restart and a burned id is never re-issued in that run. No issuance after generated_at, after op 14 on that broker, or once the run is verified.
- [ ] #5 **Bootstrap provenance without changing any canonical byte.** For a broker that issued certificates under AC 1, acceptBootstrap (op 17) refuses a verified bootstrap whose trust_roots row (root_der_sha256, root_spki_sha256, valid_from and valid_until equal to the certificate notBefore and notAfter) or whose key_history rows (certificate_der_sha256 of the root or leaf it issued, spki_sha256 equal to its recorded subject SPKI and to the token key of the same domain) differ from what it issued or hold, or that lacks a row; a broker that issued none keeps the accepted op 17 behaviour byte for byte. The bootstrap, key-history, trust-projection and genesis formats, op 13/14 bindings, RunBootstrapJws and TrustProjectionJws are unchanged, so BGOW-001.86 alone assembles the nine rows, the seventeen key-history certificate digests and the eleven-leaf initial projection (ten leaves from this task plus the edge leaf of the transport issue) and obtains its signature at exact run_start through the trust producer identity, as the accepted .151 live evidence does.
- [ ] #6 **Causal controls over the real broker and a real SoftHSM2 token, each positive with its own mutation-proven negative after an unmutated control.** Positives: all seven roots and ten leaves issue in the PREPARED phase before generated_at, verify under their issuer SPKI and match their plan row; op 14, 15, 16, 17 still complete with their real digests. Negatives, one mutation each: non-manager SVID (service owner, outsider); op 1 with a CA key before the verified run; op 29 at generated_at plus one second; after op 14; after the verified run; repeated id; restart replay and crash-interrupted burn; spire-upstream-ca and transport-tls-root-ca; an online signer as issuer; a leaf outside the plan; a root signed under another domain broker; wrong issuer name, wrong subject SPKI (off-curve, compressed, duplicate, not the own token key for a same-domain subject), CA:true on a leaf, missing keyUsage, short serial, notBefore before run_start or notAfter beyond teardown+31 d or beyond 61 d, a status interval not exactly run_start to teardown+31 d; a bootstrap whose root digest, leaf digest, SPKI digest or validity differs from the issuance at op 17; and a TBS whose signature the token must never produce (foreign issuer key). Each refusal leaves the persisted state unchanged.
- [ ] #7 **One broker image; re-emitted producer registry, no consumer rebuild.** Rebuild the broker image. Before acceptance re-run the nine synthetic-key-provider-v1 runtime tests and the 26 live provider rows of the .151 matrix on the rebuilt image and re-emit the content-addressed producer registry (manifest, config and layer digests, the seven PENDING_PRODUCER records, the pull receipts) bound to this task's own candidate, naming the BGOW-001.168 manifest digest it supersedes (the SUPERSEDED, BASE and PRODUCER_TASK constants of registry_smoke.py, prepare_registry_manifest.py, emit_registry.py and test_registry_pins.py are updated for exactly that). From acceptance this set is the CURRENT accepted upstream producer set and immutable for BGOW-001.86, BGOW-001.134 and BGOW-001.45, which bind it and never repair, rebuild or relock it nor mix a past pin with it; the BGOW-001.168 and BGOW-001.85 evidence stays historical, as .168 left .151's. The OpenBao, seal-init, edge, SPIRE and CoreDNS image pins, the SoftHSM2 module and plugin hashes and all provider and transport lock bytes are unchanged.
- [ ] #8 **Boundary and canonical-bytes invariants.** Only the declared infra/key-management paths change. compose.yaml (bound by Composition.kt and its jcs), catalogue.json, catalogue-full-v1.json, every lock, the E2E and FULL selection behaviour of every other operation, docs and baseline stay byte-identical; no dependency, JDK-only; ordinary private use, the transport root custody, the SPIRE bootstrap endpoint and the seal boundary are untouched; no weaker refusal, no new approval, TTL or policy. If a compose byte or a path outside the declaration must change the task stops for scope review.
- [ ] #9 **Human demo and automated drive (FULL every-task rule, no waiver).** The automated drive is AC 6 on the rebuilt broker image with exact candidate inputs, command and result. The human AC is deferred honestly to the single final campaign walkthrough: this task has no surface of its own, so the human observes its effect only through the live bootstrap of BGOW-001.86 and an independent reviewer repeats the bounded procedure; this is the only deferred human AC. After the exact-C PASS and fast-forward this task is Demo Pending.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Why this task exists. The BGOW-001.86 attempt 1 diagnosis (F-86-1, independently confirmed against A 1b915b32) found that the nine-root bootstrap, the seventeen key-history certificate digests and the eleven-leaf initial trust projection need real certificates before generated_at, while the accepted OPS-KEYS broker has no operation that lets a token-held CA key sign before run_start: ordinary signing (op 1) needs a verified run and a signed anchor at or after run_start (TemporalRunState.requireOrdinaryPrivateUse), wire ops are 1..28 and none issues a certificate, and the only pre-run CA paths are the SPIRE bootstrap endpoint (spire-upstream-ca only), the in-process TransportRootCustody (transport only) and signGenesis (three sequence-zero artefacts). ECDSA signatures are randomised, so a digest cannot be known before the key has signed, and a root over the token's SPKI needs the non-extractable key's own signature; a fixture, Python or openssl root over another key breaks the key-history SPKI binding and BGOW-001.86 AC 8, and a tool with token access is the direct PKCS#11 access the catalogue forbids. The accepted .151 live evidence carried only task-local rows (`task-local-root-der:DOMAIN_xx`, certificate digest NONE), so no real root has ever been proven. BGOW-001.168 AC 7 forbids a consumer to rebuild the broker image or registry, so the repair is an upstream producer task like .168.

Outcome and constraints (the mechanism of AC 1 is itself the requirement, because only the broker holds the CA keys and only a pre-run manager route can precede the verified run). The broker adds one typed manager-only pre-run signing operation and validates custody invariants only; the consumer-defined certificate profiles (RP access binding extensions, mdoc IACA and document signer, status and WIA/KA direct profiles, device signing) are built manager-side from a derived plan, never invented and never duplicated in the broker, and each accepted verifier of the same domain stays the oracle.

Order, without a new circular input. Every input of op 29 exists before it: the prospective triple is persisted by op 13 (so validity cannot diverge from the later bootstrap, because op 14 requires the bootstrap horizon to equal it), every static key already exists after op 13, and op 18 returns the public SPKI of every subject, including the cross-domain leaves. The outputs feed only later steps: op 29 (seventeen certificates) -> manager assembles the nine trust_roots rows, the key-history rows and the eleven-leaf initial projection payload -> op 26 sequence-zero objects -> op 14 binds trustRootRowsSha256 -> op 15 signs at the exact generated_at second -> op 16 -> op 17 (now with AC 5) -> op 19 NEXT staging -> op 20 at exact run_start. The RP-registry sequence-zero payload content and any RP access CRL are BGOW-001.86 and BGOW-001.134 inputs; nothing here makes op 29 depend on them. Under the FULL selection the seven added key rows add no root (the nine-root set is closed) and no pre-run certificate: the four RP actor leaves are X509 leaves of rp-access-ca issued after run_start through ordinary CA signing, and the three issuer publications are key-history only.

Boundary with BGOW-001.86. This task supplies the certificates, their DER digests, the broker consistency check and the rebuilt image and registry. BGOW-001.86 assembles every row and the initial trust projection, signs it at exact run_start through the trust producer identity, records it with op 20 and owns the SPIRE and transport roots and the edge leaf; the NON_LIVE_CONTRACT_ONLY inputs of this task are never a live provider result and never replace the live bootstrap.

Verification (the exact argv is recorded in the activation Notes): `automation/bin/swarm preflight --phase pre-work --task <NEW_ID> --base A --evidence DIR`; the focused `:ops-keys:opsKeysTest :ops-keys:opsKeysCompiledBoundary` lane through the sealed run-target path exactly as derived for BGOW-001.168; the token-backed temporal contract smoke and the runtime and registry smokes on the rebuilt image; the python registry tests; out-of-tree mutation of every refusal of AC 6; `git diff --check A..C`; `automation/bin/swarm preflight --phase pre-candidate ...`; `automation/bin/swarm verify-candidate <NEW_ID> --base A --candidate C`; `make verify` only when ROOT admits it. Review: a fresh-context independent technical review of the exact candidate and a separate security review of the CA-signing operation, its identity, phase and time gates, burn-before-sign, TBS validation and the op 17 consistency check.

Order of work: depends only on BGOW-001.151 and BGOW-001.168; BGOW-001.86 depends on it, and BGOW-001.134 and BGOW-001.45 list it directly because they bind its re-emitted registry. Forward notes, not obligations of this task: adapters/rp-access-ca RpAccessCa.createRoot (line 491) and integration/qes/device-signing SyntheticSigningAuthority.rootCertificate (line 137) mint their own roots, so their live wiring tasks must present the bootstrap root and never a second one; the SPIRE root validity chosen by SPIRE before run_start is checked by BGOW-001.86 when it assembles the nine rows.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Provenance (external evidence; not an attempt, not a review and not a dispatch): diagnosis F-86-1 by the independent triage /home/user/bgow-scratch/evidence/BGOW-001.86/bootstrap-triage-sonnet55-r1/VERDICT.md and the manager-ready packet in the same directory under packet/ (SHA256SUMS recorded by the manager in the plan commit message). Base facts: A 1b915b32fb9e4be1de9624fb661302932d256ee6; the BGOW-001.86 attempt 1 staged progress (staged-progress.diff sha256 0c865536dcaf79d4c57e17a85a3eafa29d2711f6fbfbd3d9fd0f511a26f2052e) is preserved and re-applied by the BGOW-001.86 attempt 2.
Scheduling: BGOW-001.86 gains this task as a dependency in the same plan commit so that the producer precedes its consumer; BGOW-001.134 and BGOW-001.45 list it directly as they did BGOW-001.168.
<!-- SECTION:NOTES:END -->
