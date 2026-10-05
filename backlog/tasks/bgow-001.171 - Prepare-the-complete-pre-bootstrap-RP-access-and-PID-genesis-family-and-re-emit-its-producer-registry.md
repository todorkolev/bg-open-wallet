---
id: BGOW-001.171
title: >-
  Prepare the complete pre-bootstrap RP access and PID genesis family and
  re-emit its producer registry
status: Rework
assignee:
  - '@bgow-171-implementation-codex61-a1'
created_date: '2026-10-04 22:58'
updated_date: '2026-10-05 14:51'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.169
  - BGOW-001.85
  - BGOW-001.25
  - BGOW-001.19
  - BGOW-001.67
  - BGOW-001.54
  - BGOW-001.82
  - BGOW-001.130
references:
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/components/adp-rp-access-ca.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-status.md
  - docs/components/app-verifier.md
  - docs/integrations/ext-rp-access-ca.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/synthetic-full-v1.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
modified_files:
  - infra/key-management/src/main/kotlin/bg/openwallet/infra/keys
  - infra/key-management/src/test/kotlin/bg/openwallet/infra/keys
  - infra/key-management/Dockerfile
  - infra/key-management/runtime_smoke.py
  - infra/key-management/temporal_contract_smoke.py
  - infra/key-management/smoke.sh
  - infra/key-management/registry_smoke.py
  - infra/key-management/prepare_registry_manifest.py
  - infra/key-management/emit_registry.py
  - infra/key-management/test_registry_pins.py
  - infra/key-management/README.md
  - adapters/rp-access-ca/src/main/kotlin/bg/openwallet/adapters/rpaccessca
  - adapters/rp-access-ca/src/test/kotlin/bg/openwallet/adapters/rpaccessca
  - adapters/rp-access-ca/build.gradle.kts
  - services/rp-registry/src/main/kotlin/bg/openwallet/rpreg
  - services/rp-registry/src/test/kotlin/bg/openwallet/rpreg
  - services/rp-registry/build.gradle.kts
  - services/status-service/src/main/kotlin/bg/openwallet/statusservice
  - services/status-service/src/test/kotlin/bg/openwallet/statusservice
  - services/status-service/src/main/resources/db/migration
  - services/status-service/build.gradle.kts
  - apps/verifier/android/reader-key-bootstrap
  - integration/mobile/android-qualification/source-inputs.tsv
  - integration/mobile/android-qualification/README.md
parent_task_id: BGOW-001
type: task
ordinal: 85800
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the manager can prepare all genuine inputs of immutable sequence-zero RP-registry, PID pair-status and trusted-time objects before the one-use bootstrap, using the accepted seventeen-certificate plan, two registered RP instances, a distinct device-local ReaderAuth key and a real current-run RP CRL. The same material is adopted by the actual registry/status/CA consumers without reminting a root, duplicating genesis or relaxing ordinary signing. Re-emit the rebuilt broker's producer registry once; BGOW-001.86 remains owner of platform orchestration, its nine-root/bootstrap/initial-projection assembly, five-file lock remint and six-lane TLS smoke.
requirement_ids: SRV-007; SRV-009; SRV-022; SRV-030; SEC-001; OPS-001; DAT-002
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-012; ACC-013; ACC-047; ACC-058
contract_ids: CTR-005; CTR-006; CTR-010; CTR-021; CTR-036
component_ids: OPS-KEYS; OPS-PLATFORM; ADP-RP-ACCESS-CA; SVC-RPREG; SVC-STATUS; APP-VERIFIER
journey_ids: J-03; J-04; J-16; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Complete preparation inventory. Derive every initial CURRENT key/root/static-leaf/history/genesis input from current onboarding-synthetic-v1 and synthetic-full-v1, including the nine root domains, the unchanged seventeen op29 subjects, transport edge leaf and all fifty FULL asymmetric history rows (fifty-two static catalogue entries less iOS and the HMAC row). Keep FULL's seven additional history keys and three C2SP Ed25519 rows; do not invent roots/leaves for the four later FULL online actors or count their absent live consumers as PASS. Record a public-only, run/profile/horizon/producer-bound manifest with exact DER/SPKI/content digests and certificate dates. Reuse accepted op13/op18/op26/op29 and the accepted SPIRE/transport custody routes where they already suffice; never consume .86 WIP, future .83/.94/.134/.135/.152/.170 acceptance, fixture bootstrap, expired unsigned .85 bytes or another run as an acceptance input.
- [ ] #2 Both real RP access artifacts before genesis. Reuse byte for byte the current run's rp-access-ca root and verifier-request-signer remote EGOV leaf issued by the accepted op29 plan. Prepare the separate AGE_CHECK proximity leaf under that exact root, with a genuine non-exportable P-256 ReaderAuth private key generated and retained in the approved reader device keystore, an exact registered run-scoped instance, public SPKI/CSR and verified possession, and the canonical reader purpose/profile/extensions/validity. Derive both six-field RP bindings and allowed-attribute digests from the exact matching current registry records, not a signed projection that does not exist yet. Add no static catalogue key, eighteenth static certificate, bootstrap history row or static initial-projection leaf for ReaderAuth. Refuse online/reader/CA key reuse, a software fixture key, foreign or missing instance/key/PoP, policy mismatch and any root remint; no CA/private key or PIN reaches the device or service. A minimal reader-device provisioning seam is callable before .86 over the accepted pinned Android/KVM mechanisms and returns only public run-scoped material; its retained app/keystore identity, alias, leaf and lifecycle handoff is consumable by .94 without a key swap or dependency on .94's UI/qualification output.
- [ ] #3 Closed pre-run ReaderAuth/CRL routes. Add only named typed manager preparation operations needed for the registered proximity certificate and initial RP CRL, across TemporalRunOperations, RemoteKeyBrokerClient, BrokerRpcServer, Pkcs11KeyBroker and the manager builder. Allocate unused wire discriminants after checking the current RPC table. Permit only the exact ops-platform SPIFFE identity/domain and PREPARED state after op13 and before op14, with the prospective signed triple and kernel-clock/deadline rules unchanged. Derive issuer/root identity, canonical two-record policy, subject SPKI/PoP, DER intent, extensions, serial and freshness from verified preparation state; strictly parse exact certificate/CRL DER and return complete signed DER, never an arbitrary TBS/signature oracle. Initial CRL v2/number0 contains no revoked serials, is signed with the exact rp-access-ca token key, has issuer/AKI/profile/run/freshness bound to that run, and is staged for run_start (nextUpdate at most24h, with the exact choice justified from canon). Issuance/CRL state commits only after validation/signature verification/durable result; same request replay may return identical stored bytes, conflicting/second issuance refuses. Refusals leave issuance, sequence, CRL and preparation state unchanged. Ordinary op1 remains UNVERIFIED_RUN_HORIZON before verified bootstrap/trusted run time for every domain, including RP/status/CA; no forwarded identity, TLS bypass, generic signing endpoint or private-key fallback.
- [ ] #4 Canonical RP genesis materializer and adoption. Provide a pure preparation API/manager entry using the actual canonical RP schema and shared real access-artifact validation. It builds both exact records with each closed fourteen-field access_certificate_reference and six-field binding, matching the real leaf/SPKI/CRL digests, validity/status/policy; passes the exact envelope through existing op26 and writes exact compact sequence-zero JWS plus public artifacts in the ProductionRegistryRuntime access-file format. Validate prepared future material against explicit prospective run_start without making it publicly acceptable before then or pretending the live clock has advanced. At/after run_start the actual Registry/Production persistence path verifies and adopts that exact bootstrap-bound genesis and artifacts with an empty initial lifecycle audit, does not sign another sequence zero or invent audit events, and preserves subsequent authenticated lifecycle/audit/CAS/recovery. Missing/mixed stores, wrong digest/policy/root, future public use, altered genesis or recovery conflict refuses. Implement the reusable preparation/import seam without requiring a future service image, audit service or full .135 runtime to create genesis; actual service packaging/authenticated runtime audit transport stays with .135 and its existing owners.
- [ ] #5 Conditional empty PID compatibility. Use baseline's PROHIBITED_WHILE_ANY_UNEXPIRED_CREDENTIAL_OF_THAT_FORMAT_EXISTS rule, not an unconditional nonempty requirement or unconditional bypass. For a freshly initialized run with issuance still closed and no unexpired credential of either format, build/adopt the canonical empty sequence-zero arrays through existing op26, with exact run_start,24h validity,sequence0 and zero previous digest. Producer/heartbeat emptiness decisions are per format, grounded in run-scoped authoritative allocation/issuance/expiry state; unavailable/unknown/recovered-conflicting population refuses, never an environment boolean or a count invented by the manager. A format with any unexpired credential requires every real referenced signed status-list object, its exact shared epoch, ordered unique URI/digest rows and content-addressed availability before atomic head commit. Consumer acceptance of a verified empty array establishes absence of lists, never VALID status for a credential: a credential's missing snapshot/list membership fails closed. Update PairSnapshotPublisher, PidSnapshotConsumer, heartbeat, initialization/import and recovery together; adopting signed genesis must not re-sign it. If durable population metadata is needed, add only the scoped lifecycle/schema seam; do not implement the later status runtime service or invent credentials to satisfy the old check.
- [ ] #6 Public projection and downstream handoff. CA, registry and status preparation/verification obtain immutable keyVersion/SPKI from authenticated op18 or verified bootstrap-bound public history, never an ordinary dummy signature. Expose typed public-only construction/import APIs that later .134/.135 use with their ordinary SPIFFE broker clients; remove preparation's need for their unavailable production loaders without disguising those loaders as deployed. The adapter adopts the exact root/EGOV leaf/ReaderAuth leaf/initial CRL and their issuance/serial/channel/CRL state, so later issue/revoke/refresh uses the same root and cannot replace initial bytes. Supply .86 a documented manager command/API and manifest for all three complete genesis objects, both RP artifact files, reader public handoff, roots/history/certificates and ordinary consumer import inputs. .86 retains orchestration and validates the whole manifest before op14 and initial projection; .134/.135/.94 retain full runtime, mobile UI and live consumer obligations. P4 N6-N11 stay with their recorded owners.
- [ ] #7 One genuine whole-flow producer control and causal refusals. Before costly work exercise the complete related family using current classes/APIs and the matrix in this task's Plan: prepared real root/EGOV+device-local reader leaf/CRL/two-record genesis, conditional zero-population PID and nonempty shared-epoch PID, bootstrap-bound import/recovery and ordinary-signing refusal. Then run one disposable token-backed producer drive on the rebuilt pinned image with real SoftHSM/OpenBao, normal SPIFFE manager identity, real reader keystore/PoP, accepted transport/SPIRE routes and all current-run inventory; complete the three immutable genesis objects, nine-root/bootstrap history, durable one-use sign/destruction/terminal transition, sole trust NEXT and exact initial projection through existing typed APIs. At effective run_start verify/import real output at the actual CA/registry/status core boundaries; label core proof separately from later unbuilt HTTP services and from .86 TLS/lane acceptance. Do not use .86 W/W2 as executable input. Every matrix negative follows an intact positive and changes one property, names the refusing component/reason, proves no state mutation and binds exact candidate/run/profile/input digests; controlled-key cases are NON_LIVE_CONTRACT_ONLY and do not replace live producer evidence. A missed preparation deadline destroys/recreates with new run/triple, without backdating or cached acceptance.
- [ ] #8 Producer registry and retained evidence. Rebuild only the affected broker image and re-emit the registry with candidate/image/config/layer/manifest digests and explicit supersession of accepted .169, which superseded .168/.151. Preserve the accepted17-row op29 plan/constraints and its real evidence; after implementation re-run its affected certificate/oracle regression and producer smoke on changed bytes, not a reopened .169 task. Keep every unaffected OpenBao/seal-init/edge/SPIRE/CoreDNS pin and lock unchanged. On the rebuilt image re-run the existing nine provider runtime tests and26 live provider rows once and retain seven PENDING_PRODUCER rows as pending; don't manufacture consumer or human PASS. The new registry is CURRENT and immutable for .86/.134/.45/.152/.170 until a later producer changes/re-emits it under the same rule. Consumers never repair or relock it or mix historical pins. Hand off current classes and public manifests needed by .86; preserve historical .85/.168/.169 states, receipts, original W and W2 without edits.
- [ ] #9 Exact-candidate technical and security review. Obtain fresh independent whole-candidate technical review plus a separate focused security review of the new pre-run CA/CRL intent parser/state, device-local generation/PoP/custody/alias lifecycle, exact root reuse, both RP bindings, PID conditional emptiness and consumer adoption/recovery, run-clock deadlines and image/registry closure. Both reviews must resolve the entire producer→.86→later-consumer closure without changing canon, weakening an AC, inventing an authority or substituting fixtures. Every automated criterion and DoD is required for engineering acceptance; this prerequisite has no human demonstration of its own. .86 human AC4 remains pending for the single final walkthrough and its automated AC3 remains mandatory.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
This is one prerequisite family: the RP root/remote leaf, reader device SPKI, ReaderAuth leaf, initial CRL, both registry references and conditional PID snapshot must exist together before the immutable bootstrap binds them. Splitting a lone CRL or leaf repair would leave the same ordering failure. Accepted operation29 and trusted-time/op26 are retained; only missing preparation and consumer import behavior is added.

Order: .169/.85 and accepted RP/status/Android foundations → this producer → fresh .86 attempt → .83/.152/.134/.135/.94 and later .170/release consumers. This task depends on no .86 output and no downstream runtime: use already accepted .54 scoped emulator mechanisms, .82 pinned SDK and .130 registration for the small keystore provisioning seam, and already accepted transport/SPIRE primitives in its own disposable producer control. Do not borrow the preserved WIP implementation or require .83 qualification/.94 UI, .135 service/audit packaging or .134 loader to create pre-run artifacts. The producer consumes canonical static approved RP bindings and a real device-generated public CSR/PoP; the registry JWS is its output, not an input to certificate approval.

Inventory at A directly from canon and the existing diagnosis: FULL52 static entries,50 asymmetric history rows,47 broker op18 SPKIs plus3 native SPIRE/transport public rows;9 roots;17 accepted op29 subjects (7roots+10leaves);edge leaf from transport custody; dynamic ReaderAuth outside static catalogue/history. Preserve the seven FULL additions and three C2SP Ed25519 rows. Initial CURRENT/zeroNEXT inventory precedes all three sequence-zero bytes; bootstrap at exact generated_at binds them; durable bootstrap write precedes destruction and terminal row; only then sole trust NEXT and initial projection at exact run_start. Trusted-time's existing six-field envelope and24h rule remain. Four later FULL online actors are a forward consumer obligation, not additional bootstrap RP records or invented static certificates.

Implement from the pure builders/validators outward: device provisioning and public possession evidence; typed bounded ReaderAuth/CRL intents and durable result state; exact root/remote-leaf reuse and CA import; registry pure materializer and exact signed-genesis import; per-format PID population/adoption/heartbeat; public projection construction without dummy signatures; manager entry and complete public manifest. Share existing canonical validation between preparation and consumers; preserve independent certificate/CRL oracles. New request/receipt encodings are internal typed implementation choices, bounded and versioned in component READMEs, never new canonical trust claims. No new dependency, RPC authority, service host, Compose service, static secret or signature oracle. No source outside the declared fence and no canonical/automation/task change by the author.

Focused positive/causal-negative matrix (record exact argv/inputs and refusing boundary in CRCP Phase A/B):
1. Existing17-row op29 accepted control; mutate root/leaf DER,SPKI,date or issuer → accepted broker intent/oracle plus manager refuses; do not alter the17-row plan.
2. Genuine reader device key/CSR/PoP plus exact AGE registration → reader leaf; mutate possession, instance, run/profile, allowed attributes, online/CA SPKI or device custody → device/preparation intent refuses with no issuance.
3. Initial current-run CRL0 under exact root → both artifacts valid at run_start; mutate issuer,AKI,number,revoked entries,time/freshness,DER/trailing/duplicate/unknown extension → parser/CA/registry refuses without advancing CRL.
4. Manager/PREPARED/deadline → typed preparation success; mutate SPIFFE identity/domain/phase, clock or replay binding → typed refusal; ordinary RP/PID/CA signing remains closed before verified bootstrap/time.
5. Two exact artifact-backed RP records → op26 signed canonical genesis and consumer import; omit either, swap root/leaf/reference/channel/binding/CRL, use correct outer digest with empty/invalid inner payload → materializer/actual registry refuses (outer broker envelope validity alone never counts).
6. Fresh authoritative zero-credential population → empty PID genesis/heartbeat/import; one populated format + other empty → real lists required only for populated format; mutate population missing/conflict, hide an unexpired credential/list, list digest/order/duplicate/epoch/signature/unavailable object or pretend empty means VALID → producer/consumer refuses before CAS.
7. Exact signed-genesis persistence/recovery at run_start → identical stored sequence0, next heartbeat sequence1; mutate stores, bootstrap digest, prior head, future acceptance or re-sign/remint → import/recovery refuses; no extra signature/audit event or head mutation.
8. Complete nine-root/fifty-history/three-genesis chain → durable bootstrap/terminal/soleNEXT/initial projection; mutate any cert/root/history window/digest/SPKI, omit FULL/C2SP row, insert ReaderAuth static row, miss deadline or change op13→op14 digest → exact producer/broker/trust boundary refuses before traffic.

Verification at the future implementation's exact A/C: pre-work preflight; sealed focused :ops-keys:opsKeysTest/:opsKeysCompiledBoundary and existing :adp-rp-access-ca, :svc-rpreg and :svc-status check/test lanes (derive exact current tasks and writable paths at A); reader provisioning device positive/negative over pinned disposable emulator; python registry-pin tests; token-backed temporal/certificate/whole-genesis/runtime/registry smoke on the rebuilt image; frozen Phase B and pre-candidate/verify-candidate; git diff --check A..C; make verify once after Root's fresh shared-capacity admission. Consolidate causes before heavy gates, record property-to-test mapping for any replaced cases, and never relabel historical diagnostics as new candidate PASS. The existing nine diagnosis controls are source causal evidence, not these future acceptance checks.

Before any image/device/gate operation, freshly measure the joint filesystem, current manifests/layers, retained classes/toolchains and incremental overlap; BGOW allocation42,949,672,960B and joint floor23,760,732,160B contain one common10GiB reserve plus nonBG reservation. The old23.1GB attribution is not a forecast. No prune/cleanup or daemon. Freeze one complete public producer packet and record current/superseded digests; later consumers inherit it. No .86 human AC4 substitution, no weakening automated AC3; keep P4 forward N6-N11 at their owners.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker identity: bgow-171-implementation-codex61-a1 (same native /root/bgow_171_implementation_codex61_a1; accepted Codex gpt-6.1-sol/xhigh until2026-10-07T08:30Z; native initialization API unexposed)
Worker branch: codex/bgow-001-171-attempt-3
Expected worker worktree: Root-registered reuse of isolated native carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 in fa2385b377cb as vscode1000, switched only after independently checked committed A3; host carrier alias Git invalid
Reviewed contract: retain reviewed P6e0673efc23809eb317214b8e5e06c9b39ceb9c1 Description/AC/DoD/Plan, refs/labels/dependencies and exact24 source fences unchanged; all AC1-9/DoD1-3 unchecked. This is second product rework; setup/capacity/evidence rollovers remain distinct.
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.171/preparation-a3-codex61-20261005/CRCP-PHASE-A-FINAL-r1.md
CRCP Phase A SHA-256: 7a37712dba0cb54272c7a70603d939ae1c15bc7de8a1728699dad31fc33510b9
Archived attempt2 immutable/pushed C2: 5fc08dde5f00b0b51e45f5e0dfc93667ce33aeb7, tree d4b0c9a2d87a1d05f58f17a0ec8d5105bbc3292b, sole parent A2 289862a882765cee372b576fdb591eccdd256fd3. D2 actual source native1 at installed-location guard after genuine ready0, before UID/Readerkey/CSR/PoP. Original internal install branch/PMpath/count unexposed; retained conditionalcommand/source/actuallogs bound.
Actual narrow D2dr2 native1: same-retained API37ready0, exact package PMpath1/empty; UID/oldguard replay not reached, no key/Activity/install/source operation; gracefulownedshutdown0. Missingpackage/persistence/usernamespace is not inferred. D2d/D2dr1 capacity/setup guard rollovers are separate from the two product failures; corrected boundary live-ready0/observedbound/graceful0 evidence is scoped.
One coherent repair: public commandstatus/transport/install/currentpackage/closedpath/independentAPKdigest/UID/context/API/lifecycle and lost/inert regression mapping, with cheap truthful sourcehypothesis falsifiers before genuine reader14controls/CSR/PoP/leaf/reopen. Whole G1–G8 per-family input/startup/write/control/reuse frontier 45f9172c4058fdf98720d24a8bf354eb966412855f4d1bb96acce102a70bd335 and short bootstrap packet 295bd2179fd669863f76b512ed4fc0aa40df2b08f536f72edca8831e1d78fc84. No genericoracle/keyexport or foreignfence change; op29/ordinarysigning stays fail-closed.
Independent coherent-plan/activation check then Root task-only A3/newregisteredattempt3 branch/pre-work0; carry A2..C2 68sourcepaths UNCOMMITTED; ONE C3 directchildA3. All mandatory exactC3 gates, genuinewhole/core/image/registry/runtime/freshreviews remain required. No artificial rawpath prerequisite, ownhumancheckpoint, initvisibilityblocker or currentacceptance. Sameauthor/currentroute, no ledger/main/push authority delegated.
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/3/bgow-171-implementation-codex61-a1; sealed focused :ops-keys:opsKeysTest/:opsKeysCompiledBoundary, :adp-rp-access-ca:check, :svc-rpreg:check, :svc-status:check (exact current argv/writable mirror/toolchain derived at A and retained); (cd infra/key-management && python3 -B -m unittest test_registry_pins); complete8-family Phase-A actual-class positive/causal-refusal matrix including ordinary pre-bootstrap signing refusal and import/recovery; real pinned reader-device provisioning positive/negative; affected op29 certificate/oracle regression, one complete rebuilt-image token-backed producer drive and all9 provider runtime tests/26 live rows/7 pending rows retained; frozen CRCP-PHASE-B.json and sidecar, then automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/3/bgow-171-implementation-codex61-a1; git diff --check A..C; automation/bin/swarm verify-candidate BGOW-001.171 --base A --candidate C; one make verify after fresh forecast and Root stage admission; fresh exactC whole technical and separate focused security reviews
Attempt3 verification additions: ordinary exact-A3 pre-work0 before any source carry/edit; seal cheap source-owned install/transport/path/UID positives and causal refusals plus lost/inert obligation mapping under the reader fence before heavy work; retain every current Plan/command, genuine same-device 14refusals/CSR/PoP/leaf/reopen, whole G1-G8/core/image/Python/runtime/registry evidence, exact-C3 PhaseB/sidecar/pre-candidate/diff-check/verify-candidate/make verify and fresh whole technical/separate security reviews. Derive actual new Python-test argv at A3 and retain it; no historical diagnostic substitutes for those proofs.
Coverage reuse: only proved complete consumed-input equality permits scoped historical reuse; no C1/C2 aggregate or source-equality orientation becomes a C3 gate/acceptance PASS.
Forward controls and demo: .134/.95 conditional PID, .134 stale CURRENT and P4 N6-N11 retain owners at their next permitted checkpoints; frozen original forward map /home/user/bgow-scratch/evidence/BGOW-001.171/preparation-a1-codex61-20261004/FORWARD-CONTROLS.md SHA-256 3325b5561eeab05ccbf7dba47e0b9bfea8bb6035775d07f62201459831553485. .171 has no own human demo; .86 AC3 remains mandatory and AC4 final walkthrough pending.
Capacity/routing: fresh manifest/path/layer/cache/overlap and literal Root admission precede every future heavy stage; BG allocation42949672960B from baseline131889401856B and jointfloor23760732160B already include ONE10GiB plus peer reservation. No historical23.1GB fresh attribution, cleanup/prune/timer/pause/daemon or delegated campaign ownership.

Superseded attempt2 Notes with complete original attempt1 planning archive, retained verbatim:

`````text
Attempt: 2
Worker identity: bgow-171-implementation-codex61-a1 (same native /root/bgow_171_implementation_codex61_a1; accepted Codex gpt-6.1-sol/xhigh until2026-10-07T08:30Z; initialization unexposed)
Worker branch: codex/bgow-001-171-attempt-2
Expected worker worktree: Root-registered reuse of isolated native carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 in fa2385b377cb, switched only after independently checked committed A2; host carrier alias Git invalid
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.171/preparation-a2-codex61-20261005/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 7783bc4923c13897afbabc735e38bc47bc68fa23d416e5aab2d4b70000ee2802
Reviewed contract: retain reviewed P6e0673efc23809eb317214b8e5e06c9b39ceb9c1 Description/AC/DoD/Plan and exact24 source fences unchanged; all AC1-9/DoD1-3 unchecked. Next C2 sole direct parent of Root-created A2. Real exact-A2 pre-work required before source generation/build/focused work.
Previous attempt archive: attempt1 A1=45d7f84c094054063f90ac90eb37815237b4f44c; immutable C1=f3e15547aa49ec2a611a30833e473e4981adaa9e; tree d476fd2e44a26053f7c9fcaca8bdcf2a3a269f6f; preserved pushed codex/bgow-001-171-attempt-1. S17 actual native/wrapper/sealed aggregate exit1: production-entrypoint-wiring refused missing BGOW_BOOTSTRAP_SIGNER_KEY_VERSION;21 earlier RP tests passed and2 later registered tests not reached; OPS/compiled-boundary/CA/PID-PG reached without task refusal; conditional exports not reached/empty. Terminal f675e78921a9164cdd7a4736caa7bd5c4c2c7aaa948b5390ff0b29a9f8689dbc; MIRROR35 b8c09a2ff58abb9df364b6a60650d939dc49907f9896f7d142e66075e55c62f1. No task acceptance/full make verify/device/producer/registry/reviews. Original C1 packet c76129d52beff04576bedef0603372a14b03e39c2a302fb9b2982df036345bac and PhaseB b666a156b648eda8e4a5ba8df063bba6429b026980fc7872bc69dabbc8172fa9 retain their limited truth.
Consolidated Rework R1: align real production MainKt fixture with authentic controlled prepared-bootstrap/genesis/public pins/artifact/root/SPKI/horizon inputs and exact no-resign/empty-audit/reopen invariants; keep missing/mixed/foreign/future/store-conflict refusals, main-only/TLS/audit admission and all registered assertions/lost-test mappings. Production optional import/fresh-zero fallback, skip or dummy bootstrap prohibited. Proposed correction remains a hypothesis until changed compiled positive/causal controls execute.
Whole-family remaining delta: genuine AndroidKeyStore CSR/PoP/custody/leaf and Java causal controls; exact-C compiled production/separate oracle exports; rebuilt broker whole SoftHSM/OpenBao/SPIRE/transport/device50history/9roots/3genesis/bootstrap/destruction/soleNEXT/projection drive; actual CA/RP/PID core imports; affected certificate/oracle and9 runtime/26 live/7 pending registry rows; registry supersedes .169/.168/.151; exact-C2 required gates and fresh whole technical/security reviews. No consumer/human PASS.
Coverage reuse: retain77 scoped NON_LIVE source properties under e8b3525ca6a9c2d1e9e11f371570719583f87eade4248a0b88d89b02ec6a1966 with original S14 70/7 exit1 and separate3+4 supplements. Reuse only with proved test/helper/production/canon/mutant input equality; no successful-target repetition solely for new attempt/commit. Changed RP and mandatory exact-C2 gates justify future checks. Old PhaseB readiness and historical exports are not new readiness/acceptance.
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/2/bgow-171-implementation-codex61-a1; sealed focused :ops-keys:opsKeysTest/:opsKeysCompiledBoundary, :adp-rp-access-ca:check, :svc-rpreg:check, :svc-status:check (exact current argv/writable mirror/toolchain derived at A and retained); (cd infra/key-management && python3 -B -m unittest test_registry_pins); complete8-family Phase-A actual-class positive/causal-refusal matrix including ordinary pre-bootstrap signing refusal and import/recovery; real pinned reader-device provisioning positive/negative; affected op29 certificate/oracle regression, one complete rebuilt-image token-backed producer drive and all9 provider runtime tests/26 live rows/7 pending rows retained; frozen CRCP-PHASE-B.json and sidecar, then automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/2/bgow-171-implementation-codex61-a1; git diff --check A..C; automation/bin/swarm verify-candidate BGOW-001.171 --base A --candidate C; one make verify after fresh forecast and Root stage admission; fresh exactC whole technical and separate focused security reviews
Attempt2 verification additions: retain every current task command from attempt1 Notes/Plan. New exact-A2 pre-work; admitted changed RP startup positive/causal controls with exact lost/inert mapping; genuine device provisioning controls; Python registry-pin tests; complete rebuilt-image producer/certificate/runtime/registry smoke; frozen A2-bound PhaseB/sidecar/pre-candidate; git diff --check A2..C2; automation/bin/swarm verify-candidate BGOW-001.171 --base A2 --candidate C2; one make verify after fresh admission; independent exact-C2 technical/security reviews. Never replace these with historical diagnostics.
Forward controls and demo: unchanged original map3325b5561eeab05ccbf7dba47e0b9bfea8bb6035775d07f62201459831553485; carry .134/.95 conditional PID, .134 stale CURRENT and P4 N6-N11 to owners' next permitted checkpoints. .171 has no own human demo; .86 automated AC3 mandatory/human AC4 final walkthrough pending.
Capacity/routing: fresh manifest/path/layer/cache/overlap and exact Root admission filename/decision before each heavy stage. No cleanup/prune/pause/timer/daemon. Accepted temporary Codex gpt-6.1-sol/xhigh route until2026-10-07T08:30Z; actual native initialization event unexposed. Root retains all campaign ownership.
Original planning evidence/Notes: preserve the complete attempt1 planning-evidence block verbatim as archived context, including .86 W/W2 exclusions, current contract/forwards and prior PhaseA bytes; do not relabel historical receipts.

Superseded attempt1 Notes and planning evidence, retained verbatim:

````text
Attempt: 1
Worker identity: bgow-171-implementation-codex61-a1 (reserved native /root/bgow_171_implementation_codex61_a1; accepted Codex gpt-6.1-sol/xhigh under temporary owner routing until2026-10-07T08:30Z; actual native initialization event unexposed)
Worker branch: codex/bgow-001-171-attempt-1
Expected worker worktree: registered isolated native carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 in fa2385b377cb, switched by Root only after committed A; host carrier alias Git invalid
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/1/bgow-171-implementation-codex61-a1; sealed focused :ops-keys:opsKeysTest/:opsKeysCompiledBoundary, :adp-rp-access-ca:check, :svc-rpreg:check, :svc-status:check (exact current argv/writable mirror/toolchain derived at A and retained); (cd infra/key-management && python3 -B -m unittest test_registry_pins); complete8-family Phase-A actual-class positive/causal-refusal matrix including ordinary pre-bootstrap signing refusal and import/recovery; real pinned reader-device provisioning positive/negative; affected op29 certificate/oracle regression, one complete rebuilt-image token-backed producer drive and all9 provider runtime tests/26 live rows/7 pending rows retained; frozen CRCP-PHASE-B.json and sidecar, then automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.171 --base A --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.171/1/bgow-171-implementation-codex61-a1; git diff --check A..C; automation/bin/swarm verify-candidate BGOW-001.171 --base A --candidate C; one make verify after fresh forecast and Root stage admission; fresh exactC whole technical and separate focused security reviews
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.171/preparation-a1-codex61-20261004/CRCP-PHASE-A.md
CRCP Phase A SHA-256: b7bff68505aecf2bc4d2d2bf5286178d1ffa0d727813764f661fa95712bf9f21
Reviewed contract: exact P 6e0673efc23809eb317214b8e5e06c9b39ceb9c1; fresh semantic READY/0BLOCKING/2NONBLOCKING and one full current-P automation/dispatch validation PASS. The complete8-family producer and ordinary exact declared fence remain frozen. This task has no own human demo; .86 AC4 remains deferred and automated AC3 remains required.
Forward controls: P4 N6-N11 retain .88/.170/.93/.134 owners; current semantic N1 per-format public PID consumers stays .134/.95 and N2 stale .134 CURRENT wording stays .134 at its next permitted checkpoint. Full forward map /home/user/bgow-scratch/evidence/BGOW-001.171/preparation-a1-codex61-20261004/FORWARD-CONTROLS.md SHA-256 3325b5561eeab05ccbf7dba47e0b9bfea8bb6035775d07f62201459831553485. No successor task or reviewed Plan patch here.
Capacity: this small preparation does not admit source/image/emulator/live/full gates. Fresh manifest/path/overlap forecast and Root admission precede heavy work; BG allocation42949672960B/joint floor23760732160B already include one10GiB reserve plus nonBG reservation. No cleanup/prune/timer/pause change.

Planning evidence and Notes retained verbatim from P:

Confirmed whole-genesis gap after BGOW-001.86 attempt2; this is a new producer prerequisite, not candidate/revalidation of accepted .169/.85/.168.
Source causal packet: /home/user/bgow-scratch/evidence/BGOW-001.86/2/bgow-86-implementation-codex61-a2/WHOLE-GENESIS-DIAGNOSIS.md (report SHA-256 6cb22fe20e82459d329e9d3cd8bd40c05a0db79f99ee866d1e62455ef2fed541); PACKET-SEAL.jcs.json SHA-256 927e98a038621c636be147a117e68fd60c8ab97a02da0956ee25c585da930a21; SHA256SUMS 205ae2fb28fb297f56fb996534f1be671f8e9d4a0a6fa8ae06035f877d4d1a2b. Nine executed shipped-class controls (4positive/5refusal), API inventory and50FULL history rows are retained input evidence only.
Original .86 W35a1b0d8bac5277d6735f32863509890a6585e63 and current W2 94294d18f1c696b8efe50aa362647452dc5c3e32 stay preserved and are not this task's executable input or candidate.
Planning packet: /home/user/bgow-scratch/evidence/BGOW-001.86/prerequisite-plan-codex61-20261004. Exact new P requires one fresh independent Codex semantic review and current automation/dispatch validation before activation. Temporary accepted routing Codex gpt-6.1-sol/xhigh until2026-10-07T08:30Z; read current routing at dispatch. Native initialization event unexposed; no invented provenance.
````
`````
<!-- SECTION:NOTES:END -->
