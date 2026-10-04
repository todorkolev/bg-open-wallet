---
id: BGOW-001.86
title: >-
  Run the bg-open-wallet.test DNS, TLS edge and client trust for browsers and
  emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-04 13:16'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.85
  - BGOW-001.54
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/architecture/deployment.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
modified_files:
  - infra/platform
  - scripts/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
  - infra/key-management/locks/synthetic-key-provider-v1.lock.json
  - infra/key-management/locks/synthetic-key-provider-v1.receipts.json
  - infra/key-management/owner_lock_producer.py
parent_task_id: BGOW-001
type: task
ordinal: 86000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the demo composition resolves every synthetic host under bg-open-wallet.test through the pinned CoreDNS, terminates TLS 1.3 at the pinned nginx edge with the PKCS#11-held edge key, routes each declared host to its service or to an explicit typed not-yet-deployed response instead of a blanket 503, and installs and removes the run-scoped resolver and trust anchor on the host and the emulator.
requirement_ids: OPS-001; SRV-030; SEC-001; DAT-002
acceptance_ids: ACC-013; ACC-014; ACC-058
contract_ids: CTR-021
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 CoreDNS serves the run zone with addresses that route to the composition rather than the documentation address, and the nginx edge terminates TLS 1.3 with the synthetic root, proxies every declared host of the exact host allowlist and returns a typed NOT_DEPLOYED response for a declared host whose service is not yet packaged, distinguishable from a routing or TLS failure
- [ ] #2 Resolver and trust-anchor installation for every applicable FULL client lane - Compose service resolution, backend and CLI read-only CA bundles, host split resolution, a fresh browser profile or NSS store importing the exact root as serverAuth only, and the Android emulator - reuses the accepted BGOW-001.54 lane mechanisms, is scoped to the exact BGOW-001.85 transport root, reaches only the exact in-zone host allowlist and is removed at teardown; a foreign host, another root or surviving state fails.
- [ ] #3 A smoke drive resolves every declared host, completes a TLS 1.3 handshake and fetches one response per host; it is part of the declared verification and fails on an unresolved name, a handshake failure or an untyped error. Per lane the drive also proves the BGOW-001.54 negatives: a mismatched root or edge digest, extra anchor, another root, unknown in-zone name answered other than authoritative NXDOMAIN and any user bypass are each refused at their intended boundary before HTTP. This is the accepted FULL evidence for the client-qualification COMPOSE, HOST_SPLIT_RESOLVER, ANDROID, BROWSER, BACKEND and CLI resolution rows; the E2E ledger stays byte-identical and no pre-.128 run receipt is claimed.
- [ ] #4 A human executes name resolution and TLS termination for every declared host from a browser and from the emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #5 The platform lifecycle in scripts/platform starts the BGOW-001.151 key-broker and OpenBao as the manager: it creates the run-scoped 256-bit OS-CSPRNG seal PIN, runs the BGOW-001.151 one-use initializer, delivers the seal PIN only to the OpenBao PKCS#11 plugin and the edge PIN only to the edge process as read-only 0600 tmpfs secrets, destroys the seal PIN at teardown, and destroys the edge PIN at the teardown+31d horizon, when the listener stops and edge custody is destroyed (until then the edge serves only the static read-only GET/HEAD plane). No workload or candidate code receives the Docker socket or either PIN, and a seal PIN or unseal material surviving teardown, or an edge PIN surviving the teardown+31d horizon, fails the drive; no destructive product operation is added.
- [ ] #6 The FULL demo bring-up is one manager-owned documented command that starts the edge and DNS plus exactly the runtime services declared by the bounded Compose profiles in the selected profile's active component roots, and at teardown stops its dynamic routes and runtime services, keeping only the edge's static read-only GET/HEAD plane (CoreDNS, listener and TLS key) until teardown+31d, when the resolver and listener stop and edge custody is destroyed. A runtime task joins the demo composition by contributing its bounded Compose profile in its own component root, with no infra/platform or scripts/platform edit for that purpose; a profile with a workload Docker socket, host network, privileged mode or an undeclared network, secret or volume is refused with its component named. BGOW-001.87 completes this bring-up into the all-host live drive.
- [ ] #7 Under the FULL selection the CoreDNS zone, the edge SAN inventory and the routed host map are derived from exactly the selected profile's exact HTTPS DNS authority list read from baseline, never from a hard-coded name set, while the E2E selection keeps exactly its 24 authorities. A FULL surface whose authority is absent from that list is refused and blocks the task that needs it with the authority named; no task invents an authority.
- [ ] #8 The platform produces real canonical run-bootstrap/genesis material through the BGOW-001.151 post-bootstrap normal-SPIFFE broker and the accepted BGOW-001.85 lock/root bindings: initial CURRENT keys and sequence-zero registry/status/time bytes, the exact one-use bootstrap JWS and independent signer-SPKI pin, exact out-of-band root DER, terminal bootstrap-key history and the initial trust projection. The signed run horizon, private-key destruction and scoped client verification are enforced before traffic; missing, foreign, fixture-produced or expired material is refused. A documented reproducible bring-up supplies legitimate current-run DNS/host/root/bootstrap inputs for BGOW-001.83 without borrowing a future BGOW-001.128 acceptance, weakening teardown or claiming a human demonstration. Bind the durable verified JWS, immutable signed triple, pre-bootstrap CURRENT/zero-NEXT inventory, post-bootstrap initial trust-projection sequence-zero CURRENT+sole-NEXT, terminal bootstrap history, independent root/SPKI and .85 lock digests to this exact run/profile/candidate, and hand the authenticated inputs to .134 and .45 for their later live provider proofs against the CURRENT accepted upstream producer set (the .151 broker image as re-emitted by BGOW-001.168). The accepted BGOW-001.85 root and lock bindings are used only under the same signed horizon they were minted for; a run whose signed horizon differs, which after the abandoned BGOW-001.85 production run is every run because the committed prospective .85 triple is unsigned and was never bootstrapped, remints all five tracked lock, receipt and root files with the BGOW-001.85 producer's ordered steps inside the very run it bootstraps and before that run's generated_at deadline, so the PKCS#11 edge key those steps certify is the key its edge serves until teardown+31 days and its typed operation 14 passes the same provider-lock digest that the same run's typed operation 13 bound; a root whose validity differs from the signed run start and teardown+31 days, locks that do not bind it, a digest that differs between operations 13 and 14, an edge key that is not the certified one, or any reuse of the committed .85 bytes is refused and starts a new run. An unsigned prospective .85 triple or this handoff alone is not a provider PASS for the seven pending rows.
- [ ] #9 For the BGOW-001.151 Plan matrix rows #03 TRANSPORT_TLS_EDGE_BROKER_BOUNDARY_OR_NON_EDGE_DIRECT_PKCS11_BOUNDARY_REJECTED, #10 BOOTSTRAP_SPKI_DIGEST_SIGNATURE_OR_RELEASE_BINDING_MISMATCH_REJECTED, #26 SEAL_PIN_PERSISTENCE_EXPOSURE_OR_NON_0600_TMPFS_DELIVERY_REJECTED and #27 MISSING_WRONG_OR_LOST_SEAL_PIN_REQUIRES_WHOLE_RUN_REBUILD, produce distinct content-addressed live consumer results before this task’s engineering acceptance. Drive the actual edge lifecycle/direct-caller refusal; reject wrong independent bootstrap SPKI, signature and root binding before traffic; refuse persistent or non-0600/non-tmpfs seal PIN delivery; and show missing/wrong/lost seal PIN cannot restart the old run and instead requires a fresh run, new key material and bootstrap. Each result binds its candidate, run/profile, attempted mutation, exact refusal and unchanged/cleaned state. A .151 broker-only subresult or focus fixture cannot satisfy these four edge/platform outcomes.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replace the always-503 edge with a routed host map over the accepted locks and pinned images, give an undeployed host a typed response instead of a blanket 503, wire host and emulator resolution and trust, and prove every name with a resolve-handshake-fetch smoke drive. Demo-grade host exposure outside the repository stays out of scope. Own the manager-side lifecycle of the BGOW-001.151 broker and OpenBao seal, the FULL bring-up that starts the active component roots' bounded Compose profiles, and the selected-profile authority derivation for the zone, SAN set and host map.

Carry the accepted BGOW-001.144 edge-certificate SAN refusals forward unweakened: condition family 13 — missing_dns_san, extra_dns_san, wildcard_san, ip_san, uri_san, email_san, case_changed_san, non_profile_san — stays declared and registered against the FULL-selected authority list, and its declared-versus-registered closure stays green. Extend the same family with the two refusals AC7's derived SAN inventory still lacks: an authority that is not ASCII-lowercase, and a SAN inventory that is not the selected profile's exact ascending unique order, are each refused before the edge serves, each with its own registered condition and mutation.

Implement the real platform run-bootstrap/genesis orchestration in this task's declared scripts/platform and infra/platform paths, using BGOW-001.151's post-bootstrap normal-SPIFFE typed operations and BGOW-001.85's accepted locks/root. Produce the canonical initial CURRENT keys/certificates, immutable sequence-zero registry/status/time bytes and exact nine-root/key-history bootstrap; retain the independent signer-SPKI pin and exact out-of-band root DER bindings. Enforce the signed generated_at/run_start/expires_at ordering, one-use bootstrap signing, durable JWS write, private-key destruction and terminal history row, then the required initial trust projection at run start. Existing fixture bootstrap.py outputs and future BGOW-001.128 release-context acceptance are not live producer inputs. This task supplies the real producer route; it does not assert that the current scaffold already implements it.

Use current existing emulator-lane source to prove this task's own exact-candidate real DNS/TLS and Android scoped-installation/teardown smoke, without borrowing old BGOW-001.83 acceptance. Preserve KVM/digest checks, physical-row distinction, exact authority/root checks and all current negatives. The public edge uses the real transport key boundary; any deployed upstream requires exact SPIFFE mTLS and may never receive a plaintext/static-credential fallback. A genuinely unpackaged host retains only the existing typed NOT_DEPLOYED response; no running service is hidden behind it. BGOW-001.152 retains its full edge/helper and all-workload rollover/restore qualification. Hand a reproducible validated bring-up route and current-run DNS/host/bootstrap/root evidence to BGOW-001.83; after teardown create a fresh legitimate run rather than retaining forbidden state or reusing expired evidence.

As part of the already-owned manager bring-up, edge and bootstrap smoke, emit separate accepted live results for canonical negatives #03, #10, #26 and #27. Test both an intact positive and each named escape at the actual edge/secret/run boundary; bind the four results to this candidate and pass them to BGOW-001.45. Keep the existing AC1–AC8 DNS, TLS, secret and bootstrap requirements unchanged.

Hand the exact canonical JWS/horizon/root/lock/sequence-zero provenance and content digests to .134 and .45. Drive .151's already implemented authenticated broker handoff through the real normal-SPIFFE manager route; reject any mismatch or missed preparation by starting a new run. Do not label this producer handoff as a live provider refusal for #05/#06/#08/#18/#20/#28/#29.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Edge custody follows the canon horizon (journeys.md, ops-platform.md, release-profiles.md): the seal PIN is destroyed at teardown; the edge listener, CoreDNS and TLS key serve only the static GET/HEAD plane until teardown+31d and are then stopped and destroyed; zero-overlap and custody rules are unchanged.

Per-run lock remint (BGOW-001.85 hand-off). The committed BGOW-001.85 root and both locks belong to an unsigned prospective horizon whose run was never bootstrapped, and a signed run accepts a transport root only when its validity is exactly the signed run start to teardown+31 days. A run therefore uses the .85 root and lock bindings only under the same signed horizon they were minted for, and every other run remints all five tracked files - infra/platform/local/locks/synthetic-run-transport-v1.lock.json, synthetic-run-transport-v1.receipts.json and transport-root.der, and infra/key-management/locks/synthetic-key-provider-v1.lock.json and synthetic-key-provider-v1.receipts.json - with the BGOW-001.85 producer in its documented owner order (root and transport lock first, then the provider lock that binds them, then typed operation 13) inside the run it bootstraps and inside that run's preparation gap. Producer reuse, exact scope: at the accepted BGOW-001.85 candidate the producer's only mint entry is infra/key-management/owner_lock_producer.py produce(args, report), which builds its own ConnectedRun, always ends in run.cleanup() (every container, the network, every volume including the edge token volume that holds the TLS key, and the private state), is never bootstrapped and returns no handle, so it can neither be applied to the run this task bootstraps nor leave the edge key in place; its module helpers, the OwnerLockProducerKt issue, provider and admit modes and the public runtime_smoke.ConnectedRun surface are sufficient and are used unchanged. This task therefore declares exactly one additional producer file, infra/key-management/owner_lock_producer.py (no other infra/key-management path), and factors the mint steps from the isolated edge token and OpenBao-generated edge PIN through the non-exportable P-256 key pair, issue, the transport lock, the provider lock, the accepted-lock admission and typed operation 13 into one function that receives the live run, the horizon and the evidence inputs, never tears anything down and returns the five files' bytes, the certified edge key identity and the bound provider-lock digest; produce stays the wrapper that builds its own run, performs the unchanged bootstrap-credential destruction and endpoint disable before any transport step, calls that function, runs the unchanged handshake smoke and tears down, so its CLI, step order, refusals and outputs are unchanged, and the declared verification shows both that the function performs no teardown and that produce still does. The orchestration in scripts/platform supplies the signed horizon and its own run object over that ConnectedRun surface with teardown overridden in this task's scope, calls the function only after the bootstrap credential is destroyed, its endpoint disabled and the manager holds its normal-SPIFFE SVID, keeps the edge token volume and PIN until teardown+31 days under AC5 and AC6, passes the same provider-lock digest in typed operation 14 as in operation 13, and mounts into the OPS-KEYS JVM containers a directory that does not contain the edge PIN secret, so the PIN reaches only the token tool and the edge. The signed generated_at/run_start/expires_at ordering, the root notBefore/notAfter check, scoped client verification, teardown and every refusal above are unchanged, and a root or lock that does not match the signed horizon is refused with its dependent inputs. A remint is new producer output, never an in-place edit of accepted bytes. This task performs no remint inside or after a release run context, a lock-index freeze or the BGOW-001.45 candidate C, so the immutability of accepted owner-lock bytes and BGOW-001.45's no-later-implementation-lock-mutation rule are untouched; whether and how the release run's own locks are minted, committed, bound and frozen stays with BGOW-001.128 and BGOW-001.45 and is neither decided nor weakened here. The five files change only in a reviewed candidate whose committed scope declares them: this task's worker commits exactly the one set written by the run whose evidence it hands off, and the independent review evaluates it with the exact candidate. A consumer whose declared scope omits those paths, such as BGOW-001.83, runs the reproducible bring-up with the producer in a disposable copy and keeps its reminted files as run evidence outside its tree. The remint claims no human demonstration.
<!-- SECTION:PLAN:END -->
