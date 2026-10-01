---
id: BGOW-001.86
title: >-
  Run the bg-open-wallet.test DNS, TLS edge and client trust for browsers and
  emulators
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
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
- [ ] #8 The platform produces real canonical run-bootstrap/genesis material through the BGOW-001.151 post-bootstrap normal-SPIFFE broker and the accepted BGOW-001.85 lock/root bindings: initial CURRENT keys and sequence-zero registry/status/time bytes, the exact one-use bootstrap JWS and independent signer-SPKI pin, exact out-of-band root DER, terminal bootstrap-key history and the initial trust projection. The signed run horizon, private-key destruction and scoped client verification are enforced before traffic; missing, foreign, fixture-produced or expired material is refused. A documented reproducible bring-up supplies legitimate current-run DNS/host/root/bootstrap inputs for BGOW-001.83 without borrowing a future BGOW-001.128 acceptance, weakening teardown or claiming a human demonstration. Bind the durable verified JWS, immutable signed triple, pre-bootstrap CURRENT/zero-NEXT inventory, post-bootstrap initial trust-projection sequence-zero CURRENT+sole-NEXT, terminal bootstrap history, independent root/SPKI and .85 lock digests to this exact run/profile/candidate, and hand the authenticated inputs to .134 and .45 for their later live provider proofs against the CURRENT accepted upstream producer set (the .151 broker image as re-emitted by BGOW-001.168). An unsigned prospective .85 triple or this handoff alone is not a provider PASS for the seven pending rows.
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
<!-- SECTION:PLAN:END -->
