---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-08-03 10:09'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/platform/local
  - scripts/platform
  - .github/workflows/synthetic-runtime.yml
parent_task_id: BGOW-001
type: task
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement manager-owned Docker Compose runtime, immutable run bootstrap/horizon, exact .test DNS/TLS edge, startup/teardown policy and fail-closed synthetic admission.
requirement_ids: OPS-001; SEC-001; SUP-001; SRV-030; SRV-033; DAT-001
control_ids: OPS-001-C01–C02; SEC-001-C01–C02; SRV-030-C01–C05; SRV-033-C01–C05; DAT-001-C01–C08
acceptance_ids: ACC-013; ACC-015; ACC-038; ACC-042; ACC-043; ACC-058; ACC-068; ACC-069
contract_ids: CTR-021; CTR-035–CTR-038; CTR-042
capability_ids: CAP-001; CAP-047; CAP-048; CAP-053
journey_ids: J-10; J-22; J-27
risk_ids: R-17; R-21; R-22; R-25; R-26
delivery_gate_ids: DOD-009; DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Docker Engine 29.6.2 Compose projects implement isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress; the validator for infra/platform/local/locks/synthetic-run-transport-v1.lock.json enforces its indexed G1 path-specific schema and common envelope, requires owner BGOW-001.05 and status ACCEPTED_TRANSPORT_INPUT, binds the immutable baseline digest and fails closed on a missing/placeholder/mismatched instance without baseline mutation; no accepted instance is written at this gate, and the two canonical obstacles are recorded verbatim rather than worked around: the closed G1 schema carries no CoreDNS artifact field although canon requires that digest in this lock, and no task in the current graph can honestly write an accepted instance because the roots are created by OPS-KEYS whose custody is BGOW-001.22, which itself depends on this task and consumes this lock read-only
- [ ] #2 The one-use bootstrap validator and transition state machine implement exactly the pinned bootstrap transition table in the Plan section: its closed state set, its closed event set, and every row's guard, next state and guard-failure outcome, with no row widened, merged or added; every accepted transition and every refused transition is exercised individually, and an event outside the closed set is refused
- [ ] #3 CoreDNS and TLS-edge code takes the authority inventory solely from synthetic_transport.exact_https_dns_authorities at profile lines 83 to 107, validated as exactly 24 entries that are distinct, lowercase, ASCII-sorted and suffixed .bg-open-wallet.test, with no other field admitted as a source; TLS behaviour implements exactly the pinned TLS proof matrix in the Plan section, each row proved by its own positive case admitted and its own negative case refused, with no row widened or merged; before OPS-KEYS exists the brokered issuance and Nginx handshake paths use task-local non-deployable fixtures generated under infra/platform/local with declared paths, a validation contract and non-deployable markers, owned by this task rather than by the G2 tree, and neither can enter active admission, release output or runtime fallback
- [ ] #4 Real-data, production, external-provider, production-root, backup and fallback configuration is rejected; fixture loss/rebuild and edge partition-escape tests pass, active admission fails closed without the real OPS-KEYS broker plus real edge token/PIN/ACL custody, and this task makes no operational key-custody or active-runtime READY claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the isolated Compose transport and admission plane over Docker Engine 29.6.2, the G1 owner-lock validator, the bounded bootstrap transition table, and the CoreDNS plus TLS-edge substrate, with task-local non-deployable broker and SoftHSM fixtures kept strictly out of active admission.

Two independent plan reviews ran before any implementation. The first returned six blocking items, three of which were my own errors; the second returned two more, both boundedness defects in criteria I had called finite while they were still prose. This section carries the result: the two tables that make AC#2 and AC#3 decidable, and the ambiguities that must be resolved by manager decision before a worker is dispatched.

## Corrections to my own earlier claims

Canon does enumerate the authority inventory. synthetic_transport.exact_https_dns_authorities at profile lines 83 to 107 lists exactly 24 entries, distinct, lowercase, ASCII-sorted and all suffixed .bg-open-wallet.test; I verified that count myself. My earlier claim that canon states the count but not the members was wrong, and it was wrong because I searched for a pattern instead of reading the declared sequence, which is why two scans returned 17 and 25.

make verify-workload does not fail to reach this code because the container is sealed; the repository is mounted read-only at /workspace. The accurate statement is that the gate does not execute or validate scripts/platform or this runtime unless explicitly wired. verify-security.sh reads only implementation.yml among workflows but also reads Dockerfiles, the Makefile, the runner and the entrypoint.

## Two canonical obstacles, recorded rather than worked around

The accepted-lock lifecycle is cyclic with no eventual writer. The schema is closed, requires all twelve fields and fixes pin_state to RESOLVED, so an instance is fully resolved or absent. Canon assigns both producer_task and release_acceptance_task for this lock to BGOW-001.05 at profile line 5260, yet the root and edge certificates are created pre-run by OPS-KEYS, whose custody is BGOW-001.22, and BGOW-001.22 depends on this task and consumes this lock read-only. No task in the current graph can write a canonically accepted instance, and writing syntactically valid placeholders under RESOLVED would be the fixture-as-fallback AC#4 forbids. Assigning an eventual writer requires a canonical change and is an owner decision.

The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. Recording the omission does not discharge canon: the generator is in packages/contracts, outside this task's scope, and BGOW-001.01 which owns it is Done. Adding the field is a controlled-change prerequisite and is likewise an owner decision.

## Gates outside the declared scope

component_compose.py discovers standard Compose basenames repository-wide and requires exactly the 29 existing profiles, so a new runtime file must use a nonstandard basename invoked with docker compose -f. component_registry.py rejects an unregistered recognized lock under infra/ except at exact owner paths and never validates owner-lock contents.

## Proof standard

Every negative fixture is refused for its own named reason, each control is proved by deleting exactly its own enforcement and requiring its own case to fail, and every expectation is read from the profile rather than from the implementation under test.

## Pinned canon tables — manager-owned, never edited by a worker

The two tables below bound AC#2 and AC#3. They were extracted from canon by a reader forbidden to open any implementation file, and the bootstrap machine is an explicit reconstruction: canon supplies an ordered operation list and constraints but does not define named states, events or a transition relation. The reconstruction rules are stated with the table and the inferred closure rules are marked as inferred rather than canonical. A worker implements the tables as written and may not widen or merge a row.

The bootstrap machine below is an honest reconstruction: canon provides an ordered operation list and constraints, but does not define named states, event identifiers, or a complete transition relation.

Inference rule used:

1. Each ordered operation in `generation_order` becomes an event and advances the lifecycle phase.
2. Separately timed publication and horizon-verification facts become finite state dimensions so I do not invent an ordering between them and client building.
3. A constraint becomes a transition guard.
4. Where canon explicitly says `REJECT_RUN` or reseed, that exact result is preserved.
5. Other guard failures are reported as “refuse, state unchanged”—a closure rule inferred for this table, not a canonical recovery rule.
6. Any event outside the closed event set is refused. That is also a closure rule, not language found in canon.

Source abbreviations:

- `ONB`: [onboarding-synthetic-v1.yaml:4214](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4214)
- `CONF`: [conformance-profile.md:176](../../baseline/conformance-profile.md:176)
- `CC`: [cross-cutting.md:88](../../docs/requirements/cross-cutting.md:88)

## Table 1 — bootstrap transition table

### Closed state set

A state is the finite tuple:

`(lifecycle, horizon, publication[artifact], disposition)`

The closed lifecycle values are:

| Value | Meaning | Provenance |
|---|---|---|
| `L0_NEW_RUN` | New run/triple allocated; no run material generated | Inferred entry state from reseeding language in [ONB 4259](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4259) and [CONF 176](../../baseline/conformance-profile.md:176) |
| `L1_INITIAL_MATERIAL` | Only initial current-run keys and certificates exist; zero next keys | [ONB 4215](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4215) |
| `L2_GENESIS_STAGED` | Sequence-zero genesis objects exist as immutable, durably staged compact-JWS bytes | [ONB 4216](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4216), [ONB 4242–4250](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4242) |
| `L3_BOOTSTRAP_SIGNED` | Bootstrap signed at its exact `generated_at` | [ONB 4217](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4217) |
| `L4_BOOTSTRAP_STORED` | Signed bootstrap durably stored | [ONB 4218](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4218) |
| `L5_BOOTSTRAP_TERMINAL` | Bootstrap private key destroyed; history row is `RETIRED_VALIDATION_ONLY` | [ONB 4218](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4218) |
| `L6_SUCCESSOR_STAGED` | Trust-projection successor private key generated; its public row is the only next key | [ONB 4219](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4219) |
| `L7_PROJECTION_PREPARED` | Initial projection payload prepared after bootstrap terminalization and successor staging | [ONB 4255–4256](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4255) |
| `L8_PROJECTION_ISSUED` | Initial projection signature operation and `issued_at` completed at exact run-start second | [ONB 4220](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4220), [ONB 4257–4258](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4257) |
| `L9_DIGESTS_EMBEDDED` | Exact bootstrap-signer SPKI digest and initial-projection digest embedded | [ONB 4221](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4221) |
| `L10_CLIENTS_BUILT` | Clients and distributables built | [ONB 4222](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4222) |
| `L11_RELEASE_BOUND` | Bootstrap and initial-projection digests bound into release manifest | [ONB 4223](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4223) |

Additional finite dimensions:

- `horizon ∈ {UNVERIFIED, VERIFIED}`. `VERIFIED` is reachable only at or after `L8`.
- The exact artifact set is:
  - `PROJECTION_RP_REGISTRY`
  - `STATUS_PID_PAIR_SNAPSHOT`
  - `TRUSTED_TIME_SIGNED_ANCHOR`

  For each artifact, `publication[a] ∈ {NOT_PUBLISHED, INITIAL_EXACT_BYTES_PUBLISHED, FIRST_SUCCESSOR_PUBLISHED}`.
- `disposition ∈ {ACTIVE, REJECTED, REJECTED_RESEED_REQUIRED}`.
- A rejected disposition is terminal except that `REJECTED_RESEED_REQUIRED` admits `RESEED_NEW_RUN`.
- `INITIAL_EXACT_BYTES_PUBLISHED` requires `lifecycle ≥ L8`, `horizon=VERIFIED`, and `disposition=ACTIVE`.
- `FIRST_SUCCESSOR_PUBLISHED` requires the corresponding initial publication first.

This symbolic finite set avoids falsely requiring publication to happen before or after client building; canon supplies no such ordering.

### Closed event set

The only events are:

1. `GENERATE_INITIAL_CURRENT_MATERIAL`
2. `GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS`
3. `SIGN_BOOTSTRAP`
4. `DURABLY_STORE_BOOTSTRAP`
5. `DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW`
6. `GENERATE_AND_STAGE_TRUST_SUCCESSOR`
7. `PREPARE_INITIAL_PROJECTION`
8. `SIGN_AND_ISSUE_INITIAL_PROJECTION`
9. `VERIFY_SIGNED_HORIZON`
10. `EMBED_BUILD_DIGESTS`
11. `BUILD_CLIENTS_AND_DISTRIBUTABLES`
12. `BIND_RELEASE_MANIFEST`
13. `PUBLISH_INITIAL_GENESIS(a)` for one of the three exact artifact IDs
14. `PUBLISH_FIRST_SUCCESSOR(a)` for one of the three exact artifact IDs
15. `PUBLISH_SUBSEQUENT_CURRENT_HEAD(a)`
16. `ACCEPT_TRAFFIC`
17. `ISSUE_CREDENTIAL`
18. `CONSUMER_ACCEPT`
19. `DETECT_MISSED_PRE_RUN_DEADLINE`
20. `RESEED_NEW_RUN`

Anything else is outside the closed event set and is refused under the stated inference rule.

### Transitions

`*` means the corresponding state component is unchanged.

| # | State | Event | Guard | Next state | Outcome on guard failure | Canon |
|---:|---|---|---|---|---|---|
| 1 | `(L0, UNVERIFIED, all NOT_PUBLISHED, ACTIVE)` | `GENERATE_INITIAL_CURRENT_MATERIAL` | Generate only initial current-run keys and certificates, with zero next keys. | `(L1, *, *, *)` | Refuse; unchanged. Recovery is not specified. | [ONB 4214–4215](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4214) |
| 2 | `(L1, *, *, ACTIVE)` | `GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS` | Generate sequence-zero RP-registry, PID-status-pair, and trusted-time objects. Before bootstrap signature, all three must be exact immutable compact-JWS bytes, durably staged. Each has effective `issued_at = run_start`, `expires_at = run_start + 24h`, and a signer current both at private signing and through run start. | `(L2, *, *, *)` | Refuse; unchanged. A later missing or mutated object triggers row 13’s explicit rejection. | [ONB 4216](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4216), [ONB 4242–4250](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4242) |
| 3 | `(L2, *, *, ACTIVE)` | `SIGN_BOOTSTRAP` | Must occur at exact `generated_at`; before client build; timestamps are RFC 3339 UTC seconds with `Z`; `generated_at < run_start < expires_at`; preparation gap ≤15 minutes. Payload contains exactly: `schema_version`, `profile_id`, `execution_overlay`, `run_id`, `generated_at`, `run_start`, `expires_at`, `bootstrap_signer_spki_sha256`, `initial_trust_projection_signer_key_version_id`, `trust_roots`, `key_history`, `initial_monotonic_chain_genesis_digests`. It also contains the explicit future run start/expiry, current trust-projection signer version/public key, zero next-key history, and authenticates the exact staged genesis digests. | `(L3, *, *, *)` | Payload/encoding mismatch: refuse, unchanged, because recovery is unspecified. Invalid gap/horizon or a missed deadline: `REJECTED_RESEED_REQUIRED` under row 19. | [ONB 4217](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4217), [ONB 4224–4240](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4224), [ONB 4247](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4247), [CONF 176](../../baseline/conformance-profile.md:176) |
| 4 | `(L3, *, *, ACTIVE)` | `DURABLY_STORE_BOOTSTRAP` | Store the exact signed bootstrap durably before key destruction. | `(L4, *, *, *)` | Refuse; unchanged. Durability mechanism is unspecified. | [ONB 4218](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4218) |
| 5 | `(L4, *, *, ACTIVE)` | `DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW` | Strictly after `generated_at` and before `run_start`, destroy the bootstrap private key and transition its history row to `RETIRED_VALIDATION_ONLY`. Storage must already have completed. | `(L5, *, *, *)` | If wrong order, refuse. If its pre-run deadline is missed, `REJECTED_RESEED_REQUIRED`. | [ONB 4218](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4218), [CONF 176](../../baseline/conformance-profile.md:176) |
| 6 | `(L5, *, *, ACTIVE)` | `GENERATE_AND_STAGE_TRUST_SUCCESSOR` | Strictly before `run_start`, generate the trust-projection successor private key and stage its public history row as the only next key. | `(L6, *, *, *)` | Wrong order: refuse. Missed pre-run deadline: `REJECTED_RESEED_REQUIRED`. | [ONB 4219](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4219), [CONF 176](../../baseline/conformance-profile.md:176) |
| 7 | `(L6, *, *, ACTIVE)` | `PREPARE_INITIAL_PROJECTION` | After bootstrap terminalization and next-key staging, but before `run_start`, prepare a projection carrying the bootstrap digest, terminal bootstrap-signer row, current trust signer, and prepublished next trust signer. | `(L7, *, *, *)` | Wrong order: refuse. Missed pre-run deadline: `REJECTED_RESEED_REQUIRED`. | [ONB 4220](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4220), [ONB 4255–4256](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4255), [CONF 176](../../baseline/conformance-profile.md:176) |
| 8 | `(L7, *, *, ACTIVE)` | `SIGN_AND_ISSUE_INITIAL_PROJECTION` | Private signature operation and `issued_at` occur at the exact RFC 3339 `run_start` second; `expires_at = run_start + 24h`; payload is the exact prepared payload described in row 7. | `(L8, UNVERIFIED, *, *)` | Reject and require a new `run_id` and bootstrap triple without backdating. | [ONB 4220](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4220), [ONB 4255–4259](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4255) |
| 9 | `(lifecycle ≥ L8, UNVERIFIED, *, ACTIVE)` | `VERIFY_SIGNED_HORIZON` | Verify the immutable RFC 3339 UTC-seconds triple; `generated_at < run_start < expires_at`; preparation gap ≤15m; planned teardown equals `expires_at`; teardown is strictly more than 24h and at most 30 days after `run_start`; every machine-profile `RUN_START` and `ENVIRONMENT_TEARDOWN` literal resolves to that triple; no component derives, rewrites, or extends it locally. Exact initial projection signature must already exist. | `(*, VERIFIED, *, *)` | Duration ≤24h, duration >30d, gap >15m, or missed pre-run deadline: reject and require a new run/triple without backdating. Other verification mismatches are refused; recovery is not otherwise stated. | [ONB 4225, 4239–4241](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4225), [CONF 176](../../baseline/conformance-profile.md:176) |
| 10 | `(L8, *, *, ACTIVE)` | `EMBED_BUILD_DIGESTS` | Embed the exact bootstrap-JWS signer SPKI digest and exact initial-projection digest. Bootstrap must already have been generated. | `(L9, *, *, *)` | Refuse; unchanged. | [ONB 4221, 4224](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4221) |
| 11 | `(L9, *, *, ACTIVE)` | `BUILD_CLIENTS_AND_DISTRIBUTABLES` | Exact digests have already been embedded; bootstrap was generated before the build. | `(L10, *, *, *)` | Refuse; unchanged. | [ONB 4222, 4224](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4222) |
| 12 | `(L10, *, *, ACTIVE)` | `BIND_RELEASE_MANIFEST` | Bind the exact bootstrap and initial-projection digests in the release manifest. | `(L11, *, *, *)` | Refuse; unchanged. | [ONB 4223](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4223) |
| 13 | `(lifecycle ≥ L8, VERIFIED, publication[a]=NOT_PUBLISHED, ACTIVE)` | `PUBLISH_INITIAL_GENESIS(a)` | `a` is one of the three exact IDs; current time is at or after `run_start`; horizon and exact projection signature are verified; bytes are present and byte-for-byte equal to the immutable pre-staged bytes. No traffic, credential issuance, current-head publication, or consumer acceptance preceded the gate. | `publication[a]=INITIAL_EXACT_BYTES_PUBLISHED` | Missing, mutated, or early publication: `REJECTED`. If the failure also constitutes a missed pre-run deadline, [CONF 176] additionally requires reseeding. | [ONB 4251–4254](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4251), [CONF 176](../../baseline/conformance-profile.md:176) |
| 14 | `(publication[a]=INITIAL_EXACT_BYTES_PUBLISHED, ACTIVE)` | `PUBLISH_FIRST_SUCCESSOR(a)` | Publish by that artifact’s maximum interval measured from `run_start`. | `publication[a]=FIRST_SUCCESSOR_PUBLISHED` | Missing successor: `REJECTED`. The cited range does not say to reseed for this post-start failure. | [ONB 4253–4254](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4253) |
| 15 | `(lifecycle ≥ L8, VERIFIED, *, ACTIVE)` | `PUBLISH_SUBSEQUENT_CURRENT_HEAD(a)` | At or after `run_start`, after horizon verification and exact initial-projection signature. Any artifact-specific publication rules still apply. | Unchanged publication state unless this is row 14’s first successor | Before the gate: refuse. No general rejection consequence is stated in `CONF`. | [ONB 4251](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4251), [CONF 176](../../baseline/conformance-profile.md:176) |
| 16 | `(lifecycle ≥ L8, VERIFIED, *, ACTIVE)` | `ACCEPT_TRAFFIC` | At or after `run_start`, with horizon verified and exact initial-projection signature present. | Unchanged | Before any prerequisite: prohibit/refuse; consequence beyond prohibition is unspecified. | [CONF 176](../../baseline/conformance-profile.md:176) |
| 17 | Same as row 16 | `ISSUE_CREDENTIAL` | Same three-part public gate. | Unchanged | Prohibit/refuse before the gate. | [CONF 176](../../baseline/conformance-profile.md:176) |
| 18 | Same as row 16 | `CONSUMER_ACCEPT` | Same three-part public gate. | Unchanged | Prohibit/refuse before the gate. | [CONF 176](../../baseline/conformance-profile.md:176) |
| 19 | Any active pre-run state | `DETECT_MISSED_PRE_RUN_DEADLINE` | A required before-run or exact-run-start operation has not completed by its canonical deadline; this includes more than merely missing the run-start signature second. | `REJECTED_RESEED_REQUIRED` | Not applicable: this is the failure transition. | [CONF 176](../../baseline/conformance-profile.md:176); exact-second instance also [ONB 4259](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4259) |
| 20 | `REJECTED_RESEED_REQUIRED` | `RESEED_NEW_RUN` | Allocate a new `run_id` and new immutable signed triple/bootstrap triple; do not backdate it. | `(L0, UNVERIFIED, all NOT_PUBLISHED, ACTIVE)` | Refuse if values are reused or backdated. | [ONB 4259](../../baseline/test-profiles/onboarding-synthetic-v1.yaml:4259), [CONF 176](../../baseline/conformance-profile.md:176) |
| 21 | Any state | Any event outside the closed set, or any listed event in a state not shown above | None | State unchanged | Refuse. This is the declared closure inference, not an explicit canon rule. | Inference needed because canon gives operations, not a machine |

The static-publication horizon is deliberately absent here. Its authority is [CC 123–129](../../docs/requirements/cross-cutting.md:123), and it appears below in Table 2. `CONF 176` defines the signed run horizon and early-shutdown non-rewriting rule; it does not establish listener/DNS/key-custody continuation through teardown+31 days.

## Table 2 — TLS proof matrix

### Profile and handshake

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 1 | Exact `synthetic-run-transport-v1` applies to every active HTTPS authority under `bg-open-wallet.test`. | [CC 90–92](../../docs/requirements/cross-cutting.md:90) | An active HTTPS authority uses that exact profile. | Any active authority using another or partial profile. |
| 2 | TLS is exactly 1.3 and the only cipher suites are `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. | [CC 92–94](../../docs/requirements/cross-cutting.md:92) | TLS 1.3 connection selecting either named suite. | Older/newer protocol or any other suite. |
| 3 | ALPN is `h2,http/1.1`. | [CC 93–94](../../docs/requirements/cross-cutting.md:93) | Negotiation of `h2` or `http/1.1` from the exact configured pair. | Missing ALPN or another protocol. |
| 4 | PoA cover traffic is `h2` only. | [CC 93–95](../../docs/requirements/cross-cutting.md:93) | PoA cover traffic over `h2`. | PoA cover traffic over HTTP/1.1 or another protocol. |
| 5 | TLS 0-RTT is disabled. | [CC 94–95](../../docs/requirements/cross-cutting.md:94) | Full handshake with no early data. | Any accepted 0-RTT data. |
| 6 | Session resumption is disabled. | [CC 94–95](../../docs/requirements/cross-cutting.md:94) | A new full handshake. | Resumed session or accepted resumption ticket/PSK. |
| 7 | Each new connection performs a fresh server `CertificateVerify`. | [CC 94–95](../../docs/requirements/cross-cutting.md:94) | Fresh server proof on every new connection. | Connection admitted without a fresh `CertificateVerify`. |

### Root, leaf, bootstrap, and client trust

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 8 | `TRANSPORT_TLS` is a distinct domain with one self-signed P-256/SHA-256, `pathLen0` root. | [CC 97–98](../../docs/requirements/cross-cutting.md:97) | Exactly one matching root confined to `TRANSPORT_TLS`. | Shared-domain root, multiple roots, non-self-signed root, wrong curve/hash, or nonzero/unbounded path length. |
| 9 | There is one direct edge leaf with `serverAuth` and `digitalSignature`. | [CC 98–99](../../docs/requirements/cross-cutting.md:98) | Exactly one root-signed leaf with both required usages and no intermediate. | Multiple leaves, intermediate CA, or missing/wrong usage. |
| 10 | Edge-leaf validity is exactly run-start through teardown+31 days, with maximum 61 days. | [CC 98–100](../../docs/requirements/cross-cutting.md:98) | Leaf whose exact validity bounds satisfy both conditions. | Earlier/later bound or validity longer than 61 days. |
| 11 | `OPS-KEYS` issues the leaf. | [CC 99–100](../../docs/requirements/cross-cutting.md:99) | Leaf issued through `OPS-KEYS`. | Leaf issued by another actor/path. |
| 12 | It is the sole machine-profile edge leaf. | [CC 99–100](../../docs/requirements/cross-cutting.md:99) | Exactly one leaf for the profile. | Additional machine-profile edge leaf. |
| 13 | The leaf has the exact machine-profile SANs. | [CC 99–101](../../docs/requirements/cross-cutting.md:99) | SAN set exactly equals the machine-profile set. | Missing, extra, wildcard, case-changed, or otherwise mismatched SAN. |
| 14 | The leaf is issued before run start. | [CC 99–101](../../docs/requirements/cross-cutting.md:99) | Issuance completed before `run_start`. | Issuance at or after `run_start`. |
| 15 | Root issuance is sealed after that leaf is issued. | [CC 100–101](../../docs/requirements/cross-cutting.md:100) | Root cannot issue another certificate after the sole leaf. | Root remains capable of additional issuance. |
| 16 | Exact `transport-root.der` is distributed out of band with the bootstrap JWS. | [CC 101–102](../../docs/requirements/cross-cutting.md:101) | Exact DER accompanies the bootstrap through the out-of-band channel. | Different/missing DER or delivery outside that channel. |
| 17 | The root is never obtained through network discovery. | [CC 101–103](../../docs/requirements/cross-cutting.md:101) | Client uses only the out-of-band root. | Download, discovery, AIA, DNS, or another network-derived root. |
| 18 | Client first verifies the bootstrap against its independent bootstrap-signer SPKI pin. | [CC 102–104](../../docs/requirements/cross-cutting.md:102) | Correct bootstrap verified against the independent pin before sidecar trust. | Sidecar examined/accepted first, or bootstrap checked using trust derived from the sidecar. |
| 19 | Sidecar acceptance requires exact DER-digest matching. | [CC 103–105](../../docs/requirements/cross-cutting.md:103) | DER digest exactly matches the authenticated value. | Missing or mismatched digest. |
| 20 | Sidecar acceptance requires parsed-SPKI matching. | [CC 103–105](../../docs/requirements/cross-cutting.md:103) | Parsed SPKI matches its authenticated expectation. | Parse failure or SPKI mismatch. |
| 21 | Sidecar acceptance requires validity matching. | [CC 104–105](../../docs/requirements/cross-cutting.md:104) | Certificate validity matches the authenticated trust data and time constraints. | Invalid or mismatched validity. |
| 22 | Sidecar acceptance requires logical-key matching. | [CC 104–105](../../docs/requirements/cross-cutting.md:104) | Logical-key identity matches. | Missing or mismatched logical key. |
| 23 | Sidecar acceptance requires purpose matching. | [CC 104–105](../../docs/requirements/cross-cutting.md:104) | Required transport purpose matches. | Missing or wrong purpose. |
| 24 | Sidecar acceptance requires bootstrap trust-row matching. | [CC 104–105](../../docs/requirements/cross-cutting.md:104) | Sidecar matches the bootstrap trust row exactly. | Missing row or any row mismatch. |
| 25 | Trust is scoped to the exact run. | [CC 105–106](../../docs/requirements/cross-cutting.md:105) | Certificate used only in its authenticated run. | Reuse across runs. |
| 26 | Trust is scoped to the exact authority set. | [CC 105–106](../../docs/requirements/cross-cutting.md:105) | Only an authority in the exact set is admitted. | Authority outside the set. |
| 27 | System/global trust-store mutation is prohibited. | [CC 106–107](../../docs/requirements/cross-cutting.md:106) | Private scoped verifier leaves global stores untouched. | Installing the root globally or changing system trust. |
| 28 | User bypass is prohibited. | [CC 106–107](../../docs/requirements/cross-cutting.md:106) | Failed trust verification remains failed. | Click-through, warning override, or equivalent bypass. |

### DNS, edge termination, keys, and upstream identity

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 29 | CoreDNS is exactly version 1.14.6. | [CC 109–110](../../docs/requirements/cross-cutting.md:109) | CoreDNS 1.14.6. | Any other version. |
| 30 | CoreDNS is exact-digest locked by BGOW-001.05 at `infra/platform/local/locks/synthetic-run-transport-v1.lock.json`. | [CC 109–110](../../docs/requirements/cross-cutting.md:109) | Runtime artifact matches the exact lock digest at that path. | Missing lock or digest mismatch. |
| 31 | It serves an immutable private split zone. | [CC 111–112](../../docs/requirements/cross-cutting.md:111) | Private split-zone data remains unchanged for the run. | Public/shared zone or mutation during the run. |
| 32 | The zone contains the exact 24 lowercase machine-profile authorities. | [CC 112–113](../../docs/requirements/cross-cutting.md:112) | Exactly 24 exact lowercase authority names. | Missing, extra, case-different, or non-profile name. |
| 33 | All exact authorities resolve to one run edge. | [CC 112–113](../../docs/requirements/cross-cutting.md:112) | Each of the 24 resolves to the designated single run edge. | Authority resolves elsewhere or authorities split across edges. |
| 34 | DNS TTL is 30. | [CC 112–113](../../docs/requirements/cross-cutting.md:112) | Response carries TTL 30. | Any other TTL. |
| 35 | There is no wildcard. | [CC 113–114](../../docs/requirements/cross-cutting.md:113) | Only exact names resolve. | Wildcard record or wildcard-derived success. |
| 36 | There is no delegation. | [CC 113–114](../../docs/requirements/cross-cutting.md:113) | Zone answers authoritatively without delegating. | NS/delegation path for names in scope. |
| 37 | There is no public fallback. | [CC 113–114](../../docs/requirements/cross-cutting.md:113) | Private authoritative failure remains a failure. | Query forwarded or retried through public DNS. |
| 38 | There is no in-run DNS change. | [CC 113–114](../../docs/requirements/cross-cutting.md:113) | Zone remains byte/logically invariant through the run. | Record, target, TTL, or authority change during the run. |
| 39 | Unknown zone names return authoritative `NXDOMAIN`. | [CC 113–114](../../docs/requirements/cross-cutting.md:113) | Unknown name receives authoritative `NXDOMAIN`. | Success, referral, fallback, `NODATA`, or non-authoritative failure. |
| 40 | Nginx/OpenSSL3 terminates TLS on TCP 443. | [CC 114–115](../../docs/requirements/cross-cutting.md:114) | Nginx with OpenSSL3 accepts the profile on TCP 443. | Different terminator/crypto stack or transport port. |
| 41 | The only edge signing key is the opaque, non-exportable `transport-tls-edge-signer`. | [CC 115–116](../../docs/requirements/cross-cutting.md:115) | TLS signing uses that sole opaque, non-exportable key. | Extra edge key, exportable key, wrong logical key, or file key. |
| 42 | The key resides in the isolated transport SoftHSM token. | [CC 115–116](../../docs/requirements/cross-cutting.md:115) | Correct key in the isolated transport token. | Missing/wrong token or key outside the token. |
| 43 | Access uses a narrow read/sign-only PKCS#11 exception. | [CC 116–117](../../docs/requirements/cross-cutting.md:116) | Only necessary read/sign operations are allowed. | Write, export, administrative, broad token, or other access. |
| 44 | For HTTP/2, exact SNI equals the HTTP/2 authority. | [CC 117](../../docs/requirements/cross-cutting.md:117) | Byte/normalization-exact matching SNI and authority under the eventual interpretation. | Missing or mismatched SNI/authority. |
| 45 | For HTTP/1.1, exact SNI equals `Host`. | [CC 117](../../docs/requirements/cross-cutting.md:117) | Exact matching SNI and Host under the eventual interpretation. | Missing or mismatched SNI/Host. |
| 46 | Static routes use SPIFFE mTLS upstream. | [CC 117–118](../../docs/requirements/cross-cutting.md:117) | Static route reaches an upstream authenticated by required SPIFFE mTLS identity. | Plaintext, unilateral TLS, non-SPIFFE, or mismatched SPIFFE identity. |
| 47 | Static routes do not trust forwarded identity. | [CC 118](../../docs/requirements/cross-cutting.md:118) | Authorization uses the authenticated mTLS identity rather than forwarded claims. | Trusting `X-Forwarded-*`, injected identity headers, or equivalent forwarded identity. |
| 48 | Missing or mismatched root closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact root passes. | Missing/mismatched root: connection closed before HTTP. |
| 49 | Missing or mismatched SAN closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact SAN passes. | Missing/mismatched SAN: close before HTTP. |
| 50 | Missing or mismatched SNI closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact SNI passes. | Missing/mismatched SNI: close before HTTP. |
| 51 | Missing or mismatched hostname closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact hostname passes. | Missing/mismatched hostname: close before HTTP. |
| 52 | Missing or mismatched provider closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact provider passes. | Missing/mismatched provider: close before HTTP. |
| 53 | Missing or mismatched PIN closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact PIN passes. | Missing/mismatched PIN: close before HTTP. |
| 54 | Missing or mismatched token closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact isolated token passes. | Missing/mismatched token: close before HTTP. |
| 55 | Missing or mismatched key closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact logical/private key passes. | Missing/mismatched key: close before HTTP. |
| 56 | Missing or mismatched upstream identity closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact expected SPIFFE upstream identity passes. | Missing/mismatched upstream identity: close before HTTP. |
| 57 | Missing or mismatched bootstrap binding closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact bootstrap binding passes. | Missing/mismatched bootstrap binding: close before HTTP. |
| 58 | Missing or mismatched release binding closes the connection before HTTP. | [CC 119–121](../../docs/requirements/cross-cutting.md:119) | Exact release binding passes. | Missing/mismatched release binding: close before HTTP. |
| 59 | There is no file-key fallback. | [CC 120–121](../../docs/requirements/cross-cutting.md:120) | HSM-backed key is available and used. | Falling back to PEM, filesystem, memory-imported, or other file key. |
| 60 | There is no plaintext fallback. | [CC 120–121](../../docs/requirements/cross-cutting.md:120) | Required encrypted/authenticated path succeeds. | Downgrading failed TLS or mTLS to plaintext. |

### Teardown and static-publication horizon

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 61 | At exact teardown, the edge atomically removes every dynamic route. | [CC 123](../../docs/requirements/cross-cutting.md:123) | All dynamic routes disappear as one exact-teardown transition. | Any dynamic route remains, removal is early/late, or partial states become observable. |
| 62 | Read-only `GET`/`HEAD` for exact final status bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Exact final status byte via GET or HEAD. | Mutation method, non-final/non-exact status, or dynamic status route. |
| 63 | Read-only `GET`/`HEAD` for exact final trust bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Exact final trust byte via GET or HEAD. | Mutation method or non-final/non-exact trust response. |
| 64 | Read-only `GET`/`HEAD` for exact final time bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Exact final time byte via GET or HEAD. | Mutation method or non-final/non-exact time response. |
| 65 | Read-only `GET`/`HEAD` for exact final certification bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Exact final certification byte via GET or HEAD. | Mutation method or non-final/non-exact certification response. |
| 66 | Read-only `GET`/`HEAD` for exact final release bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Exact final release byte via GET or HEAD. | Mutation method or non-final/non-exact release response. |
| 67 | Read-only `GET`/`HEAD` for content-addressed-history bytes remains. | [CC 123–125](../../docs/requirements/cross-cutting.md:123) | Existing exact content-addressed byte via GET or HEAD. | Mutable/non-addressed history or a write method. |
| 68 | Every other request returns fixed `GONE`. | [CC 125–126](../../docs/requirements/cross-cutting.md:125) | Non-whitelisted request receives the fixed `GONE` response. | Dynamic handling, success, redirect, variable response, or another failure result. |
| 69 | DNS continues only for the static-publication plane through teardown+31 days. | [CC 126–127](../../docs/requirements/cross-cutting.md:126) | DNS serves only the surviving static plane before the exact horizon. | DNS serves a dynamic/non-static route or continues beyond the horizon. |
| 70 | TLS handshakes continue only for that static-publication plane through teardown+31 days. | [CC 126–127](../../docs/requirements/cross-cutting.md:126) | Profile-conformant TLS handshake to surviving static content before the horizon. | Dynamic-plane handshake or handshake after the horizon. |
| 71 | Edge-key custody continues only for that static-publication plane through teardown+31 days. | [CC 126–127](../../docs/requirements/cross-cutting.md:126) | Key remains solely to serve the static plane until the horizon. | Use for another purpose or retention beyond the horizon. |
| 72 | At the exact horizon, the listener stops. | [CC 127–128](../../docs/requirements/cross-cutting.md:127) | Listener becomes unavailable exactly at teardown+31 days. | Listener stops early or remains afterward. |
| 73 | At the exact horizon, resolver scope stops. | [CC 127–128](../../docs/requirements/cross-cutting.md:127) | Resolver ceases serving this scope exactly then. | Scope stops early or remains afterward. |
| 74 | At the exact horizon, edge private custody is destroyed. | [CC 127–128](../../docs/requirements/cross-cutting.md:127) | Edge private key custody is irreversibly destroyed exactly then. | Early destruction or surviving private custody. |
| 75 | No new connection is accepted after the horizon. | [CC 128–129](../../docs/requirements/cross-cutting.md:128) | New connection refused. | Any new connection accepted. |
| 76 | No route is accepted after the horizon. | [CC 128–129](../../docs/requirements/cross-cutting.md:128) | Route evaluation/use refused. | Any route remains accepted. |
| 77 | No private operation is accepted after the horizon. | [CC 128–129](../../docs/requirements/cross-cutting.md:128) | Signing or other private operation refused. | Any private-key/private-state operation succeeds. |

## Ambiguities that should be pinned rather than silently resolved

### Bootstrap canon

1. `generation_order` does not say whether every list item is atomic. Row 4 and row 5 split “store, then destroy and retire” because `then` and the timing interval describe observably separate actions.

2. “Only initial current run keys and certificates” and “zero next keys” do not enumerate the affected key domains or certificate types.

3. “Generate sequence-zero … objects” does not explicitly map each phrase to the three later artifact IDs, although the correspondence appears intended.

4. “Durably staged/stored” specifies neither durability boundary nor required crash-recovery evidence.

5. “Immutable compact JWS bytes” does not specify whether immutability begins after private signing, after durable persistence, or earlier during preparation.

6. `issued_at = run_start` is expressly an effective publication time rather than private-signature time for genesis objects, but the permitted private-signature time is not bounded more narrowly than the surrounding pre-run sequence.

7. “Current at private signature operation and through run start” does not state whether loss of `CURRENT` immediately after run start is admissible.

8. “Only next key” does not explicitly state whether cardinality is per trust-projection domain, per entire key history, or per signer family.

9. Bootstrap signing “at exact `generated_at`” does not distinguish the wall-clock signature operation from merely placing that exact second in the signed claim.

10. `payload_exact_fields` says “exact fields,” but the cited range does not define nested canonicalization, array ordering, omission/null handling, or duplicate-key rejection.

11. The relationship between `initial_trust_projection_signer_key_version_id`, “current trust-projection signer version/public key,” and the signer used at run start is not expressed as an explicit equality.

12. Initial-projection “sign and issue” and “private signature operation and `issued_at`” at the exact run-start second do not specify sub-second tolerance or ordering inside that second.

13. “Horizon verification” is required before public activity, but the canon does not name the verifier, evidence, or atomic gate-opening operation.

14. “Any missed pre-run deadline” is intentionally broader than the exact run-start second, but canon does not enumerate the deadline set. Rows 5–7 treat every `before run_start` obligation as a deadline; that is an inference which should be pinned.

15. The literal `generation_order` places digest embedding and client building after the exact-run-start projection signature. If clients were intended to be distributable before run start, the current order says otherwise.

16. First publication may occur “at or after” run start, but no latest initial-publication deadline is given.

17. `ARTIFACT_SPECIFIC_MAXIMUM_INTERVAL` is referenced but its three concrete interval values are absent from this range.

18. `missing_mutated_or_published_early` does not grammatically identify whether “missing” applies to durable staging, first publication, first successor, or all three.

19. `REJECT_RUN` at line 4254 does not itself require reseeding. Reseeding is explicit only for missed pre-run deadlines and the missed exact run-start signature.

20. “Traffic,” “credential issuance,” “current-head publication,” and “consumer acceptance” do not define actor/system boundaries.

### TLS canon

1. “Active HTTPS authority” is not defined in this range.

2. `ALPN is h2,http/1.1` may mean an ordered advertisement, an exact allowed set, or merely the two supported values.

3. Root validity is not stated. Grammatically, the exact run-start→teardown+31-day validity appears to modify only the leaf.

4. “Exact SAN” depends on the 24-authority list elsewhere; it is not reproduced in this range.

5. Inclusive/exclusive handling of the leaf’s validity endpoints and “maximum 61 days” is not stated.

6. “Seals root issuance” does not define whether the private root key is destroyed, access-disabled, policy-disabled, or retained in an unusable state.

7. “Sidecar” contents and encoding are not defined here.

8. The expected comparison values for parsed SPKI, logical key, purpose, provider, PIN, token, and key are not identified in this range.

9. “One run edge” may mean one address, one logical service, one process, or one replicated endpoint.

10. TTL `30` lacks an explicit unit, although DNS convention strongly suggests seconds.

11. “Immutable private split zone” does not define whether immutability covers only records or also server configuration and response serialization.

12. “Exact SNI equals HTTP/2 authority/HTTP/1.1 Host” does not define handling of ports, IDNA, trailing dots, case, or other hostname normalization. SNI itself cannot contain a port, while authority/Host can.

13. “Without forwarded identity trust” clearly prohibits relying on forwarded identity, but does not say whether forwarding such headers is itself prohibited.

14. “Upstream identity … closes the connection before HTTP” is operationally unclear: an upstream route and its SPIFFE identity are commonly selected only after the downstream HTTP request is available.

15. “Missing/mismatched root” does not say whether this describes client-side server verification, edge-side startup validation, or both.

16. “Bootstrap/release binding” does not state the exact data structure or whether each binding is independently mandatory. The matrix splits them to avoid treating the slash as an aggregate.

17. “Fixed `GONE`” does not specify whether that means HTTP 410 alone or an exact status/header/body byte sequence.

18. “Exact final status/trust/time/certification/release bytes” does not enumerate the routes or exact objects in this range.

19. Atomic route removal is not given a transaction boundary or observable atomicity test across multiple edge instances.

20. “Through teardown+31 days” and “at that exact horizon” do not explicitly state endpoint inclusion semantics.

21. “Resolver scope stops” does not specify process termination versus removal of only this zone/view.

22. “Private operation” is not enumerated; it could mean only edge signing or every operation involving private state.

## Canon material judged out of scope for BGOW-001.05

- The early-shutdown rule in [CONF 176](../../baseline/conformance-profile.md:176)—immediate prohibition of new issuance/operations and the rule never to rewrite signed certificate, credential, status, key-history, or retention horizons—is broader run-lifecycle behavior, not bootstrap construction or TLS transport proof. It should remain a separate lifecycle acceptance obligation.

- The Markdown heading at [CC 88](../../docs/requirements/cross-cutting.md:88) and the references to `SEC-001`, `OPS-001`, and `SUP-001` are provenance/context, not independently executable proof rows.

- I judged no normative rule in `CC` lines 90–129 out of scope for BGOW-001.05. In particular, the digest lock, static routes, and teardown+31-day publication plane are explicit BGOW-001.05 transport obligations and are included above.

- The static-publication horizon is out of scope only for the bootstrap table—not for BGOW-001.05. Its canonical source is `CC` lines 123–129, and rows 61–77 capture it.

## Decisions owed before dispatch

The extraction named ambiguities that two careful readers would resolve differently. They are listed above verbatim. No worker is dispatched against them: BGOW-001.04 cost thirty-six attempts because implementation began against a criterion that could not be satisfied as written, and every improvement in measurement then found more work. Each ambiguity is resolved by manager decision and pinned here, or the affected row is narrowed, before this task is activated.
<!-- SECTION:PLAN:END -->
