---
id: BGOW-001.22
title: Implement typed non-exporting key custody and lifecycle catalogue
status: Done
assignee: []
created_date: '2026-07-22 09:07'
updated_date: '2026-08-09 11:57'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.57
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/risks.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/key-management
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 7500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-KEYS with separated SoftHSM2 domain tokens, an exhaustive typed key catalogue and a sole opaque-operation broker boundary; OpenBao remains wrapping/auto-unseal only.
requirement_ids: SEC-001; OPS-001; SRV-014; SRV-030
control_ids: SEC-001-C02; OPS-001-C02; SRV-030-C01–C02
acceptance_ids: ACC-015; ACC-033; ACC-035; ACC-038; ACC-040; ACC-043; ACC-058; ACC-063
contract_ids: CTR-035; CTR-036
component_ids: OPS-KEYS
integration_ids: EXT-HSM-KMS
journey_ids: J-22
risk_ids: R-08; R-09; R-16; R-18; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Separate domain tokens and the complete static/pattern catalogue, including supply-chain-tool-signer in the supply-chain-tooling domain and RELEASE_SUPPLY_CHAIN_TOOL_IMAGE binding, reject missing, duplicate, wrong-domain, cross-run, expired and unapproved key operations
- [x] #2 Before active admission, infra/key-management/locks/synthetic-key-provider-v1.lock.json validates against its indexed G1 path-specific schema/common envelope with owner BGOW-001.22, ACCEPTED_KEY_PROVIDER_INPUT and exact OpenBao/SoftHSM2/PKCS11/plugin pins plus baseline digest; it consumes .05 transport lock read-only. Typed OPS-KEYS is sole general direct PKCS11 caller except exact edge CertificateVerify, provides realm/SPIRE/transport/run-bootstrap operations and real edge custody, and no PIN/private material or fallback escapes
- [x] #3 OpenBao is limited to auto-unseal and non-seal PIN wrapping; only the exact seal initializer/plugin boundary and exact single-key edge handshake exception are admitted, while direct application/plugin general signing, direct active-SPIRE CA PKCS11, plaintext PIN/key, backup, fallback, G2 fixture admission and production admission fail under the resolved owner schemas/locks
- [x] #4 The manager-issued one-use SPIRE bootstrap credential is bound to run/profile/audience and only spire-upstream-ca CA operations; after first broker SVID, destruction/endpoint disablement is atomic and replay-proof, subsequent access uses SPIFFE, and rotation/destruction/loss/reseed plus project/external transparency separation remain deterministic under broker, SoftHSM and Docker tests
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Validate and materialize the key-provider owner lock only against its indexed G1 schema/common envelope and current baseline; consume .05 transport lock read-only and block drift/fallback. Implement typed broker, tokens, catalogue and wrapping boundary, real realm/SPIRE/transport/run-bootstrap operations, isolated edge custody and one-use SPIRE transition. Include supply-chain signer. Add schema/pin/non-export/fixture/replay/partition/direct-PKCS11/role/rotation/destruction/loss/cross-domain tests; .09 owns integrated startup and .50 later retains the exact Android signer/context through release qualification.

## Pinned obligation counts

763 obligations, pinned as ledger data before implementation begins.

| Canon source | Conditions |
|---|---:|
| `baseline/test-profiles/onboarding-synthetic-v1.yaml` | 688 |
| `packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json` | 36 |
| `docs/requirements/acceptance-criteria.md` | 20 |
| `docs/requirements/cross-cutting.md` | 10 |
| `docs/architecture/implementation-technology-stack.md` | 7 |
| `docs/requirements/services.md` | 2 |
| **Total** | **763** |

`interfaces.md`, `journeys.md`, `ops-keys.md`, `security-and-privacy.md`,
`operations.md` and `versions.lock` contribute **zero**: each restates the
controlling profile or belongs to another task, and a restatement is a
cross-citation rather than a new obligation.

**How 763 was reached.** Two extractions ran blind and returned 989 and 1719.
Both were inflated, chiefly by splitting single compound profile values into a
row per token — one value was split five ways — and by counting the same rule
again at each canon layer. A reconciliation reversed 107 such splits, reassigned
out-of-scope rows to their owners, and verified all 763 identifiers and
quotations against canon. Extraction A was 226 high; B was 956 high.

This is the largest ledger in the campaign, above BGOW-001.06's 510, and that is
expected: this task is the exhaustive typed key catalogue, and the profile block
it owns is the single largest in canon.

**Report a count you believe wrong by name, with the row and the reading that
makes it wrong, and leave that part failing.** Three readings produced 989, 1719
and 763; a fourth may find more. Never adjust an implementation to reach a
count, and never adjust a count to match an implementation.

## How a condition qualifies as observed

Settled across BGOW-001.06, .12 and .13. Do not re-derive it.

> **Observed** — a value read at a path fixed by a schema this task cannot
> choose, compared to a literal in immutable canon at a cited, verified anchor.
> **Deferred** — everything else, by name, with the artefact that would settle
> it and an open task that could produce it.

A test is a tautology when the implementation picks both sides and sound when it
picks neither. **A real parser is not a schema**: JSON and YAML fix encoding
only. **Never add a field the harness reads about its own evidence** — citation,
authority, tier, marker, token, reason string, or a path derived from an owner.
Fifteen such mechanisms have been defeated across three tasks.

**Ownership comes only from the four-step proof**: the control artefact is
accepted; the artefact with only that fact violated is refused; the same
artefact is accepted when **only that enforcement** is disabled; and it is
refused again on restore. No expected refusal string, marker or reason may be
asserted anywhere.

**Deferral checks are limited** to facts read from `backlog/tasks/`: the owner
task file exists, its status is open, and it is not this task. Do not check
owner capability — that was tried twice on BGOW-001.12 and satisfied circularly
both times.

**Where a proof depends on concurrency, it must be deterministic.** BGOW-001.13
shipped a rate-limit proof that let the lock be removed and still passed 98 of
100 runs. Place the rendezvous where the race actually is, and measure the
mutant kill rate over at least 100 runs rather than asserting it.

### Three faults from review 3, after attempt 1

**Seal before signing, not after.** `TransportRoot.kt:63` reads the open state,
signs the edge certificate, and only then attempts the sealing CAS at line 76,
so concurrent callers can each perform a root private-key signature even though
one returns. A run-scoped CA that must issue exactly one certificate has to win
the CAS *before* it signs. Prove it deterministically with a rendezvous between
the state read and the signature, and measure the mutant kill rate over at least
100 runs — a predecessor shipped a proof that passed 98 of 100 with its lock
removed.

**Keep the certified key with its certificate.** The edge key pair is generated
at line 64 and the private key discarded at line 77, so the certificate's key
cannot perform the TLS 1.3 `CertificateVerify` it exists for, while the broker
generates an unrelated catalogue key. Either the certified key is retained under
custody so the operation is possible, or the certificate is not the edge signing
certificate and the obligation must be deferred by name. Do not leave a
certificate whose key cannot sign.

**The no-placeholder boundary applies to fixtures too.** `OpsKeysTest.kt:46`
materialises a provider lock over `schema-proof-transport-input-not-an-active-lock`
bytes, and `ProviderLock.kt:25` accepts arbitrary transport bytes and hashes
them in, producing a schema-valid ACCEPTED provider lock built on placeholder
transport input. That contradicts this task's own README and the boundary the
Plan sets. A control fixture may exercise the *rejection* path; it may not
produce an accepted lock from input the profile would refuse. Fabricating a lock
through a test is fabricating a lock.

### Placeholder rejection belongs at admission, after review 4

Attempt 4 fixed placeholder rejection during **materialisation** and review then
built canonical, schema-valid provider and transport locks with correct baseline
and root bindings but all-zero `edge_image_manifest_sha256` and
`openssl_provider_module_sha256`, and the production **admission** path returned
`accepted=true`. `ProviderLock.kt:141` validates only the transport baseline and
root digests before accepting.

The defect did not recur; it moved. That is this campaign's most persistent
shape: a check placed at one path is a check at one path, and the next reader
walks through the other one.

**Reject placeholders wherever a lock is produced or accepted, with admission as
the decisive point.** Admission must refuse any required digest that is an
all-zero value or otherwise unresolved, regardless of how the bytes were
produced, because admission is what the rest of the system relies on. Its
negative proof must run **through the production admission path** — the existing
test exercises materialisation and missing files only, which is precisely why
this survived.

Enumerate every entry point that can produce or accept a lock and give each its
own case, then attack them: construct a schema-valid lock with placeholder
digests and confirm every path refuses it.

Canon assigns `synthetic-run-transport-v1` producer and acceptance to
BGOW-001.05 (profile 5260–5263), which is Done and recorded that it wrote no
accepted instance. Of the twelve required fields this task could compute only
`transport_root_der_sha256` and `transport_root_spki_sha256`, from the
`transport-tls-root-ca` root it creates pre-run (`ops-keys.md:234`); it cannot
compute `edge_image_manifest_sha256` or `openssl_provider_module_sha256`, which
are an OCI build artefact and a provider binary digest.

**So do not write, fabricate or placeholder that lock.** Produce and seal the
root, and expose its DER and SPKI digests so a later task can bind them. I have
assigned the accepted instance to BGOW-001.09, which holds the root, the built
edge image and the provider module. Consume the transport lock read-only, and if
it is absent fail closed and say so rather than inventing a value.

## Build registration

BGOW-001.57 made this simple: one plain `include` and one relative `projectDir`.
There is no JVM in this devcontainer — the toolchain is Temurin 25 inside the
build image via `./scripts/build/run-target.sh`. Any Kotlin is the deliverable
and its tests must exercise compiled Kotlin, never a Python re-implementation.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 6
Worker branch: codex/bgow-001-22-attempt-6
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 6
Assigned base: 48edc8ff2fdf15474a84b7af1e495a70874fae62
Candidate commit: 42bad33e9c3464990c46541658b58a145979cbce
Reviewed candidate: 42bad33e9c3464990c46541658b58a145979cbce
Review verdict: PASS
Verification result: PASS
Integration commit: 42bad33e9c3464990c46541658b58a145979cbce
<!-- SECTION:SUMMARY:END -->
