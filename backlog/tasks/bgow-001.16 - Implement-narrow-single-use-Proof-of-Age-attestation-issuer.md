---
id: BGOW-001.16
title: Implement narrow single-use Proof-of-Age attestation issuer
status: In Progress
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
  - BGOW-001.15
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/adp-match.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/risks.md
  - docs/integrations/ext-attest-issuer.md
  - docs/integrations/ext-ts11.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/attestation-provider
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 17000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-ATTEST exact 30-credential age_over_18 mdoc batch, WIA/KA/status association, fixed transport/padding/timing, crash recovery, retirement and generic-route absence.
requirement_ids: WAL-033–WAL-034; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-021-C01–C08; SRV-025-C01–C03; SRV-026-C01–C04; SRV-027-C01–C03
acceptance_ids: ACC-003; ACC-030; ACC-032; ACC-039; ACC-041; ACC-043; ACC-046; ACC-049; ACC-051; ACC-053–ACC-054; ACC-059; ACC-063–ACC-064; ACC-068
contract_ids: CTR-010; CTR-026; CTR-031–CTR-032; CTR-039
capability_ids: CAP-018
component_ids: SVC-ATTEST; SVC-CATALOG; ADP-MATCH
integration_ids: EXT-ATTEST-ISSUER; EXT-TS11
journey_ids: J-14; J-19; J-23–J-24
risk_ids: R-04; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Fresh nonce, one process WIA, one 30-key nonce-bound KA and one exact proof produce exactly 30 ordered single-use eu.europa.ec.av.1 mdocs containing only boolean age_over_18
- [ ] #2 Identity-free WIA plus KA to ordered 30 status references is durable before release and every credential has fresh key/random/status binding with no subject or source lookup, and the stored association contains no person identifier, PID credential reference or derivation reference; presence of any of the three fails
- [ ] #3 Exact 5/6 connection, padding, HPACK/framing, 5000–5100ms release, UTC retry slots, invalid_nonce restart, crash ambiguity and all-30 retirement invariants pass
- [ ] #4 Generic EAA/PuB-EAA/QEAA, ZKP, representation, catalogue, matching and external issuer routes reject before call, queue, state or qualification claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Authorities and scope, settled before dispatch

**A new first-party component.** `services/attestation-provider` does not exist
yet. A new Gradle component must register itself in `settings.gradle.kts`, and
any new dependency must be pinned in `gradle/libs.versions.toml` and
`gradle/verification-metadata.xml` so the sealed offline build resolves it.
`modified_files` is widened accordingly; the task as written declared only the
service directory, which would have made the component unbuildable.

**What this component consumes.** BGOW-001.15 is Done and emits the wallet-facing
proof-of-age grant: a five-minute ES256 grant with `aud=SVC-ATTEST`, bound to
profile, request and run, carrying a random one-time 16-octet base64url
`derivation_reference` plus WIA/KA and ordered-key-set digests. This component
consumes exactly that. `docs/architecture/interfaces.md` CTR-026 is the binding
contract; read it in full before writing anything, together with
`docs/components/svc-attest.md`.

**Boundaries with tasks that are not done.**

- `CTR-010` status publication belongs to **SVC-STATUS**, owned by BGOW-001.20
  (To Do). AC #2 requires the WIA+KA to ordered-30 status association to be
  **durable before release**; that durability and the association record are this
  component's, but list publication, snapshot epochs and CSPRNG/CAS index
  allocation are not. Do not invent that service or its protocol. Where the
  counterpart is absent, define the verifiable artefact required from it and fail
  closed without it — never self-acknowledge. BGOW-001.15 established that
  pattern and BGOW-001.64 records where a missing counterpart route blocked it.
- Generic EAA/PuB-EAA/QEAA, ZKP, representation, catalogue, matching and external
  issuer routes are **out of scope by canon**, and AC #4 requires them to reject
  before any call, queue, state or qualification claim. Retain only schema,
  models and negative no-route fixtures.

**Rulings inherited from BGOW-001.14 and BGOW-001.15, which still bind.**

- A test acting as a protocol client may use production JOSE, base64, key and
  wire-id helpers and endpoint getters to construct its own requests. The
  answer-channel defect is the producer supplying an *expected value*.
- HTTP/1.1 framing errors that the server rejects before routing are not defects;
  an unframeable message cannot be authenticated or attributed.
- The 5000–5100 ms release window is real and binds here explicitly through AC #3.
  `baseline/test-profiles/onboarding-synthetic-v1.yaml:1167` states the error
  response must use the same window and body profile as the success response.
  Parse the window from canon rather than hardcoding it; a hand-chosen constant
  is the invented-value class.
- A framework layer that refuses an authenticated request before the
  padded-response path runs reopens the timing side channel. BGOW-001.14 fixed
  that class three times — `consumes`, catchall body binding, required body
  presence — and BGOW-001.15 found it a fourth time on a new exchange. Take
  requests raw and enumerate every framework-level rejection reachable for an
  authenticated request, proving each releases inside the window.

**The defect classes this campaign has actually produced.** Audit against every
one, including classes already fixed elsewhere, because new code reintroduces
them: a decision committed before its premises hold, for positive *and* negative
premises; the oracle taking its expected answer from the thing being judged,
including agreeing on field order; a canonical value parsed but not binding on
any output; two implementations of one contract that can diverge in outcome or
precedence; a guard another route walks around; byte arrays crossing a boundary
without a copy at both ends; an unattributed failure reported as a definite
refusal; and a decision that is configured rather than computed, which took three
attempts to eliminate on BGOW-001.15.

**Evidence standard.** Every guard needs a negative control: break it, show the
named test exits 1, restore, show 0. Protocol behaviour is proved over HTTP
against the deployed application composition, not a hand-built fixture — that
distinction was the last defect closed on BGOW-001.15. Expected values come from
canon or an independent computation, never from the producer.

**Reference implementation.** `upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer/`
in the MAIN tree only, absent from worker worktrees, for the standard OpenID4VCI
credential-endpoint shape. Canon wins where they disagree; the 30-credential
single-use batch, the derivation grant and run scoping are BGOW-specific.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the narrow attestation issuer as a new first-party component registered in the root build. Accept exactly the BGOW-001.15 grant, issue a fresh five-minute c_nonce, require one one-process WIA and one nonce-bound 30-key KA with a single exact proof, and return exactly 30 ordered single-use eu.europa.ec.av.1 mdocs carrying only boolean age_over_18. Make the identity-free WIA plus KA to ordered-30 status association durable before any credential is released, with fresh key, randomness and status binding per credential and no subject or source lookup, and reject any association carrying a person identifier, PID credential reference or derivation reference. Enforce the exact transport: connection and padding profile, HPACK and framing shape, the canonical 5000-5100ms release window parsed from canon, UTC retry slots, the single invalid_nonce restart, crash ambiguity handling and all-30 retirement. Reject every generic EAA, PuB-EAA, QEAA, ZKP, representation, catalogue, matching and external issuer route before any call, queue, state or qualification claim. Prove each guard with a negative control over HTTP against the deployed composition.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-16-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->

## Blocker from attempt 1, pending manager resolution

Attempt 1 produced no candidate and reported the task blocked on a canon gap. The
manager verified the structural claims but has NOT yet resolved the question.

**Verified.** `CTR-026` (`docs/architecture/interfaces.md:175`) requires the
wallet to present the one-time SVC-PID derivation grant at the Credential
Endpoint. The canonical request body's `exact_fields` are exactly
`credential_configuration_id` and `proofs`
(`baseline/test-profiles/onboarding-synthetic-v1.yaml:1545`). The
`SVC_ATTEST_BATCH_CREDENTIAL` header set (`:1098`-`:1109`) is closed and contains
only `:method`, `:scheme`, `:authority`, `:path`,
`authorization=DPoP_SPACE_EXACT_ACCESS_TOKEN`, `dpop`, `content-type`,
`content-encoding`, `accept-encoding`, `content-length` and `cache-control`. The
credential proof's header may carry only `alg`, `typ`, `jwk` and
`key_attestation`, and its payload only `aud`, `iat` and `nonce` (`:1561`). So no
declared field carries the grant.

**The reading the manager tested and could not confirm.** The grant is an ES256
JWT with `aud=SVC-ATTEST` and a five-minute lifetime, which is the shape of an
access token, and the header set does carry
`authorization=DPoP_SPACE_EXACT_ACCESS_TOKEN`. If the grant *is* that access
token, canon is complete and attempt 1's blocker dissolves. Against that reading,
`docs/components/svc-attest.md:185` destroys "nonce, access token и grant" as
**separate** artefacts, which implies they are distinct. That is suggestive, not
decisive — a destruction list may enumerate one artefact under two names.

**What must be settled before the next dispatch.** Either (a) the grant is the
access token carried in `authorization`, in which case this is an implementation
instruction and no canon change is needed; or (b) they are distinct, SVC-ATTEST
has no token endpoint in this flow, and canon omits a carrier for the grant —
which is the same class as the CTR-002 activation-route omission already
corrected in `1f382536`, and would need a canon fix plus regeneration of the
line-anchored derived artefacts in all four formats.

**Also unresolved.** AC #3's 5/6-connection choreography spans the wallet,
SVC-WP, SVC-PID and SVC-STATUS retirement behaviour, and SVC-STATUS is owned by
BGOW-001.20 (To Do). The extent provable from within SVC-ATTEST's declared paths,
without hand-built peers standing in for real components, needs scoping in the
same pass.

Attempt 1 was correct to stop rather than invent a carrier: adding a header, body
member or local mapping would have violated the exact-field contracts it cites.
