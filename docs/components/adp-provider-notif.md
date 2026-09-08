# ADP-PROVIDER-NOTIF — Ecosystem Provider Notification Adapter

[← Component catalog](README.md) · [Commission TS2 integration](../integrations/ext-ts2.md)

| Field | Value |
|---|---|
| Kind / ownership | FULL synthetic / future production ecosystem-provider notification adapter / project-owned; executable-disabled in E2E profile |
| Target path / work package | `adapters/provider-notifications/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-030` |

## Purpose and boundary

`DEC-030` enables the FULL synthetic branch described below; E2E remains
unchanged. Every future real-provider branch still requires promotion.

`ADP-PROVIDER-NOTIF` is the FULL internal synthetic TS2 client and, only after real-authority promotion, an authorised Member-State client for notifying
and updating provider information through the Commission TS2 system. E2E
`SYNTHETIC_E2E_V1` retains only contract schema/models and a negative `CTR-030`
no-route fixture. There is no adapter or `SVC-PREG` process/image, endpoint,
TS2 credential, egress, queue, reconciliation state or synthetic receipt.
It remains distinct from security-incident notification and national
trust-list operation.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-PROVIDER-NOTIF-001` | E2E scope validates only the future TS2 schema/model; no package is submitted. FULL: build exact pinned TS2 synthetic packages for the admitted actor allowlist | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-002` | Real-authority promotion authorised CRUD preserves ETag concurrency; E2E invocation rejects before call/state. FULL: submit only to synthetic TS2 receiver with ETag/idempotency checks | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-003` | Real-authority promotion approval/submission/receipt/publication remain separate; E2E creates none of these states. FULL: separate local approval, submission, receiver acceptance and simulated publication | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-004` | Real-authority promotion rollover/lifecycle preserves history; no E2E key/certificate/provider state exists. FULL: versioned synthetic rollover/lifecycle history without real certificate/qualification claim | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-005` | Real-authority promotion submitted/published drift reconciliation never overwrites newer TS2 state; no E2E reconciliation runs. FULL: reconcile receiver versions without overwriting newer state | `SRV-024`, `ACC-052` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-PROVIDER-NOTIF-001` | FULL synthetic TS2 package builder | Absent in E2E; after real-authority promotion produces exact-schema records/manifests. FULL: active synthetic package builder |
| `ELM-ADP-PROVIDER-NOTIF-002` | FULL synthetic approval/submission client | Absent in E2E; after real-authority promotion enforces authority, four-eyes, ETag and idempotency. FULL: active four-eyes client to synthetic receiver only |
| `ELM-ADP-PROVIDER-NOTIF-003` | FULL synthetic reconciliation read model | Absent in E2E; after real-authority promotion tracks local/submitted/accepted/published versions. FULL: isolated receiver-state reconciliation view |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-030` | FULL `SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ PKG-TESTKIT synthetic TS2 receiver`; SYNTHETIC_E2E_V1 disabled; real EXT-TS2 only after promotion | `001`–`005` | E2E rejects before call/queue/state. FULL uses exact schema/allowlist/ETag/idempotency with separate submitted/accepted/simulated-publication outcomes; receiver failure cannot approve a provider or imply official dispatch. |
| `CTR-035`, `CTR-038` | FULL `OPS-IAM`, `OPS-EVIDENCE`; SYNTHETIC_E2E_V1 provider-workflow route absent | `002`–`005` | FULL missing REGISTRAR scope, distinct MAKER/CHECKER approval, source-version binding or evidence blocks mutation; real notifying authority remains promotion-gated. |

`SYNTHETIC_FULL_V1` dispatches exactly WRP registrar, Wallet Provider/solution,
PID Provider and RP Access-CA records to the internal synthetic receiver.
PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied. QTSP, QEAA and non-qualified EAA trust-list/supervision routes
are rejected here and remain separate `SVC-TRUST`/authority responsibilities.

## State, data and trust

E2E profile processes and stores no TS2/provider data. After real-authority promotion it processes TS2 legal-entity/provider data, policies, contacts, certificates,
wallet-solution references and authorised supporting documents. Every mutation
binds named national authority, four-eyes approval, source record and TS2
schema/version. No submission implies Commission acceptance or publication.

## Security, privacy and failure handling

Schema error, stale ETag, unauthorised actor, rejected document, TS2 outage and
submitted/published mismatch are explicit. Updates retry safely and never delete
or overwrite a newer record after a concurrency conflict.

## Deployment and operations

There is no E2E deployment unit or runtime resource. FULL deploys only the internal receiver branch below; after real-authority promotion the
adapter uses a restricted administration plane, mTLS/service credentials,
WAF-egress controls and immutable audit. Production credentials are unavailable
to ordinary application workloads.

## Verification and traceability

`SYNTHETIC_E2E_V1` tests validate schemas/models and prove no process/image/endpoint/TS2
credential/egress/queue/state plus immediate no-route rejection. FULL positive tests dispatch each of exactly four categories: WRP registrar, Wallet Provider/solution, PID Provider and RP Access-CA. Negative tests reject PubEAA before submission until its separate Article 5/Annex III real-actor promotion gate is satisfied. Additional tests cover
QTSP/QEAA/non-qualified-EAA route rejection, validation failures, ETag races, rollover,
rejection, outage, reconciliation and separation from incident flows.

Primary coverage: `SRV-024`, `ACC-052`, `J-18` and `CTR-030`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: approve the national notifying authority/operator, actor coverage,
  TS2 profile/version, supporting-document policy and production credentials.
- TS2 submission, acceptance and publication are distinct states; none alone is
  project authority to certify or approve an ecosystem provider.

## Upstream references

- [TS2 provider notification specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts2-notification-publication-provider-information.md)
- [Trusted-list manager reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py)

No direct TS2 national-client implementation is selected.

## SYNTHETIC_FULL_V1 TS2 receiver route

`DEC-030` enables J-18 and `CTR-030` only toward the PKG-TESTKIT synthetic
TS2 receiver. This is an active synthetic adapter/package/reconciliation
boundary, never the Commission system, national notification authority or
a publication claim. The exact TS2 snapshot, request/schema/digest, receiver
identity and .test endpoint are pinned before its first hermetic build.

The admitted types are WRP registrar, Wallet Provider/solution, PID Provider
and RP Access-CA. PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied. QTSP, QEAA and non-qualified-EAA notification
routes remain rejected; local discovery of a non-qualified demo issuer is
separate. APP-OPERATOR/SVC-PREG supply approval and source record/version; the
adapter cannot approve a provider or invent missing authority. ETag conflict,
replay, rejection, timeout, rollover and publication drift have explicit
outcomes and never overwrite a newer receiver version.

FULL deploys an isolated service identity, bounded outbox and reconciliation
store, with workload authentication and deny-by-default egress to its sole
synthetic receiver. Only generated provider metadata enters this boundary;
payload TTL is 24 hours, receipt/version metadata at most run teardown
(30 days), purge within 24 hours, no backup. Human demo/smoke covers
submit→receipt→simulated publication plus rejected/stale ETag cases.
Real actor, TS2 credential/endpoint, institutional records and production
retention remain separate `OPEN — PROMOTION ONLY` gates.
