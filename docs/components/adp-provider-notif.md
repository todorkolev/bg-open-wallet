# ADP-PROVIDER-NOTIF — Ecosystem Provider Notification Adapter

[← Component catalog](README.md) · [Commission TS2 integration](../integrations/ext-ts2.md)

| Field | Value |
|---|---|
| Kind / ownership | ecosystem-provider notification adapter / project-owned |
| Target path / work package | `adapters/provider-notifications/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-030` |

## Purpose and boundary

`ADP-PROVIDER-NOTIF` is the authorised Member-State client for notifying and
updating provider information through the Commission TS2 system. It is distinct
from security-incident notification and from national trust-list operation.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-PROVIDER-NOTIF-001` | A TS2 provider record/supporting-document package validates against an exact schema. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-002` | Authorised create/read/update/delete operations preserve ETag concurrency. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-003` | Approval, submission, receipt and publication remain separate evidenced states. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-004` | Key/certificate rollover and provider/solution lifecycle changes preserve history. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-005` | Submitted-versus-published drift is reconciled without overwriting newer TS2 state. | `SRV-024`, `ACC-052` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-PROVIDER-NOTIF-001` | TS2 package builder | Produces exact-schema provider records and document manifests. |
| `ELM-ADP-PROVIDER-NOTIF-002` | Approval/submission client | Enforces authority, four-eyes approval, ETag and idempotency. |
| `ELM-ADP-PROVIDER-NOTIF-003` | Reconciliation read model | Tracks local, submitted, accepted and published versions. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-030` | `SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ EXT-TS2` | `001`–`005` | Rejected, queued, accepted, superseded and withdrawn are distinct; the adapter cannot approve a provider. |
| `CTR-035`, `CTR-038` | `OPS-IAM`, `OPS-EVIDENCE` | `002`–`005` | Missing national authority/four-eyes approval or evidence failure blocks mutation. |

Inputs may cover only the approved TS2 allowlist: WRP registrar, Wallet
Provider/solution, PID Provider, RP Access-CA and PubEAA Provider after the
2025/1569 Article 5/Annex III gate. QTSP, QEAA and non-qualified EAA trust-list/supervision routes
are rejected here and remain separate `SVC-TRUST`/authority responsibilities.

## State, data and trust

Processes TS2 legal-entity/provider data, policies, contacts, certificates,
wallet-solution references and authorised supporting documents. Every mutation
binds named national authority, four-eyes approval, source record and TS2
schema/version. No submission implies Commission acceptance or publication.

## Security, privacy and failure handling

Schema error, stale ETag, unauthorised actor, rejected document, TS2 outage and
submitted/published mismatch are explicit. Updates retry safely and never delete
or overwrite a newer record after a concurrency conflict.

## Deployment and operations

The adapter uses a restricted administration plane, mTLS/service credentials,
WAF-egress controls and immutable audit. Production credentials are unavailable
to ordinary application workloads.

## Verification and traceability

Tests cover every allowlisted provider subtype plus explicit rejection of
QTSP/QEAA/non-qualified-EAA routes, validation failures, ETag races, rollover,
rejection, outage, reconciliation and separation from incident flows.

Primary coverage: `SRV-024`, `ACC-052`, `J-18` and `CTR-030`.

## Decisions, risks and deviations

- `OPEN`: approve the national notifying authority/operator, actor coverage,
  TS2 profile/version, supporting-document policy and production credentials.
- TS2 submission, acceptance and publication are distinct states; none alone is
  project authority to certify or approve an ecosystem provider.

## Upstream references

- [TS2 provider notification specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts2-notification-publication-provider-information.md)
- [Trusted-list manager reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py)

No direct TS2 national-client implementation is selected.
