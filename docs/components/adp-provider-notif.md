# ADP-PROVIDER-NOTIF — Ecosystem Provider Notification Adapter

[← Component catalog](README.md) · [Commission TS2 integration](../integrations/ext-ts2.md)

| Field | Value |
|---|---|
| Kind / ownership | future ecosystem-provider notification adapter / project-owned; executable-disabled in active profile |
| Target path / work package | `adapters/provider-notifications/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-030` |

## Purpose and boundary

`ADP-PROVIDER-NOTIF` is the future authorised Member-State client for notifying
and updating provider information through the Commission TS2 system. Active
`SYNTHETIC_E2E_V1` retains only contract schema/models and a negative `CTR-030`
no-route fixture. There is no adapter or `SVC-PREG` process/image, endpoint,
TS2 credential, egress, queue, reconciliation state or synthetic receipt.
It remains distinct from security-incident notification and national
trust-list operation.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-PROVIDER-NOTIF-001` | Active scope validates only the future TS2 schema/model; no package is submitted. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-002` | Future authorised CRUD preserves ETag concurrency; active invocation rejects before call/state. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-003` | Future approval/submission/receipt/publication remain separate; active creates none of these states. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-004` | Future rollover/lifecycle preserves history; no active key/certificate/provider state exists. | `SRV-024`, `ACC-052` |
| `CAP-ADP-PROVIDER-NOTIF-005` | Future submitted/published drift reconciliation never overwrites newer TS2 state; no active reconciliation runs. | `SRV-024`, `ACC-052` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-PROVIDER-NOTIF-001` | Future TS2 package builder | Absent in active; after promotion produces exact-schema records/manifests. |
| `ELM-ADP-PROVIDER-NOTIF-002` | Future approval/submission client | Absent in active; after promotion enforces authority, four-eyes, ETag and idempotency. |
| `ELM-ADP-PROVIDER-NOTIF-003` | Future reconciliation read model | Absent in active; after promotion tracks local/submitted/accepted/published versions. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-030` | future/disabled `SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ EXT-TS2` | `001`–`005` | Active invocation rejects before call/queue/state; future outcomes stay distinct and adapter cannot approve a provider. |
| `CTR-035`, `CTR-038` | future `OPS-IAM`, `OPS-EVIDENCE` | `002`–`005` | No active operator/evidence route; after promotion missing authority/four-eyes/evidence blocks mutation. |

Inputs may cover only the approved TS2 allowlist: WRP registrar, Wallet
Provider/solution, PID Provider, RP Access-CA and PubEAA Provider after the
2025/1569 Article 5/Annex III gate. QTSP, QEAA and non-qualified EAA trust-list/supervision routes
are rejected here and remain separate `SVC-TRUST`/authority responsibilities.

## State, data and trust

Active profile processes and stores no TS2/provider data. After promotion it processes TS2 legal-entity/provider data, policies, contacts, certificates,
wallet-solution references and authorised supporting documents. Every mutation
binds named national authority, four-eyes approval, source record and TS2
schema/version. No submission implies Commission acceptance or publication.

## Security, privacy and failure handling

Schema error, stale ETag, unauthorised actor, rejected document, TS2 outage and
submitted/published mismatch are explicit. Updates retry safely and never delete
or overwrite a newer record after a concurrency conflict.

## Deployment and operations

There is no active deployment unit or runtime resource. After promotion the
adapter uses a restricted administration plane, mTLS/service credentials,
WAF-egress controls and immutable audit. Production credentials are unavailable
to ordinary application workloads.

## Verification and traceability

Active tests validate schemas/models and prove no process/image/endpoint/TS2
credential/egress/queue/state plus immediate no-route rejection. Future tests cover every allowlisted provider subtype plus explicit rejection of
QTSP/QEAA/non-qualified-EAA routes, validation failures, ETag races, rollover,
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
