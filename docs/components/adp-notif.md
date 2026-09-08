# ADP-NOTIF — User Notification Adapter

[← Component catalog](README.md) · [External provider](../integrations/ext-notify.md)

| Field | Value |
|---|---|
| Kind / ownership | logical user-notification boundary; active implementation is a `PKG-TESTKIT` fixture, real adapter is future |
| Target path / work package | `adapters/notifications/` / `WP-80` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-015`, `CTR-042` |

## Purpose and boundary

`ADP-NOTIF` defines payload-minimised user-notification semantics over a channel independent
of a revoked Wallet Unit. Its mandatory scope is Wallet Unit revocation; any QES
second channel is separately enabled and consented. It does not make lifecycle
or signing decisions. Optional-channel consent cannot suppress the mandatory
revocation notice; that notice uses its separately approved contact authority,
deadline and independent-channel policy.

For `SYNTHETIC_E2E_V1` the entire active implementation terminates inside `PKG-TESTKIT` at
`synthetic-notification-sink-v1`, an isolated `.test` mailbox with no external
or human recipient. `EXT-NOTIFY`, real contact authority and every e-mail/SMS/
push route/plugin are promotion-only. There is no active `ADP-NOTIF` process,
image, provider endpoint, provider credential, external egress/queue or
fallback; the only queue/state is the bounded internal test-fixture state.

After a future promotion, the provider receives only the destination, generic approved template/minimum
variables and a provider-scoped one-time dispatch handle. It does not receive a
stable wallet/user/RP identifier, credential or presentation state, lifecycle
origin service, or a reusable activity key. Channel authorization and an
optional user choice are recorded separately from the controller's lawful basis.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-NOTIF-001` | A verified destination, message-class authority/lawful-basis reference, optional channel choice and preference are separately enrolled, versioned and independently revocable where applicable. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-002` | An approved locale/template version renders only allowlisted generic fields for the exact mandatory-unit or optional-QES message class. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-003` | Enqueue, provider hand-off, receipt, retry, expiry and suppression remain explicit under a one-time provider-scoped handle; mandatory-unit deadline risk is visible without a stable activity key. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-004` | Destination rotation/removal, optional-channel withdrawal, controller-scoped deletion and provider health cannot silently suppress the mandatory notice or its escalation. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |
| `CAP-ADP-NOTIF-005` | Content remains bilingual/accessibility-aware without exposing wallet or credential payloads. | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044` |

Тези capability rows описват target semantics. В active profile единствено
`PKG-TESTKIT` реализира exact synthetic template, retry и receipt subset-а;
никакъв adapter element или provider branch не се материализира.

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-NOTIF-001` | Future destination and authority registry | No active adapter store; future provider path stores purpose-separated bounded tokens/preferences and authority/choice source. |
| `ELM-ADP-NOTIF-002` | Future production template renderer | No active adapter process; `PKG-TESTKIT` renders only the exact synthetic template, while future production enforces separately approved templates. |
| `ELM-ADP-NOTIF-003` | Future provider delivery orchestrator | No active adapter queue; `PKG-TESTKIT` alone tracks bounded synthetic retry/receipt/expiry state. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-015` | active logical contract: `SVC-WP → PKG-TESTKIT synthetic sink`, FULL viewer/APP-SELFCARE reads; future only: `SVC-WP/APP-AND/APP-IOS → ADP-NOTIF ↔ EXT-NOTIFY` | active synthetic subset of `001`–`005`; future full target | Invalid synthetic destination/authority, rejected payload, timeout or expiry remains explicit and retry-bounded; active invocation never enters an adapter process and no external fallback exists. |
| `CTR-037` | active test fixture/future adapter → `OPS-OBS` | `003`, `004` | Active fixture emits only allowlisted synthetic coarse state; no provider telemetry route exists. |
| `CTR-042` | active: data subject/authorized client ↔ synthetic sink; future: adapter/admitted provider | `001`, `003`, `004` | Destination, preference, queue, receipt, retry and sink/provider deletion dispositions remain separate; legal retention or an in-flight mandatory notice is explicit and cannot be reported as deleted. |

`SVC-WP` produces a mandatory revocation message only after the governed state
change. A QES message is optional and follows final validation. Regulatory
incidents use `ADP-INCIDENT-NOTIF`, never this generic route.

## State, data and trust

Only a purpose-scoped destination token/address, message class, authority/basis
or optional-choice source, template ID, locale, rotating dispatch handle and
minimum delivery state are processed in separate mandatory/optional namespaces.
Credential, PID, RP, disclosure, wallet-unit identity and document payloads are
prohibited. Sink/provider receipts are
evidence of hand-off or delivery status, not evidence that the user understood
the message.

## Security, privacy and failure handling

Invalid destination/authority or optional consent, provider rejection, timeout,
bounce and expiry are explicit states. Optional-QES consent withdrawal suppresses
only that message class. Mandatory notices retry through the approved independent
channel/escalation policy and remain deadline-visible; they never fall back to
adding sensitive payload or claim delivery after an unresolved destination.
In `SYNTHETIC_E2E_V1` `PKG-TESTKIT` owns the isolated
`synthetic-notification-sink-v1` implementation of
`synthetic-lifecycle-notice-v1`: `.test` mailbox only, no external or human
recipient. Enqueue is ≤60s after committed revocation, acknowledgement ≤30s,
retry delays 0/60/300/900/3600s, maximum five attempts and hard delivery expiry
24h. Payload is deleted by 24h, minimum receipt metadata by 30d and neither is
backed up. States are `QUEUED`, `HANDED_OFF`, `DELIVERED`,
`FAILED_RETRYABLE`, `FAILED_FINAL`, `EXPIRED`, `DELETED`; receipt proves only
test-mailbox delivery. Sink, adapter and edge logs may retain only allowlisted
coarse delivery state; IP/user-agent/TLS data, exact lifecycle-origin timestamps and dispatch
handles cannot be joined into a wallet/activity graph. Processor erasure and
backup disposition are tracked before `CTR-042` can complete.

## Deployment and operations

No `ADP-NOTIF` deployment unit exists in the active profile. The
`PKG-TESTKIT` sink uses only per-run synthetic fixture credentials/destinations
and reviewed templates. Its isolated queue is encrypted, deleted by 24 hours
and has no backup/snapshot; receipt metadata expires after 30 days. Delivery
metrics contain no stable user, wallet, RP or activity identifiers. Real
e-mail/SMS/push/provider plug-ins, provider endpoints/credentials, external
queues/egress, region/processor controls, restore behavior and four-eyes
production template operation are promotion-only admission work.

## Verification and traceability

Tests cover revoked-unit independence, optional-channel disabled-gate behavior,
synthetic destination verification, template injection, PII allowlist, exact
retry/idempotency, expiry, locale and absence of external fallback. Adversarial
tests also cover a colluding provider's inability to reconstruct wallet/RP activity,
one-time-handle rotation, processor deletion, in-flight queue disposition and
old-backup non-resurrection.

Primary coverage: `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044`,
`J-07`, `J-27`, `CTR-015` and `CTR-042`.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: exact internal sink/channel, destination
  verification, states, retry/deadline and retention are fixed by `DEC-029` and
  the machine profile.
- `OPEN` only for promotion: real provider/channel/contact authority and the
  separately gated optional-QES notice policy.
- A provider receipt records its stated hand-off/delivery state; it does not
  prove that the user received, read or understood the content.

## Upstream references

No direct upstream production notification implementation is available. Wallet
lifecycle semantics are informed by the local [ARF snapshot](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework).

## SYNTHETIC_FULL_V1 mailbox surface

`DEC-030` adds a PKG-TESTKIT receiver and viewer at
`mailbox.bg-open-wallet.test` under `synthetic-notification-sink-v1`.
`CTR-015` consumers include the viewer and APP-SELFCARE read flow. A bound
one-time challenge gates viewing; inherited template/retry/payload/receipt
limits remain. This dossier still owns the logical notification contract,
not a deployed ADP-NOTIF provider adapter. No real e-mail/SMS/push plugin,
provider credential or fallback is admitted. Viewing never authorizes
account reset and never changes authoritative unit-revocation state.
