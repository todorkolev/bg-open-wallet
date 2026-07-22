# EXT-NOTIFY — Notification Provider

[← External integrations](README.md) · [User adapter](../components/adp-notif.md) · [Incident adapter](../components/adp-incident-notif.md)

> **Status:** `DRAFT` — promotion-only external boundary. Active
> `SYNTHETIC_E2E_V1` does not call
> this external boundary; it uses the isolated `synthetic-notification-sink-v1`
> `.test` mailbox under the same `CTR-015` state/failure contract.

## Authority and ownership

For a future promoted profile, the contracted e-mail/SMS/push/other provider owns channel delivery
infrastructure. Purpose, recipient selection, deadline and content authority stay
with the originating message class:

- `SVC-WP` owns the mandatory Wallet Unit revocation notice after its governed
  lifecycle transition;
- `APP-AND` or `APP-IOS` owns an optional, separately consented QES notice only
  after final validation;
- `SVC-INCIDENT`, with the named decision authority, owns approved affected-user
  or RP incident packages under `CTR-022`.

`ADP-NOTIF`, `ADP-INCIDENT-NOTIF` and the external provider own only their
bounded dispatch, retry and receipt states. None may invent lifecycle, signing or
incident authority.

## Onboarding

Requires processor/region/retention agreement, sender/domain verification,
endpoint/service identity, delivery semantics, templates, destination consent,
or other approved contact authority, SLA/rate/incident contacts,
bounce/complaint process and test tenant. Templates, lawful basis/consent source,
deadline and fallback are approved separately for mandatory unit, optional QES
and incident message classes.

## Trust

Authenticated API/channel, provider identity, signed webhook/receipt, idempotency
and destination verification are required. A queued provider response is not
user delivery; delivery is not user comprehension.

## Exchanged data

Destination token/address, locale, template ID, minimal variables, opaque case
reference, message-class/origin reference and delivery state. Credentials, PID,
document/disclosure content and wallet activity history are prohibited.

## Outage behavior

Queue/retry/expiry and alternate approved channel follow the message criticality
and deadline policy. Mandatory revoked-unit notification does not fall back only
to the revoked Wallet Unit channel or to a privacy-invasive payload. Channel
preferences or optional-message consent can suppress the optional QES notice,
but cannot by themselves suppress a mandatory unit or authority-approved
incident notice that has a separately documented lawful basis or legal duty.
Invalid destinations and exercised data-subject rights still produce explicit
resolution/escalation states; they never become a false delivery claim.

## Evidence

Contract/data map, message-class origin and authority, lawful-basis/consent
source, template version, API request/receipt, webhook validation,
delivery/bounce/expiry, retry/deadline and retention deletion tests.

## Exit strategy

Provider-neutral templates/contracts, destination portability where consented,
credential revocation, queue drain/delete and controlled cutover to another
approved provider with duplicate suppression.

## Upstream references

No direct upstream production notification provider integration exists.
