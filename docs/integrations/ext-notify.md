# EXT-NOTIFY — Notification Provider

[← External integrations](README.md) · [User adapter](../components/adp-notif.md)

> **Status:** `DRAFT`

## Authority and ownership

The contracted e-mail/SMS/push/other provider owns channel delivery
infrastructure. The Wallet Provider remains responsible for message purpose,
recipient selection, timeliness and minimised content.

## Onboarding

Requires processor/region/retention agreement, sender/domain verification,
endpoint/service identity, delivery semantics, templates, destination consent,
SLA/rate/incident contacts, bounce/complaint process and test tenant.

## Trust

Authenticated API/channel, provider identity, signed webhook/receipt, idempotency
and destination verification are required. A queued provider response is not
user delivery; delivery is not user comprehension.

## Exchanged data

Destination token/address, locale, template ID, minimal variables, opaque case
reference and delivery state. Credentials, PID, document/disclosure content and
wallet activity history are prohibited.

## Outage behavior

Queue/retry/expiry and alternate approved channel follow the message criticality
and deadline policy. Mandatory revoked-unit notification does not fall back only
to the revoked Wallet Unit channel or to a privacy-invasive payload.

## Evidence

Contract/data map, consent/source, template version, API request/receipt,
webhook validation, delivery/bounce/expiry, retry/deadline and retention deletion
tests.

## Exit strategy

Provider-neutral templates/contracts, destination portability where consented,
credential revocation, queue drain/delete and controlled cutover to another
approved provider with duplicate suppression.

## Upstream references

No direct upstream production notification provider integration exists.
