# EXT-CIRAS-SPOC — CIRAS, Commission and National SPOC

[← External integrations](README.md) · [Incident adapter](../components/adp-incident-notif.md)

> **Status:** `DRAFT`

> **Active allocation:** no CIRAS/SPOC call, external/human delivery or official
> acknowledgement exists. Active `ADP-INCIDENT-NOTIF` terminates only at the
> synthetic institutional `.test` hand-off sink with
> `external_or_human_delivery: PROHIBITED`; the boundary below is promotion-only.

## Authority and ownership

The European Commission/CIRAS operator and designated national Single Point of
Contact own official channels, acknowledgements and authority-side processing.
The project cannot decide their availability or acceptance semantics.

## Onboarding

Requires formally designated senders/approvers, CIRAS/SPOC accounts and roles,
official endpoints/keys, incident schema/classification, recipient/deadline
matrix, alternate channels, test exercises and 24x7 escalation contacts.

## Trust

Only officially published/provisioned identities, authenticated/encrypted
channels and verifiable acknowledgements are trusted. An e-mail address copied
from informal documentation is not a production authority route.

## Exchanged data

Approved incident package, provider/solution/version, times, breach and affected
scope, impacts/mitigation/remedy, contacts and protected supporting references;
recipient-specific acknowledgement/case ID and status.

## Outage behavior

Retry and deadline escalation use the pre-approved alternate official route.
Queued/local hand-off is not represented as received. Clock/deadline uncertainty
raises an incident-management alert rather than changing the legal deadline.

## Evidence

Designation/authority, channel/key pins, approved package, submission digest,
timestamp/acknowledgement, retry/escalation history and periodic deadline/outage
exercise.

## Exit strategy

Follow official replacement/migration procedure, rotate sender credentials and
recipient maps, retain mandated evidence and invalidate obsolete routes without
losing open-case correlation.

## Upstream references

- [ARF ecosystem context](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)

No CIRAS client implementation is supplied by the local upstream repositories.
