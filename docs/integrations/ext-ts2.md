# EXT-TS2 — Commission Provider Notification System

[← External integrations](README.md) · [National adapter](../components/adp-provider-notif.md)

> **Status:** `DRAFT`

> **SYNTHETIC_E2E_V1:** `CTR-030` is disabled; only schema/models and a negative
> no-route fixture exist, with no SVC-PREG/adapter runtime, queue or state.
> **SYNTHETIC_FULL_V1:** DEC-030 admits APP-OPERATOR/SVC-PREG/ADP-PROVIDER-NOTIF against the internal PKG-TESTKIT synthetic TS2 receiver, with exact allowlist/version/ETag and separate submitted/accepted/simulated-publication states.
> The real Commission endpoint, notifying authority, credentials and official receipt/publication remain promotion-gated; a synthetic receipt confers no registration, certification or qualification authority.

## Authority and ownership

The European Commission owns the Secure Electronic Notification System, API,
web interface and published provider lists. Designated Member-State authorities
own submitted national information and approval.

`SYNTHETIC_FULL_V1` dispatches exactly WRP registrar, Wallet Provider/solution,
PID Provider and RP Access-CA records to the internal synthetic receiver.
PubEAA is a negative route until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied. QTSP, QEAA and non-qualified EAA providers follow separate
trusted-list/supervision routes and are out of this integration.

## Onboarding

Requires designated representatives/clients, official API/web endpoints,
authentication/authorisation, TS2 schema/OpenAPI version, country scope,
support/incident contacts, test process, rate limits and publication/reconciliation
procedure.

## Trust

Project trust is limited to officially provisioned service identity, signed/TLS
channel, exact TS2 schemas, ETag/concurrency and verifiable receipt/publication.
Submission is not equated with Commission validation or publication.

## Exchanged data

Allowlisted provider/legal-entity records, policies, contacts, applicable
certificate chains, wallet-solution references and authorised supporting
documents; provider ID, ETag, receipt, validation error and published
representation. An ineligible provider category is rejected before submission.

## Outage behavior

Mutations remain pending and deadline/escalation owners are notified. Idempotent
retry respects ETag and never overwrites a newer official record. Public reads
apply an explicit signed-cache freshness policy.

## Evidence

Designation/role, schema/version, approved submission digest, API request/ETag/
receipt, published reconciliation, ineligible-type negative tests,
rejected/error records, rollover and outage exercise.

## Exit strategy

Follow the Commission migration/credential-rotation procedure, export pending
and accepted records, revoke old clients and reconcile all provider versions
before disabling the previous route.

## Upstream references

- [TS2 specification and normative schemas](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts2-notification-publication-provider-information.md)
