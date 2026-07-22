# EXT-SUPPORT — Support and Case-Management System

[← External integrations](README.md) · [Support adapter](../components/adp-support.md)

> **Status:** `DRAFT`

> **Active allocation:** `CTR-016` terminates in the `ADP-SUPPORT` synthetic
> `.test` sink. No external case platform or human receives a request and no
> provider receipt/action is claimed; the real boundary below is promotion-only.

## Authority and ownership

The designated support/security operations organisation owns case handling,
staffing and response procedures; the case-platform provider may be its
processor. The wallet project controls only its intake and integration boundary.

## Onboarding

Requires institutional owner, processor/data-region/retention terms, support and
vulnerability SLAs, case categories/severity, staff roles, secure attachment and
embargo handling, incident escalation, APIs/webhooks and test tenant.

## Trust

Authenticated service identities, least-privilege case roles, signed callbacks,
case-reference binding and immutable access/change audit. General support staff
are not automatically credential, key or incident-decision custodians.

## Exchanged data

Minimal case/contact/user-authorization metadata, category/severity, redacted description,
approved attachments and case status. Recovery secrets, private keys and full
credentials are rejected.

## Outage behavior

The adapter provides honest queued/unavailable state and emergency contact for
critical security reports. It never invents an accepted case or routes DPA/TS7
requests into a silent general-support backlog.

## Evidence

Contract/RACI, access reviews, intake and case receipts, SLA/status history,
attachment/redaction tests, escalation drills, retention/deletion and breach
records.

## Exit strategy

Export open/required case metadata and audit under controlled format, revoke
accounts/tokens, drain/delete attachments per retention and cut over contacts
without losing the published vulnerability route.

## Upstream references

No direct upstream production support/case system is supplied.
