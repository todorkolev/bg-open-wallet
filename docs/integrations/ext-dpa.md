# EXT-DPA — Competent Data-Protection Authority

[← External integrations](README.md) · [Support boundary](../components/adp-support.md)

> **Status:** `DRAFT`

> **Active allocation:** Wallet can generate the local TS8-shaped report, but
> `CTR-017` terminates at the `PKG-TESTKIT` `.test` institutional hand-off. There
> is no external browser/e-mail/phone dispatch, DPA receipt, human delivery or
> authority action claim; the boundary below is promotion-only.

## Authority and ownership

The competent Data Protection Authority owns its reporting channels, competence
determination, acknowledgement and case handling. The wallet only helps the user
prepare and hand off a TS8 report; it does not file on the user's behalf unless a
future approved authority/profile explicitly says so.

## Onboarding

Pin officially published recipient/contact priority, supported browser/e-mail/
phone routes, TS8 subject/body/substantiation profile, language/accessibility,
competence/fallback rules and change-monitoring owner.

## Trust

Contacts and instructions come from approved authoritative publications. The
wallet validates the selected RP/intermediary and does not treat an external
mail client hand-off or sent-state as DPA receipt/action.

## Exchanged data

User-selected RP/request metadata, machine-readable substantiation without claim
values, optional user-selected attachments and contact details entered by the
user. The wallet retains only local initiation/failure/response evidence.

## Outage behavior

Missing contact, lookup failure or unavailable external application is shown as
not handed off. The user can export/copy the prepared report or use another
officially published channel; no false delivery claim is created.

## Evidence

Contact-source/version, selected recipient, generated subject/body digest,
user authorization, local hand-off result and any separately bound acknowledgement supplied
by the DPA/user.

## Exit strategy

Update to a newly designated authority/channel through controlled source change;
remove obsolete contacts and preserve prior local records with their historical
source/version.

## Upstream references

- [TS8 reporting specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts8-common-interface-for-reporting-of-wrp-to-dpa.md)
