# EXT-QTSP — QTSP, QESRC, SAM, rQSCD and qualified preservation

[← External integrations](README.md) · [Adapter](../components/adp-qtsp.md)

> **Status:** `DRAFT`

> **Runtime boundaries:** [`CTR-012`](../architecture/interfaces.md#ctr-012)
> for typed signature/seal creation and
> [`CTR-041`](../architecture/interfaces.md#ctr-041) for qualified preservation.
> Both contracts are executable-disabled in active V1-A: only schema/models
> and negative no-route fixtures exist, with no adapter process/image/endpoint,
> provider credential, egress, queue or state. After promotion only `ADP-QTSP`
> crosses the external provider boundary or holds provider
> credentials. `SVC-VAL` and `OPS-EVIDENCE` use the internal side of `CTR-041`
> for independent validation and bounded evidence references; neither calls the
> qualified service directly.

## Authority and ownership

The QTSP/QESRC Provider owns the qualified signature/seal and, when contracted,
qualified-preservation services, certificate lifecycle, SAM, rQSCD/HSM keys,
CSC/preservation endpoints and qualified-status obligations. The wallet project
owns integration and user intent, not provider certification. Natural-person
QES and legal-entity seal credentials/keys are separate provider roles.

## Onboarding and competitive neutrality

Active `V1-A SYNTHETIC_SIGNING_ONLY` has no external-QES provider route. Future V1-B requires
at least two external providers to pass the same published and reviewable
admission criteria. No provider is privileged, sponsored or preselected; the
user makes an explicit neutral choice before provider-specific enrollment.

Each provider requires verified service-specific trust-list entries,
contract/liability and free-QES entitlement model where applicable, CSC/SCAL/SAD and seal profiles,
algorithms/formats/TSA, enrollment and suspension/revocation, direct evaluated
SAD/SAM enforcement plus explicit optional legacy-AER evidence disposition,
legal-entity/mandate binding, preservation policy/renewal/export, evidence,
SLA/incident contacts and production-like conformance tenants.

## Trust

Trust is checked at enrollment and each transaction: provider/service status,
certificate/rQSCD qualification, typed credential role, endpoint identity,
transaction-bound evaluated SAD/SAM authorization, represented-entity/capacity
when sealing, optional assurance receipt/evidence,
timestamp and final independent signature/seal/preservation validation.

## Exchanged data

Typed credential/key references, DTBS/R or permitted document input,
nonce/audience, represented-entity/capacity/mandate when sealing,
user-authorisation evidence, signature/seal, certificate/timestamp, provider
receipt and bounded preservation package/proof/export references. Wallet
PID/credentials are shared only when the approved profile requires them.

## Outage behavior

Outage, status uncertainty, invalid authorisation, role substitution,
signature/seal ambiguity, preservation-renewal failure or malformed receipt
returns no qualified success. Idempotent recovery is bound to the same typed
provider, transaction and DTBS/R. There is no automatic failover, provider
switch or QES-to-УЕП downgrade; another provider requires separate enrollment
and explicit user selection.

## Evidence

Contract/profile/trust pins, provider enforcement tests, typed
enrollment/credential lifecycle, entity/capacity checks, signed receipts,
timestamps, preservation proofs/renewals/exports, final validation reports,
outage/replay exercises and entitlement evidence.

## Exit strategy

Support multiple providers under equal admission criteria, credential suspension/revocation, preservation
evidence/document export under the approved policy and user re-enrollment.
Provider exit never transfers qualified private keys into the wallet/project
boundary, and `OPS-EVIDENCE` never becomes a substitute preservation service.

## Upstream references

- [QTSP reference service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
- [Trust-provider signer](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java)
- [Android rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core)
