# EXT-HSM-KMS — External HSM, KMS and Secret Services

[← External integrations](README.md) · [Key management](../components/ops-keys.md)

> **Status:** `DRAFT`

## Authority and ownership

The selected HSM/KMS/secret-service operator and hardware/cloud provider own the
managed cryptographic platform and its assurance evidence. Project service/key
owners define purpose and policy; neither boundary substitutes for wallet
WSCA/WSCD or QTSP rQSCD ownership.

## Onboarding

Requires assurance/certification and regional profile, tenancy and admin model,
algorithms/limits, key-generation/non-export guarantees, quorum/ceremony,
service identities, audit/export, HA/backup/DR, incident contacts and exit terms.

## Trust

Trust combines provider/tenant identity, attested/approved hardware/software
profile, non-export and authorization policy, authenticated API, operation audit
and tested lifecycle/recovery. A cloud SKU name is not sufficient assurance.

## Exchanged data

Key/secret IDs, public keys/CSRs, hashes or encrypted inputs, operation policy,
caller identity and results/audit. Private keys remain inside the approved
boundary; secret plaintext is returned only where the exact secret type requires
it and is never logged/evidenced.

## Outage behavior

Key-dependent operations fail closed or queue only where idempotent and safe.
No automatic software-key fallback. HA/DR recovery must preserve purpose,
non-export, audit and key identity.

## Evidence

Contract/assurance, tenancy/admin separation, key ceremony and policy, operation
audit, export-negative, rotation/revocation/destruction, outage/failover and
backup/restore results.

## Exit strategy

Prefer standards-based public material and re-key/reissue workflows. Where secure
key transfer is explicitly permitted, use independently reviewed wrapped-key
ceremony; otherwise rotate and migrate consumers without plaintext export.

## Upstream references

- [Trust-provider signer HSM reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java)

The upstream example does not select or certify the production HSM/KMS profile.
