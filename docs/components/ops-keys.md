# OPS-KEYS — Backend Key and Secret Management

[← Component catalog](README.md) · [External HSM/KMS](../integrations/ext-hsm-kms.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/key-management/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-036` |

## Purpose and boundary

`OPS-KEYS` brokers backend HSM/KMS/secret operations for project services. It is
separate from wallet WSCA/WSCD/keystores and from an external QTSP rQSCD. A
generic HSM label never proves the assurance required for another boundary.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-KEYS-001` | authorised key operation | key is generated or signs/decrypts inside its non-export and approved cryptographic-policy boundary | `SEC-001`, `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-002` | authorised secret request | workload-bound static/dynamic secret is issued with explicit expiry/policy | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-003` | approved lifecycle/ceremony action | activation, rotation, revocation or destruction has quorum and evidence | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-004` | approved certificate/public-key workflow | CSR, certificate and key-history outputs remain bound to key purpose/owner | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-005` | each key/secret operation | usage limit, approval and immutable audit policy produces an explicit result | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-KEYS-001` | Cryptographic operation broker | validates purpose/caller and invokes non-export key operations | protected service plus `EXT-HSM-KMS` boundary |
| `ELM-OPS-KEYS-002` | Secret broker | issues workload-scoped secrets and dynamic credentials | encrypted secret metadata/control plane |
| `ELM-OPS-KEYS-003` | Lifecycle and ceremony controller | manages hierarchy, activation, rotation, revocation and destruction | key metadata and approval store |
| `ELM-OPS-KEYS-004` | Certificate/history publisher | handles CSR/certificate integration and approved public history | protected publication store |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-035` | read | `OPS-IAM` | `001`–`005` | unknown/unauthorised workload or operator blocks the operation |
| `CTR-036` | bidirectional | key-bearing components and `EXT-HSM-KMS` | `001`–`005` | wrong purpose, quorum failure, disabled key or provider outage fails closed |
| `CTR-037` | publish | `OPS-OBS` | `003`–`005` | audit delivery loss is visible; secret/key material is never logged |

Public trust/status publication is an explicit consuming flow, not an automatic
side effect of key creation.

## State, data and trust

Private key material remains inside its approved cryptographic boundary. Stored
metadata includes key ID/purpose, algorithm, owner, assurance profile, lifecycle,
policy and evidence references. Secret values never enter logs or evidence.

## Security, privacy and failure handling

Wrong purpose/audience, unauthorized caller, quorum failure, key disabled,
rate/usage breach, provider outage and restore mismatch fail closed. No software
fallback is enabled unless the exact component profile explicitly permits it.

## Deployment and operations

Production roots and signing keys use separated roles, quorum and offline
material where applicable. HA/DR preserves non-export guarantees; rotation and
emergency revocation are rehearsed with every consumer.

## Verification and traceability

Tests cover plaintext/export attempts, role separation, purpose binding,
rotation overlap, revocation propagation, backup/restore, HSM outage, audit
integrity and destruction evidence.

Primary coverage: `SEC-001`, `SRV-014`, `SRV-030`, `ACC-038`, `ACC-058`, `J-22` and
`CTR-036`.

## Decisions, risks and deviations

- `OPEN`: selected HSM/KMS, assurance profiles, algorithms, key hierarchy,
  quorum, rotation and recovery ceremonies require baseline approval.
- Risk: an apparently available software/provider fallback can violate the
  component assurance profile; fallback remains prohibited unless explicit.

## Upstream references

- [Trust-provider signer HSM/EJBCA reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java)

This upstream service is a development reference, not the selected national HSM,
KMS, CA or assurance profile.
