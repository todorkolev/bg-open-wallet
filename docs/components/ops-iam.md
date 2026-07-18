# OPS-IAM — Workforce and Service Identity

[← Component catalog](README.md) · [Platform](ops-platform.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/iam/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-035` |

## Purpose and boundary

`OPS-IAM` authenticates and authorises workforce, operators, services and CI
workloads. It is separate from wallet-user PID proofing and does not make
regulatory, lifecycle or business-policy decisions.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-IAM-001` | workforce identity or lifecycle event | federation, phishing-resistant MFA and joiner/mover/leaver state are enforced | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-002` | approved workload starts or requests access | audience-bound short-lived mTLS/OIDC identity is issued or rejected | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-003` | privileged/business administration request | RBAC/ABAC, segregation of duties, four-eyes and PAM produce an explicit decision and controlled administrative audit event | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-033`, `ACC-058` |
| `CAP-OPS-IAM-004` | approved emergency-access declaration | expiring, recorded break-glass session and mandatory review are created | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-005` | periodic certification cycle | owner-reviewed entitlement decisions and revocations are recorded | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-IAM-001` | Workforce federation and lifecycle broker | authenticates personnel and applies joiner/mover/leaver changes | isolated workforce realm and identity store |
| `ELM-OPS-IAM-002` | Workload identity issuer | issues short-lived service and CI credentials | isolated runtime/CI realms |
| `ELM-OPS-IAM-003` | Authorization and PAM engine | enforces RBAC/ABAC, SoD, approvals and privileged sessions | policy/approval/session store |
| `ELM-OPS-IAM-004` | Certification and emergency-access controller | manages entitlement reviews and expiring break-glass | review and emergency-access records |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-035` | bidirectional | every human/admin surface and workload | `001`–`005` | unknown identity, stale entitlement, failed MFA or policy uncertainty fails closed |
| `CTR-036` | authorize | `OPS-KEYS` | `002`–`004` | IAM approval alone never bypasses key-purpose, quorum or provider policy |
| `CTR-037` | publish | `OPS-OBS` | `001`–`005` | audit loss is visible and follows bounded emergency/outage handling |
| `CTR-038` | authorize/publish | `OPS-EVIDENCE` | `003`–`005` | unapproved evidence access or unverifiable approval artefact is rejected |

External institutional identities are onboarded only under an approved
federation and authority mapping.

## State, data and trust

Identity, group/role, credential metadata, authentication event and approval
records are retained under workforce/security policy. Passwords, private keys
and application data are not copied into authorisation tokens or audit labels.

## Security, privacy and failure handling

Unknown identity, stale entitlement, failed MFA, policy uncertainty and expired
break-glass fail closed. IAM outage uses tightly bounded offline/emergency
procedures; cached authorization cannot silently outlive revocation bounds.

## Deployment and operations

Administration, runtime and CI tenants/realms are separated. Root credentials
are offline/break-glass, federation metadata and signing keys rotate with
overlap, and privileged sessions are monitored.

## Verification and traceability

Tests cover least privilege, role conflicts, revocation propagation, token
audience/replay, four-eyes, emergency access, tenant isolation and audit
completeness.

Primary coverage: `GOV-002`, `SRV-013`, `SRV-030`, `ACC-033`, `ACC-058`, `J-22` and
`CTR-035`.

## Decisions, risks and deviations

- `OPEN`: federation authorities, role catalogue, entitlement-review cadence,
  PAM recording policy and bounded IAM-outage procedure require approval.
- Risk: federation or role-mapping drift can create cross-environment privilege;
  tenant isolation and revocation propagation require continuous evidence.

## Upstream references

- [Keycloak attestation extension](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext)

The extension concerns wallet client attestation and is not a complete workforce
or production service-IAM solution.
