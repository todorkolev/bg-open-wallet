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

`SYNTHETIC_E2E_V1` selects `synthetic-control-plane-v1`: the complete human-role
catalogue is `MAKER`, `CHECKER`, `KEY_CUSTODIAN` and `AUDITOR`; there is no
superadmin, every privileged change needs two distinct roles, role/key reuse is
prohibited, and workload identity is SPIFFE X.509 SVID mTLS with a maximum
24-hour SVID lifetime. These are executable synthetic controls, not production
federation, staffing or assurance claims.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-IAM-001` | workforce identity or lifecycle event | federation, phishing-resistant MFA and joiner/mover/leaver state are enforced | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-002` | approved workload starts or requests access | selected SPIFFE X.509 SVID mTLS identity with ≤24-hour lifetime, exact audience/workload binding and no static service credential is issued or rejected | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-003` | privileged/business administration request | exact-role RBAC/ABAC, segregation of duties, two-distinct-role approval and PAM produce an explicit decision and controlled administrative audit event; no superadmin route exists | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-033`, `ACC-058` |
| `CAP-OPS-IAM-004` | approved emergency-access declaration | expiring, recorded break-glass session and mandatory review are created | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |
| `CAP-OPS-IAM-005` | periodic certification cycle | owner-reviewed entitlement decisions and revocations are recorded | `GOV-002`, `SRV-013`, `SRV-030` | `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-IAM-001` | Workforce federation and lifecycle broker | authenticates personnel and applies joiner/mover/leaver changes | isolated workforce realm and identity store |
| `ELM-OPS-IAM-002` | Workload identity issuer | issues and rotates ≤24-hour SPIFFE X.509 SVIDs for service and CI identities | isolated runtime/CI trust domains |
| `ELM-OPS-IAM-003` | Authorization and PAM engine | enforces the E2E four-role catalogue or explicit FULL five-role catalogue with REGISTRAR scope and distinct MAKER/CHECKER approvals, no-superadmin rule, SoD and two-distinct-role privileged approval | policy/approval/session store |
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

The selected synthetic role catalogue is closed: unknown roles, one-person
approval, role/key reuse, universal administration and expired or wrong-trust-
domain SVIDs fail closed rather than being inferred from a future production IAM
design.

## State, data and trust

Identity, group/role, credential metadata, authentication event and approval
records are retained under workforce/security policy. Passwords, private keys
and application data are not copied into authorisation tokens or audit labels.

## Security, privacy and failure handling

Unknown identity, stale entitlement, failed MFA, policy uncertainty and expired
break-glass fail closed. IAM outage uses tightly bounded offline/emergency
procedures; cached authorization cannot silently outlive revocation bounds.

## Deployment and operations

Administration, runtime and CI tenants/realms are separated. In the selected
profile no universal root/superadmin credential exists, and privileged changes
require two distinct named roles. SPIFFE identities rotate before their 24-hour
maximum lifetime. Production federation, offline root/break-glass, PAM recording
and signing-key ceremonies require their separate promotion profile.

## Verification and traceability

Tests cover least privilege, role conflicts, revocation propagation, token
audience/replay, four-eyes, emergency access, tenant isolation and audit
completeness.
The E2E suite enumerates all four roles and rejects REGISTRAR; the FULL suite
enumerates all five roles and rejects any unknown sixth role, superadmin, same-role approval, role/key reuse, static service
credentials, expired SVIDs and cross-trust-domain workload identity.

Primary coverage: `GOV-002`, `SRV-013`, `SRV-030`, `ACC-033`, `ACC-058`, `J-22` and
`CTR-035`.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: `synthetic-control-plane-v1` with exactly
  `MAKER`, `CHECKER`, `KEY_CUSTODIAN`, `AUDITOR`, no superadmin, two-distinct-role
  approval, no role/key reuse and SPIFFE X.509 SVID mTLS with ≤24-hour lifetime.
- `OPEN — PROMOTION ONLY`: real federation authorities and workforce mapping,
  production entitlement-review cadence, PAM recording, break-glass and bounded
  IAM-outage procedure.
- Risk: federation or role-mapping drift can create cross-environment privilege;
  tenant isolation and revocation propagation require continuous evidence.

## Upstream references

- [Keycloak attestation extension](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext)

The extension concerns wallet client attestation and is not a complete workforce
or production service-IAM solution.

## SYNTHETIC_FULL_V1 role catalogue

`DEC-030` selects Keycloak 26.6.2 and the closed five-role catalogue
`MAKER`, `CHECKER`, `KEY_CUSTODIAN`, `AUDITOR`, `REGISTRAR` for FULL only.
`ELM-OPS-IAM-003` treats REGISTRAR as an RP/provider registrar permission
scope. A registrar principal maps to exactly one approval side, MAKER or
CHECKER; the other side is a different named principal with a different key.
REGISTRAR alone cannot approve or execute lifecycle mutation. Dual-side
mapping, same-person approval, cross-module audience, role/key reuse and
superadmin fail closed. APP-OPERATOR modules use separate sessions/audiences/data
permissions; common authentication does not create shared business data.
The four-role E2E machine profile remains unchanged.
