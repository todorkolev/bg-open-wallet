# System-to-component capability crosswalk

[← Architecture](README.md) ·
[System capability map](capabilities.md) ·
[Component specifications](../components/README.md) ·
[Requirements](../requirements/README.md) ·
[Interfaces and contracts](interfaces.md) ·
[Traceability](../evidence/README.md)

This page is the canonical relationship registry between the 57 system
capabilities in the [target capability map](capabilities.md) and the 196
component capabilities defined in the component dossiers. It answers two
questions:

1. which component behaviour realises or supports each system capability; and
2. which system outcome justifies every component capability.

The crosswalk is an architecture allocation, not implementation or compliance
evidence. A mapping does not close an OPEN requirement, contract, profile,
decision, acceptance or evidence gap in either linked specification.

## Reading and maintenance rules

- Each component capability appears exactly once in the canonical tables below.
  Its cell may contain one or more system capabilities.
- Every system capability appears at least once across those cells. Use the
  coverage index for the reverse, system-first view.
- A relation means that the component capability directly realises or
  materially supports the system outcome. Accountable ownership remains in the
  system capability catalogue and the component dossier.
- INTERNAL is reserved for a necessary implementation capability with no
  externally visible system outcome. Such a row must state a bounded rationale.
  The current crosswalk has no INTERNAL rows.
- Changes to either capability catalogue must update this page in the same
  change. Renumbering or silent semantic reuse of an identifier is forbidden.
- CAP-038 is decomposed across typed provider routing/result handling,
  independent validation and bounded evidence lifecycle capabilities. This
  allocation does not close the external qualified-service, retention,
  standards-profile or evidence-acceptance gates in `SRV-032`/`CTR-041`.

~~~mermaid
flowchart LR
    SC["System outcome<br/>CAP-001 … CAP-057"] --> X["Canonical crosswalk"]
    X --> CC["Component behaviour<br/>CAP-&lt;COMPONENT&gt;-NNN"]
    CC --> D["Dossier requirements,<br/>interfaces and acceptance"]
    D --> E["Evidence and release decision"]
    G["OPEN gaps and gates"] -. constrain .-> SC
    G -. constrain .-> CC
~~~

## System coverage index

The index is a mechanically checkable reverse summary of the canonical
component-first tables. The count is the number of distinct component
capabilities whose mapping cell contains the system capability.

| System capability | Component capabilities | Participating components | Coverage posture |
|---|---:|---|---|
| [CAP-001](capabilities.md#cap-001) | 7 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-KEYS](../components/ops-keys.md), [OPS-PLATFORM](../components/ops-platform.md) | Allocated |
| [CAP-002](capabilities.md#cap-002) | 8 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-STATUS](../components/svc-status.md), [SVC-VAL](../components/svc-val.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-003](capabilities.md#cap-003) | 17 | [ADP-NOTIF](../components/adp-notif.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-STATUS](../components/svc-status.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-004](capabilities.md#cap-004) | 5 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-VAL](../components/svc-val.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-005](capabilities.md#cap-005) | 7 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-006](capabilities.md#cap-006) | 10 | [ADP-IDPROOF](../components/adp-idproof.md), [ADP-REG](../components/adp-reg.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-PID](../components/svc-pid.md) | Allocated |
| [CAP-007](capabilities.md#cap-007) | 8 | [ADP-MATCH](../components/adp-match.md), [ADP-REG](../components/adp-reg.md), [SVC-PID](../components/svc-pid.md) | Allocated |
| [CAP-008](capabilities.md#cap-008) | 9 | [ADP-REG](../components/adp-reg.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-PID](../components/svc-pid.md) | Allocated |
| [CAP-009](capabilities.md#cap-009) | 11 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-PID](../components/svc-pid.md), [SVC-STATUS](../components/svc-status.md) | Allocated |
| [CAP-010](capabilities.md#cap-010) | 10 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VAL](../components/svc-val.md) | Allocated |
| [CAP-011](capabilities.md#cap-011) | 9 | [ADP-REG](../components/adp-reg.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-STATUS](../components/svc-status.md) | Allocated |
| [CAP-012](capabilities.md#cap-012) | 5 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-CONTRACTS](../components/pkg-contracts.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-PID](../components/svc-pid.md) | Allocated |
| [CAP-013](capabilities.md#cap-013) | 6 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md) | Allocated |
| [CAP-014](capabilities.md#cap-014) | 4 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md) | Allocated |
| [CAP-015](capabilities.md#cap-015) | 8 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-PID](../components/svc-pid.md), [SVC-STATUS](../components/svc-status.md), [SVC-VAL](../components/svc-val.md) | Allocated |
| [CAP-016](capabilities.md#cap-016) | 5 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-017](capabilities.md#cap-017) | 6 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-018](capabilities.md#cap-018) | 13 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-019](capabilities.md#cap-019) | 15 | [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-020](capabilities.md#cap-020) | 19 | [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md), [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md), [APP-OPERATOR](../components/app-operator.md), [APP-VERIFIER](../components/app-verifier.md), [OPS-KEYS](../components/ops-keys.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-021](capabilities.md#cap-021) | 8 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-022](capabilities.md#cap-022) | 6 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-023](capabilities.md#cap-023) | 10 | [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md), [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-024](capabilities.md#cap-024) | 7 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-025](capabilities.md#cap-025) | 12 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-026](capabilities.md#cap-026) | 2 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md) | Allocated |
| [CAP-027](capabilities.md#cap-027) | 3 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-RPREG](../components/svc-rpreg.md) | Allocated |
| [CAP-028](capabilities.md#cap-028) | 3 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-RPREG](../components/svc-rpreg.md) | Allocated |
| [CAP-029](capabilities.md#cap-029) | 5 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-030](capabilities.md#cap-030) | 10 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [OPS-PLATFORM](../components/ops-platform.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-PID](../components/svc-pid.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-031](capabilities.md#cap-031) | 11 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-CONTRACTS](../components/pkg-contracts.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-032](capabilities.md#cap-032) | 9 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-033](capabilities.md#cap-033) | 12 | [ADP-SCA](../components/adp-sca.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-CONTRACTS](../components/pkg-contracts.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-034](capabilities.md#cap-034) | 7 | [ADP-QTSP](../components/adp-qtsp.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [OPS-KEYS](../components/ops-keys.md), [SVC-WP](../components/svc-wp.md) | Allocated |
| [CAP-035](capabilities.md#cap-035) | 8 | [ADP-QTSP](../components/adp-qtsp.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-VAL](../components/svc-val.md) | Allocated |
| [CAP-036](capabilities.md#cap-036) | 18 | [ADP-QTSP](../components/adp-qtsp.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md), [SVC-WP](../components/svc-wp.md) | Allocated |
| [CAP-037](capabilities.md#cap-037) | 7 | [ADP-QTSP](../components/adp-qtsp.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-PLATFORM](../components/ops-platform.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VAL](../components/svc-val.md) | Allocated |
| [CAP-038](capabilities.md#cap-038) | 6 | [ADP-QTSP](../components/adp-qtsp.md), [OPS-EVIDENCE](../components/ops-evidence.md), [SVC-VAL](../components/svc-val.md) | Allocated; external qualified-service/profile gates remain OPEN |
| [CAP-039](capabilities.md#cap-039) | 11 | [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md), [APP-OPERATOR](../components/app-operator.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-PREG](../components/svc-preg.md), [SVC-TRUST](../components/svc-trust.md) | Allocated |
| [CAP-040](capabilities.md#cap-040) | 16 | [ADP-REG](../components/adp-reg.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-OPERATOR](../components/app-operator.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-PID](../components/svc-pid.md), [SVC-PREG](../components/svc-preg.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-041](capabilities.md#cap-041) | 30 | [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md), [ADP-REG](../components/adp-reg.md), [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md), [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [OPS-KEYS](../components/ops-keys.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-PREG](../components/svc-preg.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-042](capabilities.md#cap-042) | 22 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-POLICY](../components/pkg-policy.md), [SVC-ATTEST](../components/svc-attest.md), [SVC-PID](../components/svc-pid.md), [SVC-PREG](../components/svc-preg.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-043](capabilities.md#cap-043) | 9 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [OPS-EVIDENCE](../components/ops-evidence.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VAL](../components/svc-val.md), [SVC-WP](../components/svc-wp.md) | Allocated |
| [CAP-044](capabilities.md#cap-044) | 12 | [ADP-NOTIF](../components/adp-notif.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-045](capabilities.md#cap-045) | 10 | [ADP-SUPPORT](../components/adp-support.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-INCIDENT](../components/svc-incident.md) | Allocated |
| [CAP-046](capabilities.md#cap-046) | 20 | [ADP-INCIDENT-NOTIF](../components/adp-incident-notif.md), [ADP-SUPPORT](../components/adp-support.md), [APP-OPERATOR](../components/app-operator.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-OBS](../components/ops-obs.md), [SVC-INCIDENT](../components/svc-incident.md), [SVC-RPREG](../components/svc-rpreg.md), [SVC-TRUST](../components/svc-trust.md), [SVC-WIT](../components/svc-wit.md), [SVC-WP](../components/svc-wp.md) | Allocated |
| [CAP-047](capabilities.md#cap-047) | 10 | [APP-OPERATOR](../components/app-operator.md), [OPS-IAM](../components/ops-iam.md), [OPS-KEYS](../components/ops-keys.md), [OPS-PLATFORM](../components/ops-platform.md), [PKG-POLICY](../components/pkg-policy.md) | Allocated |
| [CAP-048](capabilities.md#cap-048) | 13 | [ADP-INCIDENT-NOTIF](../components/adp-incident-notif.md), [ADP-QTSP](../components/adp-qtsp.md), [ADP-RP-ACCESS-CA](../components/adp-rp-access-ca.md), [ADP-RP-REGCERT-CA](../components/adp-rp-regcert-ca.md), [OPS-IAM](../components/ops-iam.md), [OPS-KEYS](../components/ops-keys.md), [OPS-PLATFORM](../components/ops-platform.md) | Allocated |
| [CAP-049](capabilities.md#cap-049) | 13 | [ADP-MATCH](../components/adp-match.md), [APP-OPERATOR](../components/app-operator.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-IAM](../components/ops-iam.md), [OPS-KEYS](../components/ops-keys.md), [OPS-OBS](../components/ops-obs.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-STATUS](../components/svc-status.md), [SVC-TRUST](../components/svc-trust.md) | Allocated |
| [CAP-050](capabilities.md#cap-050) | 15 | [ADP-QTSP](../components/adp-qtsp.md), [OPS-EVIDENCE](../components/ops-evidence.md), [SVC-PID](../components/svc-pid.md), [SVC-TLOG](../components/svc-tlog.md), [SVC-WIT](../components/svc-wit.md), [SVC-WP](../components/svc-wp.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-051](capabilities.md#cap-051) | 27 | [ADP-INCIDENT-NOTIF](../components/adp-incident-notif.md), [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md), [ADP-QTSP](../components/adp-qtsp.md), [ADP-REG](../components/adp-reg.md), [ADP-SUPPORT](../components/adp-support.md), [APP-OPERATOR](../components/app-operator.md), [APP-VERIFIER](../components/app-verifier.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-IAM](../components/ops-iam.md), [OPS-KEYS](../components/ops-keys.md), [OPS-OBS](../components/ops-obs.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-INCIDENT](../components/svc-incident.md), [SVC-PREG](../components/svc-preg.md), [SVC-TRUST](../components/svc-trust.md), [SVC-VERIFIER](../components/svc-verifier.md), [SVC-WIT](../components/svc-wit.md) | Allocated |
| [CAP-052](capabilities.md#cap-052) | 16 | [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-KEYS](../components/ops-keys.md), [OPS-PLATFORM](../components/ops-platform.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-TLOG](../components/svc-tlog.md), [SVC-WIT](../components/svc-wit.md) | Allocated |
| [CAP-053](capabilities.md#cap-053) | 19 | [ADP-NOTIF](../components/adp-notif.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-IAM](../components/ops-iam.md), [OPS-KEYS](../components/ops-keys.md), [OPS-OBS](../components/ops-obs.md), [OPS-PLATFORM](../components/ops-platform.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-INCIDENT](../components/svc-incident.md), [SVC-TLOG](../components/svc-tlog.md), [SVC-WUS](../components/svc-wus.md) | Allocated |
| [CAP-054](capabilities.md#cap-054) | 16 | [ADP-NOTIF](../components/adp-notif.md), [ADP-SUPPORT](../components/adp-support.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-OPERATOR](../components/app-operator.md), [APP-SELFCARE](../components/app-selfcare.md), [APP-VERIFIER](../components/app-verifier.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-RPREG](../components/svc-rpreg.md) | Allocated |
| [CAP-055](capabilities.md#cap-055) | 18 | [ADP-MATCH](../components/adp-match.md), [ADP-QTSP](../components/adp-qtsp.md), [ADP-REG](../components/adp-reg.md), [APP-VERIFIER](../components/app-verifier.md), [OPS-EVIDENCE](../components/ops-evidence.md), [PKG-CONTRACTS](../components/pkg-contracts.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-RP-SDK](../components/pkg-rp-sdk.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-INCIDENT](../components/svc-incident.md), [SVC-VAL](../components/svc-val.md), [SVC-VERIFIER](../components/svc-verifier.md) | Allocated |
| [CAP-056](capabilities.md#cap-056) | 15 | [ADP-PROVIDER-NOTIF](../components/adp-provider-notif.md), [PKG-CONTRACTS](../components/pkg-contracts.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-CATALOG](../components/svc-catalog.md), [SVC-VAL](../components/svc-val.md) | Allocated |
| [CAP-057](capabilities.md#cap-057) | 31 | [ADP-MATCH](../components/adp-match.md), [ADP-NOTIF](../components/adp-notif.md), [ADP-REG](../components/adp-reg.md), [ADP-SUPPORT](../components/adp-support.md), [APP-AND](../components/app-and.md), [APP-IOS](../components/app-ios.md), [APP-SELFCARE](../components/app-selfcare.md), [APP-VERIFIER](../components/app-verifier.md), [OPS-EVIDENCE](../components/ops-evidence.md), [OPS-OBS](../components/ops-obs.md), [OPS-PLATFORM](../components/ops-platform.md), [PKG-POLICY](../components/pkg-policy.md), [PKG-TESTKIT](../components/pkg-testkit.md), [SVC-INCIDENT](../components/svc-incident.md), [SVC-TLOG](../components/svc-tlog.md), [SVC-VERIFIER](../components/svc-verifier.md), [SVC-WIT](../components/svc-wit.md) | Allocated |

## Canonical component capability allocation

### External adapters

#### [ADP-IDPROOF — Identity Proofing Adapter](../components/adp-idproof.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-IDPROOF-001](../components/adp-idproof.md) | [CAP-006](capabilities.md#cap-006) |
| [CAP-ADP-IDPROOF-002](../components/adp-idproof.md) | [CAP-006](capabilities.md#cap-006) |
| [CAP-ADP-IDPROOF-003](../components/adp-idproof.md) | [CAP-006](capabilities.md#cap-006) |
| [CAP-ADP-IDPROOF-004](../components/adp-idproof.md) | [CAP-006](capabilities.md#cap-006) |
| [CAP-ADP-IDPROOF-005](../components/adp-idproof.md) | [CAP-006](capabilities.md#cap-006) |

#### [ADP-INCIDENT-NOTIF — Regulatory Incident Notification Adapter](../components/adp-incident-notif.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-INCIDENT-NOTIF-001](../components/adp-incident-notif.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-ADP-INCIDENT-NOTIF-002](../components/adp-incident-notif.md) | [CAP-046](capabilities.md#cap-046), [CAP-048](capabilities.md#cap-048) |
| [CAP-ADP-INCIDENT-NOTIF-003](../components/adp-incident-notif.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-ADP-INCIDENT-NOTIF-004](../components/adp-incident-notif.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-ADP-INCIDENT-NOTIF-005](../components/adp-incident-notif.md) | [CAP-046](capabilities.md#cap-046), [CAP-051](capabilities.md#cap-051) |

#### [ADP-MATCH — Cross-Border Identity Matching Adapter](../components/adp-match.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-MATCH-001](../components/adp-match.md) | [CAP-007](capabilities.md#cap-007), [CAP-055](capabilities.md#cap-055) |
| [CAP-ADP-MATCH-002](../components/adp-match.md) | [CAP-007](capabilities.md#cap-007), [CAP-057](capabilities.md#cap-057) |
| [CAP-ADP-MATCH-003](../components/adp-match.md) | [CAP-007](capabilities.md#cap-007) |
| [CAP-ADP-MATCH-004](../components/adp-match.md) | [CAP-007](capabilities.md#cap-007) |
| [CAP-ADP-MATCH-005](../components/adp-match.md) | [CAP-007](capabilities.md#cap-007), [CAP-049](capabilities.md#cap-049), [CAP-057](capabilities.md#cap-057) |

#### [ADP-NOTIF — User Notification Adapter](../components/adp-notif.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-NOTIF-001](../components/adp-notif.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-057](capabilities.md#cap-057) |
| [CAP-ADP-NOTIF-002](../components/adp-notif.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-054](capabilities.md#cap-054) |
| [CAP-ADP-NOTIF-003](../components/adp-notif.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-053](capabilities.md#cap-053) |
| [CAP-ADP-NOTIF-004](../components/adp-notif.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-053](capabilities.md#cap-053) |
| [CAP-ADP-NOTIF-005](../components/adp-notif.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-054](capabilities.md#cap-054), [CAP-057](capabilities.md#cap-057) |

#### [ADP-PROVIDER-NOTIF — Ecosystem Provider Notification Adapter](../components/adp-provider-notif.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-PROVIDER-NOTIF-001](../components/adp-provider-notif.md) | [CAP-039](capabilities.md#cap-039), [CAP-056](capabilities.md#cap-056) |
| [CAP-ADP-PROVIDER-NOTIF-002](../components/adp-provider-notif.md) | [CAP-039](capabilities.md#cap-039), [CAP-056](capabilities.md#cap-056) |
| [CAP-ADP-PROVIDER-NOTIF-003](../components/adp-provider-notif.md) | [CAP-039](capabilities.md#cap-039), [CAP-051](capabilities.md#cap-051) |
| [CAP-ADP-PROVIDER-NOTIF-004](../components/adp-provider-notif.md) | [CAP-039](capabilities.md#cap-039), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-PROVIDER-NOTIF-005](../components/adp-provider-notif.md) | [CAP-039](capabilities.md#cap-039), [CAP-041](capabilities.md#cap-041) |

#### [ADP-QTSP — Qualified Signature, Seal and Preservation Provider Adapter](../components/adp-qtsp.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-QTSP-001](../components/adp-qtsp.md) | [CAP-034](capabilities.md#cap-034), [CAP-035](capabilities.md#cap-035), [CAP-038](capabilities.md#cap-038), [CAP-055](capabilities.md#cap-055) |
| [CAP-ADP-QTSP-002](../components/adp-qtsp.md) | [CAP-034](capabilities.md#cap-034) |
| [CAP-ADP-QTSP-003](../components/adp-qtsp.md) | [CAP-035](capabilities.md#cap-035), [CAP-050](capabilities.md#cap-050) |
| [CAP-ADP-QTSP-004](../components/adp-qtsp.md) | [CAP-035](capabilities.md#cap-035), [CAP-036](capabilities.md#cap-036), [CAP-037](capabilities.md#cap-037), [CAP-038](capabilities.md#cap-038), [CAP-050](capabilities.md#cap-050), [CAP-051](capabilities.md#cap-051) |
| [CAP-ADP-QTSP-005](../components/adp-qtsp.md) | [CAP-034](capabilities.md#cap-034), [CAP-035](capabilities.md#cap-035), [CAP-038](capabilities.md#cap-038), [CAP-048](capabilities.md#cap-048) |

#### [ADP-REG — Authentic Source Adapter](../components/adp-reg.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-REG-001](../components/adp-reg.md) | [CAP-008](capabilities.md#cap-008), [CAP-011](capabilities.md#cap-011), [CAP-055](capabilities.md#cap-055) |
| [CAP-ADP-REG-002](../components/adp-reg.md) | [CAP-008](capabilities.md#cap-008), [CAP-011](capabilities.md#cap-011), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-REG-003](../components/adp-reg.md) | [CAP-006](capabilities.md#cap-006), [CAP-008](capabilities.md#cap-008), [CAP-011](capabilities.md#cap-011), [CAP-057](capabilities.md#cap-057) |
| [CAP-ADP-REG-004](../components/adp-reg.md) | [CAP-007](capabilities.md#cap-007), [CAP-008](capabilities.md#cap-008), [CAP-011](capabilities.md#cap-011) |
| [CAP-ADP-REG-005](../components/adp-reg.md) | [CAP-006](capabilities.md#cap-006), [CAP-007](capabilities.md#cap-007), [CAP-008](capabilities.md#cap-008), [CAP-011](capabilities.md#cap-011), [CAP-051](capabilities.md#cap-051), [CAP-057](capabilities.md#cap-057) |

#### [ADP-RP-ACCESS-CA — RP Access-Certificate Adapter](../components/adp-rp-access-ca.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-RP-ACCESS-CA-001](../components/adp-rp-access-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-RP-ACCESS-CA-002](../components/adp-rp-access-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-048](capabilities.md#cap-048) |
| [CAP-ADP-RP-ACCESS-CA-003](../components/adp-rp-access-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-RP-ACCESS-CA-004](../components/adp-rp-access-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-023](capabilities.md#cap-023) |
| [CAP-ADP-RP-ACCESS-CA-005](../components/adp-rp-access-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041), [CAP-048](capabilities.md#cap-048) |

#### [ADP-RP-REGCERT-CA — RP Registration-Certificate Adapter](../components/adp-rp-regcert-ca.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-RP-REGCERT-CA-001](../components/adp-rp-regcert-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-RP-REGCERT-CA-002](../components/adp-rp-regcert-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-048](capabilities.md#cap-048) |
| [CAP-ADP-RP-REGCERT-CA-003](../components/adp-rp-regcert-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041) |
| [CAP-ADP-RP-REGCERT-CA-004](../components/adp-rp-regcert-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-023](capabilities.md#cap-023) |
| [CAP-ADP-RP-REGCERT-CA-005](../components/adp-rp-regcert-ca.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041), [CAP-048](capabilities.md#cap-048) |

#### [ADP-SCA — Payment Strong Customer Authentication Adapter](../components/adp-sca.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-SCA-001](../components/adp-sca.md) | [CAP-033](capabilities.md#cap-033) |
| [CAP-ADP-SCA-002](../components/adp-sca.md) | [CAP-033](capabilities.md#cap-033) |
| [CAP-ADP-SCA-003](../components/adp-sca.md) | [CAP-033](capabilities.md#cap-033) |
| [CAP-ADP-SCA-004](../components/adp-sca.md) | [CAP-033](capabilities.md#cap-033) |
| [CAP-ADP-SCA-005](../components/adp-sca.md) | [CAP-033](capabilities.md#cap-033) |

#### [ADP-SUPPORT — Support and Security Reporting Adapter](../components/adp-support.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-ADP-SUPPORT-001](../components/adp-support.md) | [CAP-045](capabilities.md#cap-045), [CAP-054](capabilities.md#cap-054), [CAP-057](capabilities.md#cap-057) |
| [CAP-ADP-SUPPORT-002](../components/adp-support.md) | [CAP-045](capabilities.md#cap-045), [CAP-057](capabilities.md#cap-057) |
| [CAP-ADP-SUPPORT-003](../components/adp-support.md) | [CAP-045](capabilities.md#cap-045), [CAP-051](capabilities.md#cap-051) |
| [CAP-ADP-SUPPORT-004](../components/adp-support.md) | [CAP-045](capabilities.md#cap-045), [CAP-046](capabilities.md#cap-046) |
| [CAP-ADP-SUPPORT-005](../components/adp-support.md) | [CAP-045](capabilities.md#cap-045), [CAP-054](capabilities.md#cap-054), [CAP-057](capabilities.md#cap-057) |

### User-facing applications

#### [APP-AND — Android Wallet](../components/app-and.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-APP-AND-001](../components/app-and.md) | [CAP-001](capabilities.md#cap-001), [CAP-002](capabilities.md#cap-002), [CAP-003](capabilities.md#cap-003), [CAP-004](capabilities.md#cap-004), [CAP-005](capabilities.md#cap-005), [CAP-009](capabilities.md#cap-009), [CAP-030](capabilities.md#cap-030), [CAP-043](capabilities.md#cap-043) |
| [CAP-APP-AND-002](../components/app-and.md) | [CAP-006](capabilities.md#cap-006), [CAP-008](capabilities.md#cap-008), [CAP-009](capabilities.md#cap-009), [CAP-010](capabilities.md#cap-010), [CAP-012](capabilities.md#cap-012), [CAP-013](capabilities.md#cap-013), [CAP-014](capabilities.md#cap-014), [CAP-015](capabilities.md#cap-015), [CAP-025](capabilities.md#cap-025), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042) |
| [CAP-APP-AND-003](../components/app-and.md) | [CAP-016](capabilities.md#cap-016), [CAP-017](capabilities.md#cap-017), [CAP-018](capabilities.md#cap-018), [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022), [CAP-023](capabilities.md#cap-023), [CAP-024](capabilities.md#cap-024), [CAP-025](capabilities.md#cap-025), [CAP-029](capabilities.md#cap-029), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036), [CAP-042](capabilities.md#cap-042) |
| [CAP-APP-AND-004](../components/app-and.md) | [CAP-034](capabilities.md#cap-034), [CAP-035](capabilities.md#cap-035), [CAP-036](capabilities.md#cap-036), [CAP-037](capabilities.md#cap-037) |
| [CAP-APP-AND-005](../components/app-and.md) | [CAP-014](capabilities.md#cap-014), [CAP-024](capabilities.md#cap-024), [CAP-026](capabilities.md#cap-026), [CAP-027](capabilities.md#cap-027), [CAP-028](capabilities.md#cap-028), [CAP-030](capabilities.md#cap-030), [CAP-045](capabilities.md#cap-045), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-AND-006](../components/app-and.md) | [CAP-001](capabilities.md#cap-001), [CAP-010](capabilities.md#cap-010), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042), [CAP-043](capabilities.md#cap-043), [CAP-044](capabilities.md#cap-044), [CAP-052](capabilities.md#cap-052), [CAP-053](capabilities.md#cap-053), [CAP-054](capabilities.md#cap-054), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-AND-007](../components/app-and.md) | [CAP-033](capabilities.md#cap-033) |

#### [APP-IOS — iOS Wallet](../components/app-ios.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-APP-IOS-001](../components/app-ios.md) | [CAP-001](capabilities.md#cap-001), [CAP-002](capabilities.md#cap-002), [CAP-003](capabilities.md#cap-003), [CAP-004](capabilities.md#cap-004), [CAP-005](capabilities.md#cap-005), [CAP-009](capabilities.md#cap-009), [CAP-030](capabilities.md#cap-030), [CAP-043](capabilities.md#cap-043) |
| [CAP-APP-IOS-002](../components/app-ios.md) | [CAP-006](capabilities.md#cap-006), [CAP-008](capabilities.md#cap-008), [CAP-009](capabilities.md#cap-009), [CAP-010](capabilities.md#cap-010), [CAP-012](capabilities.md#cap-012), [CAP-013](capabilities.md#cap-013), [CAP-014](capabilities.md#cap-014), [CAP-015](capabilities.md#cap-015), [CAP-025](capabilities.md#cap-025), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042) |
| [CAP-APP-IOS-003](../components/app-ios.md) | [CAP-016](capabilities.md#cap-016), [CAP-017](capabilities.md#cap-017), [CAP-018](capabilities.md#cap-018), [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022), [CAP-023](capabilities.md#cap-023), [CAP-024](capabilities.md#cap-024), [CAP-025](capabilities.md#cap-025), [CAP-029](capabilities.md#cap-029), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036), [CAP-042](capabilities.md#cap-042) |
| [CAP-APP-IOS-004](../components/app-ios.md) | [CAP-034](capabilities.md#cap-034), [CAP-035](capabilities.md#cap-035), [CAP-036](capabilities.md#cap-036), [CAP-037](capabilities.md#cap-037) |
| [CAP-APP-IOS-005](../components/app-ios.md) | [CAP-014](capabilities.md#cap-014), [CAP-024](capabilities.md#cap-024), [CAP-026](capabilities.md#cap-026), [CAP-027](capabilities.md#cap-027), [CAP-028](capabilities.md#cap-028), [CAP-030](capabilities.md#cap-030), [CAP-045](capabilities.md#cap-045), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-IOS-006](../components/app-ios.md) | [CAP-001](capabilities.md#cap-001), [CAP-010](capabilities.md#cap-010), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042), [CAP-043](capabilities.md#cap-043), [CAP-044](capabilities.md#cap-044), [CAP-052](capabilities.md#cap-052), [CAP-053](capabilities.md#cap-053), [CAP-054](capabilities.md#cap-054), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-IOS-007](../components/app-ios.md) | [CAP-033](capabilities.md#cap-033) |

#### [APP-SELFCARE — User Self-Service Portal](../components/app-selfcare.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-APP-SELFCARE-001](../components/app-selfcare.md) | [CAP-003](capabilities.md#cap-003) |
| [CAP-APP-SELFCARE-002](../components/app-selfcare.md) | [CAP-005](capabilities.md#cap-005) |
| [CAP-APP-SELFCARE-003](../components/app-selfcare.md) | [CAP-003](capabilities.md#cap-003), [CAP-005](capabilities.md#cap-005), [CAP-030](capabilities.md#cap-030), [CAP-045](capabilities.md#cap-045), [CAP-053](capabilities.md#cap-053), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-SELFCARE-004](../components/app-selfcare.md) | [CAP-044](capabilities.md#cap-044), [CAP-057](capabilities.md#cap-057) |

#### [APP-VERIFIER — Reference Verifier / RP Application](../components/app-verifier.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-APP-VERIFIER-001](../components/app-verifier.md) | [CAP-017](capabilities.md#cap-017), [CAP-019](capabilities.md#cap-019), [CAP-020](capabilities.md#cap-020), [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022), [CAP-023](capabilities.md#cap-023) |
| [CAP-APP-VERIFIER-002](../components/app-verifier.md) | [CAP-018](capabilities.md#cap-018), [CAP-019](capabilities.md#cap-019), [CAP-036](capabilities.md#cap-036), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-VERIFIER-003](../components/app-verifier.md) | [CAP-018](capabilities.md#cap-018), [CAP-019](capabilities.md#cap-019), [CAP-042](capabilities.md#cap-042) |
| [CAP-APP-VERIFIER-004](../components/app-verifier.md) | [CAP-019](capabilities.md#cap-019), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-VERIFIER-005](../components/app-verifier.md) | [CAP-019](capabilities.md#cap-019), [CAP-024](capabilities.md#cap-024), [CAP-025](capabilities.md#cap-025), [CAP-051](capabilities.md#cap-051), [CAP-055](capabilities.md#cap-055), [CAP-057](capabilities.md#cap-057) |
| [CAP-APP-VERIFIER-006](../components/app-verifier.md) | [CAP-019](capabilities.md#cap-019), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036) |

### Operations and assurance

#### [OPS-EVIDENCE — Assurance Evidence Repository](../components/ops-evidence.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-OPS-EVIDENCE-001](../components/ops-evidence.md) | [CAP-049](capabilities.md#cap-049), [CAP-051](capabilities.md#cap-051), [CAP-052](capabilities.md#cap-052), [CAP-055](capabilities.md#cap-055) |
| [CAP-OPS-EVIDENCE-002](../components/ops-evidence.md) | [CAP-001](capabilities.md#cap-001), [CAP-037](capabilities.md#cap-037), [CAP-038](capabilities.md#cap-038), [CAP-051](capabilities.md#cap-051), [CAP-052](capabilities.md#cap-052), [CAP-053](capabilities.md#cap-053), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-EVIDENCE-003](../components/ops-evidence.md) | [CAP-043](capabilities.md#cap-043), [CAP-051](capabilities.md#cap-051), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-EVIDENCE-004](../components/ops-evidence.md) | [CAP-038](capabilities.md#cap-038), [CAP-046](capabilities.md#cap-046), [CAP-051](capabilities.md#cap-051), [CAP-053](capabilities.md#cap-053), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-EVIDENCE-005](../components/ops-evidence.md) | [CAP-043](capabilities.md#cap-043), [CAP-050](capabilities.md#cap-050), [CAP-051](capabilities.md#cap-051), [CAP-055](capabilities.md#cap-055) |

#### [OPS-IAM — Workforce and Service Identity](../components/ops-iam.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-OPS-IAM-001](../components/ops-iam.md) | [CAP-047](capabilities.md#cap-047) |
| [CAP-OPS-IAM-002](../components/ops-iam.md) | [CAP-047](capabilities.md#cap-047), [CAP-053](capabilities.md#cap-053) |
| [CAP-OPS-IAM-003](../components/ops-iam.md) | [CAP-047](capabilities.md#cap-047), [CAP-048](capabilities.md#cap-048), [CAP-051](capabilities.md#cap-051) |
| [CAP-OPS-IAM-004](../components/ops-iam.md) | [CAP-047](capabilities.md#cap-047), [CAP-049](capabilities.md#cap-049), [CAP-051](capabilities.md#cap-051) |
| [CAP-OPS-IAM-005](../components/ops-iam.md) | [CAP-047](capabilities.md#cap-047), [CAP-051](capabilities.md#cap-051) |

#### [OPS-KEYS — Backend Key and Secret Management](../components/ops-keys.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-OPS-KEYS-001](../components/ops-keys.md) | [CAP-001](capabilities.md#cap-001), [CAP-048](capabilities.md#cap-048), [CAP-052](capabilities.md#cap-052) |
| [CAP-OPS-KEYS-002](../components/ops-keys.md) | [CAP-048](capabilities.md#cap-048) |
| [CAP-OPS-KEYS-003](../components/ops-keys.md) | [CAP-048](capabilities.md#cap-048), [CAP-051](capabilities.md#cap-051), [CAP-053](capabilities.md#cap-053) |
| [CAP-OPS-KEYS-004](../components/ops-keys.md) | [CAP-020](capabilities.md#cap-020), [CAP-034](capabilities.md#cap-034), [CAP-041](capabilities.md#cap-041), [CAP-048](capabilities.md#cap-048) |
| [CAP-OPS-KEYS-005](../components/ops-keys.md) | [CAP-047](capabilities.md#cap-047), [CAP-048](capabilities.md#cap-048), [CAP-049](capabilities.md#cap-049) |

#### [OPS-OBS — Observability, Security Audit and Detection](../components/ops-obs.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-OPS-OBS-001](../components/ops-obs.md) | [CAP-049](capabilities.md#cap-049), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-OBS-002](../components/ops-obs.md) | [CAP-049](capabilities.md#cap-049), [CAP-051](capabilities.md#cap-051) |
| [CAP-OPS-OBS-003](../components/ops-obs.md) | [CAP-046](capabilities.md#cap-046), [CAP-049](capabilities.md#cap-049), [CAP-053](capabilities.md#cap-053) |
| [CAP-OPS-OBS-004](../components/ops-obs.md) | [CAP-046](capabilities.md#cap-046), [CAP-049](capabilities.md#cap-049) |
| [CAP-OPS-OBS-005](../components/ops-obs.md) | [CAP-049](capabilities.md#cap-049), [CAP-057](capabilities.md#cap-057) |

#### [OPS-PLATFORM — Runtime Platform](../components/ops-platform.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-OPS-PLATFORM-001](../components/ops-platform.md) | [CAP-053](capabilities.md#cap-053) |
| [CAP-OPS-PLATFORM-002](../components/ops-platform.md) | [CAP-053](capabilities.md#cap-053) |
| [CAP-OPS-PLATFORM-003](../components/ops-platform.md) | [CAP-053](capabilities.md#cap-053), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-PLATFORM-004](../components/ops-platform.md) | [CAP-053](capabilities.md#cap-053), [CAP-057](capabilities.md#cap-057) |
| [CAP-OPS-PLATFORM-005](../components/ops-platform.md) | [CAP-001](capabilities.md#cap-001), [CAP-030](capabilities.md#cap-030), [CAP-037](capabilities.md#cap-037), [CAP-047](capabilities.md#cap-047), [CAP-048](capabilities.md#cap-048), [CAP-052](capabilities.md#cap-052), [CAP-053](capabilities.md#cap-053) |

### Shared packages

#### [PKG-CONTRACTS — Shared Interface Contracts](../components/pkg-contracts.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-PKG-CONTRACTS-001](../components/pkg-contracts.md) | [CAP-012](capabilities.md#cap-012), [CAP-031](capabilities.md#cap-031), [CAP-033](capabilities.md#cap-033), [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-CONTRACTS-002](../components/pkg-contracts.md) | [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-CONTRACTS-003](../components/pkg-contracts.md) | [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-CONTRACTS-004](../components/pkg-contracts.md) | [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-CONTRACTS-005](../components/pkg-contracts.md) | [CAP-033](capabilities.md#cap-033), [CAP-055](capabilities.md#cap-055), [CAP-056](capabilities.md#cap-056) |

#### [PKG-POLICY — Shared Policy Models](../components/pkg-policy.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-PKG-POLICY-001](../components/pkg-policy.md) | [CAP-020](capabilities.md#cap-020), [CAP-023](capabilities.md#cap-023), [CAP-025](capabilities.md#cap-025), [CAP-031](capabilities.md#cap-031), [CAP-056](capabilities.md#cap-056), [CAP-057](capabilities.md#cap-057) |
| [CAP-PKG-POLICY-002](../components/pkg-policy.md) | [CAP-005](capabilities.md#cap-005), [CAP-009](capabilities.md#cap-009), [CAP-013](capabilities.md#cap-013), [CAP-015](capabilities.md#cap-015), [CAP-039](capabilities.md#cap-039), [CAP-042](capabilities.md#cap-042), [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-POLICY-003](../components/pkg-policy.md) | [CAP-047](capabilities.md#cap-047), [CAP-051](capabilities.md#cap-051), [CAP-056](capabilities.md#cap-056), [CAP-057](capabilities.md#cap-057) |
| [CAP-PKG-POLICY-004](../components/pkg-policy.md) | [CAP-040](capabilities.md#cap-040), [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-POLICY-005](../components/pkg-policy.md) | [CAP-055](capabilities.md#cap-055), [CAP-056](capabilities.md#cap-056) |

#### [PKG-RP-SDK — Relying-Party Integration SDK](../components/pkg-rp-sdk.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-PKG-RP-SDK-001](../components/pkg-rp-sdk.md) | [CAP-017](capabilities.md#cap-017), [CAP-018](capabilities.md#cap-018), [CAP-019](capabilities.md#cap-019), [CAP-021](capabilities.md#cap-021) |
| [CAP-PKG-RP-SDK-002](../components/pkg-rp-sdk.md) | [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022), [CAP-023](capabilities.md#cap-023), [CAP-024](capabilities.md#cap-024), [CAP-032](capabilities.md#cap-032), [CAP-033](capabilities.md#cap-033) |
| [CAP-PKG-RP-SDK-003](../components/pkg-rp-sdk.md) | [CAP-016](capabilities.md#cap-016), [CAP-017](capabilities.md#cap-017), [CAP-019](capabilities.md#cap-019), [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022) |
| [CAP-PKG-RP-SDK-004](../components/pkg-rp-sdk.md) | [CAP-019](capabilities.md#cap-019), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036) |
| [CAP-PKG-RP-SDK-005](../components/pkg-rp-sdk.md) | [CAP-019](capabilities.md#cap-019), [CAP-054](capabilities.md#cap-054), [CAP-055](capabilities.md#cap-055) |

#### [PKG-TESTKIT — Conformance and Integration Test Kit](../components/pkg-testkit.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-PKG-TESTKIT-001](../components/pkg-testkit.md) | [CAP-055](capabilities.md#cap-055), [CAP-057](capabilities.md#cap-057) |
| [CAP-PKG-TESTKIT-002](../components/pkg-testkit.md) | [CAP-003](capabilities.md#cap-003), [CAP-018](capabilities.md#cap-018), [CAP-031](capabilities.md#cap-031), [CAP-035](capabilities.md#cap-035), [CAP-044](capabilities.md#cap-044), [CAP-055](capabilities.md#cap-055), [CAP-056](capabilities.md#cap-056) |
| [CAP-PKG-TESTKIT-003](../components/pkg-testkit.md) | [CAP-018](capabilities.md#cap-018), [CAP-053](capabilities.md#cap-053), [CAP-055](capabilities.md#cap-055) |
| [CAP-PKG-TESTKIT-004](../components/pkg-testkit.md) | [CAP-051](capabilities.md#cap-051), [CAP-055](capabilities.md#cap-055) |
| [CAP-PKG-TESTKIT-005](../components/pkg-testkit.md) | [CAP-045](capabilities.md#cap-045), [CAP-049](capabilities.md#cap-049), [CAP-055](capabilities.md#cap-055), [CAP-057](capabilities.md#cap-057) |

### Core and ecosystem services

#### [SVC-ATTEST — Generic Attestation Provider](../components/svc-attest.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-ATTEST-001](../components/svc-attest.md) | [CAP-010](capabilities.md#cap-010), [CAP-011](capabilities.md#cap-011), [CAP-025](capabilities.md#cap-025), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-ATTEST-002](../components/svc-attest.md) | [CAP-011](capabilities.md#cap-011), [CAP-012](capabilities.md#cap-012), [CAP-013](capabilities.md#cap-013), [CAP-018](capabilities.md#cap-018), [CAP-030](capabilities.md#cap-030), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032) |
| [CAP-SVC-ATTEST-003](../components/svc-attest.md) | [CAP-011](capabilities.md#cap-011), [CAP-025](capabilities.md#cap-025) |
| [CAP-SVC-ATTEST-004](../components/svc-attest.md) | [CAP-013](capabilities.md#cap-013), [CAP-015](capabilities.md#cap-015), [CAP-018](capabilities.md#cap-018), [CAP-042](capabilities.md#cap-042) |

#### [SVC-CATALOG — Scheme and Metadata Catalogue](../components/svc-catalog.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-CATALOG-001](../components/svc-catalog.md) | [CAP-010](capabilities.md#cap-010), [CAP-025](capabilities.md#cap-025), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-CATALOG-002](../components/svc-catalog.md) | [CAP-010](capabilities.md#cap-010), [CAP-025](capabilities.md#cap-025), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-CATALOG-003](../components/svc-catalog.md) | [CAP-013](capabilities.md#cap-013), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-CATALOG-004](../components/svc-catalog.md) | [CAP-040](capabilities.md#cap-040), [CAP-052](capabilities.md#cap-052), [CAP-055](capabilities.md#cap-055), [CAP-056](capabilities.md#cap-056) |

#### [SVC-INCIDENT — Incident Orchestration Service](../components/svc-incident.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-INCIDENT-001](../components/svc-incident.md) | [CAP-045](capabilities.md#cap-045), [CAP-046](capabilities.md#cap-046), [CAP-057](capabilities.md#cap-057) |
| [CAP-SVC-INCIDENT-002](../components/svc-incident.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-SVC-INCIDENT-003](../components/svc-incident.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-SVC-INCIDENT-004](../components/svc-incident.md) | [CAP-046](capabilities.md#cap-046), [CAP-051](capabilities.md#cap-051) |
| [CAP-SVC-INCIDENT-005](../components/svc-incident.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-SVC-INCIDENT-006](../components/svc-incident.md) | [CAP-046](capabilities.md#cap-046), [CAP-051](capabilities.md#cap-051), [CAP-053](capabilities.md#cap-053), [CAP-055](capabilities.md#cap-055) |

#### [SVC-PID — PID Provider](../components/svc-pid.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-PID-001](../components/svc-pid.md) | [CAP-006](capabilities.md#cap-006), [CAP-009](capabilities.md#cap-009) |
| [CAP-SVC-PID-002](../components/svc-pid.md) | [CAP-007](capabilities.md#cap-007), [CAP-008](capabilities.md#cap-008) |
| [CAP-SVC-PID-003](../components/svc-pid.md) | [CAP-008](capabilities.md#cap-008), [CAP-009](capabilities.md#cap-009), [CAP-012](capabilities.md#cap-012), [CAP-030](capabilities.md#cap-030), [CAP-040](capabilities.md#cap-040) |
| [CAP-SVC-PID-004](../components/svc-pid.md) | [CAP-009](capabilities.md#cap-009) |
| [CAP-SVC-PID-005](../components/svc-pid.md) | [CAP-009](capabilities.md#cap-009), [CAP-015](capabilities.md#cap-015), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-PID-006](../components/svc-pid.md) | [CAP-050](capabilities.md#cap-050) |

#### [SVC-PREG — Provider Registry](../components/svc-preg.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-PREG-001](../components/svc-preg.md) | [CAP-039](capabilities.md#cap-039), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-PREG-002](../components/svc-preg.md) | [CAP-039](capabilities.md#cap-039), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-PREG-003](../components/svc-preg.md) | [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-PREG-004](../components/svc-preg.md) | [CAP-039](capabilities.md#cap-039), [CAP-051](capabilities.md#cap-051) |

#### [SVC-RPREG — Relying Party Registry](../components/svc-rpreg.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-RPREG-001](../components/svc-rpreg.md) | [CAP-020](capabilities.md#cap-020), [CAP-023](capabilities.md#cap-023), [CAP-054](capabilities.md#cap-054) |
| [CAP-SVC-RPREG-002](../components/svc-rpreg.md) | [CAP-020](capabilities.md#cap-020), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-RPREG-003](../components/svc-rpreg.md) | [CAP-020](capabilities.md#cap-020), [CAP-046](capabilities.md#cap-046) |
| [CAP-SVC-RPREG-004](../components/svc-rpreg.md) | [CAP-020](capabilities.md#cap-020), [CAP-021](capabilities.md#cap-021), [CAP-023](capabilities.md#cap-023), [CAP-025](capabilities.md#cap-025), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-RPREG-005](../components/svc-rpreg.md) | [CAP-027](capabilities.md#cap-027), [CAP-028](capabilities.md#cap-028) |

#### [SVC-STATUS — Status Service](../components/svc-status.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-STATUS-001](../components/svc-status.md) | [CAP-003](capabilities.md#cap-003), [CAP-009](capabilities.md#cap-009), [CAP-011](capabilities.md#cap-011), [CAP-015](capabilities.md#cap-015), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-STATUS-002](../components/svc-status.md) | [CAP-003](capabilities.md#cap-003), [CAP-010](capabilities.md#cap-010), [CAP-015](capabilities.md#cap-015), [CAP-018](capabilities.md#cap-018), [CAP-029](capabilities.md#cap-029), [CAP-036](capabilities.md#cap-036), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-STATUS-003](../components/svc-status.md) | [CAP-002](capabilities.md#cap-002), [CAP-009](capabilities.md#cap-009), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-STATUS-004](../components/svc-status.md) | [CAP-042](capabilities.md#cap-042), [CAP-049](capabilities.md#cap-049) |

#### [SVC-TLOG — Transparency Service](../components/svc-tlog.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-TLOG-001](../components/svc-tlog.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052), [CAP-057](capabilities.md#cap-057) |
| [CAP-SVC-TLOG-002](../components/svc-tlog.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052) |
| [CAP-SVC-TLOG-003](../components/svc-tlog.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052) |
| [CAP-SVC-TLOG-004](../components/svc-tlog.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052), [CAP-053](capabilities.md#cap-053) |
| [CAP-SVC-TLOG-005](../components/svc-tlog.md) | [CAP-052](capabilities.md#cap-052) |

#### [SVC-TRUST — Trust Publication](../components/svc-trust.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-TRUST-001](../components/svc-trust.md) | [CAP-039](capabilities.md#cap-039), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041) |
| [CAP-SVC-TRUST-002](../components/svc-trust.md) | [CAP-037](capabilities.md#cap-037), [CAP-041](capabilities.md#cap-041), [CAP-051](capabilities.md#cap-051) |
| [CAP-SVC-TRUST-003](../components/svc-trust.md) | [CAP-010](capabilities.md#cap-010), [CAP-018](capabilities.md#cap-018), [CAP-029](capabilities.md#cap-029), [CAP-036](capabilities.md#cap-036), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042), [CAP-043](capabilities.md#cap-043) |
| [CAP-SVC-TRUST-004](../components/svc-trust.md) | [CAP-041](capabilities.md#cap-041), [CAP-046](capabilities.md#cap-046), [CAP-049](capabilities.md#cap-049), [CAP-051](capabilities.md#cap-051) |

#### [SVC-VAL — Validation Service](../components/svc-val.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-VAL-001](../components/svc-val.md) | [CAP-035](capabilities.md#cap-035), [CAP-036](capabilities.md#cap-036), [CAP-037](capabilities.md#cap-037), [CAP-038](capabilities.md#cap-038) |
| [CAP-SVC-VAL-002](../components/svc-val.md) | [CAP-010](capabilities.md#cap-010), [CAP-015](capabilities.md#cap-015), [CAP-019](capabilities.md#cap-019), [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036) |
| [CAP-SVC-VAL-003](../components/svc-val.md) | [CAP-002](capabilities.md#cap-002), [CAP-004](capabilities.md#cap-004), [CAP-036](capabilities.md#cap-036), [CAP-042](capabilities.md#cap-042), [CAP-043](capabilities.md#cap-043) |
| [CAP-SVC-VAL-004](../components/svc-val.md) | [CAP-036](capabilities.md#cap-036), [CAP-055](capabilities.md#cap-055), [CAP-056](capabilities.md#cap-056) |

#### [SVC-VERIFIER — Verifier Backend](../components/svc-verifier.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-VERIFIER-001](../components/svc-verifier.md) | [CAP-016](capabilities.md#cap-016), [CAP-017](capabilities.md#cap-017), [CAP-019](capabilities.md#cap-019), [CAP-020](capabilities.md#cap-020), [CAP-021](capabilities.md#cap-021), [CAP-022](capabilities.md#cap-022), [CAP-023](capabilities.md#cap-023), [CAP-024](capabilities.md#cap-024), [CAP-025](capabilities.md#cap-025), [CAP-033](capabilities.md#cap-033) |
| [CAP-SVC-VERIFIER-002](../components/svc-verifier.md) | [CAP-016](capabilities.md#cap-016), [CAP-018](capabilities.md#cap-018), [CAP-019](capabilities.md#cap-019), [CAP-033](capabilities.md#cap-033), [CAP-036](capabilities.md#cap-036) |
| [CAP-SVC-VERIFIER-003](../components/svc-verifier.md) | [CAP-018](capabilities.md#cap-018), [CAP-019](capabilities.md#cap-019), [CAP-036](capabilities.md#cap-036), [CAP-040](capabilities.md#cap-040), [CAP-041](capabilities.md#cap-041), [CAP-042](capabilities.md#cap-042) |
| [CAP-SVC-VERIFIER-004](../components/svc-verifier.md) | [CAP-029](capabilities.md#cap-029) |
| [CAP-SVC-VERIFIER-005](../components/svc-verifier.md) | [CAP-019](capabilities.md#cap-019), [CAP-051](capabilities.md#cap-051), [CAP-055](capabilities.md#cap-055), [CAP-057](capabilities.md#cap-057) |
| [CAP-SVC-VERIFIER-006](../components/svc-verifier.md) | [CAP-031](capabilities.md#cap-031), [CAP-032](capabilities.md#cap-032), [CAP-036](capabilities.md#cap-036) |

#### [SVC-WIT — Witness and Gossip Service](../components/svc-wit.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-WIT-001](../components/svc-wit.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052) |
| [CAP-SVC-WIT-002](../components/svc-wit.md) | [CAP-050](capabilities.md#cap-050), [CAP-051](capabilities.md#cap-051), [CAP-052](capabilities.md#cap-052) |
| [CAP-SVC-WIT-003](../components/svc-wit.md) | [CAP-050](capabilities.md#cap-050), [CAP-052](capabilities.md#cap-052), [CAP-057](capabilities.md#cap-057) |
| [CAP-SVC-WIT-004](../components/svc-wit.md) | [CAP-046](capabilities.md#cap-046), [CAP-050](capabilities.md#cap-050), [CAP-051](capabilities.md#cap-051), [CAP-052](capabilities.md#cap-052) |

#### [SVC-WP — Wallet Provider Control Plane](../components/svc-wp.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-WP-001](../components/svc-wp.md) | [CAP-002](capabilities.md#cap-002), [CAP-003](capabilities.md#cap-003), [CAP-004](capabilities.md#cap-004) |
| [CAP-SVC-WP-002](../components/svc-wp.md) | [CAP-003](capabilities.md#cap-003), [CAP-005](capabilities.md#cap-005), [CAP-030](capabilities.md#cap-030), [CAP-034](capabilities.md#cap-034) |
| [CAP-SVC-WP-003](../components/svc-wp.md) | [CAP-003](capabilities.md#cap-003), [CAP-042](capabilities.md#cap-042), [CAP-044](capabilities.md#cap-044) |
| [CAP-SVC-WP-004](../components/svc-wp.md) | [CAP-036](capabilities.md#cap-036), [CAP-043](capabilities.md#cap-043) |
| [CAP-SVC-WP-005](../components/svc-wp.md) | [CAP-046](capabilities.md#cap-046) |
| [CAP-SVC-WP-006](../components/svc-wp.md) | [CAP-050](capabilities.md#cap-050) |

#### [SVC-WUS — Wallet Unit Services](../components/svc-wus.md)

| Component capability | System capability allocation |
|---|---|
| [CAP-SVC-WUS-001](../components/svc-wus.md) | [CAP-002](capabilities.md#cap-002) |
| [CAP-SVC-WUS-002](../components/svc-wus.md) | [CAP-002](capabilities.md#cap-002), [CAP-004](capabilities.md#cap-004), [CAP-042](capabilities.md#cap-042), [CAP-050](capabilities.md#cap-050) |
| [CAP-SVC-WUS-003](../components/svc-wus.md) | [CAP-003](capabilities.md#cap-003), [CAP-005](capabilities.md#cap-005), [CAP-042](capabilities.md#cap-042), [CAP-044](capabilities.md#cap-044) |
| [CAP-SVC-WUS-004](../components/svc-wus.md) | [CAP-002](capabilities.md#cap-002), [CAP-030](capabilities.md#cap-030), [CAP-050](capabilities.md#cap-050), [CAP-053](capabilities.md#cap-053) |

## Privacy refinement projection

`THR-15`–`THR-22`, `J-27` и `CTR-042` refine съществуващите allocations; те
не създават нова `CAP-*` и не променят component-capability counts в таблиците:

| Privacy property | Existing system capability projection | Accountable component capability families |
|---|---|---|
| presentation transcript unlinkability, observer/collusion and no-phone-home | `CAP-016`, `CAP-018`, `CAP-019`, `CAP-021`, `CAP-023`, `CAP-024`, `CAP-042`, `CAP-049`, `CAP-057` | existing wallet presentation, verifier, status, observability and testkit capabilities |
| mobile backup exclusion, fresh-authorized encrypted export and forensic deletion | `CAP-001`, `CAP-004`, `CAP-026`, conditional `CAP-030`, `CAP-053`, `CAP-057` | existing `CAP-APP-AND-*`/`CAP-APP-IOS-*`, platform continuity, policy and testkit mappings allocated above |
| controller-scoped rights, processor/backups disposition and deletion-safe restore (`J-27`/`CTR-042`) | `CAP-003`, `CAP-014`, `CAP-026`, `CAP-027`, `CAP-045`, `CAP-051`, `CAP-053`, `CAP-057` | existing self-care, wallet-rights, controller/service, support, evidence, platform, policy and testkit capabilities |
| identity-adjacent transparency privacy gate | existing conditional `CAP-050` only; core release transparency stays `CAP-052` | existing producer/TLOG/witness/evidence capabilities; release profile keeps identity types executable-disabled |

The unchanged counts are intentional: privacy properties are mandatory oracles
and constraints on already allocated behavior, not optional feature surface.
Component dossier text and its crosswalk allocation must be reviewed together;
adding a second privacy `CAP-*` to escape an existing negative gate is forbidden.


### APP-OPERATOR

| Component capability | System capability allocation |
|---|---|
| [CAP-APP-OPERATOR-001](../components/app-operator.md) | [CAP-046](capabilities.md#cap-046), [CAP-047](capabilities.md#cap-047), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-OPERATOR-002](../components/app-operator.md) | [CAP-049](capabilities.md#cap-049), [CAP-051](capabilities.md#cap-051), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-OPERATOR-003](../components/app-operator.md) | [CAP-020](capabilities.md#cap-020), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-OPERATOR-004](../components/app-operator.md) | [CAP-039](capabilities.md#cap-039), [CAP-040](capabilities.md#cap-040), [CAP-054](capabilities.md#cap-054) |
| [CAP-APP-OPERATOR-005](../components/app-operator.md) | [CAP-047](capabilities.md#cap-047), [CAP-054](capabilities.md#cap-054) |

| [CAP-PKG-TESTKIT-006](../components/pkg-testkit.md) | [CAP-003](capabilities.md#cap-003), [CAP-044](capabilities.md#cap-044), [CAP-054](capabilities.md#cap-054) |

## Verification invariant

For a valid crosswalk:

- system capability count = 57;
- component capability count = 196;
- unmapped system capabilities = 0;
- missing component capabilities = 0;
- duplicate component allocation rows = 0;
- unknown identifiers = 0; and
- INTERNAL rows without a rationale = 0.

These are structural coverage invariants only. Semantic review, controlled
requirements, applicable legal sources, acceptance and produced evidence remain
separate completion gates.
