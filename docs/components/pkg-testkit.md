# PKG-TESTKIT — Conformance and Integration Test Kit

[← Component catalog](README.md) · [Delivery assurance](../delivery/README.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/testkit/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-020`, `CTR-042` |

## Purpose and boundary

`PKG-TESTKIT` provides deterministic synthetic fixtures, simulators, protocol
drivers, negative cases and result schemas. It is evidence-producing test
support, not a production identity, issuer, verifier, QTSP or trust authority.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-TESTKIT-001` | pinned schema/profile | visibly synthetic valid, linked/unlinked and adversarial processing, presentation, status, metadata, backup, export, rights and deletion fixtures are generated | `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-035`, `ACC-041`, `ACC-042`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-002` | component, shared-contract or enabled-profile conformance run | issuer, verifier, wallet-provider, CA, QTSP, ZKP or external-service simulator follows its declared state machine, privacy invariants and exact-pinned contract/profile compatibility rules | `GOV-003`, `GOV-004`, `SRV-015`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-033`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-003` | interoperability, downgrade, replay, resilience, privacy-adversary or disabled-profile scenario | protocol, clock, network, observer, collusion, backup/restore, intermediary crash and dependency failures are injected reproducibly and an unapproved/disabled profile remains unreachable | `GOV-004`, `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-017`, `ACC-032`, `ACC-035`, `ACC-036`, `ACC-039`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-004` | completed test execution | signed result, profile/gate verdict, control-level coverage and privacy-minimised immutable evidence manifest are produced without raw subject identifiers or payloads | `GOV-003`, `GOV-004`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-005` | approved defect reproduction request | redacted synthetic replay bundle recreates the scenario without production data, stable identifiers or secrets | `SEC-001`, `SUP-001` | `ACC-035`, `ACC-042` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-TESTKIT-001` | Fixture factory | creates schema-valid and deliberately invalid synthetic inputs, unlinkability transcripts and deletion/restore canaries | local/CI test artefacts |
| `ELM-PKG-TESTKIT-002` | Protocol simulators | expose deterministic peer state machines | isolated test containers |
| `ELM-PKG-TESTKIT-003` | Scenario and observer orchestrator | controls clock, network, edge logs, colluding actors, ordering, backup images and failure injection | local/CI runner |
| `ELM-PKG-TESTKIT-004` | Result and replay packager | signs privacy-minimised manifests and creates redacted synthetic reproduction bundles | immutable evidence artefacts |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | read | `PKG-CONTRACTS` | `001`–`003` | unknown or mismatched digest blocks the run |
| `CTR-019` | read | `PKG-POLICY` | `001`–`003` | unknown policy model or applicability blocks the run |
| `CTR-020` | bidirectional | every component under test | `001`–`005` | simulator/driver mismatch or non-determinism invalidates the result |
| `CTR-038` | publish | `OPS-EVIDENCE` | `004`, `005` | failed integrity/provenance validation leaves evidence visibly unaccepted |
| `CTR-042` | read/test | accountable controllers and wallet/self-care clients | `001`–`005` | an unknown controller, ambiguous disposition, missing processor confirmation or restore resurrection fails the scenario |

Publishing a result artefact never directly changes traceability assessment
status.

## State, data and trust

Fixtures are synthetic and visibly namespaced per run and actor. Production
keys, accounts, endpoints and personal data are prohibited. Correlation labels
exist only inside the isolated oracle and are stripped from published evidence.
Test roots and certificates cannot be accepted by production configurations.

## Security, privacy and failure handling

Non-determinism, hidden network dependency, unpinned clock/randomness, fixture
schema drift, test-only trust in production or missing negative coverage block a
testkit release. Production packet captures, identifiers and payloads are never
accepted as fixture shortcuts. Simulator success is not evidence of an external
provider's production enforcement.

## Deployment and operations

Runs locally and in isolated CI/staging. Images and artefacts are digest-pinned;
parallel executions use isolated tenants/namespaces and reproducible seeds.

## Verification and traceability

Self-tests validate fixture validity/invalidity, simulator state machines,
repeatability, result signatures, coverage mapping and absence of secrets/PII.
Required adversarial suites cover colluding RP/verifier/intermediary transcripts,
network capture proving no presentation-triggered phone-home, status
enumeration/size/timing oracles, Android/iOS backup and plaintext-export leakage,
controller/processor deletion plus restore non-resurrection, edge-log graph
reconstruction and the absence of any `CAP-050` identity call, queue, retry,
precompute, membership check or substitute telemetry in a disabled profile. At
least one independent implementation target is required for protocol claims.

Primary coverage: `GOV-003`, `GOV-004`, `SEC-001`, `SUP-001`, `ACC-002`,
`ACC-017`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`, `ACC-039`,
`ACC-041`, `ACC-042`, `ACC-046`–`ACC-070`, `J-27`, `CTR-020` and `CTR-042`.

## Decisions, risks and deviations

- `OPEN`: the independent implementation set and authority that accepts each
  conformance result require baseline approval.
- Risk: simulator agreement can mask a shared defect; protocol claims require
  at least one independently implemented target and negative interoperability.

## Upstream references

- [Functional conformance assessment](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)
- [E2E testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)
- [Interoperability Test Bed](../../upstream/eu-digital-identity-wallet/eudi-itb)
- [Wallet tester](../../upstream/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py)
