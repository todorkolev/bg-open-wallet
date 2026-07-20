# PKG-TESTKIT — Conformance and Integration Test Kit

[← Component catalog](README.md) · [Delivery assurance](../delivery/README.md) ·
[Onboarding lab plan](../delivery/onboarding-implementation-plan.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/testkit/` / `WP-00` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-020`, `CTR-042` |

## Purpose and boundary

`PKG-TESTKIT` provides deterministic semantic oracles, synthetic fixtures,
simulators, protocol drivers, negative cases and result schemas. It is
evidence-producing test support, not a production identity, issuer, verifier,
QTSP or trust authority.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-TESTKIT-001` | pinned schema/profile | visibly synthetic valid, linked/unlinked and adversarial onboarding, processing, presentation, status, metadata, backup, export, rights and deletion fixtures are generated | `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-035`, `ACC-041`, `ACC-042`, `ACC-055`, `ACC-059`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-002` | component, shared-contract or enabled-profile conformance run | device-evidence, holder-auth/recovery, identity-proofing, authentic-source, PID-activation, issuer, verifier, wallet-provider, CA, QTSP, ZKP or external-service simulator follows its declared state machine, privacy invariants and exact-pinned contract/profile compatibility rules | `GOV-003`, `GOV-004`, `SRV-015`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-017`, `ACC-032`, `ACC-033`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-003` | interoperability, downgrade, replay, resilience, privacy-adversary or disabled-profile scenario | protocol, clock, network, observer, collusion, onboarding cancellation/abandonment, dependency outage, backup/restore, intermediary crash and other failures are injected reproducibly and an unapproved/disabled profile remains unreachable | `GOV-004`, `SEC-001`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-001`, `ACC-002`, `ACC-016`, `ACC-017`, `ACC-032`, `ACC-035`, `ACC-036`, `ACC-039`, `ACC-046`–`ACC-070` |
| `CAP-PKG-TESTKIT-004` | completed test execution | signed result, profile/gate verdict, control-level coverage and privacy-minimised immutable evidence manifest are produced without raw subject identifiers or payloads | `GOV-003`, `GOV-004`, `SUP-001`, `DAT-002`, `DAT-003`, `SRV-033`, `WAL-036` | `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-062`–`ACC-070` |
| `CAP-PKG-TESTKIT-005` | approved defect reproduction request | redacted synthetic replay bundle recreates the scenario without production data, stable identifiers or secrets | `SEC-001`, `SUP-001` | `ACC-035`, `ACC-042` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-TESTKIT-001` | Fixture factory | creates schema-valid and deliberately invalid synthetic inputs, unlinkability transcripts and deletion/restore canaries | local/CI test artefacts |
| `ELM-PKG-TESTKIT-002` | Protocol simulators | expose deterministic peer state machines | isolated test containers |
| `ELM-PKG-TESTKIT-003` | Scenario and observer orchestrator | controls clock, network, edge logs, colluding actors, ordering, backup images and failure injection | local/CI runner |
| `ELM-PKG-TESTKIT-004` | Result and replay packager | signs privacy-minimised manifests and creates redacted synthetic reproduction bundles | immutable evidence artefacts |
| `ELM-PKG-TESTKIT-005` | Semantic oracle | evaluates reviewed contract/profile rules, state transitions and expected results without exposing a network endpoint | versioned local/CI test library |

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
The onboarding profile additionally pins a fixed clock/seed, contract/profile
digests, initial state, injected failure, expected state trace/result code and
applicable requirement/ACC IDs for every scenario.

## Security, privacy and failure handling

Non-determinism, hidden network dependency, unpinned clock/randomness, fixture
schema drift, test-only trust in production or missing negative coverage block a
testkit release. Production packet captures, identifiers and payloads are never
accepted as fixture shortcuts. Simulator success is not evidence of an external
provider's production enforcement. There is no production runtime `mock=true`
branch or automatic fallback: production admission rejects simulator images and
routes, `.test` endpoints, synthetic provider/profile identifiers, test trust
roots and synthetic credentials before serving traffic.

### Synthetic onboarding profile

The provider-neutral lab uses the same reviewed schemas and stable failure
vocabulary as future provider adapters. Its isolated roles are device evidence,
holder authentication/recovery, identity proofing, authentic source and PID
activation. The semantic oracle, manifests, scenarios, fixtures and protocol
simulators are maintained together under `packages/testkit/onboarding/`. The
source directory is not major-versioned: released test packages/images and run
manifests carry the exact testkit version and digest, while each contract,
policy and profile keeps its independent version and digest. Their executable
implementation starts only after the WP-10 build foundation is ready. Before
that milestone, G1 may prepare only data-only manifests and reference traces
under the same package ownership.

The oracle is a pure evaluator used to check scenario and state semantics. The
prototype calls the simulator endpoints, not the oracle. Cross-component
startup and end-to-end composition belong under `integration/onboarding/` and
consume the testkit without becoming a second owner of its semantics. Exact
topology, mandatory scenarios, promotion stages and provider-integration
package are defined in the
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md).
The same versioned lab is reused for prototype development, local and CI runs
and portable provider-sandbox tests; it is not discarded after the first
vertical slice.

An onboarding run is invalid unless its manifest records its scenario-schema
version, exact testkit package/image version and digest, fixed clock/random seed,
all contract/policy/profile versions and digests, synthetic namespace/roots,
initial state, injected failure, expected state trace/result code and
control/acceptance coverage. Published evidence retains those versions, digests
and verdicts but strips the oracle-only subject-correlation labels.

## Deployment and operations

Runs locally and in isolated CI/staging. Images and artefacts are digest-pinned;
parallel executions use isolated tenants/namespaces and reproducible seeds.

## Verification and traceability

Self-tests validate oracle/reference-trace consistency, fixture
validity/invalidity, simulator state machines, repeatability, result signatures,
coverage mapping and absence of secrets/PII.
Required adversarial suites cover colluding RP/verifier/intermediary transcripts,
network capture proving no presentation-triggered phone-home, status
enumeration/size/timing oracles, Android/iOS backup and plaintext-export leakage,
controller/processor deletion plus restore non-resurrection, edge-log graph
reconstruction and the absence of any `CAP-050` identity call, queue, retry,
precompute, membership check or substitute telemetry in a disabled profile. At
least one independent implementation target is required for protocol claims.

Primary coverage: `GOV-003`, `GOV-004`, `SEC-001`, `SUP-001`, `ACC-001`,
`ACC-002`, `ACC-016`, `ACC-017`, `ACC-032`, `ACC-033`, `ACC-035`, `ACC-036`,
`ACC-039`, `ACC-041`, `ACC-042`, `ACC-046`–`ACC-070`, `J-02`, `J-27`,
`CTR-001`–`CTR-004`, `CTR-020`, `CTR-024`, `CTR-029`, `CTR-043`.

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
