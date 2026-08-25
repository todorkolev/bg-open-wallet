# Synthetic control-plane composition

This module integrates `OPS-PLATFORM`, `OPS-IAM`, `OPS-KEYS`, `OPS-OBS`,
`OPS-EVIDENCE`, `SVC-TLOG` and `SVC-WIT` at the sealed verification boundary.
It does not claim that OpenBao, SPIRE, Keycloak, Nginx or the component Compose
profiles were booted. The repository gate runs with `--network none`, without a
Docker socket or an orchestrator, and the component profiles are deliberately
bounded scaffolds.

The guarantee is instead a property of the committed composition and emitted
component classes:

- `control-plane-composition-v1.jcs.json` is exact RFC 8785 JCS. It binds the
  seven component manifests and the exact SHA-256 of each source Compose
  profile, then states one ordered startup graph. The graph makes destruction
  of the one-use SPIRE credential and disablement of the bootstrap endpoint a
  predecessor of every normal-SPIFFE bootstrap, Keycloak, the edge and READY.
- The direct-PKCS11 boundary is an equality-checked three-entry allowlist:
  typed `OPS-KEYS`, the OpenBao seal boundary, and the isolated single-key
  Nginx/OpenSSL3 TLS 1.3 `CertificateVerify` edge. Addition and removal both
  reject. G2 fixtures, direct SPIRE CA access, private-key file formats,
  fallbacks and workload Docker sockets are separately fixed to their exact
  empty/false values.
- The Gradle graph compiles this module against the emitted `OPS-KEYS`,
  `OPS-OBS` and `OPS-EVIDENCE` classes with the build image's Kotlin runtime and
  no external coordinate. The Go service suites for `SVC-TLOG` and `SVC-WIT`
  remain part of the same repository `verify` gate, while their committed
  profile bytes are bound here.

## Operational-audit counterpart

`OperationalAuditPipeline` loads the real key catalogue, uses the real typed
broker to issue `spiffe://bg-open-wallet.test/ops-obs`, signs the exact
`application/vnd.bg-open-wallet.operational-audit-batch.v1+jcs` PAE with
`audit-dsse-signer` in `operations-audit`, and submits it through the real
generic `OPS-EVIDENCE` batch store. The consumer re-verifies the DSSE and
re-admits the recovered canonical payload. The same test proves that the
`OPS-EVIDENCE` SVID cannot use the key and that revocation stops the next batch.
This is why the counterpart's `satisfied` flag is true.

## Acceptance boundaries

AC #1 uses closed operation-to-scope/role tables for service, key and each
witness administration path. Wrong scope, same subject, merged role and the
nonexistent `SUPERADMIN` operation reject before a change; accepted records bind
the exact change digest and enter the signed audit path.

AC #2 injects key, token, IAM, database, telemetry, evidence and witness
failures independently. Each result is fail-closed and recovery creates a new
run by rebuilding, reseeding and regenerating keys/identity/evidence without an
application or key backup.

AC #3 makes restored and torn-down state, regions, processors, egress and claims
exact allowlists. Deleted objects are reconciled before visibility. A shadow
class, second region, processor, extra egress or production HA/RTO/RPO claim is
an addition to a closed set and rejects.

AC #4 is the composition property above. The tests mutate an added PKCS#11
path, remove the edge exception, reorder startup and remove bootstrap endpoint
disablement; each mutation reddens the named control. Live orchestration and
DOD-011 runtime evidence remain manager-owned and are not fabricated here.
