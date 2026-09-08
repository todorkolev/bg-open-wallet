# SVC-VAL — Validation Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | policy-driven validation service / project-owned boundary |
| Target path / work package | `services/validation-service/` / `WP-70` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-11`, `Q-12`, `Q-14`, `Q-20`, `Q-21`, `DEC-030` |
| Primary contract | `CTR-011` (validation calls/results); the verifier's signed trust/status inputs travel separately over `CTR-028`; synthetic certificate status `CTR-044` |

## Purpose and boundary

`SVC-VAL` validates active PID, WIA/KA, trust/status, release and synthetic
device-signing evidence through separate exact, versioned policies and returns
a structured report. Future QES/seal/preservation types are explicit
`UNSUPPORTED` until their profile is enabled.

- **Owns:** validation orchestration/report schema and approved validation policy execution.
- **Does not own:** business acceptance, issuer/status truth, trust publication,
  signing authorization, certification or long-term report retention by default.
- **Invariant:** a boolean alone is insufficient and one validation policy is
  never silently reused for another evidence type.

```mermaid
flowchart LR
    Consumers[Wallet / Verifier / RP] -->|CTR-011| VAL[SVC-VAL]
    VAL --> TRUST[SVC-TRUST]
    VAL --> STATUS[SVC-STATUS]
    VAL -->|FULL CTR-031 synthetic catalogue; E2E disabled| CAT[SVC-CATALOG]
    VAL -. future/disabled CTR-041; no active route .-> QTSP[ADP-QTSP]
    VAL --> OBS[OPS-OBS]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-VAL-001` | active synthetic-signing result or separately enabled qualified signature, seal or preservation artefact/evidence and policy | active branch returns typed PAdES B-B mechanics, synthetic-chain/status and profile findings without AdES/QES/legal-effect claim; future branches keep signature/seal, certificate, mandate/capacity, qualified-service, revocation/time, timestamp, preservation and format findings distinct | `SRV-011`, `SRV-032`, `WAL-011`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-037`, `ACC-038`, `ACC-060`, `ACC-061` |
| `CAP-SVC-VAL-002` | PID/PoA mdoc, PID SD-JWT VC, presentation; FULL generic-membership/PSP credentials, type-separated generic/PSP/provider status and AgeAtLeast18V1; disabled mandate evidence; ZKP disabled in SYNTHETIC_E2E_V1 | exact mdoc MSO/issuerAuth/DS-IACA/CRL and SD-JWT claims/disclosure/KB-JWT/status findings remain distinct from format, schema, request/proof, qualification and disabled-domain findings. FULL DEC-022/DEC-030 rejects wrong owner/type/key, stale/unknown status and catalogue conflict without qualification inference. FULL: verify AgeAtLeast18V1 via Multipaz JVM with exact profile/deployment/circuit/session binding and separate typed findings. | `SRV-011`, `SRV-021`, `SRV-022`, `SRV-025`, `WAL-031`, `WAL-033`, `WAL-034` | `ACC-002`, `ACC-003`, `ACC-005`, `ACC-030`, `ACC-032`, `ACC-036`, `ACC-046`, `ACC-047`, `ACC-049`, `ACC-051`, `ACC-053` |
| `CAP-SVC-VAL-003` | wallet/WIA/KA evidence | exact TS3 producer/consumer algorithms, WIA/KA `typ`/`x5c`/claim/status/one-use/TTL policy and typed findings; synthetic `iso_18045_high` is fixture-only and cannot produce certification result | `SRV-011`, `SRV-020` | `ACC-001`, `ACC-032`, `ACC-039` |
| `CAP-SVC-VAL-004` | validation request/retry | deterministic `VALID`/`INVALID`/`INDETERMINATE`/`UNSUPPORTED` report with exact policy/profile; no caller-controlled URL fetch or report storage by default. FULL: unresolved holder/status maps to outer INDETERMINATE and overall NON_PRODUCTION, never business VALID. | `SRV-011`, `SRV-013`, `SRV-015` | `ACC-032`, `ACC-033` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-VAL-001` | Validation API | authenticated request, limits and report envelope | stateless API |
| `ELM-SVC-VAL-002` | Policy resolver | exact policy/profile/version selection. FULL: common catalogue projection of exact release-bound ProfileDefinition/State/DeploymentPolicy, no new signer. | active: exact unsigned compiled/embedded policy bytes in verified release artefact, digest-bound by signed release manifest; FULL: exact release-bound namespaced SVC-CATALOG snapshot; real authoritative cache only after promotion |
| `ELM-SVC-VAL-003` | Validation engines | isolated QES, credential and wallet-evidence engines. FULL: isolated JVM Longfellow verifier adapter; startup circuit hash verification cached for immutable loaded instance per ZKP-D-023. | sandboxed libraries/processes |
| `ELM-SVC-VAL-004` | Report builder | typed findings, provenance and policy versions | transient; retention only by approved policy |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-011` | inbound/outbound | wallet/RP consumers | all | unsupported/timeout/unknown is a report finding, never valid |
| `CTR-009`, `CTR-010` | read | trust and status services | all | stale/invalid dependency blocks or reports per exact policy; PID validation accepts only one complete signed snapshot whose exact member lists carry the same `pid_status_epoch`, never mixed/partial state |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | catalogue service | all | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. |
| `CTR-041` | future/disabled; active negative no-route fixture only | future `ADP-QTSP`; the adapter owns the external QTSP boundary only after promotion | `001`, `004` | active invocation rejects before adapter call/evidence transaction/state; future failed qualification, proof, renewal or export validation cannot produce preserved success and has no direct provider fallback |
| `CTR-037` | outbound | `OPS-OBS` | `004` | no document/credential/evidence body in telemetry |
| `CTR-044` | read synthetic-only | `PKG-TESTKIT synthetic-signing-ca-v1` | `001`, `004` | wrong chain/profile/SPKI binding, revoked leaf or stale/unknown CRL is never valid. Device cutover has zero selectable-handle/private-operation overlap, while certificate-status convergence is bounded to ≤15m: a prior unexpired cache may temporarily validate the predecessor, but the fresh CRL revokes it and completion evidence waits for that CRL. PAdES B-B has no trusted timestamp, so validation after the fresh revocation returns `INVALID_REVOKED` and never infers a pre-revocation signing time. Stale/unknown remains `INDETERMINATE`; signature/status failure is `INVALID` |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| validation request/evidence | D2–D3, minimised | process memory/transient buffer | no retention by default | caller/service secure channel; D4 private keys, recovery secrets and provider credentials are prohibited |
| validation policy | D1–D2 | exact unsigned compiled/embedded policy bytes in verified release artefact | baseline/profile lifecycle | SHA-256 digest bound by signed release manifest; no independent policy signer/JWS |
| machine-readable report | D2–D3 | transient authenticated `CTR-011` response returned to exact caller; no store/cache by default | `DEC-014`/`DEC-021`; any future persistence requires a new approved purpose | secure-channel/request binding; no standalone report signer or reusable projection |

## Security, privacy and failure handling

За project JSON scopes validator-ът прилага exact `bgow-project-wire-v1`:
RFC 8785 JCS payload/header, exact `typ`/catalogued `kid`, ES256 P1363 low-S,
lowercase-hex SHA-256 и правилния raw/JCS/compact-JWS/aggregate digest input.
Evidence/audit се валидират като standard DSSE v1/PAE върху exact JCS payload;
WIA/KA, DPoP, Status List JWT, mdoc, JAR, CRL/PDF и transparency artefacts
следват само своя пиннат стандарт. Cross-format repackaging е `INVALID`, не
compatibility fallback.

- Sandbox untrusted documents/credentials; enforce size/time/format limits and
  prevent parser, SSRF, signature-wrapping and algorithm-downgrade attacks.
- Telemetry and errors never contain document, credential, PID or evidence payload.
- D4 secrets never cross the validation API or worker boundary; a payload that
  contains private-key material or provider credentials is rejected before parsing.
- Validation success is not a legal/business decision or certification verdict.
- PID mdoc accepts only `mso_mdoc`, MSO1.0/SHA-256/P-256, absent
  `keyAuthorizations`/`keyInfo`, exact deterministic digest IDs and tag-24 MSO
  in ES256 COSESign1. `IssuerSignedItem.random` is 32 OS-CSPRNG bytes; issuer
  chain is exactly one DS leaf directly under the run/profile IACA, with
  AKI/SKI and fresh document-type-bound CRL (`nextUpdate`≤24h). `signed` and
  `validFrom` must equal the authenticated DS key-version activation/cutover
  timestamp and fall inside its signing interval; all credentials under the
  version share it. `validUntil` is the minimum of validFrom+30d, teardown, DS
  notAfter and IACA notAfter; `expectedUpdate` is absent. UTC-day/issuance-time
  substitution, in-run DS replacement or stale/unknown key-history binding is
  invalid.
- PID SD-JWT VC accepts only `dc+sd-jwt`, `vct=urn:eudi:pid:1`, `_sd_alg=sha-256`,
  exact clear/selective claim policy, prohibited `sub`/`jti`, `cnf.jwk`, ES256
  KB-JWT with `aud`/`nonce`/`iat`/`sd_hash` and the exact separate 2-bit status.
- WIA is `oauth-client-attestation+jwt`, KA is `key-attestation+jwt`; both use
  leaf-to-root `x5c` without root/`iss`, exact claims and 15-minute one-use
  semantics. Wallet Provider output is ES256; PID/AP validation allowlist is
  ES256/ES384/ES512. No-hyphen `keyattestation+jwt` (the TS3 example erratum)
  rejects. For active PoA there is exactly one `proofs.jwt`; its protected JOSE
  header has exact `alg=ES256`, `typ=openid4vci-proof+jwt`,
  `jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>`,
  `key_attestation=<exact KA>`, its body has exact
  `aud`,`iat`,`nonce`, and `attested_keys[0]` verifies its signature. Every active
  OpenID4VCI KA has required `nonce` equal to both the fresh target-issuer
  `c_nonce` and proof-body nonce, while WIA has no nonce claim; ordinary PID uses
  a fresh single-key KA for each of its two ordered formats and PoA uses the
  30-key variant. Separate/top-level KA, missing/mismatched
  nonce or another proof placement rejects. Their nested status-reference
  expiry must equal environment teardown +31 d capped by status-root `notAfter`,
  be at least 31 days after every issuance/use and remain strictly after the
  maximum bound PID/PoA `validUntil`; equality or a later credential end is
  invalid. Status validation distinguishes HTTP TTL15m from JWT `exp`/hard
  age≤31d and never fetches at presentation time.
- A Token Status List JWT is accepted only with exact RFC 8785 protected header
  members `alg`,`kid`,`typ`,`x5c`: ES256, literal `statuslist+jwt`, the exact
  current immutable logical-signer key-version ID, and exactly one direct leaf
  certificate with the token-status root omitted. An unprotected, missing,
  extra or duplicate member, embedded `jwk`, remote `jku`/`x5u`, `b64`/`crit`,
  root injection, key/type/SPKI mismatch or any network key resolution is
  `INVALID` before status semantics are evaluated.
- Release validation first verifies the manifest-bound digest of the exact
  content-addressed `release_verification_trust_capsule` (≤1 MiB) and the same
  digest in the transparency bundle. The caller supplies the independently
  durable expected bootstrap-signer SPKI digest; neither capsule content nor
  unauthenticated discovery can establish that anchor. The capsule contains
  only the exact bootstrap, exact initial projection, exact required-head
  sequence/digest/compact JWS and the nine
  UTF-8-ordered machine-profile release/log/witness project+external key IDs and
  `created_at=manifest.issued_at`; missing, extra, duplicate or reordered values
  reject. Every intervening projection is a separate immutable
  content-addressed compact-JWS object≤262 144 bytes, fetched backward by
  `previous_digest` and verified forward from sequence zero; embedding the whole
  chain in the capsule rejects. Expired material cannot authorize a
  current policy, installation, update or runtime trust decision. The validator
  then consumes the exact digest-addressed immutable JCS transparency bundle,
  never dereferences caller URLs. It verifies the project ES256 checkpoint and
  witness JWS artefacts, Rekor-v2 proof, the distinct P-256 C2SP type-`0x02`
  note signature and at least two distinct-domain Ed25519 type-`0x04`
  cosignatures. External/project keys are distinct and resolve from the accepted
  trust projection at `integrated_at`/`witnessed_at`; exact C2SP key names/IDs,
  parsed origin/tree-size/root-hash, note/cosignature bytes and cosignature
  timestamp must match their project bindings. The validator enforces
  `manifest.issued_at ≤ integrated_at ≤ witnessed_at ≤ manifest.expires_at`,
  every signature time inside the corresponding key-version interval and run
  horizon, and durable quorum by `issued_at+15m`. Missing intermediate bundle,
  wrong/mixed key or domain, stale/unknown/`NEXT`/`REVOKED` material, time/binding
  mismatch, incomplete proof or insufficient quorum is `INVALID` and never
  advances accepted release history/head. Compatible rollback must resolve the
  earliest accepted genesis/artifact-changing origin for its exact
  version/build/source-commit/artifact-set/implementation-lock-index/
  candidate-cut-record tuple and
  that origin's bundle; a later same-tuple heartbeat is not a substitute. The
  validator also re-verifies the exact candidate-cut record/proof, index,
  baseline, every indexed lock and
  every other object in the complete transitive digest closure and rejects
  missing/changed/early-collected content.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| API plus isolated validation workers | protected ecosystem API | horizontal workers by engine/profile | active synthetic engineering targets са в `docs/delivery/operations.md`; production per-engine latency/queue targets `OPEN — PROMOTION ONLY` | policies/libs exact-pinned; no request backup by default |

## Verification and traceability

Primary coverage: `SRV-011`, `SRV-015`, `SRV-020`–`SRV-022`, `SRV-025`, `SRV-032`,
and `ACC-001`,
`ACC-002`, `ACC-005`, `ACC-009`, `ACC-010`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-035`–`ACC-039`, `ACC-041`, `ACC-042`, `ACC-046`,
`ACC-047`, `ACC-049`, `ACC-051`, `ACC-053`, `ACC-060`, `ACC-061`. Relevant
views are `J-14`, `J-16`, `J-17`, `J-23`–`J-26`.

## Decisions, risks and deviations

- `DEC-021` fixes the active supported matrix, four outcomes, no-fetch and
  no-storage defaults. Exact G1 policy digests/report schema remain task-local
  DoR; qualified-service sources and production validation role remain gated.
- Generic library output is not evidence of profile conformance without the tests.

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
