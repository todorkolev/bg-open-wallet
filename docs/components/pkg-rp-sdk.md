# PKG-RP-SDK — Relying-Party Integration SDK

[← Component catalog](README.md) · [External RP](../integrations/ext-rp.md)

| Field | Value |
|---|---|
| Kind / ownership | shared package / project-owned |
| Target path / work package | `packages/rp-sdk/` / `WP-50` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-027` |

## Purpose and boundary

`PKG-RP-SDK` helps an RP integrate with the approved verifier and registration
contracts. It does not turn an unregistered application into an authorised RP,
store wallet credentials by default or bypass RP access-certificate custody.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-PKG-RP-SDK-001` | active RP starts/polls a direct native remote or proximity transaction; FULL synthetic browser/combined/intermediary request | active typed initialisation, engagement, status and response result adds no per-use wallet/issuer/registry/status call. In SYNTHETIC_E2E_V1, browser/combined/intermediary branches export no runtime entry point/route/state and reject before request/disclosure. FULL: execute browser/combined/intermediary contract with actor separation and zero intermediary persistence. | `SRV-022`, `WAL-004`, `WAL-029`, `WAL-030`, `DAT-002` | `ACC-006`, `ACC-007`, `ACC-047`, `ACC-048`, `ACC-064` |
| `CAP-PKG-RP-SDK-002` | active registered purpose/attribute request, or FULL synthetic payment-SCA request; RP-pseudonym requests remain unselected/no-route; real payment actors require promotion | active minimised DCQL/request is constructed without stable cross-RP SDK metadata. In SYNTHETIC_E2E_V1, TS12 is target-contract documentation only and the SDK has no SDK entry point, exported runtime branch or state for it and keeps only schema/negative no-route fixtures. FULL: build the exact synthetic TS12 request under DEC-030; parent SCA no-route is E2E-only. | `SRV-022`, `SRV-031`, `WAL-007`, `WAL-029`, `WAL-032`, `WAL-033`, `DAT-002` | `ACC-027`, `ACC-047`, `ACC-050` FULL suite / E2E disabled gate, `ACC-051`, `ACC-063` |
| `CAP-PKG-RP-SDK-003` | callback or response delivery | nonce, state, session and idempotency checks produce an explicit outcome | `SRV-022`, `WAL-029`, `WAL-030` | `ACC-047`, `ACC-048` |
| `CAP-PKG-RP-SDK-004` | successful verifier validation | validation report and minimum disclosed claims are handed to the RP application. FULL: AgeAtLeast18V1 findings are exposed separately, never converted to RP business success when holder/status is unresolved. | `SRV-022`, `WAL-033` | `ACC-047`, `ACC-051` |
| `CAP-PKG-RP-SDK-005` | SDK integration/conformance build | synthetic web/mobile examples expose secure headers, typed error UX and exact enabled/disabled profile verdicts | `GOV-004`, `SRV-022` | `ACC-036`, `ACC-047`, `ACC-048`, `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-RP-SDK-001` | Verifier client | calls transaction and response endpoints using pinned contracts | RP application process |
| `ELM-PKG-RP-SDK-002` | Request builder | constructs registered, minimized DCQL/request payloads | RP application process |
| `ELM-PKG-RP-SDK-003` | Session guard | enforces nonce, state, callback, expiry and idempotency checks | caller-supplied request guard constrained to 5 minutes/no backup; raw wallet response and decryption key never enter the SDK store |
| `ELM-PKG-RP-SDK-004` | Result mapper and examples | exposes validated minimal claims and safe integration patterns. FULL: typed proof result and no raw credential/proof or reusable digest in examples. | language package/examples |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | read | `PKG-CONTRACTS` | `001`–`005` | unknown or incompatible contract digest blocks integration |
| `CTR-019` | read | `PKG-POLICY` | `002`, `004` | unknown policy model or applicability blocks request/result processing |
| `CTR-027` | bidirectional | remote verifier / RP instance | `001`–`004` | replay, invalid callback state, validation failure or outage returns a typed non-success |
| `CTR-033` | SYNTHETIC_FULL_V1 synthetic TS12; SYNTHETIC_E2E_V1 disabled | `SVC-VERIFIER`, `ADP-SCA` and authorised payment RP | `002`, `003`, `004` FULL; E2E negative gate | E2E invocation rejects before call/session/state. FULL DEC-030 synthetic-ts12-sca-v1 uses separate internal ASPSP/payment-RP actors, four pinned schemas and original signed type-separated PSP status; invalid category/type/schema/policy/signature/encryption, altered payload, duplicate jti, wrong holder/request/factor binding or stale/unknown status fails closed. SCA authentication is separate from simulated PSP/payment outcome; real authority remains promotion-gated. |

Proximity verifier applications use a separate ISO 18013-5 boundary.
Certificate signing remains in an RP-controlled `EXT-HSM-KMS` or approved secure
keystore, never in the SDK. Intermediaries must expose their legal
RP/transaction boundary explicitly; neither external dependency is presented as
an SDK-owned controlled contract here.

## State, data and trust

The SDK processes transaction state and the claims deliberately returned to the
RP application. It provides no analytics path and persists nothing by default.
Trust anchors, certificate references and registered policies are configuration
inputs with exact version/freshness requirements.

For `SYNTHETIC_E2E_V1`, the caller-supplied guard store must expire the request
after 5 minutes and is excluded from backup. The encrypted raw wallet response
and one-time decryption key remain solely in `SVC-VERIFIER`, delete after parse
and within 15 minutes, and never enter SDK or RP-application storage. The SDK
accepts only the minimised result, deletes its transient delivery copy after
committed one-time delivery and within 15 minutes, and participates in the exact
24-hour replay guard without creating a separate cross-session identifier. It
rejects a caller integration that cannot provide these semantics.

## Security, privacy and failure handling

Unregistered purpose/attribute, invalid callback state, replay, validation
failure, expired transaction and verifier outage are explicit typed errors. The
SDK never returns unvalidated claims as successful domain data.

## Deployment and operations

Published as signed, semantically versioned language packages with an SBOM,
compatibility matrix and minimum/blocked versions. Examples use synthetic data
and non-production keys.

## Verification and traceability

Consumer contract, replay/mix-up, request-minimisation, response validation,
version compatibility and no-secret/no-telemetry tests are required across
supported runtimes.

Primary coverage: `GOV-004`, `WAL-029`, `WAL-030`, `WAL-032`, `WAL-033`,
`DAT-002`, `SRV-022`, `SRV-031`, `ACC-036`, `ACC-047`, `ACC-048`,
`ACC-050`, `ACC-051`, `ACC-063`, `ACC-064`, `J-15`, `J-16`,
`J-17`, `J-23`, `CTR-027` and `CTR-033`.

## Decisions, risks and deviations

- `SELECTED`: the project-owned RP SDK is a generated, framework-neutral
  TypeScript/npm package; React is used only by examples and project web apps,
  not as an SDK dependency. Exact Node/npm/TypeScript pins follow the canonical
  technology baseline and native lockfile.
- `SELECTED — SYNTHETIC_E2E_V1`: the `CTR-027` session-store contract has the
  exact 5-minute request, 15-minute raw/result, one-time deletion, 24-hour replay
  and no-backup rules above. Device-local proximity remains an `APP-VERIFIER`
  boundary and is not silently persisted by the SDK.
- `OPEN — PROMOTION ONLY`: minimum supported production consumer versions,
  additional RP session profiles and any expanded proximity integration require
  release-specific approval.
- Risk: examples or generated clients can lag controlled contracts; digest and
  compatibility checks remain mandatory release gates.

## Upstream references

- [Verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint)
- [Verifier web UI](../../upstream/eu-digital-identity-wallet/eudi-web-verifier)
- [Booking RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-booking-service-demo)
- [Recruitment RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-recruitment-service-demo)

## SYNTHETIC_FULL_V1 contract scope

`DEC-030` и [FULL contracts](../architecture/synthetic-full-v1.md) задават
изпълнимия synthetic subset на горните future/no-route rows. Parent E2E
restrictions остават E2E-only за приетите additions; всяка друга disabled
capability и qualified/representation branch остава без entry point.
Exact source/native/profile/circuit/wire locks и applicable negative tests
предхождат feature admission; human demo, automated smoke и web axe са
задължителни по [quality gates](../delivery/quality-gates.md).
