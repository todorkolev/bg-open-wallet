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
| `CAP-PKG-RP-SDK-001` | RP starts or polls a remote, browser or proximity verifier transaction | typed initialisation, engagement, status and response result is returned without adding per-use wallet/issuer/registry/status calls | `SRV-022`, `WAL-004`, `WAL-029`, `WAL-030`, `DAT-002` | `ACC-006`, `ACC-007`, `ACC-047`, `ACC-048`, `ACC-064` |
| `CAP-PKG-RP-SDK-002` | approved registered purpose, attribute, pseudonym or payment-SCA request | minimised DCQL/request is constructed without stable cross-RP SDK metadata; TS12 branch carries SCA category/type metadata, disclosure policy, signed/JAR-encrypted request and declared transaction schema and verifies the holder-bound KB-JWT result | `SRV-022`, `SRV-031`, `WAL-007`, `WAL-029`, `WAL-032`, `WAL-033`, `DAT-002` | `ACC-027`, `ACC-047`, `ACC-050`, `ACC-051`, `ACC-063` |
| `CAP-PKG-RP-SDK-003` | callback or response delivery | nonce, state, session and idempotency checks produce an explicit outcome | `SRV-022`, `WAL-029`, `WAL-030` | `ACC-047`, `ACC-048` |
| `CAP-PKG-RP-SDK-004` | successful verifier validation | validation report and minimum disclosed claims are handed to the RP application | `SRV-022`, `WAL-033` | `ACC-047`, `ACC-051` |
| `CAP-PKG-RP-SDK-005` | SDK integration/conformance build | synthetic web/mobile examples expose secure headers, typed error UX and exact enabled/disabled profile verdicts | `GOV-004`, `SRV-022` | `ACC-036`, `ACC-047`, `ACC-048`, `ACC-050` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-PKG-RP-SDK-001` | Verifier client | calls transaction and response endpoints using pinned contracts | RP application process |
| `ELM-PKG-RP-SDK-002` | Request builder | constructs registered, minimized DCQL/request payloads | RP application process |
| `ELM-PKG-RP-SDK-003` | Session guard | enforces nonce, state, callback and idempotency checks | caller-supplied session store |
| `ELM-PKG-RP-SDK-004` | Result mapper and examples | exposes validated minimal claims and safe integration patterns | language package/examples |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-018` | read | `PKG-CONTRACTS` | `001`–`005` | unknown or incompatible contract digest blocks integration |
| `CTR-019` | read | `PKG-POLICY` | `002`, `004` | unknown policy model or applicability blocks request/result processing |
| `CTR-027` | bidirectional | remote verifier / RP instance | `001`–`004` | replay, invalid callback state, validation failure or outage returns a typed non-success |
| `CTR-033` | bidirectional | `SVC-VERIFIER`, `ADP-SCA` and authorised payment RP | `002`, `003`, `004` | invalid category/type/schema/request or KB-JWT binding fails closed; SCA result is not payment acceptance |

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
- `OPEN`: minimum supported consumer versions, RP session-store contract and
  proximity-integration boundary require release-specific approval.
- Risk: examples or generated clients can lag controlled contracts; digest and
  compatibility checks remain mandatory release gates.

## Upstream references

- [Verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint)
- [Verifier web UI](../../upstream/eu-digital-identity-wallet/eudi-web-verifier)
- [Booking RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-booking-service-demo)
- [Recruitment RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-recruitment-service-demo)
