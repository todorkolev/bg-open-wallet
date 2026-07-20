# SVC-STATUS — Status Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | status publication/read service / project-owned multi-issuer boundary |
| Target path / work package | `services/status-service/` / `WP-60` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-07`, `Q-14`, `Q-15`, `Q-22` |
| Primary contract | `CTR-010`; authority-profile input `CTR-009`; verifier dependency `CTR-028` |

## Purpose and boundary

`SVC-STATUS` publishes signed, cacheable/bulk privacy-preserving validity,
revocation or lifecycle artefacts for approved Wallet Unit, WIA/KA, PID,
attestation and provider profiles without a stable subject/credential lookup API
or presentation-triggered client event.

- **Owns:** status projection/read mechanics and profile-specific privacy controls.
- **Does not own:** semantic revocation decisions, issuer/unit lifecycle,
  certificate status or trust/validation decisions.
- **Invariant:** each status namespace has an explicit semantic owner/profile,
  anonymity-set/encoding and refresh contract; a
  generic response cannot conflate Wallet Unit, PID, attestation and provider
  status. `SVC-WUS` may return delegated work to `SVC-WP`, but never publishes
  authoritative Wallet Unit status directly.

```mermaid
flowchart LR
    WP[SVC-WP] -->|CTR-010| STATUS[SVC-STATUS]
    PID[SVC-PID] -->|CTR-010| STATUS
    ATT[SVC-ATTEST] -->|CTR-010| STATUS
    PREG[SVC-PREG] -->|CTR-010| STATUS
    TRUST[SVC-TRUST] -->|CTR-009 authority profile| STATUS
    STATUS -->|CTR-010 read| Wallet[Wallet apps]
    VER[SVC-VERIFIER] -->|CTR-028 read| STATUS
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-STATUS-001` | authorized unit/PID/attestation/provider semantic-owner update | idempotent profile/namespace-specific status version is published | `SRV-010`, `SRV-016`, `SRV-017`, `SRV-020`, `SRV-021`, `SRV-024` | `ACC-005`, `ACC-032`, `ACC-033`, `ACC-039`, `ACC-044`, `ACC-046`, `ACC-052` |
| `CAP-SVC-STATUS-002` | use-independent signed artefact/cache refresh or constrained verifier read | valid/revoked/suspended/withdrawn/unknown/stale result from the exact namespace without stable subject/credential identifier, enumeration or activity oracle | `SRV-010`, `SRV-016`, `SRV-022`, `SRV-024`, `DAT-001`, `DAT-002` | `ACC-013`, `ACC-030`, `ACC-032`, `ACC-039`, `ACC-042`, `ACC-046`, `ACC-047`, `ACC-052`, `ACC-064` |
| `CAP-SVC-STATUS-003` | WIA/KA horizon check | status remains available for the pinned minimum horizon | `SRV-020` | `ACC-039` |
| `CAP-SVC-STATUS-004` | owner/profile conflict or stale source | explicit failure/freshness state and security audit; no guessed status | `SRV-010`, `SEC-001` | `ACC-030`, `ACC-035` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-STATUS-001` | Owner publish API | authenticated, idempotent status updates | protected write API |
| `ELM-SVC-STATUS-002` | Namespace/profile engine | unit/PID/attestation/provider separation and privacy encoding | signed configuration |
| `ELM-SVC-STATUS-003` | Compact/bulk status store | read-optimized versions/history and anonymity-set artefacts as required | no subject/credential index or per-client activity record |
| `ELM-SVC-STATUS-004` | Public distribution/read API | signed cacheable artefact plus uniform bounded freshness/error semantics | CDN/cache compatible; no cookie, client ID or per-request unique payload marker |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-010` | publish/distribute/read | authoritative `SVC-WP`, `SVC-PID`, `SVC-ATTEST`, `SVC-PREG` owners and approved consumers | all | owner/profile mismatch rejected; unknown/stale explicit; signed cache/bulk refresh is independent of presentation/use; delegated `SVC-WUS` result cannot publish or advance authoritative status |
| `CTR-009` | read | `SVC-TRUST` | `001`, `004` | missing/stale authority or scheme profile blocks the affected status namespace; trust input never changes the semantic owner's lifecycle state |
| `CTR-028` | read | `SVC-VERIFIER`; `APP-VERIFIER` only for approved exact-version signed cache/local-projection reads | `002`, `004` | timeout, stale cache or invalid offline profile cannot become valid/online-fresh; no direct use-triggered callback or fallback fetch |
| `CTR-035`, `CTR-036` | bidirectional | `OPS-IAM`, `OPS-KEYS` | `001`, `002` | unauthorized update/signing failure blocks publication |
| `CTR-037` | outbound | `OPS-OBS` | `004` | only thresholded aggregate/allowlisted publish health; no query key, IP/UA/TLS fingerprint, cache client or subject probe is propagated |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| compact status/version | D2–D3 profile dependent | status store/cache | WIA/KA minimum horizon and issuer policies | semantic owner plus service signer |
| owner update audit | D2–D3 | audit/evidence boundary | approved audit policy | workload identity |
| profile/namespace config | D1–D2 | signed configuration | baseline lifecycle | release/profile signer |

## Security, privacy and failure handling

- Prevent subject enumeration, stable cross-credential correlation, differential
  responses/size/timing, unauthorized owner updates, rollback and cache poisoning.
- Logging excludes query identifiers and edge/service metadata that reconstruct
  user/credential usage. Hop-local abuse-control state is short-lived, separated
  from status content and cannot become a durable client reputation/usage key.
- Core wallet/PID release uses prefetched signed cacheable/bulk artefacts.
  Direct wallet-to-external-status fetch, per-credential endpoint and
  presentation-triggered refresh are prohibited in every profile. A future
  namespace/profile may only define a different use-independent scheduled or
  batched prefetch/cache mechanism that passes network-observer/enumeration tests.
- Attestation and provider-status profiles remain `OPEN`; PID/unit semantics
  cannot be reused by assumption.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| publish API, status store and public read API | protected write/public read | multi-zone; cache/CDN compatible per privacy profile | freshness/read targets `OPEN` | version/history restore within approved RPO |

## Verification and traceability

Primary coverage: `SRV-010`, `SRV-016`, `SRV-017`, `SRV-020`, `DAT-001`, status
consumer/producer paths in `SRV-021`, `SRV-022`, `SRV-024`, `SRV-028`, and
`ACC-005`, `ACC-013`, `ACC-015`, `ACC-030`, `ACC-032`, `ACC-033`,
`ACC-035`, `ACC-039`, `ACC-041`, `ACC-043`, `ACC-044`, `ACC-046`,
`ACC-047`, `ACC-052`, `ACC-057`. Relevant views are `J-14`, `J-16`, `J-18`
and `J-20`. Additional gates use synthetic status populations to test
enumeration, response-size/timing differential, cache rollback and packet
captures proving that presentation never triggers a status request.

## Decisions, risks and deviations

- `OPEN`: exact status mechanisms per artefact, privacy/enumeration analysis,
  caching/freshness, attestation/provider namespaces and retention/history.
- Status service is not the semantic lifecycle owner.
