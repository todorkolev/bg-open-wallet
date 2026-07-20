# APP-SELFCARE — User Self-Service Portal

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | web application / project-owned |
| Target path / work package | `apps/selfcare-portal/` / `WP-80` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-13`, `Q-14`, `Q-16`, `Q-29` |
| Primary contracts | planned `CTR-024`, `CTR-042` |

## Purpose and boundary

`APP-SELFCARE` е канал, независим от конкретен Wallet Unit, за account recovery,
unit listing, lost-device report, hold/revocation initiation, notices, support
case navigation and controller-scoped privacy-right request/receipt routing.

- **Owns:** accessible self-service UX, short-lived session state and local view
  of controller-specific receipts.
- **Does not own:** identity proofing, lifecycle decisions, revocation execution,
  notification delivery, credential/history storage or authority decisions.
- **Invariant:** portal session authentication is independent of a lost/revoked
  unit and cannot expose credentials, presentation history or reusable unit keys.
  It never joins controller results into a central data-subject/activity dossier.

```mermaid
flowchart LR
    User[Registered user] --> SELF[APP-SELFCARE]
    SELF -->|CTR-024| WP[SVC-WP]
    SELF -->|CTR-042| RIGHTS[Accountable controller endpoints]
    SELF -->|CTR-016| SUPPORT[ADP-SUPPORT]
    WP -->|CTR-015| NOTIF[ADP-NOTIF]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-SELFCARE-001` | independent account authentication or recovery-method lifecycle action | short-lived, risk-evaluated portal session and authoritative enrollment/change receipt without relying on the Wallet Unit | `WAL-001`, `WAL-010`, `SRV-005`, `SRV-029` | `ACC-001`, `ACC-008`, `ACC-038`, `ACC-055` |
| `CAP-APP-SELFCARE-002` | unit list/lost-device action | authoritative unit status is shown; accepted action returns a receipt, not a guessed state | `WAL-010`, `SRV-005`, `SRV-017`, `SRV-029` | `ACC-008`, `ACC-044`, `ACC-055` |
| `CAP-APP-SELFCARE-003` | recovery/support navigation | user receives approved recovery, migration and support routes | `WAL-023`, `WAL-024`, `SRV-029`, `OPS-001` | `ACC-022`, `ACC-023`, `ACC-043`, `ACC-055` |
| `CAP-APP-SELFCARE-004` | notice, controller-scoped rights request or receipt view | payload-minimised notices and per-controller request/disposition receipts are shown under approved retention without collecting returned data or activity history | `SRV-017`, `SRV-033`, `DAT-001` | `ACC-013`, `ACC-042`, `ACC-044`, `ACC-062`, `ACC-068`, `ACC-069` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-SELFCARE-001` | Web UX | accessible bilingual recovery/lifecycle screens | browser application |
| `ELM-APP-SELFCARE-002` | Session/BFF boundary | CSRF/session/rate-limit enforcement and per-controller routing without broad API/data aggregation | short-lived server-side session; no credential, returned-rights or presentation payload |
| `ELM-APP-SELFCARE-003` | Receipt viewer | shows signed/authoritative lifecycle, notice and controller-specific rights references | minimum metadata with separate one-time namespace per controller |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-024` | bidirectional | `SVC-WP` | `001`, `002` | timeout/ambiguity leaves enrollment/action pending; replay, wrong-account, factor-unavailable and rate-limit fail closed; portal never invents enrollment, recovery or revocation success |
| `CTR-015` | read/indirect | `ADP-NOTIF` | `004` | delivery failure is distinct from lifecycle result |
| `CTR-016` | outbound | `ADP-SUPPORT` | `003` | payload minimisation and explicit attachment selection/authorization |
| `CTR-042` | bidirectional/handoff | each accountable controller endpoint under signed policy | `004` | intake remains available without wallet/account; verification before disclosure/mutation and scope are controller-specific and risk-proportionate; hand-off/accepted/partial/retained/processor-pending/completed remain distinct and returned data is never cached by the portal |
| `CTR-035` | workload only | `OPS-IAM` | all | missing BFF workload authority denies service access; this is not holder authentication |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| holder portal session | D3 | approved session store | short-lived account/recovery profile `OPEN` | wallet-user policy/identity owned by `SVC-WP`; encryption keys via `OPS-KEYS` |
| lifecycle action receipt | D2–D3 | source service; portal cache optional | lifecycle/audit policy | signed or authenticated service response |
| support case reference | D2–D3 | support boundary | approved support retention | opaque reference only |
| privacy-right request/disposition receipt | D2–D3 | source controller; optional portal index | controller policy and short portal TTL | per-controller one-time handle; no returned data or cross-controller search key |

## Security, privacy and failure handling

- Strong recovery authentication, anti-enumeration, CSRF, phishing-resistant
  privileged actions, rate limits and four-eyes backend controls are mandatory.
- Portal must not become a central wallet-content or presentation-history store.
- BFF endpoints cannot query multiple controller stores by a reusable person key;
  each request uses a purpose-bound handle and controller-specific,
  risk-proportionate verification only before disclosure or mutation. An
  account/wallet-independent published intake remains available; browser
  storage, analytics and referrer headers contain no account,
  unit, right scope or receipt identifier.
- A rights request never reuses `OPS-IAM` identity or support-case identity as a
  wallet-user master key. Partial/retained states expose only the controlled
  reason/scope/expiry and no hidden processor payload.
- `SRV-029` controls the component boundary; the exact account-recovery,
  authentication and degraded-mode profiles remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| static web UI plus BFF/session boundary | public internet | multi-instance; zone-redundant | recovery availability target `OPEN` | only permitted session/receipt data; key-aware rotation |

## Verification and traceability

Controlled coverage includes `SRV-029`, `SRV-033`, `CTR-024`, `CTR-042`, `J-27`,
`ACC-001`, `ACC-008`,
`ACC-013`, `ACC-023`, `ACC-035`, `ACC-038`, `ACC-040`, `ACC-041`,
`ACC-043`, `ACC-044`, `ACC-055`, `ACC-062`, `ACC-068` and `ACC-069`; the
end-to-end view is `J-21` and `J-27`.
Profile-specific child controls remain `OPEN`.

## Decisions, risks and deviations

- `OPEN` under Q-29: recovery assurance/methods, bootstrap/change/loss ceremony,
  session/retention profile,
  accessibility targets, permitted notice history and per-controller rights
  authentication/routes/receipt retention.
- Q-13 continues to gate multi-unit semantics; the portal does not decide them.
