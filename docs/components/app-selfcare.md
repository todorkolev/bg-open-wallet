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
    WP -->|active CTR-015| NOTIF["PKG-TESTKIT synthetic .test sink"]
    WP -. future CTR-015 external leg .-> FNOTIF[ADP-NOTIF]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-SELFCARE-001` | independent WebAuthn enrollment/authentication or recovery-method lifecycle action; FULL activation seed or dev-only enrollment | short-lived, risk-evaluated portal session and authoritative enrollment/change receipt without relying on the Wallet Unit | `WAL-001`, `WAL-010`, `SRV-005`, `SRV-029` | `ACC-001`, `ACC-008`, `ACC-038`, `ACC-055` |
| `CAP-APP-SELFCARE-002` | unit list/lost-device action | authoritative unit status is shown; accepted action returns a receipt, not a guessed state | `WAL-010`, `SRV-005`, `SRV-017`, `SRV-029` | `ACC-008`, `ACC-044`, `ACC-055` |
| `CAP-APP-SELFCARE-003` | recovery/support navigation | active user receives approved recovery/support routes; migration route is absent in E2E; FULL uses the accepted `DEC-027` synthetic profile | `WAL-023`, `WAL-024`, `SRV-029`, `OPS-001` | `ACC-022`, `ACC-023`, `ACC-043`, `ACC-055` |
| `CAP-APP-SELFCARE-004` | notice, controller-scoped rights request or receipt view | payload-minimised notices and per-controller request/disposition receipts are shown under approved retention without collecting returned data or activity history | `SRV-017`, `SRV-033`, `DAT-001` | `ACC-013`, `ACC-042`, `ACC-044`, `ACC-062`, `ACC-068`, `ACC-069` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-SELFCARE-001` | Web UX | accessible bilingual recovery/lifecycle screens | browser application |
| `ELM-APP-SELFCARE-002` | Session/BFF boundary | CSRF/session/rate-limit enforcement and per-controller routing without broad API/data aggregation | short-lived server-side session; no credential, returned-rights or presentation payload |
| `ELM-APP-SELFCARE-003` | Receipt viewer | shows signed/authoritative lifecycle, notice and controller-specific rights references | minimum metadata with separate one-time namespace per controller |
| `ELM-APP-SELFCARE-004` | FULL WebAuthn enrollment | activation-bound seed receipt or dev-only authenticated enrollment; one-use challenge, RP/origin/user-verification binding and independent recovery factor | SVC-WP credential public-key record; no factor private key or workforce identity |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-024` | bidirectional | `SVC-WP` | `001`, `002` | timeout/ambiguity leaves enrollment/action pending; replay, wrong-account, factor-unavailable and rate-limit fail closed; portal never invents enrollment, recovery or revocation success |
| `CTR-015` | read/indirect | active `PKG-TESTKIT` synthetic `.test` mailbox sink; future `ADP-NOTIF` | `004` | synthetic receipt is not human delivery; failure is distinct from the already committed lifecycle result; no adapter process or external provider route exists in the active profile |
| `CTR-016` | outbound | `ADP-SUPPORT` | `003` | payload minimisation and explicit attachment selection/authorization |
| `CTR-042` | bidirectional/handoff | each accountable controller endpoint under signed policy | `004` | intake remains available without wallet/account; verification before disclosure/mutation and scope are controller-specific and risk-proportionate; hand-off/accepted/partial/retained/processor-pending/completed remain distinct and returned data is never cached by the portal |
| `CTR-035` | workload only | `OPS-IAM` | all | missing BFF workload authority denies service access; this is not holder authentication |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| holder portal session | D3 | approved session store | 15 минути; WebAuthn challenge 5 минути; no backup/archive/snapshot | wallet-user policy/identity owned by `SVC-WP`; encryption keys via `OPS-KEYS` |
| lifecycle action receipt | D2–D3 | source service; portal cache optional | until environment teardown, максимум 30 дни; purge до 24 часа; no backup/archive/snapshot | signed or authenticated service response |
| synthetic notice payload/receipt view | D2 synthetic | isolated `.test` sink / optional ephemeral portal view | payload до 24 часа; minimum receipt metadata 30 дни; no backup | run-scoped one-time reference only |
| support case reference | D2–D3 | synthetic support boundary | until environment teardown, максимум 30 дни; purge до 24 часа; no backup; real support schedule is promotion-only | opaque reference only |
| privacy-right request/disposition receipt | D2–D3 | synthetic source controller; optional portal index | until environment teardown, максимум 30 дни; purge до 24 часа; no backup; real controller schedule is promotion-only | per-controller one-time handle; no returned data or cross-controller search key |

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
- `SRV-029` controls the component boundary; `DEC-029` selects independent
  WebAuthn Level 2 with RP ID `selfcare.bg-open-wallet.test`, sole origin
  `https://selfcare.bg-open-wallet.test`, discoverable credential, required
  user verification, ES256, `attestation: none`, single-use 256-bit challenge
  and 5-minute challenge/15-minute session TTL. Five failed account assertions
  per 15 minutes cause a 30-minute lockout; the source limit is 20 attempts per
  15 minutes and all responses are anti-enumeration. Production authenticator
  classes/attestation and degraded-mode admission remain promotion work.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| static web UI plus BFF/session boundary | isolated synthetic public route | multi-instance; zone-redundant target | exact WebAuthn challenge/session/rate-limit health; production availability target remains promotion work | 15-minute session only; application-domain backup prohibited; environment teardown ≤30 дни/purge ≤24 часа |

## Verification and traceability

Controlled coverage includes `SRV-029`, `SRV-033`, `CTR-024`, `CTR-042`, `J-27`,
`ACC-001`, `ACC-008`,
`ACC-013`, `ACC-023`, `ACC-035`, `ACC-038`, `ACC-040`, `ACC-041`,
`ACC-043`, `ACC-044`, `ACC-055`, `ACC-062`, `ACC-068` and `ACC-069`; the
end-to-end view is `J-21` and `J-27`. Active WebAuthn profile child controls are
fixed by `DEC-029`; their schema/test materialisation is normal G1/G2 work, not
an unresolved design question.

## Decisions, risks and deviations

- `DEC-029` decides the active bootstrap/change/loss ceremony, exact WebAuthn
  parameters, one-unit replacement and isolated synthetic notification sink.
  Production authenticator/attestation, real institutional notices and
  per-controller real-data rights routes/retention remain admission work.
- `DEC-013` selects two independent units for FULL; E2E retains the single-unit rule. The portal displays authoritative inventory and cannot infer state.

## SYNTHETIC_FULL_V1 enrollment and mailbox

FULL uses the existing `DEC-029` WebAuthn parameters and `CTR-024` owner.
Activation may seed only a verified enrollment receipt/public credential
reference; it never seeds an authenticator private key. Alternatively a
dev-only enrollment endpoint is available only on the explicit isolated
FULL deployment, with account/activation binding, fresh one-time challenge,
required user verification, CSRF/origin/RP-ID checks and no arbitrary-account
registration. It is absent from production and is not an authentication
bypass. Replay, wrong origin/account and cancelled enrollment leave the
unit non-operational. Independent passkey access survives loss of the unit.

`CTR-015` read views link to the PKG-TESTKIT receiver/viewer at
`mailbox.bg-open-wallet.test`, protected by its one-time challenge; no
mailbox possession alone completes recovery. Human demo plus smoke covers
enroll→activate→lost-unit notice→recovery, two-unit listing/revocation and
DEC-027 migration. Axe remains mandatory.
