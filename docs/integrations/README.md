# External systems and institutional integrations

[← Architecture](../architecture/README.md) · [Wiki home](../README.md)

> **Status:** `DRAFT`

Този каталог описва системите и институционалните роли извън project-owned
component boundary. Страница тук е integration dossier, а не твърдение, че
проектът управлява, сертифицира или може едностранно да промени външната страна.

## Catalog

`Participating project components` включва direct adapter/caller-а и
материалните internal consumers на резултата; колоната не разрешава на
indirect consumer да заобиколи adapter-а. Само посоката в `Contract / gate` и
каноничния contract catalog определя кой действително пресича external
boundary. `OPEN` е explicit missing contract, а не разрешение за ad-hoc
integration.

| ID | Integration | Participating project components | Contract / gate |
|---|---|---|---|
| `EXT-DEVICE` | [Device, OS and secure subsystems](ext-device.md) | active `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-WP`; future `SVC-WUS` | `CTR-043` is `PLANNED` for the exact device/reader boundary. Active internal evidence uses `CTR-001`; `CTR-025` is immediate no-route until WUS promotion. Real certified WSCA/WSCD/platform roots remain G5/G6 evidence. |
| `EXT-DISTRIBUTION` | [Mobile distribution and update channels](ext-distribution.md) | `APP-AND`, `APP-IOS`, `OPS-PLATFORM`, `OPS-KEYS`, `OPS-EVIDENCE` | `CTR-021`, `CTR-036`, `CTR-038`; active profile is exact synthetic-only distribution: verified synthetic-signed APK via `adb`, deterministic digest-bound simulator `.app.tar` safely verified/extracted before `simctl`, and exact development/ad-hoc `.ipa` bytes on a qualified physical-device runner. One signed `.test` manifest binds the exact 21-row/20-family artifact set, minimum/blocked/compatible-rollback checks and no store/production claim; Play/App Store/TestFlight/production distribution remains Q-25 promotion-gated. |
| `EXT-IDPROOF` | [LoA High identity-proofing authority](ext-idproof.md) | `ADP-IDPROOF`, `SVC-PID`, `SVC-ATTEST` | external boundary `CTR-029`; internal normalized result `CTR-004` |
| `EXT-AUTH-SOURCE` | [Authentic sources](ext-auth-source.md) | active synthetic `ADP-REG`/`SVC-PID`; narrow PoA uses an internal grant; future `ADP-MATCH` and generic `SVC-ATTEST` | active `CTR-003`; `CTR-032` is future/immediate no-route with no matching process/credential/egress/state |
| `EXT-RP` | [Relying parties and intermediaries](ext-rp.md) | `APP-AND`, `APP-IOS`, `SVC-RPREG`, `SVC-VERIFIER`, `APP-VERIFIER`, `PKG-RP-SDK`, `SVC-INCIDENT`, `SVC-WP`, `ADP-INCIDENT-NOTIF` | `CTR-005`, `CTR-008`, `CTR-022`, `CTR-023`, `CTR-027` |
| `EXT-RP-ACCESS-CA` | [RP Access-Certificate Provider](ext-rp-access-ca.md) | `ADP-RP-ACCESS-CA`, `SVC-RPREG` | `CTR-006` |
| `EXT-RP-REGCERT-CA` | [Registration-Certificate Provider](ext-rp-regcert-ca.md) — future-only | future `ADP-RP-REGCERT-CA`, `SVC-RPREG`; active has schema/no-route fixture only | `CTR-007` blocked; no active endpoint/credential/egress/state |
| `EXT-ATTEST-ISSUER` | [External attestation issuer](ext-attest-issuer.md) — future-only | future `APP-AND`, `APP-IOS`, `SVC-CATALOG`, `SVC-TRUST`; active narrow PoA uses internal `CTR-026` without this boundary | `CTR-039` blocked/no-route; no active endpoint/credential/egress/state |
| `EXT-QTSP` | [QTSP/QESRC/SAM/rQSCD and qualified preservation](ext-qtsp.md) — future-only | future direct boundary `ADP-QTSP`; active has schema/no-route fixtures only | `CTR-012`, `CTR-041` blocked; no active adapter/process/endpoint/credential/egress/queue/state |
| `EXT-PAYMENT` | [Payment and SCA ecosystem](ext-payment.md) — future-only | future `ADP-SCA`, `APP-AND`, `APP-IOS`, `PKG-RP-SDK`, `SVC-VERIFIER`; active retains schema/no-route fixture only | `CTR-033`/external `CTR-039` reject before external call/wallet authorization; no active adapter/process/payment-RP endpoint/credential/egress/queue/state |
| `EXT-NOTIFY` | [Notification provider](ext-notify.md) — future production boundary, disabled in `SYNTHETIC_E2E_V1` | future participants: `ADP-NOTIF`, `ADP-INCIDENT-NOTIF`, `SVC-WP`, `APP-AND`, `APP-IOS`, `SVC-INCIDENT`; active lifecycle notice terminates internally at the `PKG-TESTKIT` isolated `.test` sink | future `CTR-015` external leg and `CTR-022` require promotion admission; active `CTR-015` has no external endpoint/credential/queue/fallback and uses `synthetic-notification-sink-v1` only |
| `EXT-SUPPORT` | [Support and case-management system](ext-support.md) — real boundary promotion-only | active `ADP-SUPPORT` synthetic `.test` sink; future external case platform | active `CTR-016` has no external/human delivery; future provider route requires admission |
| `EXT-CIRAS-SPOC` | [CIRAS, Commission and national SPOC](ext-ciras-spoc.md) — real boundary promotion-only | active `ADP-INCIDENT-NOTIF` synthetic institutional sink; future CIRAS/SPOC | active `CTR-022` prohibits external/human delivery and official ack claim |
| `EXT-DPA` | [Competent data-protection authority](ext-dpa.md) — real boundary promotion-only | active local TS8 generation and `PKG-TESTKIT` `.test` hand-off; future authority route | active `CTR-017` has no browser/e-mail/phone dispatch, DPA receipt or action claim |
| `EXT-EU-TRUST` | [EU trust and status infrastructure](ext-eu-trust.md) | future source-ingestion workers of `SVC-TRUST`/`SVC-CATALOG`; active `SVC-TRUST` consumes generated roots only and has no external worker | external ingestion promotion-only; active `CTR-009` is synthetic core publish/read and `CTR-031` is no-route |
| `EXT-TS2` | [Commission TS2 notification system](ext-ts2.md) — future-only | future `ADP-PROVIDER-NOTIF`, `SVC-PREG`; active has schemas/no-route fixture only | `CTR-030` blocked; no active endpoint/credential/egress/queue/state |
| `EXT-TS11` | [Attribute and attestation catalogues](ext-ts11.md) — future-only | future `SVC-CATALOG` source worker/consumers; active uses unsigned release-bound local PID/RP manifest only | `CTR-031` no-route; no active service/worker/endpoint/credential/egress/cache/state |
| `EXT-CAB-SUPERVISOR` | [CAB and supervisory authorities](ext-cab-supervisor.md) — promotion-only | active local synthetic evidence only; future `OPS-EVIDENCE`, `SVC-PREG`, `SVC-TRUST` external exchange | no active assessment/submission/receipt; certification/supervision evidence contract `OPEN` |
| `EXT-EUDI-WALLET` | [Independent EUDI Wallet implementations](ext-eudi-wallet.md) — future-only peer route | future `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-VERIFIER`; active testkit interoperability fixtures only | `CAP-029`/W2W no-route; cross-wallet profile contract `OPEN` |
| `EXT-HSM-KMS` | [External HSM/KMS/secret services](ext-hsm-kms.md) — production promotion-only | active typed `OPS-KEYS` brokers are the sole general cryptographic direct callers for isolated local non-seal SoftHSM2 tokens, except that pinned Nginx/OpenSSL3 may read/sign only with the isolated single-key `transport-tls-edge-signer` for TLS 1.3 `CertificateVerify`. Applications/wrappers/ordinary one-shot jobs have opaque SPIFFE-mTLS operations only; active SPIRE uses the broker and direct SPIRE CA PKCS#11 is production-only. The separate bootstrap exception is a minimized seal-token initializer and the pinned OpenBao plugin accessing only `openbao-seal` through a manager-generated 256-bit PIN in a read-only `0600` tmpfs Compose secret for cold start/same-run restart. OpenBao protects non-seal PINs for exact brokers and delivers the distinct edge PIN only to that edge process as a `0600` tmpfs secret; token escape rejects and seal-PIN loss rebuilds the whole run without fallback. Future external provider is promotion-only | active `CTR-036` does not cross an external HSM/KMS boundary |

## Integration dossier rules

Всеки dossier определя authority/ownership, onboarding, trust inputs, exchanged
data, outage behaviour, required evidence and exit strategy. Production
enablement изисква named owner, approved contract/profile, controller/processor
map, security/privacy review, test tenant, incident contacts and exercised
degradation/exit path. Upstream reference implementation никога не замества
договор, institutional mandate, certification или production assurance.

The active synthetic notification sink is deliberately absent from this
external-system catalog: it is a project-owned `PKG-TESTKIT` role, not an
admitted `EXT-NOTIFY` provider. A successful `.test` receipt is test evidence
only and cannot be relabelled as external or human delivery.

За onboarding-related `EXT-DEVICE`, `EXT-IDPROOF` и `EXT-AUTH-SOURCE`
admission общият versioned provider package, portable scenario suite и
synthetic→sandbox→production promotion rules са дефинирани еднократно в
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md#provider-integration-package).
Dossier-ите остават authoritative за всяка external boundary; delivery plan-ът
не избира provider и не отслабва governing Q/contract gates.
