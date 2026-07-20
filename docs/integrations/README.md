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
| `EXT-DEVICE` | [Device, OS and secure subsystems](ext-device.md) | `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-WP`, `SVC-WUS` | `CTR-043` remains `BLOCKED`; wallet branch needs Q-04 and iOS-specific Q-23, verifier-reader branch needs Q-10 plus an approved reader profile; exact profiles remain `OPEN`; `CTR-001`/`CTR-025` are internal only |
| `EXT-DISTRIBUTION` | [Mobile distribution and update channels](ext-distribution.md) | `APP-AND`, `APP-IOS`, `OPS-PLATFORM`, `OPS-KEYS`, `OPS-EVIDENCE` | `CTR-021`, `CTR-036`, `CTR-038`; distribution contract `OPEN` |
| `EXT-IDPROOF` | [LoA High identity-proofing authority](ext-idproof.md) | `ADP-IDPROOF`, `SVC-PID`, `SVC-ATTEST` | external boundary `CTR-029`; internal normalized result `CTR-004` |
| `EXT-AUTH-SOURCE` | [Authentic sources](ext-auth-source.md) | `ADP-REG`, `SVC-PID`, `SVC-ATTEST`, `ADP-MATCH` | `CTR-003`, `CTR-032` |
| `EXT-RP` | [Relying parties and intermediaries](ext-rp.md) | `APP-AND`, `APP-IOS`, `SVC-RPREG`, `SVC-VERIFIER`, `APP-VERIFIER`, `PKG-RP-SDK`, `SVC-INCIDENT`, `SVC-WP`, `ADP-INCIDENT-NOTIF` | `CTR-005`, `CTR-008`, `CTR-022`, `CTR-023`, `CTR-027` |
| `EXT-RP-ACCESS-CA` | [RP Access-Certificate Provider](ext-rp-access-ca.md) | `ADP-RP-ACCESS-CA`, `SVC-RPREG` | `CTR-006` |
| `EXT-RP-REGCERT-CA` | [Registration-Certificate Provider](ext-rp-regcert-ca.md) | `ADP-RP-REGCERT-CA`, `SVC-RPREG` | `CTR-007` |
| `EXT-ATTEST-ISSUER` | [External attestation issuer](ext-attest-issuer.md) | `APP-AND`, `APP-IOS`, `SVC-CATALOG`, `SVC-TRUST` | `CTR-039`; external lifecycle/status stays issuer-owned and is consumed by the wallet under the pinned issuer profile |
| `EXT-QTSP` | [QTSP/QESRC/SAM/rQSCD and qualified preservation](ext-qtsp.md) | direct boundary `ADP-QTSP`; internal `CTR-041` participants `SVC-VAL`, `OPS-EVIDENCE`; wallet consumers `APP-AND`, `APP-IOS` | `CTR-012`, `CTR-041`; no direct validator/evidence-store provider egress |
| `EXT-PAYMENT` | [Payment and SCA ecosystem](ext-payment.md) | `ADP-SCA`, `APP-AND`, `APP-IOS`, `PKG-RP-SDK`, `SVC-VERIFIER` | `CTR-033` |
| `EXT-NOTIFY` | [Notification provider](ext-notify.md) | `ADP-NOTIF`, `ADP-INCIDENT-NOTIF`, `SVC-WP`, `APP-AND`, `APP-IOS`, `SVC-INCIDENT` | `CTR-015`, `CTR-022`; originating authority is message-class specific |
| `EXT-SUPPORT` | [Support and case-management system](ext-support.md) | `ADP-SUPPORT`, `APP-SELFCARE`, `SVC-INCIDENT` | `CTR-016` |
| `EXT-CIRAS-SPOC` | [CIRAS, Commission and national SPOC](ext-ciras-spoc.md) | `ADP-INCIDENT-NOTIF`, `SVC-INCIDENT` | `CTR-022` |
| `EXT-DPA` | [Competent data-protection authority](ext-dpa.md) | `APP-AND`, `APP-IOS`, `SVC-RPREG` | `CTR-017` |
| `EXT-EU-TRUST` | [EU trust and status infrastructure](ext-eu-trust.md) | direct boundary source-ingestion workers of `SVC-TRUST`, and where applicable `SVC-CATALOG`; other component workloads consume internal projections | external ingestion `CTR-009`, `CTR-031`; project status `CTR-010` does not cross this boundary |
| `EXT-TS2` | [Commission TS2 notification system](ext-ts2.md) | `ADP-PROVIDER-NOTIF`, `SVC-PREG` | `CTR-030` |
| `EXT-TS11` | [Attribute and attestation catalogues](ext-ts11.md) | direct boundary `SVC-CATALOG` source-ingestion worker; internal consumers `APP-AND`, `APP-IOS`, `SVC-PID`, `SVC-ATTEST`, `SVC-VERIFIER`, `SVC-RPREG`, `SVC-PREG`, `SVC-TRUST`, `SVC-VAL` | `CTR-031`; consumers must not bypass `SVC-CATALOG` |
| `EXT-CAB-SUPERVISOR` | [CAB and supervisory authorities](ext-cab-supervisor.md) | `OPS-EVIDENCE`, `SVC-PREG`, `SVC-TRUST` | certification/supervision evidence contract `OPEN` |
| `EXT-EUDI-WALLET` | [Independent EUDI Wallet implementations](ext-eudi-wallet.md) | `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-VERIFIER` | W2W/cross-wallet profile contract `OPEN` |
| `EXT-HSM-KMS` | [External HSM/KMS/secret services](ext-hsm-kms.md) | `OPS-KEYS` and all key-bearing components | `CTR-036` |

## Integration dossier rules

Всеки dossier определя authority/ownership, onboarding, trust inputs, exchanged
data, outage behaviour, required evidence and exit strategy. Production
enablement изисква named owner, approved contract/profile, controller/processor
map, security/privacy review, test tenant, incident contacts and exercised
degradation/exit path. Upstream reference implementation никога не замества
договор, institutional mandate, certification или production assurance.

За onboarding-related `EXT-DEVICE`, `EXT-IDPROOF` и `EXT-AUTH-SOURCE`
admission общият versioned provider package, portable scenario suite и
synthetic→sandbox→production promotion rules са дефинирани еднократно в
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md#provider-integration-package).
Dossier-ите остават authoritative за всяка external boundary; delivery plan-ът
не избира provider и не отслабва governing Q/contract gates.
