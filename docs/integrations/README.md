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
| `EXT-DEVICE` | [Device, OS and secure subsystems](ext-device.md) | `APP-AND`, `APP-IOS`, `SVC-WUS` | `CTR-001`, `CTR-025`; Q-04/Q-23 assurance profile |
| `EXT-DISTRIBUTION` | [Mobile distribution and update channels](ext-distribution.md) | `APP-AND`, `APP-IOS`, `OPS-PLATFORM`, `OPS-KEYS`, `OPS-EVIDENCE` | `CTR-021`, `CTR-036`, `CTR-038`; distribution contract `OPEN` |
| `EXT-IDPROOF` | [LoA High identity-proofing authority](ext-idproof.md) | `ADP-IDPROOF`, `SVC-PID`, `SVC-ATTEST` | external boundary `CTR-029`; internal normalized result `CTR-004` |
| `EXT-AUTH-SOURCE` | [Authentic sources](ext-auth-source.md) | `ADP-REG`, `SVC-PID`, `SVC-ATTEST`, `ADP-MATCH` | `CTR-003`, `CTR-032` |
| `EXT-RP` | [Relying parties and intermediaries](ext-rp.md) | `SVC-RPREG`, `SVC-VERIFIER`, `APP-VERIFIER`, `PKG-RP-SDK` | `CTR-005`, `CTR-008`, `CTR-022`, `CTR-023`, `CTR-027` |
| `EXT-RP-ACCESS-CA` | [RP Access-Certificate Provider](ext-rp-access-ca.md) | `ADP-RP-ACCESS-CA`, `SVC-RPREG` | `CTR-006` |
| `EXT-RP-REGCERT-CA` | [Registration-Certificate Provider](ext-rp-regcert-ca.md) | `ADP-RP-REGCERT-CA`, `SVC-RPREG` | `CTR-007` |
| `EXT-ATTEST-ISSUER` | [External attestation issuer](ext-attest-issuer.md) | `APP-AND`, `APP-IOS`, `SVC-CATALOG`, `SVC-TRUST`, `SVC-STATUS` | `CTR-039` |
| `EXT-QTSP` | [QTSP/QESRC/SAM/rQSCD and qualified preservation](ext-qtsp.md) | `ADP-QTSP`, `SVC-VAL`, `OPS-EVIDENCE`, `APP-AND`, `APP-IOS` | `CTR-012`, `CTR-041` |
| `EXT-PAYMENT` | [Payment and SCA ecosystem](ext-payment.md) | `ADP-SCA`, `APP-AND`, `APP-IOS`, `SVC-VERIFIER` | `CTR-033` |
| `EXT-NOTIFY` | [Notification provider](ext-notify.md) | `ADP-NOTIF`, `ADP-INCIDENT-NOTIF`, `SVC-WP`, `SVC-INCIDENT` | `CTR-015`, `CTR-022` |
| `EXT-SUPPORT` | [Support and case-management system](ext-support.md) | `ADP-SUPPORT`, `APP-SELFCARE`, `SVC-INCIDENT` | `CTR-016` |
| `EXT-CIRAS-SPOC` | [CIRAS, Commission and national SPOC](ext-ciras-spoc.md) | `ADP-INCIDENT-NOTIF`, `SVC-INCIDENT` | `CTR-022` |
| `EXT-DPA` | [Competent data-protection authority](ext-dpa.md) | `APP-AND`, `APP-IOS`, `SVC-RPREG` | `CTR-017` |
| `EXT-EU-TRUST` | [EU trust and status infrastructure](ext-eu-trust.md) | `SVC-TRUST`, `SVC-STATUS`, `SVC-CATALOG` | `CTR-009`, `CTR-010`, `CTR-031` |
| `EXT-TS2` | [Commission TS2 notification system](ext-ts2.md) | `ADP-PROVIDER-NOTIF`, `SVC-PREG` | `CTR-030` |
| `EXT-TS11` | [Attribute and attestation catalogues](ext-ts11.md) | `SVC-CATALOG`, `SVC-PREG`, `SVC-ATTEST` | `CTR-031` |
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
