# EUDI upstream repositories

[← Решения](../governance/decision-register.md) · [Wiki начало](../README.md)

> **Организация:** [`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
>
> **Публични repositories:** 85
>
> **Catalog snapshot:** `2026-07-16T22:55:15Z` (17.07.2026 г., Europe/Sofia)
>
> **Machine-readable manifest:** [`baseline/eu-digital-identity-wallet-repositories.json`](../../baseline/eu-digital-identity-wallet-repositories.json)

Всички публични repositories от организацията са включени, включително
архивираните и fork-овете. Те са Git submodules под
`upstream/eu-digital-identity-wallet/`: това repository пази URL и exact commit
gitlink, но не vendor-ва upstream source files.

За protocol, code и interoperability review се използват локалните
`code` връзки и gitlink commit-ите по-долу. Remote URL служи за идентичност и
контролирано `update`, а не като заместител на проверката на локалния snapshot.

## Как е организиран каталогът

```mermaid
mindmap
  root((85 repositories))
    EUDI core
      5 applications
      28 libraries
      17 services
      3 web demos
    Documentation
      7 doc and test repositories
    Age verification
      14 av repositories
    Other
      CI and organization metadata
      Roadmap and infrastructure
      3 upstream forks
```

Имената са upstream имена и не означават автоматично, че всеки проект влиза в
target implementation или в първия български pilot release profile. Adoption
decision, license review, exact release compatibility
и security assessment са отделни стъпки. Текстът в колоната `Purpose` е
snapshot на upstream metadata; думи като `compliant` в него не са assessment
или твърдение на този проект.

## Candidate component adoption map

Това е shortlist за локален code review, не adoption verdict. Exact commit-ът
се чете от gitlink-а/manifest-а и не се повтаря тук. `CANDIDATE` означава, че
`WP-00` още трябва да завърши compatibility, license, security и maintenance
review под [Q-02](../governance/decision-register.md#q-02). Неизброено repository остава достъпно в
пълния каталог, но не е автоматично dependency.

| Target component | Local candidate repositories | Adoption state | Remaining gate |
|---|---|---|---|
| `APP-AND` | [wallet UI](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui), [wallet core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core), [document manager](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-document-manager), [ISO transfer](../../upstream/eu-digital-identity-wallet/eudi-lib-android-iso18013-data-transfer), [rQES core/UI](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core) | `CANDIDATE` | Q-02/WP-00; license, API-fit, threat and release review `PENDING` |
| `APP-IOS` | [wallet UI](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui), [wallet kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit), [storage](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-storage), [OpenID4VCI](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift), [OpenID4VP](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vp-swift), [ISO transfer](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-transfer), [rQES kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-kit) | `CANDIDATE` | Q-02/Q-23/WP-00; license, API-fit, threat and release review `PENDING` |
| `APP-VERIFIER`, `SVC-VERIFIER`, `PKG-RP-SDK` | [multiplatform verifier UI](../../upstream/eu-digital-identity-wallet/eudi-app-multiplatform-verifier-ui), [verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint), [web verifier](../../upstream/eu-digital-identity-wallet/eudi-web-verifier), [Android verifier core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-verifier-core), [JVM OpenID4VP](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt) | `CANDIDATE/REFERENCE SET` | Q-02/Q-10/Q-15; production API authorization, RP tenancy, proximity/browser profiles, payload retention and hardening `PENDING` |
| `SVC-PID` | [PID issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer), [OIDC issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py), [web issuing backend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py) | `PREFERRED CANDIDATE`: PID issuer; alternatives reference-only | Q-02/Q-05/Q-06; legal/profile mapping and production hardening `PENDING` |
| `SVC-ATTEST` | [web issuing backend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py), [OIDC issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py), [issuer frontend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-frontend-eudiw-py), [rulebook catalog](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog) | `CANDIDATE/REFERENCE SET`; PID-specific behavior is not adopted as generic qualification logic | Q-02/Q-05/Q-22; EAA/PuB-EAA/QEAA actor, rulebook, source, catalogue and qualification review `PENDING` |
| `SVC-WP` | [wallet provider](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) | `CANDIDATE` | Q-02/Q-04/Q-07; TS3 and lifecycle gap review `PENDING` |
| `SVC-WUS` | [Android wallet core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core), [iOS wallet kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit), [wallet provider](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) | `REFERENCE ONLY`; no separate production WUS selected | Dedicated WUS privacy, certification, offline/degraded and boundary decision `PENDING`; do not conflate with SVC-WP |
| `SVC-RPREG` | [RP registration service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py) | `CANDIDATE` | Q-02/Q-10; 2025/848/national-role mapping and hardening `PENDING` |
| `SVC-PREG`, `SVC-CATALOG`, `ADP-PROVIDER-NOTIF` | [standards and TS repository](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications), [trusted-list manager](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py) | TS2/TS11 are `SPECIFICATION INPUT`; no complete runtime implementation selected | Q-01/Q-02; authority ownership, notification endpoint, catalogue signatures/availability and reconciliation `PENDING` |
| `SVC-TRUST` | [trusted-list manager](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py), [trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [JVM trust manager](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt) | `CANDIDATE SET` | Q-01/Q-02; actor scope, format compatibility and key ownership `PENDING` |
| `SVC-STATUS` | [status list](../../upstream/eu-digital-identity-wallet/eudi-srv-statuslist-py), [status validator](../../upstream/eu-digital-identity-wallet/eudi-srv-status-validator-py), [KMP Statium](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) | `CANDIDATE SET` | Q-02/Q-15; privacy/enumeration and exact profile review `PENDING` |
| `SVC-VAL` | [ETSI KMP library](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2), [trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [status validator](../../upstream/eu-digital-identity-wallet/eudi-srv-status-validator-py) | `REFERENCE/CANDIDATE SET`; no complete service adopted | Q-02/Q-21; QES/credential/wallet policy coverage and independent validation `PENDING` |
| `ADP-QTSP` | [Android rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core), [iOS CSC](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift), [JVM CSC](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt), [QTSP test service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java) | client libraries `CANDIDATE`; server `REFERENCE ONLY` | Q-11/Q-18/Q-20; provider contract and production assurance `PENDING` |
| `ADP-SCA` | [external SCA service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-signer-external-sca-java), [RP-centric SCA](../../upstream/eu-digital-identity-wallet/eudi-srv-web-rpcentric-signer-sca-java), [TS12 source](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) | `REFERENCE/SPECIFICATION INPUT`; no payment-provider adapter adopted | TS12 pin, ASPSP/provider actor contract, transaction-data binding, privacy and legal scope `PENDING` |
| `PKG-TESTKIT` | [functional conformance](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment), [testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application), [ITB](../../upstream/eu-digital-identity-wallet/eudi-itb), [wallet tester](../../upstream/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py) | `CANDIDATE/REFERENCE SET` | Q-02/WP-00; pin test intent, fixtures and result schemas `PENDING` |
| `OPS-PLATFORM`, supply-chain tooling | [EUDI CI infrastructure](../../upstream/eu-digital-identity-wallet/eudi-infra-ci) | `REFERENCE ONLY` | Q-25; hosting, sovereignty, IAM/keys/observability/evidence, DR and mobile distribution architecture `PENDING` |
| `APP-SELFCARE`, `SVC-INCIDENT`, `ADP-REG`, `ADP-IDPROOF`, `ADP-MATCH`, RP-CA adapters, notification/support adapters, `OPS-IAM`, `OPS-KEYS`, `OPS-OBS`, `OPS-EVIDENCE` and remaining shared packages | no direct complete upstream implementation selected | `PROJECT-OWNED OR TO BE EVALUATED` | architecture/contract decision before scaffold; no inferred reuse |

## Клониране и обновяване

Локални prerequisites: Python 3.11+ и Ruby с `yaml` stdlib за
`./scripts/check-docs`, Git и `jq` за `./scripts/upstreams verify`/`add-all`.
`check-docs` работи и в shallow clone с неинициализирани submodules: current
gitlinks, lock и catalog остават задължителни, а historical parent comparison
се изпълнява само ако записаният commit object е наличен. Полето
`candidate_commit_available_locally` описва baseline snapshot-а и не се
преизчислява според случайния object cache на конкретен developer clone.

```bash
# Възпроизвежда commit-ите, пиновани от главното repository
./scripts/upstreams init

# Премества локалния checkout към configured default branch
./scripts/upstreams update

# Показва пиновете и разликите
./scripts/upstreams status

# Проверява всички 85 URL/branch/gitlink/worktree записи
./scripts/upstreams verify
```

След `update` прегледайте release notes, compatibility, security и submodule
diff. `git add upstream/eu-digital-identity-wallet` записва прегледаните commits
като нови gitlinks. Commit на тази промяна означава, че споделената baseline
вече сочи новите upstream commits. `update` обновява само вече catalogued
repositories; нови organization repositories се добавят чрез контролирания
процес в края на страницата.

## Специални случаи

- Archived: `eudi-lib-jvm-presentation-exchange-kt` и
  `av-srv-web-verifier-endpoint-23220-4-kt`.
- Forks: `idpy-oidc`, `openid4v` и `pyMDOC-CBOR`.
- `av-verifier-frontend-cinema` използва default branch `backup`; останалите
  използват `main` към датата на snapshot-а.
- Няма template repositories.
- `.github` е org-level upstream repository под upstream container-а, не
  project-level `.github` конфигурация.
- Submodules са shallow, за да не се изтегля цялата upstream history. LFS
  objects не се smudge-ват автоматично от helper script-а.

## Пълен каталог

<!-- catalog:start -->
| Repository | Purpose | Language | Branch | Status | Size (KiB) | Local |
|---|---|---|---|---|---:|---|
| [.github](https://github.com/eu-digital-identity-wallet/.github) | — | — | `main` | active | 79 | [code](../../upstream/eu-digital-identity-wallet/.github) |
| [SwiftCopyableMacro](https://github.com/eu-digital-identity-wallet/SwiftCopyableMacro) | A Swift Macro for Kotlin like copy() for Structs. | Swift | `main` | active | 46 | [code](../../upstream/eu-digital-identity-wallet/SwiftCopyableMacro) |
| [av-app-android-wallet-ui](https://github.com/eu-digital-identity-wallet/av-app-android-wallet-ui) | — | Kotlin | `main` | active | 327312 | [code](../../upstream/eu-digital-identity-wallet/av-app-android-wallet-ui) |
| [av-app-ios-wallet-ui](https://github.com/eu-digital-identity-wallet/av-app-ios-wallet-ui) | — | Swift | `main` | active | 367609 | [code](../../upstream/eu-digital-identity-wallet/av-app-ios-wallet-ui) |
| [av-banking-demo-credential-offer-app-android](https://github.com/eu-digital-identity-wallet/av-banking-demo-credential-offer-app-android) | A simple demo banking app representing where the user is already logged in and identified to demonstrate third-party integration with AV app. The app solely function it to present the pre-authorized code issuance flow to issue a Proof of Age attestation. | Kotlin | `main` | active | 404 | [code](../../upstream/eu-digital-identity-wallet/av-banking-demo-credential-offer-app-android) |
| [av-dc-api-backend](https://github.com/eu-digital-identity-wallet/av-dc-api-backend) | DC API Backend | Kotlin | `main` | active | 142053 | [code](../../upstream/eu-digital-identity-wallet/av-dc-api-backend) |
| [av-doc-technical-specification](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification) | European Age Verification solution documentation | — | `main` | active | 3683 | [code](../../upstream/eu-digital-identity-wallet/av-doc-technical-specification) |
| [av-lib-android-zkp-age-icao](https://github.com/eu-digital-identity-wallet/av-lib-android-zkp-age-icao) | Age Verification ZKP ICAO for Android | JavaScript | `main` | active | 74742 | [code](../../upstream/eu-digital-identity-wallet/av-lib-android-zkp-age-icao) |
| [av-lib-ios-longfellow-zkp](https://github.com/eu-digital-identity-wallet/av-lib-ios-longfellow-zkp) | A Swift library for zero-knowledge proof (ZKP) generation and verification of mdoc credentials using the Longfellow ZK system. | Swift | `main` | active | 3351 | [code](../../upstream/eu-digital-identity-wallet/av-lib-ios-longfellow-zkp) |
| [av-lib-ios-w3c-dc-api](https://github.com/eu-digital-identity-wallet/av-lib-ios-w3c-dc-api) | — | Swift | `main` | active | 90 | [code](../../upstream/eu-digital-identity-wallet/av-lib-ios-w3c-dc-api) |
| [av-srv-trust-validator](https://github.com/eu-digital-identity-wallet/av-srv-trust-validator) | — | Kotlin | `main` | active | 302 | [code](../../upstream/eu-digital-identity-wallet/av-srv-trust-validator) |
| [av-srv-verifier-endpoint](https://github.com/eu-digital-identity-wallet/av-srv-verifier-endpoint) | — | Kotlin | `main` | active | 2195 | [code](../../upstream/eu-digital-identity-wallet/av-srv-verifier-endpoint) |
| [av-srv-web-issuing-avw-py](https://github.com/eu-digital-identity-wallet/av-srv-web-issuing-avw-py) | APIs and code of the av provider backend issuer following OID4VCI | SCSS | `main` | active | 32568 | [code](../../upstream/eu-digital-identity-wallet/av-srv-web-issuing-avw-py) |
| [av-srv-web-verifier-endpoint-23220-4-kt](https://github.com/eu-digital-identity-wallet/av-srv-web-verifier-endpoint-23220-4-kt) | — | Kotlin | `main` | archived | 1436 | [code](../../upstream/eu-digital-identity-wallet/av-srv-web-verifier-endpoint-23220-4-kt) |
| [av-verifier-frontend-cinema](https://github.com/eu-digital-identity-wallet/av-verifier-frontend-cinema) | — | TypeScript | `backup` | active | 2606 | [code](../../upstream/eu-digital-identity-wallet/av-verifier-frontend-cinema) |
| [av-web-verifier-ui](https://github.com/eu-digital-identity-wallet/av-web-verifier-ui) | — | TypeScript | `main` | active | 270 | [code](../../upstream/eu-digital-identity-wallet/av-web-verifier-ui) |
| [eu-digital-identity-wallet](https://github.com/eu-digital-identity-wallet/eu-digital-identity-wallet) | Organization pages | — | `main` | active | 2 | [code](../../upstream/eu-digital-identity-wallet/eu-digital-identity-wallet) |
| [eu-digital-identity-wallet.github.io](https://github.com/eu-digital-identity-wallet/eu-digital-identity-wallet.github.io) | — | HTML | `main` | active | 87894 | [code](../../upstream/eu-digital-identity-wallet/eu-digital-identity-wallet.github.io) |
| [eudi-app-android-wallet-ui](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui) | EUDI Wallet Prototype | Kotlin | `main` | active | 237871 | [code](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui) |
| [eudi-app-ios-wallet-ui](https://github.com/eu-digital-identity-wallet/eudi-app-ios-wallet-ui) | EUDI Wallet Prototype | Swift | `main` | active | 363871 | [code](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui) |
| [eudi-app-multiplatform-verifier-ui](https://github.com/eu-digital-identity-wallet/eudi-app-multiplatform-verifier-ui) | EUDI Multiplatform Verifier App | Kotlin | `main` | active | 1465 | [code](../../upstream/eu-digital-identity-wallet/eudi-app-multiplatform-verifier-ui) |
| [eudi-app-web-wallet-tester-py](https://github.com/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py) | Web Wallet Tester | Python | `main` | active | 60 | [code](../../upstream/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py) |
| [eudi-app-web-walletdriven-tester-py](https://github.com/eu-digital-identity-wallet/eudi-app-web-walletdriven-tester-py) | Wallet-driven rQES web tester | CSS | `main` | active | 4297 | [code](../../upstream/eu-digital-identity-wallet/eudi-app-web-walletdriven-tester-py) |
| [eudi-doc-architecture-and-reference-framework](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework) | The European Digital Identity Wallet | Python | `main` | active | 74004 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework) |
| [eudi-doc-attestation-rulebooks-catalog](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog) | Collection of EUDI Wallet rulebooks | — | `main` | active | 102 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog) |
| [eudi-doc-functional-conformance-assessment](https://github.com/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment) | — | Python | `main` | active | 16345 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment) |
| [eudi-doc-standards-and-technical-specifications](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) | Tracking, evaluating, and aligning Standards & Technical Specifications (STS) for the EUDI Wallet ecosystem. | — | `main` | active | 6573 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) |
| [eudi-doc-testing-application](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application) | Functional E2E tests for EUDI Wallet application | Java | `main` | active | 1123604 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application) |
| [eudi-doc-transfer-issues](https://github.com/eu-digital-identity-wallet/eudi-doc-transfer-issues) | — | — | `main` | active | 0 | [code](../../upstream/eu-digital-identity-wallet/eudi-doc-transfer-issues) |
| [eudi-docs-site](https://github.com/eu-digital-identity-wallet/eudi-docs-site) | Main repository that contains configuration and data files for the Developers Hub site that provides information on how to build/use the applications and several HOW-TOs | — | `main` | active | 88642 | [code](../../upstream/eu-digital-identity-wallet/eudi-docs-site) |
| [eudi-infra-ci](https://github.com/eu-digital-identity-wallet/eudi-infra-ci) | — | Shell | `main` | active | 267 | [code](../../upstream/eu-digital-identity-wallet/eudi-infra-ci) |
| [eudi-itb](https://github.com/eu-digital-identity-wallet/eudi-itb) | — | Java | `main` | active | 223 | [code](../../upstream/eu-digital-identity-wallet/eudi-itb) |
| [eudi-lib-android-iso18013-data-transfer](https://github.com/eu-digital-identity-wallet/eudi-lib-android-iso18013-data-transfer) | — | Kotlin | `main` | active | 796 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-iso18013-data-transfer) |
| [eudi-lib-android-rqes-core](https://github.com/eu-digital-identity-wallet/eudi-lib-android-rqes-core) | Android core library for Remote Qualified Electronic Signature for wallet implementations | Kotlin | `main` | active | 274 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core) |
| [eudi-lib-android-rqes-ui](https://github.com/eu-digital-identity-wallet/eudi-lib-android-rqes-ui) | EUDI Remote Qualified Electronic Signature (RQES) UI library for Android | Kotlin | `main` | active | 1459 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-ui) |
| [eudi-lib-android-verifier-core](https://github.com/eu-digital-identity-wallet/eudi-lib-android-verifier-core) | Android SDK for verifying EUDI identity documents, compliant with ISO 18013-5 | Kotlin | `main` | active | 243 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-verifier-core) |
| [eudi-lib-android-wallet-core](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-core) | — | Kotlin | `main` | active | 6323 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core) |
| [eudi-lib-android-wallet-document-manager](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-document-manager) | — | Kotlin | `main` | active | 1168 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-document-manager) |
| [eudi-lib-ios-iso18013-data-model](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-model) | Implementation of the mDoc data model according to ISO/IEC 18013-5 standard | Swift | `main` | active | 11915 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-model) |
| [eudi-lib-ios-iso18013-data-transfer](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-transfer) | EUDI ISO 18013-5 iOS Data Transfer library according to ISO/IEC 18013-5 standard | Swift | `main` | active | 914 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-transfer) |
| [eudi-lib-ios-iso18013-security](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-iso18013-security) | Implementation of mDoc security mechanisms according to ISO/IEC 18013-5 standard | Swift | `main` | active | 2120 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-iso18013-security) |
| [eudi-lib-ios-openid4vci-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift) | Implementation of OpenID for Verifiable Credential Issuance protocol (wallet's role) in Swift | Swift | `main` | active | 1388 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift) |
| [eudi-lib-ios-openid4vp-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vp-swift) | Implementation of the OpenID4VP protocol (wallet's role) in Swift | Swift | `main` | active | 1712 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vp-swift) |
| [eudi-lib-ios-presentation-exchange-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-presentation-exchange-swift) | Library for Presentation exchange | Swift | `main` | active | 410 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-presentation-exchange-swift) |
| [eudi-lib-ios-rqes-csc-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift) | Implementation of CSC protocol (wallet's role) in Swift | Swift | `main` | active | 26249 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift) |
| [eudi-lib-ios-rqes-kit](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-rqes-kit) | — | Swift | `main` | active | 91 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-kit) |
| [eudi-lib-ios-rqes-ui](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-rqes-ui) | EUDI Remote Qualified Electronic Signature (RQES) UI library for iOS | Swift | `main` | active | 69662 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-ui) |
| [eudi-lib-ios-statium-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-statium-swift) | A library for cheking the status of a credential in swift, supporting Token Status List specification | Swift | `main` | active | 118 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-statium-swift) |
| [eudi-lib-ios-wallet-kit](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit) | This repository contains the EUDI Wallet Kit library for iOS. The library is a part of the EUDI Wallet Reference Implementation project. | Swift | `main` | active | 8897 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit) |
| [eudi-lib-ios-wallet-storage](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-storage) | Eudi Wallet storage library | Swift | `main` | active | 1451 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-storage) |
| [eudi-lib-jvm-openid4vci-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-openid4vci-kt) | Implementation of OpenID for Verifiable Credential Issuance protocol (wallet's role) in Kotlin | Kotlin | `main` | active | 1637 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-openid4vci-kt) |
| [eudi-lib-jvm-openid4vp-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt) | Implementation of OpenID4VP protocol (wallet's role) in Kotlin | Kotlin | `main` | active | 1477 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt) |
| [eudi-lib-jvm-presentation-exchange-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-presentation-exchange-kt) | Implementation of DIF Presentation Exchange v2 specification in Kotlin (jvm) | Kotlin | `main` | archived | 684 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-presentation-exchange-kt) |
| [eudi-lib-jvm-rqes-csc-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt) | Implementation of CSC protocol (wallet's role) in Kotlin | Kotlin | `main` | active | 442 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt) |
| [eudi-lib-jvm-sdjwt-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt) | A library for issuing and verifying SD-JWT | Kotlin | `main` | active | 1582 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt) |
| [eudi-lib-jvm-trust-manager-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt) | — | Kotlin | `main` | active | 117 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt) |
| [eudi-lib-kmp-etsi-1196x2](https://github.com/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2) | A kotlin library for verifying certificate chains using trusted lists | Kotlin | `main` | active | 764 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2) |
| [eudi-lib-kmp-statium](https://github.com/eu-digital-identity-wallet/eudi-lib-kmp-statium) | A library for cheking the status of a credential in Kotlin multiplatform, supporting Token Status List specification | Kotlin | `main` | active | 349 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) |
| [eudi-lib-podofo](https://github.com/eu-digital-identity-wallet/eudi-lib-podofo) | A library for PDF manipulation based on PoDoFo (C++ 17 library) targeting iOS and Android platforms | C++ | `main` | active | 112801 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-podofo) |
| [eudi-lib-sdjwt-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-sdjwt-swift) | A library for issuing and verifying SD-JWT | Swift | `main` | active | 3322 | [code](../../upstream/eu-digital-identity-wallet/eudi-lib-sdjwt-swift) |
| [eudi-srv-issuer-oidc-py](https://github.com/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py) | Issuer Authorisation backend server | Python | `main` | active | 50 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py) |
| [eudi-srv-pid-issuer](https://github.com/eu-digital-identity-wallet/eudi-srv-pid-issuer) | A micro-service acting like PID/mDL Issuer according to OpenID4VCI | Kotlin | `main` | active | 1962 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer) |
| [eudi-srv-status-validator-py](https://github.com/eu-digital-identity-wallet/eudi-srv-status-validator-py) | Status Validator | — | `main` | active | 0 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-status-validator-py) |
| [eudi-srv-statuslist-py](https://github.com/eu-digital-identity-wallet/eudi-srv-statuslist-py) | Attestation Revocation Server (ASL and ARL) | Python | `main` | active | 60 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-statuslist-py) |
| [eudi-srv-trust-validator](https://github.com/eu-digital-identity-wallet/eudi-srv-trust-validator) | A servise to validate participation of an entity's X5C certificate in ETSI 119 612 Trust Lists | Kotlin | `main` | active | 265 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator) |
| [eudi-srv-verifier-endpoint](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint) | Web application (Backend Restful service) that acts as a Verifier/RP trusted end-point. | Kotlin | `main` | active | 1698 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint) |
| [eudi-srv-wallet-provider](https://github.com/eu-digital-identity-wallet/eudi-srv-wallet-provider) | An implementation of a Wallet Provider service according to OpenId4VCI 1.0, and EUDI Wallet Standards and Technical Specifications. | Kotlin | `main` | active | 462 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) |
| [eudi-srv-web-issuing-eudiw-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py) | APIs and code of the eudiw provider backend PID, mDL and EAA issuer following OID4VCI | Python | `main` | active | 33971 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py) |
| [eudi-srv-web-issuing-frontend-eudiw-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-frontend-eudiw-py) | EUDIW Issuer frontend | SCSS | `main` | active | 29182 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-frontend-eudiw-py) |
| [eudi-srv-web-relyingparty-registration-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py) | Relying Party registration service | Python | `main` | active | 4495 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py) |
| [eudi-srv-web-rpcentric-signer-relyingparty-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-rpcentric-signer-relyingparty-py) | rQES RI - RP centric - Relying party test site | Python | `main` | active | 4363 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-rpcentric-signer-relyingparty-py) |
| [eudi-srv-web-rpcentric-signer-sca-java](https://github.com/eu-digital-identity-wallet/eudi-srv-web-rpcentric-signer-sca-java) | RP Centric rQES SCA | Java | `main` | active | 4331 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-rpcentric-signer-sca-java) |
| [eudi-srv-web-trustedlist-manager-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py) | Trusted List manager | Python | `main` | active | 4522 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py) |
| [eudi-srv-web-trustprovider-signer-java](https://github.com/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java) | TrustProvider Signer is a remote signing service provider, and client. | Java | `main` | active | 20585 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java) |
| [eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java) | Wallet-driven and RP-centric rQES QTSP | Java | `main` | active | 5409 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java) |
| [eudi-srv-web-walletdriven-signer-external-sca-java](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-signer-external-sca-java) | Wallet-driven rQES external SCA | Java | `main` | active | 4970 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-signer-external-sca-java) |
| [eudi-srv-web-walletdriven-signer-relyingparty-py](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-signer-relyingparty-py) | WalletDriven Relying Party | CSS | `main` | active | 483 | [code](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-signer-relyingparty-py) |
| [eudi-wallet-reference-implementation-roadmap](https://github.com/eu-digital-identity-wallet/eudi-wallet-reference-implementation-roadmap) | Roadmap of the EUDIW reference implementation.  | — | `main` | active | 19 | [code](../../upstream/eu-digital-identity-wallet/eudi-wallet-reference-implementation-roadmap) |
| [eudi-web-booking-service-demo](https://github.com/eu-digital-identity-wallet/eudi-web-booking-service-demo) | A web application that implements a pseudo booking service to demostrate the presentation and issuance cababilities of EUDI ecosystem | TypeScript | `main` | active | 1799 | [code](../../upstream/eu-digital-identity-wallet/eudi-web-booking-service-demo) |
| [eudi-web-recruitment-service-demo](https://github.com/eu-digital-identity-wallet/eudi-web-recruitment-service-demo) | A pseudo recruitment service to showcase the utilization of the EUDI Wallet in a ‘Cross-Border Recruitment’ business scenario | TypeScript | `main` | active | 551 | [code](../../upstream/eu-digital-identity-wallet/eudi-web-recruitment-service-demo) |
| [eudi-web-verifier](https://github.com/eu-digital-identity-wallet/eudi-web-verifier) | — | TypeScript | `main` | active | 4274 | [code](../../upstream/eu-digital-identity-wallet/eudi-web-verifier) |
| [idpy-oidc](https://github.com/eu-digital-identity-wallet/idpy-oidc) | Implementation of everything OIDC and OAuth2 | Python | `main` | fork of `IdentityPython/idpy-oidc` | 2428 | [code](../../upstream/eu-digital-identity-wallet/idpy-oidc) |
| [keycloak-client-attestation-auth-ext](https://github.com/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext) | An experimental Keycloak extension implementing attestation-based client authentication | Kotlin | `main` | active | 296 | [code](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext) |
| [openid4v](https://github.com/eu-digital-identity-wallet/openid4v) | OpenID for Verifiable Credentials | Python | `main` | fork of `SUNET/openid4v` | 194 | [code](../../upstream/eu-digital-identity-wallet/openid4v) |
| [pyMDOC-CBOR](https://github.com/eu-digital-identity-wallet/pyMDOC-CBOR) | MDOC CBOR static Verifier and Issuer for EUDI Wallet PID and mDL use cases | Python | `main` | fork of `IdentityPython/pyMDOC-CBOR` | 123 | [code](../../upstream/eu-digital-identity-wallet/pyMDOC-CBOR) |
<!-- catalog:end -->

## Добавяне на нов upstream repository

1. Обновете machine-readable manifest от GitHub organization API.
2. Прегледайте дали repository е public, archived, fork или template и кой е
   default branch.
3. Изпълнете `./scripts/upstreams add-all`; командата добавя само липсващите
   manifest entries.
4. Изпълнете `./scripts/upstreams verify`.
5. Обновете тази таблица и запишете новата дата на snapshot-а.
