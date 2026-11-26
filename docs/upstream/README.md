# EUDI upstream repositories

[← Решения](../governance/decision-register.md) ·
[Компоненти](../components/README.md) · [Wiki начало](../README.md)

> **Организация:** [`eu-digital-identity-wallet`](https://github.com/eu-digital-identity-wallet)
>
> **Публични repositories:** 85
>
> **Catalog snapshot:** `2026-07-16T22:55:15Z` (17.07.2026 г., Europe/Sofia)
>
> **Machine-readable manifest:** [`baseline/eu-digital-identity-wallet-repositories.json`](../../baseline/eu-digital-identity-wallet-repositories.json)

Конкретните реализации и прототипи от държави членки са отделни от официалния
EC catalog и са достъпни в
[`upstream/member-states/`](../../upstream/member-states/README.md).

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

Това е каноничният reuse assessment за локалния snapshot.
[`DEC-002`](../governance/decisions/DEC-002.md) приема observed commits като
source baseline за `SYNTHETIC_E2E_V1`, а
[`DEC-028`](../governance/decisions/DEC-028.md) и каноничният
[technology stack](../architecture/implementation-technology-stack.md) избират
product families. Таблицата по-долу не е binary/production approval:
всеки executable slice отделно затваря exact dependency, licence,
security, maintenance и hardening gates преди първия си build. Exact
commit-ът се чете от gitlink-а и `baseline/versions.lock`. Неизброено
repository остава reference и не е автоматично dependency.

### Класове за употреба

| Клас | Значение |
|---|---|
| `DEPENDENCY CANDIDATE` | Библиотека с bounded protocol/runtime role, която предпочитаме да консумираме като pinned package вместо да копираме source. |
| `EXPERIMENTAL DEPENDENCY CANDIDATE` | Dependency candidate преди стабилен/general-purpose profile; изисква допълнителен cryptographic/protocol и maintenance gate. |
| `FORK CANDIDATE` | Application/UI или deployable baseline, от който очакваме съзнателна divergence, local ownership и hardening. |
| `PARTIAL IMPLEMENTATION CANDIDATE` | Използваем е само изрично посоченият protocol/service slice; target component-ът остава по-широк. |
| `TRANSITIONAL` | Upstream responsibility е преместена/обединена другаде; не се въвежда като нова независима long-term dependency без изрично решение. |
| `REFERENCE ONLY` | Demo, test service или архитектурен пример; не влиза като production dependency. |
| `SPECIFICATION INPUT` | Документация, rulebook или test intent без target runtime implementation. |
| `NO IMPLEMENTATION` | Няма използваем code/licence payload за съответната target граница. |
| `PROJECT-OWNED OR TO BE EVALUATED` | Target component без избрана complete upstream реализация; проектът трябва да го изгради или да одобри друг candidate. |

```mermaid
flowchart LR
    Pin["Pinned local gitlink"] --> Review["Code, licence, dependency and maintenance review"]
    Review --> Fit{"Bounded target fit?"}
    Fit -->|library| Dependency["DEPENDENCY CANDIDATE"]
    Fit -->|application or service slice| Fork["FORK / PARTIAL CANDIDATE"]
    Fit -->|no fit or no code| Build["REFERENCE / SPEC INPUT / PROJECT-OWNED"]
    Dependency --> Gate["Q-02 / DEC-002 adoption gate<br/>+ per-slice admission"]
    Fork --> Gate
```

Локално наблюдаваните root licences за shortlist-а са предимно `Apache-2.0`
при libraries/services и `EUPL-1.2` при wallet/verifier UI applications.
`eudi-lib-podofo` е отделен special case: library частта е
`LGPL-2.0-or-later`, а tools са `GPL-2.0-or-later`. Това е inventory fact, не
legal clearance; transitive dependencies, notices, SBOM и distribution model
остават част от Q-02. Общият upstream
[disclaimer](https://github.com/eu-digital-identity-wallet/.github/blob/3b6098a15c6c42951bec78491d8ab97c594b32ca/profile/reference-implementation.md#disclaimer)
определя reference implementation-а като initial development и препоръчва да
не се използва в production без допълнителна engineering оценка.

| Target component | Local candidate repositories | Adoption state | Remaining gate |
|---|---|---|---|
| `APP-AND` | [wallet UI application](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui), [wallet core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core), [document manager](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-document-manager), [ISO transfer](../../upstream/eu-digital-identity-wallet/eudi-lib-android-iso18013-data-transfer), [rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core), [rQES UI library](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-ui) | wallet core/rQES core/embedded UI libraries `DEPENDENCY CANDIDATE`; wallet application UI `FORK CANDIDATE`; standalone document-manager/transfer repositories are `TRANSITIONAL` because their responsibilities have been merged into wallet core | Q-02/WP-00; exact Kotlin 2.4.0/AGP 9.2.1/Gradle 9.5/JDK21-JVM17/SDK37 pins and bounded named alpha exceptions; EUPL/Apache review; hardware-backed secure area + fresh user presence/no software fallback; encrypted deferred response with no plaintext downgrade; signed issuer metadata/status x5c-chain/namespace trust; controlled external-status ownership; shared hardened request-uri/display/status network policy; privacy-safe logs, TS10 identifier-only history, explicit Room/SQLCipher migrations/no destructive fallback, `FLAG_SECURE`, signed production config and demo/test exclusion `PENDING` |
| `APP-IOS` | [wallet UI application](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui), [wallet kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit), [storage](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-storage), [OpenID4VCI](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift), [OpenID4VP](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-openid4vp-swift), [ISO transfer](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-transfer), [rQES kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-kit), [rQES UI library](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-ui), [W3C DC API](../../upstream/eu-digital-identity-wallet/av-lib-ios-w3c-dc-api) | wallet/protocol/rQES core/embedded UI libraries `DEPENDENCY CANDIDATE`; wallet application UI `FORK CANDIDATE` | Q-02/Q-23/WP-00; Swift 6/SPM tools 6.2/Xcode 26.4 and iOS17/ID-provider26.2 pins; EUPL/Apache review; Secure Enclave + fresh user presence/no software fallback; remove arbitrary issuer auto-registration/IgnoreSigned/direct metadata fallback; exact SD-JWT issuer/key/profile binding; distinct enforcing status-issuer trust, never reader-access roots; controlled external-status ownership and shared hardened request-uri/display/status network policy; privacy-safe logs, TS10 history, SwiftData migration/recovery/file protection/backup exclusion, capture protection, signed production config and demo/test exclusion `PENDING` |
| `APP-VERIFIER`, `SVC-VERIFIER`, `PKG-RP-SDK` | [React age-verifier UI](../../upstream/eu-digital-identity-wallet/av-web-verifier-ui), [multiplatform verifier UI](../../upstream/eu-digital-identity-wallet/eudi-app-multiplatform-verifier-ui), [verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint), [Angular web verifier](../../upstream/eu-digital-identity-wallet/eudi-web-verifier), [Android verifier core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-verifier-core), [wallet-role JVM OpenID4VP](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt) | React UI and functional Android path `FORK CANDIDATE`; Android core `DEPENDENCY CANDIDATE`; endpoint `PARTIAL IMPLEMENTATION CANDIDATE`; Angular UI, incomplete multiplatform iOS path and wallet-role JVM library `REFERENCE ONLY` for the RP boundary | Q-02/Q-10/Q-15; browser raw VP handling moves to backend minimal-result flow; endpoint gets TLS/API authorization/RP tenancy, main PostgreSQL CAS session state replacing `PresentationInMemoryRepo`, short-TTL digest-bound OPS-KEYS response-decryption keys, envelope-encrypted raw state in disposable no-backup/archive/snapshot PostgreSQL, removal of raw event/debug APIs, exact `SVC-RPREG` redirect binding, no generic egress/direct URI fetch, contract-scoped external-status projections with mandatory JWT/CWT signature verification, removal of trust-all/self-signed/wildcard-CORS/request-detail logging and hardening `PENDING` |
| `SVC-PID` | [PID issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer), [OIDC issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py), [web issuing backend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py) | PID issuer is the preferred `PARTIAL IMPLEMENTATION CANDIDATE`; Python alternatives `REFERENCE ONLY` | Q-02/Q-05/Q-06; replace Keycloak-user-attribute source with transaction-bound `ADP-REG`/proof/match port and remove Admin API/full UserInfo logging; remove random mDL/learning modules; remove ROPC/static status key/private JKS/JWK/Basic secret and use SPIFFE mTLS + typed OPS-KEYS; require signed/fresh WP trust with no Ignored root; mandatory signed SVC-STATUS revocation with `STATUS_UNKNOWN` fail-closed; PostgreSQL cross-node DPoP, atomic grant/`c_nonce` allowance consumption and idempotent reserve/sign/persist/status-slot issuance saga with crash/batch reconciliation; disposable encrypted TTL/one-time deferred issuance; lifecycle, legal/profile and hardening `PENDING` |
| `SVC-ATTEST` | [PID issuer abstractions](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer), [web issuing backend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py), [OIDC issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py), [issuer frontend](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-frontend-eudiw-py), [rulebook catalog](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog) | reusable issuance core `PARTIAL IMPLEMENTATION CANDIDATE`; Python/UI/rulebooks `REFERENCE ONLY` or `SPECIFICATION INPUT`; PID-specific behavior is not generic qualification logic | Q-02/Q-05/Q-22; EAA/PuB-EAA/QEAA actor, rulebook, authentic source, catalogue, qualification and lifecycle review `PENDING` |
| `SVC-WP` | [wallet provider](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) | WIA/KA/challenge protocol slice and Warden Supreme 0.15.0 + Makoto 1.0.1 integration are `PARTIAL IMPLEMENTATION CANDIDATE`; default service is `MOCK`, selects Noop/no platform validation and is not the complete control plane | Q-02/Q-04/Q-07; retain/qualify mandatory Makoto and reject unlocked boot, invalid/ignored chain, software-only/disabled hardware, Apple sandbox and missing freshness/replay/counter policy; replace broken insert-on-consume challenge path with atomic PostgreSQL update-returning/unique/TTL; remove Noop/MOCK/JWK-only/full-request/private-JKS/static-status-key paths; use typed OPS-KEYS and SPIFFE mTLS; add unit/lifecycle/incident/notification/durable controls `PENDING` |
| `SVC-WUS` | [Android wallet core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core), [iOS wallet kit](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit), [wallet provider](../../upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider) | `REFERENCE ONLY`; no separate production WUS selected | Dedicated WUS privacy, certification, offline/degraded and boundary decision `PENDING`; do not conflate with SVC-WP |
| `SVC-RPREG` | [RP registration service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py) | workflow/data-model `REFERENCE ONLY`; registry/CA coupling and server-side RP keypair/P12 generation conflict with the target separation | Q-02/Q-10; 2025/848/national role, external CA custody, four-eyes, signed read projection and production hardening `PENDING` |
| `SVC-PREG`, `SVC-CATALOG`, `ADP-PROVIDER-NOTIF` | [standards and TS repository](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications), [trusted-list manager](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py) | TS2/TS11 `SPECIFICATION INPUT`; trusted-list UI/data workflow `REFERENCE ONLY`; target runtime `NO IMPLEMENTATION` | Q-01/Q-02; authority ownership, notification endpoint, catalogue signatures/availability and reconciliation `PENDING` |
| `SVC-TRUST` | [trusted-list manager](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py), [trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [ETSI KMP](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2) | ETSI library `DEPENDENCY CANDIDATE`; service `PARTIAL IMPLEMENTATION CANDIDATE`; Python manager `REFERENCE ONLY` | Q-01/Q-02; LoTE signature verification is not implemented, and actor/list scope, source pinning, freshness, removal of request-detail logging/wildcard CORS/unrestricted management exposure, audit, HA and key ownership remain `PENDING` |
| `SVC-STATUS` | [status list](../../upstream/eu-digital-identity-wallet/eudi-srv-statuslist-py), [status validator placeholder](../../upstream/eu-digital-identity-wallet/eudi-srv-status-validator-py), [KMP Statium](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) | Statium `DEPENDENCY CANDIDATE`; publisher `REFERENCE ONLY`; `eudi-srv-status-validator-py` is `NO IMPLEMENTATION` because the snapshot has metadata/README but no usable code or root licence | Q-02/Q-15; mandatory project JWT/CWT signature verifier with `Ignore`/no-op absent; project-owned namespaces only by semantic-owner updates; external snapshot fetch/mirroring only with exact producer contract, preserving original owner/bytes/signature/freshness and using project signature only for cache provenance; privacy/enumeration, durable publication, IAM/key custody and HA `PENDING` |
| `SVC-VAL` | [ETSI KMP library](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2), [trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator), [JVM mdoc trust manager](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt), [KMP Statium](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-statium) | mdoc, ETSI and status libraries `DEPENDENCY CANDIDATE`; trust service `PARTIAL IMPLEMENTATION CANDIDATE`; complete aggregate validation service `NO IMPLEMENTATION` | Q-02/Q-21; mandatory Statium signature verifier and offline trust/revocation adapter over signed/fresh `SVC-TRUST`/`SVC-STATUS` bundles; built-in network CRL loader and no-op validation are forbidden; aggregate QES/credential/wallet policy, report contract, independent validation and production operations `PENDING` |
| `ADP-QTSP` | [Android rQES core](../../upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-core), [iOS CSC](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-rqes-csc-swift), [Android/Compose CSC library despite its JVM name](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-rqes-csc-kt), [QTSP test service](../../upstream/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java) | Android/iOS libraries are mobile `DEPENDENCY CANDIDATE`; misleadingly named JVM library and server are `REFERENCE ONLY` for the server adapter; provider-neutral adapter `NO IMPLEMENTATION` | Q-11/Q-18/Q-20; provider contract, typed QES/qseal/preservation routing, HSM/sole-control and production assurance `PENDING` |
| `ADP-SCA` | [TS12 source](../../upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications), [partial payment transaction-data sample](../../upstream/eu-digital-identity-wallet/av-dc-api-backend) | `SPECIFICATION INPUT`/`REFERENCE ONLY`; payment Strong Customer Authentication adapter `NO IMPLEMENTATION` | Repositories with `SCA` in the QES signer suite implement a **Signature Creation Application**, not payment **Strong Customer Authentication**, and are not ADP-SCA candidates; TS12 pin, ASPSP/PSP actor contract, all transaction types, factor/binding enforcement, privacy and legal scope `PENDING` |
| `CAP-031`: `AgeAtLeast18V1` в FULL | [Multipaz `multipaz-longfellow` 0.100.0](https://github.com/openwallet-foundation/multipaz) за Android prover и JVM verifier в `SVC-VAL`; [iOS Longfellow ZKP v0.15.0](../../upstream/eu-digital-identity-wallet/av-lib-ios-longfellow-zkp); Google Longfellow v0.9, circuits v7, libzk draft-02 | `EXPERIMENTAL DEPENDENCY CANDIDATE` по `DEC-030`, само synthetic mdoc slice; iOS wrapper е native input извън FULL web ceiling; age apps/services `REFERENCE ONLY` | Exact source/native payload/circuit digest, licence/SBOM graph, local-only prover, crypto/privacy/resource negative suite и independent review преди build/admission; production ZKP profile остава `PENDING`. `av-lib-android-zkp-age-icao` е ICAO ePassport circuit, не mdoc implementation |
| `PKG-TESTKIT` | [functional conformance](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment), [testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application), [ITB](../../upstream/eu-digital-identity-wallet/eudi-itb), [wallet tester](../../upstream/eu-digital-identity-wallet/eudi-app-web-wallet-tester-py) | ITB is an isolated `DEPENDENCY CANDIDATE` for applicable conformance profiles; functional assessment is `SPECIFICATION INPUT`; testing application and wallet tester are scenario/fixture `REFERENCE ONLY`, with no Serenity/Selenium/Appium/BrowserStack or Python runtime adoption | Q-02/WP-00; pin test intent, protocol version, fixtures, result schemas and evidence acceptance `PENDING` |
| `SVC-PID`, `SVC-ATTEST` issuer authorization/ABCA slice | [Keycloak client-attestation extension](../../upstream/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext) | `FORK CANDIDATE`; local compatibility anchor is Keycloak 26.6.2/JDK 21/Kotlin 2.3.10; extension must fail closed and uses a derived image/SBOM | Q-02/Q-15; no direct status URI egress; signed WIA/status projection; PostgreSQL atomic realm/client/flow-bound challenge consume; HMAC token reference instead of raw bearer cache key; mandatory client-status mapper; trust/source/SSRF/replay/restart negative tests, maintenance and compatibility `PENDING` |
| `OPS-PLATFORM`, supply-chain tooling | [EUDI CI infrastructure](../../upstream/eu-digital-identity-wallet/eudi-infra-ci) | `REFERENCE ONLY` | Q-25; hosting, sovereignty, IAM/keys/observability/evidence, DR and mobile distribution architecture `PENDING` |
| `APP-SELFCARE`, production `SVC-WUS`, `SVC-PREG`, `SVC-CATALOG`, production `SVC-STATUS`, `SVC-TLOG`, `SVC-WIT`, `SVC-INCIDENT`, `ADP-REG`, `ADP-IDPROOF`, `ADP-MATCH`, RP-CA adapters, notification/support adapters, payment `ADP-SCA`, provider-neutral `ADP-QTSP`, remaining `OPS-IAM`, `OPS-KEYS`, `OPS-OBS`, `OPS-EVIDENCE` and remaining shared packages | no direct complete upstream implementation selected | `PROJECT-OWNED OR TO BE EVALUATED`; target boundary has `NO IMPLEMENTATION` in this snapshot | architecture/contract decision before scaffold; no inferred reuse or compliance claim |

## Source audit и общ adoption gate

Към локалния [source audit от 20.07.2026](../audits/upstream-source-audit-2026-07-20.md)
всички 115 root и двата действителни nested gitlink-а са налични на exact
superproject pins: 117/117 са initialised, clean и без commit drift. Това е
локално checkout състояние, не portable свойство на Git commit-а; друг clone
трябва да го възпроизведе самостоятелно.

Пълният payload все още не е материализиран. 42 Git LFS pointer-а декларират
около 1.22 GiB липсващи FaceMatch binary/model/licence и test-APK обекти.
PoDoFo и nested Gradle conventions repository имат `.gitmodules` декларации
за paths без mode-`160000` entries в пинованите trees; те не са допълнителни
gitlinks, които helper-ът може да initialизира. Root snapshots са shallow и не
доказват пълна history/release provenance.

Static review-ът потвърждава класовете в таблицата, но намира cross-cutting
production blockers: non-validating trust/status paths, fail-open attestation
trust, broken wallet-provider challenge consume, trust-all/TLS bypasses,
demo/test keys и defaults, mutable CI actions/container tags и непълна
dependency/licence reproducibility. Това са candidate adoption findings, не
deployed BGOW vulnerabilities.

Преди **всяко** dependency/fork adoption Q-02/WP-00 изисква:

1. exact source/release commit, approved protocol/profile mapping и conformance
   tests;
2. file-level licence/NOTICE disposition, включително transitive и binary/LFS
   payload-и;
3. resolved dependency lock, SBOM, current advisory/secret/SAST scan и
   independently reproducible clean build;
4. commit-SHA allowlist за external CI actions, digest-pinned build/runtime
   images, wrapper checksum и забрана за mutable package sources;
5. quarantine/removal на private-key, keystore, weak-default, mock, trust-all и
   unsafe logging fixtures от production artefacts;
6. threat model, data inventory, negative security/interoperability tests,
   maintenance owner, upstream-diff process и exit/fork policy.

Upstream workflows, build scripts и containers не се изпълняват wholesale в
trusted BGOW infrastructure. Review-ва се минималният избран slice, след което
се rebuild-ва под BGOW-controlled provenance.

## Клониране и обновяване

Локални prerequisites: Python 3.11+ с dependencies от
`requirements-dev.txt` за repository verification, Git и `jq` за
`./scripts/upstreams verify`/`add-all`. Инсталирайте Python dependencies с
`make install-dev`.
`check-docs` работи и в shallow clone с неинициализирани submodules: current
gitlinks, lock и catalog остават задължителни, а historical parent comparison
се изпълнява само ако записаният commit object е наличен. Полето
`candidate_commit_available_locally` описва baseline snapshot-а и не се
преизчислява според случайния object cache на конкретен developer clone.

[Android UI refresh от 26.11.2026 г.](android-ui-refresh-2026-11.md) записва
точните промени на reference gitlinks спрямо изходния implementation snapshot.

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

Командите са ограничени до root каталога в `.gitmodules`. Те не изпълняват
recursive sync/update и не материализират nested submodules от `.gitmodules`
файлове, получени от външните repositories. Nested dependency, необходима за
отделен review, се клонира и pin-ва самостоятелно след проверка на URL, licence
и commit; не се добавя имплицитно към този catalog workflow.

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
