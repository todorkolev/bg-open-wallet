# Речник

[← Wiki начало](README.md)

| Термин | Значение в проекта |
|---|---|
| ADR | Architecture Decision Record — техническо implementation решение в границите на одобрени `DEC`, baseline и trust boundaries; не решава legal/institutional въпрос. |
| AER | Authorization Evidence Record — проектен, device-signed и transaction-bound evidence object. Не е SAD и не го заменя; допустимото mapping към SAD/SCAL се пинова по Q-20. |
| ARF | EUDI Wallet Architecture and Reference Framework. |
| B1–B6 | Legacy conceptual backend labels: B1 = `SVC-PID`/`ADP-REG`, B2 = `SVC-WP`, B3 = `SVC-RPREG`, B4 = `SVC-TRUST`, B5 = `SVC-STATUS`, B6 = `SVC-VAL`. `APP-*`/`SVC-*`/`ADP-*` IDs са authoritative за implementation ownership. |
| CAB | Conformity Assessment Body — външният орган за оценка на съответствието. |
| Certification-relevant | Control, artefact или evidence, предназначени да подпомогнат бъдеща оценка; не означава certified, conformant или CAB-approved. |
| Certified | Статус само след оценка в приложимия scope/scheme от оправомощения CAB; не се извежда от self-test или evidence pack. |
| CP/CPS | Certificate Policy / Certification Practice Statement. |
| CSC | Cloud Signature Consortium API profile за remote signing. |
| DEC | Governing Decision Record за отговор на `Q-##`, включително legal/institutional ownership, scope, trust или cryptographic profile. Зависим ADR не може да го override-не. |
| DPIA | Data Protection Impact Assessment. Real-data pilot остава затворен до одобрена DPIA и изрично institutional authorization. |
| DTBS/R | Data To Be Signed / Representation. |
| EAA / QEAA | Electronic Attestation of Attributes / Qualified EAA. |
| EUDI Wallet | European Digital Identity Wallet. |
| HAIP | High Assurance Interoperability Profile за OpenID4VC flows. |
| Identity-wide detection | Откриване на всяко издаване за една legal identity; не е гарантирано само от request correlation. |
| Log commitment | Криптографски ангажимент, приет от append-only log преди завършване на операцията. |
| mdoc | ISO 18013-5 mobile-document credential/data model. |
| OpenID4VCI | OpenID for Verifiable Credential Issuance. |
| OpenID4VP | OpenID for Verifiable Presentations. |
| P0 / P1 / P2 | Блокиращо преди core implementation / важно преди handoff / след core MVP. |
| PID | Person Identification Data. |
| Personal data / PII | Работен umbrella термин за personal data; opaque, pseudonymous или hashed identifier не се приема автоматично за anonymous/non-personal. Classification и retention се решават по Q-14/DPIA. |
| Policy version | Неизменяем идентификатор на правилата, по които е взето решение. |
| QTSP / КДУУ | Qualified Trust Service Provider / квалифициран доставчик на удостоверителни услуги. |
| RP | Relying Party — страна, която заявява и проверява представени данни. |
| RP access certificate | Certificate, чрез който wallet автентикира RP; не се приема автоматично за носител на пълния intended-use/attribute policy. |
| RP registration certificate | Optional certificate за регистриран intended use и attributes, когато е издаден по приложимия national/profile process; не заменя access certificate. |
| rQES / КЕП | Remote Qualified Electronic Signature / квалифициран електронен подпис. |
| RPO / RTO | Recovery Point Objective / Recovery Time Objective. |
| SAD / SAM | Signature Activation Data / Signature Activation Module. |
| SBOM | Software Bill of Materials. |
| SCAL2 | Sole Control Assurance Level 2. |
| SD-JWT VC | Selective Disclosure JWT Verifiable Credential. |
| SLO | Service Level Objective. |
| TCB | Trusted Computing Base — минималният набор компоненти, на които зависи security claim. |
| TEE | Trusted Execution Environment. |
| WUA / WIA / KA | Wallet Unit Attestation е общият ARF/TS3 profile; Wallet Instance Attestation и Key Attestation са пинованите му artefacts. Това не е feature flag. |
| WSCA / WSCD | Wallet Secure Cryptographic Application / Device. |
| WYSIWYS | What You See Is What You Sign. |
| ✅ / 🟦 / ⚠️ / 🔶 | Фиксирано решение / временен default / външна зависимост или непотвърден факт / отворен profile или interop въпрос. |

Пълните дефиниции и контролирани референции са в
[§18 на спецификацията](reference/specification-v0.2.md#18-дефиниции-и-референции).
