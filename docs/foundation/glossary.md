# Речник

[← Обхват](README.md) · [Wiki начало](../README.md)

| Термин | Значение в проекта |
|---|---|
| ADR | Architecture Decision Record — техническо implementation решение в границите на одобрени `DEC`, baseline и trust boundaries; не решава legal/institutional въпрос. |
| AER | Authorization Evidence Record — проектен, device-signed и transaction-bound evidence object. Не е SAD и не го заменя. [Q-20](../governance/decision-register.md#q-20) определя interoperable representation/embedding, а [Q-18](../governance/decision-register.md#q-18) — contractually testable provider enforcement. |
| ARF | EUDI Wallet Architecture and Reference Framework. |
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
| P0 / P1 / P2 | Блокиращо преди core implementation / важно преди handoff / след първия core pilot release profile. |
| PID | Person Identification Data. |
| Pilot profile | Ограничен deployment/conformance profile за техническа проверка; не е production/national profile. |
| Personal data / PII | Работен umbrella термин за personal data; opaque, pseudonymous или hashed identifier не се приема автоматично за anonymous/non-personal. Classification и retention се решават по Q-14/DPIA. |
| Policy version | Неизменяем идентификатор на правилата, по които е взето решение. |
| PSD2 / RTS | Directive (EU) 2015/2366 и Delegated Regulation (EU) 2018/389 за payment services/SCA. В проекта са candidate legal mappings; приложимият PSP запазва applicability, exemption и compliance решението. |
| Qualified electronic seal | Квалифициран електронен печат за legal entity, с отделни credential/key, representative capacity/mandate и legal effect. Не е alias или reuse на natural-person QES и не превръща personal Wallet Unit в legal person. |
| Qualified preservation | Квалифицирана trust service за дългосрочно запазване на qualified signature/seal validity evidence. `OPS-EVIDENCE`, format upgrade или ordinary validation не получават този статус по архитектурна декларация. |
| QTSP / КДУУ | Qualified Trust Service Provider / квалифициран доставчик на удостоверителни услуги. |
| RP | Relying Party — страна, която заявява и проверява представени данни. |
| RP access certificate | Certificate, чрез който wallet автентикира RP; не се приема автоматично за носител на пълния intended-use/attribute policy. |
| RP registration certificate | Optional certificate за регистриран intended use и attributes, когато е издаден по приложимия national/profile process; не заменя access certificate. |
| rQES / КЕП | Remote Qualified Electronic Signature / квалифициран електронен подпис. |
| RPO / RTO | Recovery Point Objective / Recovery Time Objective. |
| SAD / SAM | Signature Activation Data / Signature Activation Module. |
| SCA | Strong Customer Authentication; payment flow изисква поне два независими factors от различни knowledge/possession/inherence категории и dynamic linking, но wallet support само по себе си не е PSD2/RTS compliance verdict. |
| SBOM | Software Bill of Materials. |
| SCAL2 | Sole Control Assurance Level 2. |
| SD-JWT VC | Selective Disclosure JWT Verifiable Credential. |
| SLO | Service Level Objective. |
| TCB | Trusted Computing Base — минималният набор компоненти, на които зависи security claim. |
| TEE | Trusted Execution Environment. |
| WUA / WIA / KA | Wallet Unit Attestation е общият ARF/TS3 profile; Wallet Instance Attestation и Key Attestation са пинованите му artefacts. Това не е feature flag. |
| WSCA / WSCD | Wallet Secure Cryptographic Application / Device. |
| WYSIWYS | What You See Is What You Sign. |
