# Правна и техническа база

[← Обхват](overview.md) · [Wiki начало](README.md) · [Архитектура →](architecture.md)

> [!WARNING]
> Тази страница обобщава контролирания baseline; тя не е правно становище или
> assessment за съответствие. Candidate версиите, националните роли и source
> mappings остават `PENDING`/`NOT_ASSESSED`, докато Q-01, Q-02 и съответните
> human review gates не бъдат формално приключени.

## Слоеве на baseline

```mermaid
flowchart TB
    Law[eIDAS 2.0 и актове за изпълнение] --> Profile[Пинован conformance profile]
    ARF[EUDI ARF] --> Profile
    RI[EUDI Reference Implementation] --> Versions[Exact tags / commit SHAs]
    Standards[OpenID / ISO / ETSI / CSC] --> Profile
    National[Национален закон, роли и схеми] -. неприключени .-> Profile
    Profile --> Build[Build и integration baseline]
    Versions --> Build
    Watch[Change watch] --> Impact[Impact analysis C1 / C2 / C3]
    Impact --> Profile
```

## Работна техническа стойност

| Артефакт | Временна стойност | Правило |
|---|---|---|
| EUDI ARF | candidate `v2.9.0`; observed local gitlink `c03dc5a…` | candidate release и текущият shallow `main` snapshot са различни записи; approval е pending |
| Android RI | candidate `2026.06.38-Demo`; observed `5657268…` | demo release е reference-only; dependency lock и adoption review са pending |
| iOS RI | candidate `2026.06.38-Demo`; observed `2bce046…` | demo release е reference-only; dependency resolution и adoption review са pending |
| Server и библиотеки | observed local gitlinks; component selection pending | без плаващ `main` в одобрен build; избраните commit-и и locks се записват в baseline |
| OpenID/HAIP/ISO/ETSI | candidate profile от observed RI/ARF/TS и приложимите актове; selection е `PENDING` | legal/trust/public cryptographic profile се одобрява с `DEC`; зависимата реализация се записва в ADR и не може да override-не DEC |
| WUA = WIA + KA | TS3 candidate profile; exact version pending | двата артефакта и revocation chaining се профилират заедно; WIA не е самостоятелен feature flag |
| Transparency engine | заменяем | стабилен проектен интерфейс, без vendor coupling |

> [!CAUTION]
> `Demo` endpoints, test trust anchors, sample credentials, default secrets и
> debug telemetry никога не преминават в release profile.

## Правни източници, посочени в спецификацията

[Контролираният source register](../baseline/legal-sources.md) включва eIDAS,
актовете за изпълнение, хоризонталните GDPR/accessibility/NIS2 източници,
QES/validation актовете и отделно маркирания български draft. Той съдържа URL,
applicability и дата на проверка, но всички clause mappings остават
`NOT_ASSESSED` до независим legal/technical review.

## Национален контекст

До Q-01 спецификацията използва МЕУ като sponsor/candidate Wallet Provider и
моделира registration, trust publication, wallet lifecycle, operations и
supervision като отделни роли. Това е planning assumption, а не окончателно
правно разпределение.

## Change control

| Клас | Пример | Реакция |
|---|---|---|
| C1 — нормативен blocker | задължителен credential/profile/certification change | незабавен impact analysis; milestone може да спре |
| C2 — interoperability | нов RI release или protocol correction | regression и cross-version tests |
| C3 — maintenance | dependency/security update без protocol change | нормален release процес |

След M3 protocol baseline не се сменя, освен при C1 или Critical security fix.

## Какво още липсва

- окончателно Q-01 разпределение на роли, controllers/processors и legal
  mandates;
- Q-02 approval на candidate releases и локално проверими exact release
  objects/dependency locks;
- одобрение на [conformance profile](../baseline/conformance-profile.md) и
  точните OpenID/ISO/ETSI/CSC профили;
- clause-level human review на seed-натата
  [traceability matrix](evidence/traceability.csv);
- одобрена national certification scheme, TOE boundary и CAB evidence
  expectations;
- DPIA, real-data authority, QTSP contract и production trust/key ceremonies.

Вижте [пълната нормативна и техническа база](reference/specification-v0.2.md#2-нормативна-и-техническа-база)
и [Q-01/Q-02](decisions.md#p0-блокери).
