# Incident requirements

[← Cross-cutting](cross-cutting.md) · [Requirements index](README.md) · [Acceptance criteria →](../acceptance-criteria.md)

Това е единственият каноничен дом на `INC-001`–`INC-007` и техните source
labels.

## Controlled definitions

| ID | Source labels | Requirement |
| --- | --- | --- |
| <a id="inc-001"></a>INC-001 | `EU` | При възможен breach/compromise се записва оценката по критериите от Приложение I на 2025/847 и дали надеждността на wallet solution, validation mechanism или eID scheme е засегната. |
| <a id="inc-002"></a>INC-002 | `EU` | При формално Wallet Solution suspension provision и новата activation на solution-а се спират по приложимия incident profile. Issuing Member State взема и записва отделно решение дали associated Wallet Units да бъдат revoked; unit revocation не се извежда автоматично от solution suspension. Решението и мерките се прилагат без неоснователно забавяне и в приложимия 24-часов срок, като сигурната data portability остава налична. |
| <a id="inc-003"></a>INC-003 | `EU` | За suspension се изпраща ясна информация без неоснователно забавяне и до 24 часа до националните SPOC, Commission, засегнатите users и регистрираните RPs. Payload-ът съдържа поне provider; solution ID/version; detection/effective/suspension times; contacts; breach и compromised-data description; approximate affected users; impacts/user mitigations; remedy, deadline и applicable transition plan. |
| <a id="inc-004"></a>INC-004 | `EU` | При re-establishment всички получатели на suspension notice се уведомяват без неоснователно забавяне за remedy/re-establishment times, мерки и residual impacts. |
| <a id="inc-005"></a>INC-005 | `EU + EUDI-TS` | Ако breach/compromise не е отстранен до 3 месеца от suspension, засегнатата Wallet Solution се оттегля и валидността ѝ се отнема без неоснователно забавяне и до 72 часа след изтичането. Associated Wallet Units се revoke-ват terminal: всички WIA entries се revoke-ват; KA entries — само по приложимото TS3 compromised-storage/per-KA правило; PID revocation chaining е задължително, а другите attestation issuers следват своята публикувана policy. Не се издават нови WIA/KA или units и сигурната portability се запазва. Краткоживеещ WUA token не се представя като самостоятелен normative lifecycle object. |
| <a id="inc-006"></a>INC-006 | `EU` | За withdrawal се уведомяват SPOC, Commission, affected users и registered RPs без неоснователно забавяне и до 24 часа с полетата по 2025/847, чл. 9. |
| <a id="inc-007"></a>INC-007 | `EU` | Информацията до Commission/SPOC се изпраща чрез CIRAS или договорен еквивалент; този път е активен от 07.05.2026 г. |
