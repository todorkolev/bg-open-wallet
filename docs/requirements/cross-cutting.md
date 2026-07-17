# Cross-cutting requirements

[← Services](services.md) · [Requirements index](README.md) · [Incidents →](incidents.md)

Това е единственият каноничен дом на governance, data, security, support и
operations requirements и техните source labels.

## Controlled definitions

| ID | Scope | Source labels | Requirement |
| --- | --- | --- | --- |
| <a id="gov-001"></a>GOV-001 | release/legal | `EU + PROJECT` | Application software в приложимия eIDAS scope има explicit open-source license и published source; всяко допустимо ограничено изключение е clause-mapped, review-нато и видимо в SBOM/license report. Няма „open source“ claim само защото source е достъпен. |
| <a id="gov-002"></a>GOV-002 | roles/admin | `EU + PROJECT` | Несъвместимите institutional/service roles, keys, deployment identities, approval groups и audit scopes са разделени; privileged промяна използва four-eyes и named decision owner. |
| <a id="gov-003"></a>GOV-003 | всеки component | `PROJECT` | Всеки component има versioned manifest с owner, upstream/license, interfaces, data classes/retention, keys/secrets, trust assumptions, dependencies/consumers, verification commands, threat model, deployment profile и deviations. |
| <a id="dat-001"></a>DAT-001 | wallets/services/ops | `EU + PROJECT` | Забранени са централен usage graph, credential/presentation/consent payload telemetry, identity hashes в public logs и production-like personal test fixtures. Request IDs се третират като potentially personal до DPIA; real-data processing изисква approved inventory, lawful basis, controller/processor map, retention и explicit authority. |
| <a id="sec-001"></a>SEC-001 | всички components | `EU + ARF/TS + PROJECT` | Всеки component има review-нат threat model и negative/security tests за applicable abuse cases. Release е blocked при unresolved Critical/High, private-key export, consent/RP/status bypass, unpinned dependency, PII leakage, invalid QES authorization или непроверен recovery/rollback. |
| <a id="sup-001"></a>SUP-001 | source/build/release | `EU + PROJECT` | Source и dependencies са exact-pinned; build генерира SBOM, provenance, hashes, license report и reproducible/independent verification procedure. Signed wallet release/update manifest-ът съдържа version, minimum-supported/blocked-version policy и schema-compatibility metadata; rollback artefact-ът остава exact-pinned и independently verifiable. Release manifest hash-ът и provenance reference се публикуват като `release` commitment в SVC-TLOG, а inclusion/checkpoint/witness verification е release gate. Android и iOS evidence не се представят като по-силни от реално проверимото. |
| <a id="ops-001"></a>OPS-001 | operations/resilience | `EU + PROJECT` | Има reviewed SLO/RTO/RPO, incident/support runbooks, encrypted backups само за допустими data, key-aware restore/rotation/revocation/rollback exercises и immutable security-audit continuity. Wallet upgrade прилага versioned transactional local credential/history schema migration; downgrade към blocked/under-minimum version се отхвърля, а rollback е допустим само към approved non-blocked compatible artefact. Non-exportable wallet keys остават в secure hardware; при невъзможна migration credential се reissue-ва без key export. Wallet private keys не се backup-ват centrally. |
