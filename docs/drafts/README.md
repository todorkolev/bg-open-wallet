# Работни драфтове

Тази директория съдържа неканонични материали, които още се обсъждат и не
трябва да се тълкуват като одобрена архитектура, нормативен baseline, правно
становище, certification verdict или декларация за квалифициран статус.

Драфтовете са място за:

- събиране на проучвания и варианти, преди да се вземе решение;
- записване на аргументи, рискове, оценки и отворени въпроси;
- подготовка на промени към каноничните architecture, requirements,
  governance, compliance и delivery документи;
- запазване на контекст, който не бива да се изгуби между работните сесии.

## Правила

1. Всеки драфт има статус, дата на snapshot-а и ясно описани граници.
2. Драфтът може да предлага решение, но не го активира.
3. Controlled requirement, decision, risk или capability не се променя само
   защото е описан тук.
4. Правни и продуктови твърдения се проверяват от legal, security,
   certification и procurement участниците преди приемане.
5. Одобрено решение се пренася атомарно в каноничните документи, тестове и
   traceability. След това драфтът се маркира като заменен или архивен.
6. Драфт не се използва като production configuration или като доказателство
   за съответствие.

## Текущи драфтове

| Документ | Статус | Snapshot | Предмет |
|---|---|---|---|
| [Agent-driven имплементация и автоматизация](agent-implementation-and-automation-plan.md) | SIMPLIFIED DESIGN MATERIALIZED | 20.07.2026 | Rationale for the direct current-doc → Backlog.md → native-agent workflow under `automation/` |
| [Development среда и изолация на агенти](development-environment-and-agent-isolation.md) | SUPERSEDED BY ADR-002 — DESIGN HISTORY ONLY | 20.07.2026 | One-host/worktree recovery rationale; runtime topology is replaced by canonical devcontainer + embedded DinD |
| [Две имплементации за УЕП и КЕП](signing-architecture-and-certification.md) | SUPERSEDED FOR ACTIVE ARCHITECTURE — DESIGN HISTORY ONLY | 20.07.2026 | Заменена от canonical [QES/signing architecture](../architecture/qes.md), [QTSP architecture](../architecture/qtsp.md) и [QTSP implementation plan](../delivery/qtsp-implementation-plan.md); пази rationale, но не активира release, own-QTSP или qualified claim |
| [TEE атестация на backend услуги](backend-tee-attestation.md) | CONCRETE RECOMMENDATION — NOT ADOPTED | 20.07.2026 | Wallet-verifiable source → reproducible artefact → measurement → fresh attestation → session binding за bounded confidential backend workloads |
| [Web3 smart account и безопасно възстановяване](web3-smart-account-recovery.md) | WORKING DRAFT — NOT ADOPTED | 19.07.2026 | Recoverable EVM smart account, УЕП/КЕП-assisted signer rotation, challenge/dispute, privacy, custody граница и reuse на EUDI инфраструктурата |
| [Privacy-preserving ZKP presentation архитектура](zkp-presentation-architecture.md) | CONCRETE RECOMMENDATION — NOT ADOPTED | 20.07.2026 | Общ mobile-prover/verifier framework с allowlisted proof profiles, conditional capability negotiation, age-over-18 first slice и explicit downgrade policy |
| [Адопция на third-party wallet компоненти](third-party-component-adoption.md) | WORKING DRAFT — NOT ADOPTED | 26.07.2026 | Source класове, `TPA-01`…`TPA-08` admission критерии и `OBSERVED → EVALUATED → CANDIDATE → ADOPTED` процедура за компоненти извън EC и member-state каталозите |
| [Regenerative Software — приложими идеи](regenerative-software-methodology.md) | WORKING DRAFT — NOT ADOPTED | 03.08.2026 | Съпоставка на седемте примитива с BGOW workflow-а; предложения за селективна инвалидация, pre-dispatch intent-валидация, rework provenance и drift labels |

## Преминаване към каноничната документация

Преди промотиране на решение:

1. затваряме приложимите въпроси в
   [регистъра на решенията](../governance/decision-register.md) и записваме
   точния ADR/DEC;
2. изпълняваме приложимите product, architecture, security, privacy, legal,
   licence, operations и certification reviews;
3. одобряваме bounded scope, threat/data model, owner, version pins,
   verification, recovery/rollback и exit strategy;
4. обновяваме атомарно засегнатите canonical architecture, component,
   integration, requirements, risks, acceptance, delivery, evidence и
   traceability artefacts;
5. добавяме machine-checkable configuration или runtime artefact едва след
   тази canonical промяна;
6. маркираме драфта като `SUPERSEDED`, `ADOPTED BY <DEC>` или го запазваме
   само като историческа обосновка.

Domain-specific promotion условията остават в съответния драфт. Например QES
предложението продължава да изисква приложимите counsel, CAB, QSCD
certification-body и КРС проверки; те не са общо условие за всеки development
или tooling draft.
