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
| [Agent-driven имплементация и автоматизация](agent-implementation-and-automation-plan.md) | MATERIALIZED AS R0 CANDIDATE — GOVERNANCE ADOPTION PENDING | 20.07.2026 | Design history; the non-duplicated candidate workflow scaffold is under `automation/`, with activation locked |
| [Development среда и изолация на агенти](development-environment-and-agent-isolation.md) | MATERIALIZED AS R0 CANDIDATE — GOVERNANCE ADOPTION PENDING | 20.07.2026 | Design history; candidate environment/recovery policy and explicit unqualified state are under `automation/` |
| [Implementation technology stack](implementation-technology-stack.md) | PRODUCT TECHNOLOGY SELECTION COMPLETE — PROMOTION PENDING G0 ALLOCATION | 19.07.2026 | Финализиран product stack, чиято canonical promotion зависи от G0 component/ownership allocation, включително external срещу future own-QTSP boundaries, и от R0 agent qualification |
| [Две имплементации за УЕП и КЕП](signing-architecture-and-certification.md) | SUPERSEDED FOR ACTIVE ARCHITECTURE — DESIGN HISTORY ONLY | 20.07.2026 | Заменена от canonical [QES/signing architecture](../architecture/qes.md), [QTSP architecture](../architecture/qtsp.md) и [QTSP implementation plan](../delivery/qtsp-implementation-plan.md); пази rationale, но не активира release, own-QTSP или qualified claim |
| [TEE атестация на backend услуги](backend-tee-attestation.md) | CONCRETE RECOMMENDATION — NOT ADOPTED | 20.07.2026 | Wallet-verifiable source → reproducible artefact → measurement → fresh attestation → session binding за bounded confidential backend workloads |
| [Web3 smart account и безопасно възстановяване](web3-smart-account-recovery.md) | WORKING DRAFT — NOT ADOPTED | 19.07.2026 | Recoverable EVM smart account, УЕП/КЕП-assisted signer rotation, challenge/dispute, privacy, custody граница и reuse на EUDI инфраструктурата |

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
