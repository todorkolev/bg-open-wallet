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
| [Agent-driven имплементация и автоматизация](agent-implementation-and-automation-plan.md) | CONCRETE RECOMMENDATION — NOT ADOPTED | 18.07.2026 | GitHub/Codex/Temporal operating model, repository организация, agent delivery orchestration, human gates и поетапно приемане |
| [Development среда и изолация на агенти](development-environment-and-agent-isolation.md) | CONCRETE RECOMMENDATION — NOT ADOPTED | 18.07.2026 | Rocky-hosted SSH container, Ubuntu userspace, Moby/Compose/gVisor baseline, trust boundaries, preflight, recovery и external verification |
| [Implementation technology stack](implementation-technology-stack.md) | TECHNOLOGY SELECTION COMPLETE — GOVERNANCE ADOPTION PENDING | 18.07.2026 | Финализиран минимален OSS stack без отворени A/B избори, EU reuse ядро, 38-component matrix, 20 external boundaries и assurance gates |
| [Две имплементации за УЕП и КЕП](signing-architecture-and-certification.md) | WORKING DRAFT | 18.07.2026 | Production УЕП с device-held key; production КЕП със собствен QTSP и exact certified/notified remote-QSCD; общи компоненти, TEE, сертификация и план |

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
