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
| [Agent-driven имплементация и автоматизация](agent-implementation-and-automation-plan.md) | WORKING DRAFT — NOT ADOPTED | 18.07.2026 | Candidate operating model, инструменти, repository организация, agent delivery orchestration, human gates и поетапно приемане |
| [Две имплементации за УЕП и КЕП](signing-architecture-and-certification.md) | WORKING DRAFT | 18.07.2026 | Production УЕП с device-held key; production КЕП със собствен QTSP и exact certified/notified remote-QSCD; общи компоненти, threshold R&D, TEE, сертификация и план |

## Преминаване към каноничната документация

Преди промотиране на решение:

1. затваряме приложимите въпроси в
   [регистъра на решенията](../governance/decision-register.md);
2. потвърждаваме legal и certification interpretation с български counsel,
   CAB, QSCD certification body и КРС;
3. одобряваме threat model, cryptographic profile и recovery модела;
4. обновяваме едновременно
   [QES архитектурата](../architecture/qes.md),
   [QTSP границата](../integrations/ext-qtsp.md), requirements, risks,
   acceptance criteria, delivery plan и traceability;
5. пазим този документ само като историческа обосновка или го заменяме с
   конкретните ADR/DEC записи.
