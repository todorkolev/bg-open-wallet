# Compliance workspace

[← Wiki начало](../README.md) · [Правна и техническа база](../foundation/baseline.md)

Тази секция е вход към evidence-driven refinement на requirements и controls. Тя не
твърди, че pilot-ът е compliant, certified или notified.

## Controlled baseline

| Артефакт | Отговор на въпроса |
|---|---|
| [Legal source register](../../baseline/legal-sources.md) | Кой официален източник е приложим, от кога и с какъв source-of-norm class? |
| [Version lock](../../baseline/versions.lock) | Коя точна версия, commit или checksum разглеждаме? |
| [Conformance profile](../../baseline/conformance-profile.md) | Кои формати, протоколи, криптографски избори и capabilities са одобрени? |
| [Change watch](../../baseline/change-watch.md) | Кои промени могат да обезсилят baseline-а? |
| [Exceptions register](../../baseline/exceptions.md) | Има ли временно и изрично одобрено отклонение? |

## Current assessment

[Current documentation and compliance gap assessment](gap-assessment.md)
отделя коригираните inconsistencies от 15-те оставащи legal, technical,
privacy, certification и evidence gaps. Те са blockers за съответните
promotion/compliance claims, но не са global stop за exact
`SYNTHETIC_E2E_V1` campaign. Заключението е `NOT_ASSESSED`, не compliance
verdict.

## Evidence chain

```mermaid
flowchart LR
    Source[Official source + clause] --> Req[Controlled requirement / child control ID]
    Req --> Design[Component / interface / data rule]
    Design --> Implementation[Versioned implementation_uri]
    Implementation --> Test[Test or review procedure]
    Test --> Evidence[Immutable evidence]
    Evidence --> Review[Named reviewer decision]
    Review --> Claim[Bounded claim]
```

Началната traceability матрица с candidate clause pointers е
[`docs/evidence/traceability.csv`](../evidence/traceability.csv), а правилата за
каноничния CSV header, source dispositions, статуси и evidence са само в
[evidence workspace](../evidence/README.md). Тази страница не дублира схемата
или lifecycle-а им.

Редовете са seed-нати като `NOT_ASSESSED`; source, clause, component и test са
candidate mappings, `actor`/`effective_from` са `PENDING`, а specialist review
полетата са празни до отделни human legal и technical reviews. Agent-generated
текст не може сам да повиши status до `COMPLIANT`. `IMPLEMENTED`, `VERIFIED` и
`COMPLIANT` изискват проверим `implementation_uri`; външни implementation и
evidence URI минават през същия safe-scheme allowlist, описан в [evidence
workspace](../evidence/README.md#evidence-uri).
