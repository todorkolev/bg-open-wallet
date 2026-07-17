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

[Documentation and compliance gap assessment — 17.07.2026](gap-assessment-2026-07-17.md)
отделя коригираните inconsistencies от 12-те оставащи legal, technical,
privacy, certification и evidence blockers. Заключението е `NOT_ASSESSED`, не
compliance verdict.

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
статуси и evidence са в [evidence workspace](../evidence/README.md). Тя използва
следните задължителни полета:

```text
requirement_id,norm_class,source_reference,source_clause,applicability,
interpretation,component_id,control_id,implementation_uri,test_id,test_result_uri,
manual_evidence_uri,owner,reviewer,reviewed_at,status,deviation_id,notes
```

Редовете са seed-нати като `NOT_ASSESSED`; source, clause, component и test са
candidate mappings до human legal/technical review. Agent-generated текст не
може сам да повиши status до `COMPLIANT`. `IMPLEMENTED`, `VERIFIED` и
`COMPLIANT` изискват проверим `implementation_uri`; външни implementation и
evidence URI минават през същия safe-scheme allowlist, описан в
[evidence workspace](../evidence/README.md).
