---
schema: bg-open-wallet.baseline.exceptions/v1
checked_at: 2026-07-17
register_approval_status: PENDING
assessment_status: NOT_ASSESSED
owner: PENDING
---

# Exceptions register

[← Change watch](change-watch.md) · [Baseline index](README.md) · [Compliance workspace](../docs/compliance/README.md)

> [!IMPORTANT]
> Към 17.07.2026 г. **няма одобрени изключения**. Празният register не означава
> съответствие. Неяснота, липсваща функция или отложено решение е blocker, а не
> мълчаливо exception.

## Governing rules

- Exception може да отклонява само одобрено project/technical правило, когато
  приложимото право и certification scheme позволяват това.
- Exception не може да отменя или намалява законово задължение.
- Всеки запис има точен обхват, source classification, requirement IDs, риск,
  компенсаторна мярка, test/evidence, owner и краен срок.
- `PENDING` или `DRAFT` exception не е разрешение за implementation/release.
- След изтичане exception-ът автоматично блокира release, докато не бъде
  `CLOSED` или повторно одобрен с нова дата.
- Всеки operative exception изисква отделни `APPROVED` решения от Architecture,
  Security, Privacy/DPO, Legal и Certification. `N/A`, мълчаливо одобрение или
  общ project sign-off не заместват нито едно от петте решения.
- `Evidence` следва immutable URI allowlist-а от
  [`docs/evidence/README.md`](../docs/evidence/README.md#evidence-uri). При
  свързване към traceability `Requirement/source` съдържа точния requirement
  или source identifier, а `Scope` изброява всеки засегнат component/selector;
  общо или несвързано изключение не е operative за реда.

## Approved exceptions

| ID | Requirement/source | Scope | Owner | Expires | Compensating control | Evidence | Architecture approval | Security approval | Privacy/DPO approval | Legal approval | Certification approval | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| — | Няма одобрени записи | — | — | — | — | — | — | — | — | — | — | — |

## Entry template

```yaml
id: EX-YYYY-NNN
title: PENDING
status: PENDING
source_classes: [] # values from legal-sources.md classification
source_ids: []
requirement_ids: []
components: []
environments: []
rationale: PENDING
legal_permissibility: PENDING
risk:
  description: PENDING
  likelihood: PENDING
  impact: PENDING
compensating_controls: []
verification: []
evidence: []
owner: PENDING
requested_at: YYYY-MM-DD
effective_from: PENDING
expires_at: PENDING
approvals:
  architecture: PENDING
  security: PENDING
  privacy_dpo: PENDING
  legal: PENDING
  certification: PENDING
closure_criteria: []
superseded_by: null
```

Allowed lifecycle: `PENDING` → `APPROVED` or `REJECTED`; an approved entry later
becomes `CLOSED` or `EXPIRED`. Only an `APPROVED`, non-expired 13-column record
with all five approvals set to `APPROVED` is operative.
