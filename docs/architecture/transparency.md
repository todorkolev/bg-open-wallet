# Transparency

[← Сигурност и поверителност](security-and-privacy.md) · [Архитектура](README.md) · [Wiki начало](../README.md) · [Operations →](../delivery/operations.md)

Тази страница определя точните и ограничени гаранции на transparency слоя. Той
не заменя wallet transaction history, status/revocation, правната оценка или
идентифицирането на всяко издаване за едно лице.

Active scope-ът е разделен: единствено `release` commitments,
inclusion/consistency/checkpoint и witness evidence са enabled supply-chain gate
по `CAP-052`, `SUP-001`, `ACC-014` и `DEC-017`. `DEC-008` executable-disables
`wallet_attestation`, `pid_issuance_commit`, `uep_event_commit`,
`qes_event_commit`, `qseal_event_commit` и всеки substitute identity-adjacent
type: няма call, wait, queue, retry, precomputation, schema admission branch или
shared identity handle. Future enablement изисква ново reviewed decision и
privacy package; общата услуга не дава implicit enablement.

## Разделени гаранции

| Цел | Какво доказва | Какво не доказва |
|---|---|---|
| T-A Binary transparency | кой source/build/measurement е одобрен и публикуван | че самият одобрен код няма vulnerability или че artefact-ът е разпространен през release channel |
| T-B Future request-correlated issuance/signing | potential future guarantee only after a new decision enables exact `CAP-050` type; no active schema/code branch | всички паралелни издавания за същото физическо лице или операции извън наблюдавания flow |
| T-C Future ecosystem accountability | potential future issuer/QTSP event guarantee; executable-disabled in active V1 | правната валидност на събитието или липсата на извънсистемен канал |

## Публичен event commitment

За active `release` event публичният запис съдържа само:

```text
log_entry_version
log_id
entry_id
entry_type                 # release
issuer_or_service_id
artifact_hash              # exact release-manifest hash; never identity hash
provenance_reference       # immutable URI/digest
policy_version
created_at
previous/checkpoint reference
optional external release-time anchoring reference
```

Active schema не приема identity/request correlation handle или
credential/signature event type. `artifact_hash` е 64-char lowercase-hex
SHA-256 върху ASCII bytes на exact `bgow-project-wire-v1` compact release-manifest
JWS, а
`provenance_reference` сочи immutable provenance artefact. Това доказва
publication/approval в transparency log-а, не реално разпространение през app
store или друг release channel.

> [!WARNING]
> `DEC-008` избира да няма identity-wide detection в active V1. Не се публикува
> identity hash, blind index или substitute event и проектът не твърди, че
> открива всяко удостоверение/подпис, свързано със същата самоличност. Бъдеща
> промяна изисква ново решение, DPIA и independently tested hiding design.

## Log-gated издаване

Тази state machine е active само за binary `release` gate-а. Показаните generic
artifact state names не създават issuance/signing route; такъв route би бил
допустим единствено след бъдещо enablement на `CAP-050` чрез ново решение.

```mermaid
stateDiagram-v2
    [*] --> REQUEST_VALIDATED
    REQUEST_VALIDATED --> LOG_PREPARED
    LOG_PREPARED --> LOG_COMMITMENT_ACCEPTED
    LOG_PREPARED --> ABORTED: operation fails
    LOG_COMMITMENT_ACCEPTED --> ARTIFACT_ISSUED
    LOG_COMMITMENT_ACCEPTED --> ABORTED_AFTER_COMMIT: downstream fails before artifact
    ARTIFACT_ISSUED --> LOG_FINALIZED
    ARTIFACT_ISSUED --> FINALIZATION_PENDING: log unavailable
    FINALIZATION_PENDING --> LOG_FINALIZED: idempotent retry verifies exact hash
    ARTIFACT_ISSUED --> SECURITY_INCIDENT: artifact/hash mismatch
    FINALIZATION_PENDING --> SECURITY_INCIDENT: conflict or unrecoverable mismatch
    LOG_FINALIZED --> COMPLETED
    ABORTED --> [*]
    ABORTED_AFTER_COMMIT --> [*]
    SECURITY_INCIDENT --> [*]
```

Правила:

- `LOG_COMMITMENT_ACCEPTED` е необходимо, но не достатъчно: release success не
  се връща преди `LOG_FINALIZED` с exact manifest hash и required witness evidence;
- всяка стъпка е идемпотентна и crash-recoverable;
- orphan `LOG_PREPARED` entries се маркират `ABORTED`, без да се изтриват;
- accepted commitment, след който downstream operation се провали преди artifact creation, се затваря с immutable `ABORTED_AFTER_COMMIT`, което сочи original commitment и failure class;
- след artifact creation finalization outage остава `FINALIZATION_PENDING` и никога не връща success; retry-то е idempotent и приема само същия artifact hash;
- hash/conflict mismatch след accepted commitment е terminal `SECURITY_INCIDENT`, който quarantine-ва result-а и блокира retry с друг artifact;
- manifest hash се финализира след създаване на exact release artefact; при несъответствие операцията е security incident;
- release verifier/monitor проверява inclusion/consistency и witness evidence и алармира при timeout или mismatch;
- key-bearing service и log service са отделни failure domains.

**Точна гаранция:** release code path не може да завърши успешно без accepted
log commitment, финализиране на exact manifest hash и required witness quorum.
Гаранцията не обхваща
друг signing key, rogue administrator with external infrastructure,
compromised trust root или issuer извън договора.

## Witnesses, gossip и split view

- `SVC-TLOG` публикува signed checkpoint при променящо се дърво поне веднъж на
  15 минути;
- active policy е 2-of-3 върху три distinct key/tenant/process domains:
  `release-operator`, `independent-review` и `audit`;
- всеки release има inclusion/consistency proof, signed checkpoint и поне две
  валидни cosignatures от различни domains; duplicate domain не се брои;
- release monitor services изпращат gossip summaries без user identifiers;
- несъвместими checkpoints са публично доказателство за equivocation;
- missing quorum, unknown/stale key, inconsistent tree, split view или witness
  outage под 2-of-3 блокира release; няма emergency bypass;
- външно release anchoring може да добави temporal evidence, но не заменя
  witnesses и не е signature timestamp claim;
- blockchain/EBSI anchoring остава опционално и никога не съдържа лични или linkable данни.

Contract-ът остава configurable M-of-N, но горната 2-of-3 стойност е exact
active policy по `DEC-017`, не default. Реални независими organisations, MoU,
production keys и SLA са promotion evidence; synthetic domains доказват
механизма, не institutional independence.

## Active synthetic retention

Indefinite retention се отнася само до публичните D0 non-identity release
manifest/leaf/checkpoint, inclusion/consistency proof и cosignature records.
Ordinary admission/finalization/retry journal се изтрива до 30 дни, а conflict,
split-view и security-incident journal/evidence — до 180 дни. Нито един internal
journal, request handle или бъдещ identity-adjacent type не наследява публичния
indefinite срок. `DEC-008` забранява identity-adjacent records изцяло в active
profile; реални retention/hold exceptions изискват ново privacy decision.
