# Transparency

[← Сигурност и поверителност](security-and-privacy.md) · [Архитектура](README.md) · [Wiki начало](../README.md) · [Operations →](../delivery/operations.md)

Тази страница определя точните и ограничени гаранции на transparency слоя. Той
не заменя wallet transaction history, status/revocation, правната оценка или
идентифицирането на всяко издаване за едно лице.

Pilot scope-ът е разделен: `release` commitments, inclusion/checkpoint и
witness evidence са enabled supply-chain gate по `CAP-052`, `SUP-001` и
`ACC-014`. `wallet_attestation`, `pid_issuance_commit` и
`qes_event_commit` са disabled по подразбиране и могат да се включат само чрез
conditional `CAP-050`, заедно с приложимия domain capability и Q-08/Q-17
privacy/governance gates. Общата услуга и schema не дават implicit enablement
на identity-adjacent event type.

## Разделени гаранции

| Цел | Какво доказва | Какво не доказва |
|---|---|---|
| T-A Binary transparency | кой source/build/measurement е одобрен и публикуван | че самият одобрен код няма vulnerability или че artefact-ът е разпространен през release channel |
| T-B Request-correlated issuance/signing | че очаквана issuance/signing операция има immutable commitment, само когато conditional `CAP-050` е избран | всички паралелни издавания за същото физическо лице или операции извън наблюдавания flow |
| T-C Ecosystem accountability | че issuer/QTSP е публикувал договорения тип събитие и checkpoint | правната валидност на събитието или липсата на извънсистемен канал |

## Публичен event commitment

За всеки enabled пилотен event type публичният запис съдържа само:

```text
log_entry_version
log_id
entry_id
entry_type                 # release, wallet_attestation, pid_issuance_commit,
                           # qes_event_commit or qseal_event_commit
issuer_or_service_id
opaque_correlation_handle  # random, wallet/request scoped
artifact_hash              # credential/signature/evidence или release-manifest hash; не identity hash
provenance_reference       # immutable URI/digest; required for release, optional otherwise
policy_version
created_at
previous/checkpoint reference
optional qualified timestamp reference
```

`qes_event_commit` означава natural-person QES, а `qseal_event_commit` —
legal-entity qualified seal; schema/validator никога не приема единия type или
credential role като другия. `opaque_correlation_handle` е задължителен за
wallet/request-scoped event и се
създава от този контекст, без да е derive-нат от идентичността. За `release`
той се пропуска: `artifact_hash` е hash на exact release manifest, а
`provenance_reference` сочи immutable provenance artefact. Това доказва
publication/approval в transparency log-а, не реално разпространение през app
store или друг release channel. Request handle-ът позволява на потребителя да
потвърди очаквано събитие, но не решава откриването на parallel identity
issuance.

> [!WARNING]
> Privacy-preserving identity-wide detection е отделен research/design въпрос
> Q-08. Докато няма формално анализиран OPRF/anonymous-index/notification модел,
> проектът не твърди, че открива всяко удостоверение, издадено на същата
> самоличност.

## Log-gated издаване

Тази state machine важи за issuance/signing event type само след enablement на
`CAP-050`; binary release gate-ът използва същите exact-hash/idempotency
инварианти, но няма credential/signature business state.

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

- `LOG_COMMITMENT_ACCEPTED` е необходимо, но не достатъчно: credential/signature final success не се връща преди `LOG_FINALIZED` с exact artifact hash;
- всяка стъпка е идемпотентна и crash-recoverable;
- orphan `LOG_PREPARED` entries се маркират `ABORTED`, без да се изтриват;
- accepted commitment, след който downstream operation се провали преди artifact creation, се затваря с immutable `ABORTED_AFTER_COMMIT`, което сочи original commitment и failure class;
- след artifact creation finalization outage остава `FINALIZATION_PENDING` и никога не връща success; retry-то е idempotent и приема само същия artifact hash;
- hash/conflict mismatch след accepted commitment е terminal `SECURITY_INCIDENT`, който quarantine-ва result-а и блокира retry с друг artifact;
- artifact hash се финализира след issuance; при несъответствие операцията е security incident;
- wallet проверява inclusion/consistency асинхронно и алармира при timeout или mismatch;
- key-bearing service и log service са отделни failure domains.

**Точна гаранция:** одобреният code path не може да завърши успешно без accepted
log commitment и финализиране на exact artifact hash. Гаранцията не обхваща
друг signing key, rogue administrator with external infrastructure,
compromised trust root или issuer извън договора.

## Witnesses, gossip и split view

- `SVC-TLOG` публикува signed checkpoints;
- поне `N` независими witnesses проверяват consistency и ко-подписват/архивират checkpoints;
- wallet/monitor services изпращат gossip summaries без user identifiers;
- несъвместими checkpoints са публично доказателство за equivocation;
- qualified timestamp/външно anchoring може да добави temporal evidence, но не заменя witnesses;
- blockchain/EBSI anchoring остава опционално и никога не съдържа лични или linkable данни.

Текущият quorum default, организациите и операторите се поддържат само в
[Q-17](../governance/decision-register.md#q-17). Тази страница определя механизма, но не дублира
променливата стойност.
