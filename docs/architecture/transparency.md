# Transparency

[← Сигурност и поверителност](security-and-privacy.md) · [Wiki начало](../README.md) · [Operations →](../delivery/operations.md)

Тази страница определя точните и ограничени гаранции на transparency слоя. Той
не заменя wallet transaction history, status/revocation, правната оценка или
идентифицирането на всяко издаване за едно лице.

## Разделени гаранции

| Цел | Какво доказва | Какво не доказва |
|---|---|---|
| T-A Binary transparency | кой source/build/measurement е одобрен и публикуван | че самият одобрен код няма vulnerability или че artefact-ът е разпространен през release channel |
| T-B Request-correlated issuance/signing | че очаквана issuance/signing операция има immutable commitment | всички паралелни издавания за същото физическо лице или операции извън наблюдавания flow |
| T-C Ecosystem accountability | че issuer/QTSP е публикувал договорения тип събитие и checkpoint | правната валидност на събитието или липсата на извънсистемен канал |

## Публичен event commitment

За пилота публичният запис съдържа само:

```text
log_entry_version
log_id
entry_id
entry_type                 # release, wallet_attestation, pid_issuance_commit, qes_event_commit
issuer_or_service_id
opaque_correlation_handle  # random, wallet/request scoped
artifact_hash              # credential/signature/evidence или release-manifest hash; не identity hash
provenance_reference       # immutable URI/digest; required for release, optional otherwise
policy_version
created_at
previous/checkpoint reference
optional qualified timestamp reference
```

`opaque_correlation_handle` е задължителен за wallet/request-scoped event и се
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

```mermaid
stateDiagram-v2
    [*] --> REQUEST_VALIDATED
    REQUEST_VALIDATED --> LOG_PREPARED
    LOG_PREPARED --> LOG_COMMITMENT_ACCEPTED
    LOG_PREPARED --> ABORTED: operation fails
    LOG_COMMITMENT_ACCEPTED --> ARTIFACT_ISSUED
    ARTIFACT_ISSUED --> LOG_FINALIZED
    LOG_FINALIZED --> COMPLETED
```

Правила:

- credential/signature final response не се връща преди `LOG_COMMITMENT_ACCEPTED`;
- всяка стъпка е идемпотентна и crash-recoverable;
- orphan `LOG_PREPARED` entries се маркират `ABORTED`, без да се изтриват;
- artifact hash се финализира след issuance; при несъответствие операцията е security incident;
- wallet проверява inclusion/consistency асинхронно и алармира при timeout или mismatch;
- key-bearing service и log service са отделни failure domains.

**Точна гаранция:** одобреният code path не може да завърши успешно без log
commitment. Гаранцията не обхваща друг signing key, rogue administrator with
external infrastructure, compromised trust root или issuer извън договора.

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
