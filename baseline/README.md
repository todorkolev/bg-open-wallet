# Baseline

Тази директория съдържа machine-readable входове за възпроизводима проектна
baseline.

| Файл | Роля |
|---|---|
| [`eu-digital-identity-wallet-repositories.json`](eu-digital-identity-wallet-repositories.json) | Пълен catalog snapshot на 85-те публични upstream repositories, техните URL, default branches и classification към 17.07.2026 г. |

Catalog snapshot-ът не избира автоматично dependencies за MVP. Exact upstream
commit-ите в текущото repository са Git gitlinks под
[`upstream/eu-digital-identity-wallet/`](../upstream/README.md).

След решение Q-02 тук трябва да се добавят планираните `versions.lock`,
`legal-sources.md`, `conformance-profile.md`, `change-watch.md` и
`exceptions.md`. Те ще описват одобрената implementation baseline, докато
organization catalog-ът остава по-широк справочен набор.
