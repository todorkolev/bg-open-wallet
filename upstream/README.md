# Upstream source checkouts

Тази директория съдържа външен код само като Git submodules. Главното
repository commit-ва `.gitmodules` и gitlink commit SHA, но не upstream
файловете.

`scripts/upstreams` управлява само тези root-catalog gitlinks. Nested
submodules, декларирани от външен repository, не се sync-ват или
инициализират автоматично.

- [Пълен каталог и инструкции](../docs/upstream/README.md)
- [Source-level audit на exact pins](../docs/audits/upstream-source-audit-2026-07-20.md)
- [Machine-readable organization snapshot](../baseline/eu-digital-identity-wallet-repositories.json)
- `eu-digital-identity-wallet/` — всички публични repositories на официалната
  EUDI Wallet GitHub организация към catalog snapshot-а.
- [`member-states/`](member-states/README.md) — курирани national wallet
  implementations, prototypes, specifications и integration references,
  организирани по държава.

Не редактирайте upstream checkout директно. За product промени създайте
контролиран fork/component repository и запишете upstream/pin/license в неговия
component manifest.
