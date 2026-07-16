# Upstream source checkouts

Тази директория съдържа външен код само като Git submodules. Главното
repository commit-ва `.gitmodules` и gitlink commit SHA, но не upstream
файловете.

- [Пълен каталог и инструкции](../docs/upstream-repositories.md)
- [Machine-readable organization snapshot](../baseline/eu-digital-identity-wallet-repositories.json)
- `eu-digital-identity-wallet/` — всички публични repositories на официалната
  EUDI Wallet GitHub организация към catalog snapshot-а.

Не редактирайте upstream checkout директно. За product промени създайте
контролиран fork/component repository и запишете upstream/pin/license в неговия
component manifest.
