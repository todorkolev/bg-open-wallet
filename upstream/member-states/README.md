# Member-state wallet repositories

[← Upstream source checkouts](../README.md)

Тук са pinned shallow Git submodules на конкретните национални реализации,
прототипи и reference repositories, обсъдени за сравнителен анализ. Локалният
gitlink позволява review и периодично синхронизиране; той **не** означава
adoption, security assessment, certification или право за reuse.

| Държава | Локални repositories | Роля |
|---|---|---|
| Нидерландия | [`nl-wallet`](netherlands/nl-wallet) | Най-пълният публичен national wallet monorepo; EUPL code, но `non-free/` assets не се преизползват. |
| Швеция | [`wallet-app-android`](sweden/wallet-app-android), [`wallet-app-ios`](sweden/wallet-app-ios), [`wallet-ecosystem`](sweden/wallet-ecosystem), [`wallet-provider`](sweden/wallet-provider), [`wallet-client-gateway`](sweden/wallet-client-gateway), [`wallet-account`](sweden/wallet-account), [`wallet-backend-reference`](sweden/wallet-backend-reference) | Holder apps и модулен provider/account/gateway ecosystem. |
| Италия | [`io-app`](italy/io-app), [`io-wallet`](italy/io-wallet), [`eid-wallet-it-docs`](italy/eid-wallet-it-docs), [`io-react-native-wallet`](italy/io-react-native-wallet), [`io-eudiw-app`](italy/io-eudiw-app) | Production UX, backend и national specification references. `io-wallet` няма root licence; metadata-only MIT declarations не са достатъчни за code reuse. |
| Латвия | [`mobile-android`](latvia/mobile-android), [`mobile-ios`](latvia/mobile-ios), [`api-wallet`](latvia/api-wallet), [`edim-lib-android-wallet-core`](latvia/edim-lib-android-wallet-core) | NOBID pilot holder/backend/core code. |
| Германия | [`animo`](germany/animo), [`ubique`](germany/ubique), [`eidas-2.0-architekturkonzept`](germany/eidas-2.0-architekturkonzept), [`wallet-development-documentation-public`](germany/wallet-development-documentation-public) | FUNKE prototypes и official architecture/development documentation. Monorepo licence clearance е component-by-component. |
| Австрия | [`valera`](austria/valera), [`vck`](austria/vck), [`wallet-issuing-backend`](austria/wallet-issuing-backend), [`wallet-relying-party`](austria/wallet-relying-party) | Apache-2.0 protocol testbed, issuer и verifier. |
| Гърция | [`eudi-app-android-wallet-ui`](greece/eudi-app-android-wallet-ui), [`eudi-srv-web-issuing-eudiw-py`](greece/eudi-srv-web-issuing-eudiw-py), [`eudi-web-wallet-mock`](greece/eudi-web-wallet-mock) | National EC derivatives и testbed references. |
| Естония | [`eudi-wallet-poc`](estonia/eudi-wallet-poc) | Android wallet proof of concept. |
| Португалия | [`autenticacao.gov`](portugal/autenticacao.gov) | National eID middleware integration reference; не е holder wallet implementation. |

```bash
./scripts/upstreams init
./scripts/upstreams update
./scripts/upstreams status
./scripts/upstreams verify
```

`update` премества local checkouts към branch-овете в `.gitmodules`. Новите
gitlink commits се записват в главното repository само след отделен review.
