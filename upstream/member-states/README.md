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

## Сравнение на националните подходи (snapshot 2026-07-20)

Таблицата е policy/delivery сравнение по публикувани от съответните
национални институции източници. Тя не е conformance assessment. Текущо
национално приложение, pilot, prototype или план не сами по себе си
доказват EUDI Wallet certification. `Не е потвърдена` по-долу означава,
че цитираният official source не е достатъчно certificate/register evidence;
не е твърдение, че няма друга национална сертификация. Това е representative
seven-country comparator на подходи, релевантни за BGOW, не правен/status
survey на всички 27 Member States.

| Държава | Текущ national wallet / precursor | EUDI цел или план | EUDI certification evidence в този snapshot | Приложими уроци за BGOW |
|---|---|---|---|---|
| Нидерландия | Държавата разработва public wallet, като съществуващите канали за достъп до услуги трябва да останат достъпни ([Digitale Overheid](https://www.digitaleoverheid.nl/overzicht-van-alle-onderwerpen/identiteit/id-wallet/)). | Public wallet плюс бъдещ admission на private wallets. Отделно е демонстриран shared source/OOTS connector за общински данни ([official report](https://www.digitaleoverheid.nl/nieuws/gemeentelijke-brondata-succesvol-gekoppeld-aan-digitale-identiteitswallet/)). | Не е потвърдена; program и integration status не са certificate evidence. | Dual public/private model; запазване на alternative channels; shared issuer/source connector вместо point-to-point integrations. |
| Германия | Федералният проект изгражда state-provided wallet ([SPRIND](https://www.sprind.org/en/actions/strategic-projects/eudi-wallet)). | Планът съчетава държавен wallet с признаване на non-state wallets; prototype и architecture work са етапи към тази цел. | Не е потвърдена; цитираната project page не е регистър на сертифицирани wallets. | Отделно управление на state wallet и admission на private wallets; публични architecture/prototype artefacts като review input, а не като готов продукт. |
| Италия | Public IT-Wallet е интегриран в national `IO` app ([Dipartimento per la trasformazione digitale](https://innovazione.gov.it/progetti/sistema-it-wallet/)). | Официалният план предвижда public и private wallet providers и постепенно EUDI alignment. | Не е потвърдена; текущата IO функционалност се третира като national precursor, докато няма отделно certificate evidence. | Използване на вече разпространен public-service app за дистрибуция и UX; отделен admission процес за private providers. |
| Швеция | DIGG описва поетапна разработка: test environment е пусната отделно, а първата wallet версия е планирана за декември 2026 ([DIGG, 2026-04-15](https://www.digg.se/om-oss/nyheter/digital-identitet/nyheter/2026-04-15-stegvis-utveckling-for-den-digitala-identitetsplanboken)). | Официално посочената цел е certified wallet през 2029, с междинни releases преди това. | Няма current certification в цитирания source; 2029 е target, а не доказателство за настъпила сертификация. | Ясно разделяне на testable increments от certified end state; без преждевременни production твърдения. |
| Полша | `mObywatel` е current national app; отделната qualified-signature услуга предлага до 5 безплатни private-use документа месечно с избор между 5 providers ([mObywatel service information](https://info.mobywatel.gov.pl/en/uslugi/podpis-kwalifikowany)). | EUDI wallet pilot в `mObywatel` е обявен за декември 2026 ([Ministerstwo Cyfryzacji](https://www.gov.pl/web/cyfryzacja/europejski-portfel-tozsamosci-cyfrowej-zmierza-do-mobywatela)). | Не е потвърдена; pilot планът и current QES service не са EUDI Wallet certificate evidence. | Интеграция в национално приложение; provider-neutral multi-QTSP model вместо own QTSP като предпоставка. |
| Франция | `France Identité` е operational national identity app; на 2026-07-10 институцията съобщава 4,5 млн. users и check-in/boarding use at French airports, плюс планиран Geneva experiment за септември 2026 ([Ministère de l'Intérieur](https://www.interieur.gouv.fr/actualites/communiques-de-presse/france-identite-voyage-avec-vous-lapplication-est-desormais-utilisable-lors-de-lenregistrement-des)). | Текущата domestic airport услуга и планираният cross-border experiment са поетапни use cases; цитираната страница не фиксира окончателния EUDI admission етап. | Не е потвърдена; user adoption и travel use case не са сертификация. | Поетапно разширяване върху вече използван national eID UX; adoption metrics отделно от conformance evidence. |
| Австрия | `eAusweise` стъпва върху `ID Austria` и поддържа QR/offline проверка на driving licence и селективно age proof ([ID Austria](https://www.id-austria.gv.at/de/verwenden/eausweise)). | Цитираната current-service страница не дава пълен EUDI certification timeline; услугата е полезен operational precursor/reference. | Не е потвърдена от цитирания source; current national-wallet operation не трябва да се представя като EUDI certificate. | Преизползване на зрял national eID onboarding; offline verifier UX; data minimisation чрез binary/selective age proof. |

Общият модел е поетапна доставка чрез съществуващи national eID/public-service
канали, с отделно admission/certification за EUDI и без премахване на
alternative channels. Това подкрепя BGOW посоката за public wallet плюс
private-provider admission, shared issuer/verifier/OOTS components и multi-QTSP integration.
То не подкрепя own QTSP като необходима launch prerequisite. Преди
архитектура или code от някоя държава да бъдат adopted, те минават
отделни legal, licence, security, interoperability и Bulgarian operating-model reviews.

```bash
./scripts/upstreams init
./scripts/upstreams update
./scripts/upstreams status
./scripts/upstreams verify
```

`update` премества local checkouts към branch-овете в `.gitmodules`. Новите
gitlink commits се записват в главното repository само след отделен review.
