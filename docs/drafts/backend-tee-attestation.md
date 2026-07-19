# Драфт: криптографски проверима TEE атестация на backend услуги

> **Статус:** CONCRETE RECOMMENDATION — NOT ADOPTED
>
> **Версия:** 0.1
>
> **Snapshot:** 20.07.2026 г.
>
> **Обхват:** wallet-verifiable `source → reproducible artefact → measurement
> → fresh attestation → exact session` профил за ограничени confidential
> backend workloads
>
> **Извън обхват:** EUDI credential attestations, WIA/KA, mobile WSCD,
> УЕП/КЕП signing trust boundaries, QSCD/SAM/HSM сертификация и общо
> изискване всеки backend компонент да работи в TEE

[← Работни драфтове](README.md)

Този документ избира конкретна engineering посока за обсъждане. Той не е
приет DEC/ADR, production configuration, правно становище, Security Target,
certification verdict или доказателство за съответствие. До canonical
приемане не активира capability и не променя controlled requirements.

## 1. Финално предложение

Изграждаме **отделен attested confidential-worker profile**, чрез който
wallet-ът локално доказва, че чувствителни данни ще бъдат изпратени по точно
тази криптографска сесия към точно разрешен workload в genuine и актуален
TEE. Профилът не се поставя пред целия backend. Използва се само когато
конкретна операция неизбежно трябва да разкрие чувствителен plaintext на
сървърна логика и тази допълнителна гаранция оправдава по-големия TCB.

Първият implementation и qualification target е standalone stateless
`Attested Confidential Worker` (ACW), който изпълнява само synthetic
deterministic transform. Той доказва protocol-а и operational lifecycle-а, но
не е production component и не обработва citizen data. Първата реална услуга
се избира чрез DEC/ADR едва след като е доказано, че wallet-ът е пряк клиент,
целият plaintext path може да остане в bounded worker и операцията не е
по-добре да бъде изпълнена локално на телефона.

V1 фиксира следните решения:

- AMD SEV-SNP confidential VM и директна проверка на raw attestation report;
- минимален launch-measured supervisor и read-only `dm-verity` filesystem;
- hermetic и byte-for-byte reproducible guest/workload build;
- два организационно и инфраструктурно независими rebuild-а;
- TUF release metadata с 2-of-3 authorization за root и release targets;
- public release commitment чрез съществуващия `SVC-TLOG`/witness модел;
- boot-scoped TLS key вътре в TEE, short-lived service certificate и RFC 9266
  exporter channel binding;
- един малък Rust verifier core, който притежава TLS сесията и се използва от
  Android, iOS, CLI audit tooling и adversarial test harness;
- local verification в телефона, без задължителна per-session заявка към AMD,
  cloud vendor, GitHub, transparency log или централен verifier;
- fail-closed поведение без silent fallback към обикновен backend endpoint.

Cloud provider-ът, site-овете и disaster-recovery topology остават предмет на
[`Q-25`](../governance/decision-register.md#q-25), но v1 attestation protocol
не зависи от proprietary cloud-verifier API. Azure Attestation JWT или
еквивалентен provider token може да се запише само като допълнително
оперативно evidence, никога като единствен trust root за телефона.

### 1.1 Непроменим signing invariant

> Server TEE не е signing trust anchor, QSCD, SAM, HSM, mobile WSCD или
> prerequisite за валидността на УЕП или КЕП.

Профилът не променя избрания модел в
[драфта за УЕП и КЕП](signing-architecture-and-certification.md): УЕП key-ът
остава в mobile secure hardware, а КЕП се създава чрез wallet-originated
authorization, SAM и exact certified/notified remote QSCD. TEE отказ или
компромис не може да понижи, замени или промени тези signing semantics.

Използваният по-долу 2-of-3 threshold е само release-governance правило за
подписване на публична TUF metadata. Той не е citizen threshold signing, MPC
или разделяне на ключа за УЕП/КЕП.

## 2. Точно security твърдение

При честен и некомпрометиран wallet verifier чувствителните данни се
освобождават само към криптографски канал, чийто endpoint е TEE workload с
measurement и configuration, съответстващи на публично разрешен и независимо
възпроизводимо изграден source release.

Компромис, ограничен до обикновения application backend, reverse proxy,
control plane, hypervisor или database, може да причини отказ на услуга,
забавяне, replay опит или загуба на traffic confidentiality metadata, но не
може самостоятелно:

- да подмени одобрения workload и да мине проверката;
- да завърши attested channel вместо него;
- да прочете изпратения през тази сесия защитен plaintext;
- да накара wallet-а да приеме debug-enabled, неправилно конфигуриран или
  revoked според най-новата verified policy, която wallet-ът вече е приел,
  release.

Твърдението е валидно само ако целият plaintext-processing path е вътре в
измерения boundary. Quote за gateway не доказва нищо за неатестиран downstream
service.

### 2.1 Какво доказателството не установява

Дори при напълно валиден резултат attestation **не доказва**:

- че публикуваният source code е правилен, без дефекти или без backdoor;
- че CPU, firmware или cryptographic implementation нямат неизвестен defect;
- че одобреният workload няма да бъде runtime-exploited след quote-а;
- че външни data sources връщат истина;
- availability или защита от denial of service;
- скриване на IP адрес, timing, размер и друга traffic metadata;
- свойства на компонент извън измерения и enforced boundary;
- защита срещу компрометиран wallet application, който заобикаля verifier-а;
- че TEE workload-ът не вижда plaintext — той го вижда по предназначение.

Поради това TEE е bounded confidentiality и integrity control, а не общо
доказателство, че „сървърът изпълнява добър код“.

Revocation не е мигновено глобално знание. Нападател, който контролира
network/control plane, може да задържи по-нова revocation metadata до края на
валидността на последната приета TUF timestamp policy. V1 ограничава този
wallet-side exposure window до шест часа; operator-side certificate и secret
release се спират незабавно за нови instances, а активен attested channel
остава валиден най-много две минути.

## 3. Термини и RATS роли

| Термин | Значение в този документ |
|---|---|
| Attester | AMD SEV-SNP guest и measured supervisor, които произвеждат hardware-backed evidence |
| Verifier | Rust core в wallet-а, който проверява evidence, release policy и channel binding |
| Relying Party | Същият wallet process, който допуска или забранява sensitive request |
| Endorsement | AMD root/intermediate certificates, VCEK/VLEK material, CRL и TCB collateral |
| Reference Values | Разрешени measurements, artefact/configuration digests, minimum TCB и service policy |
| Release manifest | Публично подписаното свързване между source, build, artefact, configuration и разрешен service identity |
| `VerifiedAttestedChannel` | Неподправим application handle към вече проверената конкретна TLS сесия; не е boolean verdict |

Тези термини следват ролите на
[IETF RATS](https://www.rfc-editor.org/rfc/rfc9334.html). Backend workload
attestation не е електронна атестация на атрибути, Wallet Instance
Attestation, Key Attestation или credential по EUDI протоколите. Wire format-ът
използва canonical CBOR/COSE и EAT-compatible claims, когато това е приложимо,
но не създава нов външен EUDI interoperability contract.

## 4. Обхват и non-goals

### 4.1 V1 protected boundary

V1 worker-ът е stateless и изпълнява една versioned операция:

1. приема минимизирания encrypted request;
2. валидира exact schema и purpose-bound policy;
3. извършва deterministic schema transform върху synthetic values;
4. връща минимален typed result;
5. прави best-effort zeroization на bounded buffers и прекратява отделния
   process за операцията.

Durable state не се пази в guest-а. Ако е нужен lookup, данните се подават
като request-scoped encrypted input или през отделен взаимно атестиран channel,
описан в нов profile. V1 не допуска live migration и не споделя session key
между instances.

V1 guest няма guest swap или core dumps. Не твърдим физически доказуемо
изтриване на всяко копие в RAM; testable гаранцията е bounded allocation,
explicit zeroization и process teardown. Host-side memory management остава
в SEV-SNP threat model-а и може да влияе на availability и side-channel риска;
драфтът не твърди, че то отсъства.

[`ADP-MATCH`](../components/adp-match.md) е разгледан, но не е избран за първи
target. Текущият му [`CTR-032`](../architecture/interfaces.md#ctr-032) boundary
е backend-to-backend, включва external country/profile endpoints и отделна
remediation процедура. Quote само за вътрешния comparison engine не би доказал
целия path на wallet-а. Реална интеграция там изисква нов direct
wallet-to-worker contract и отделна canonical промяна; тя не се подразбира от
този драфт и не променя статуса на
[`CAP-007`](../architecture/capabilities.md#cap-007).

### 4.2 Изключени компоненти

TEE не е общо изискване за:

- static frontend assets, documentation и public trust mirrors;
- общ API gateway, load balancer и reverse proxy;
- stateless validation workers, които не получават чувствителен plaintext;
- database, queue и observability plane;
- УЕП key generation, storage или signing;
- QES authorization, SAM, rQSCD, HSM или QTSP signing keys;
- issuer keys, които вече имат отделен approved HSM/QSCD boundary;
- test/simulator environments.

Това стеснява широкия неприет profile в текущите
[Trusted Computing Base](../architecture/security-and-privacy.md#trusted-computing-base),
[обхват](../architecture/security-and-privacy.md#обхват-на-атестирана-услуга) и
[remote-attestation](../architecture/security-and-privacy.md#remote-attestation-protocol)
текстове. Разликата се пренася в canonical документацията само след решение
по [`Q-09`](../governance/decision-register.md#q-09).

## 5. Trust roots и attacker model

Wallet-ът има точно три отделни и едновременно задължителни доказателствени
вериги:

1. **Release authorization:** вграден TUF root разрешава versioned release
   manifest, rotation, expiry и revocation.
2. **Source към artefact:** provenance и независими reproducible builds
   свързват публичния source tree с точния guest/workload artefact.
3. **Artefact към session:** hardware report, measured runtime policy и TLS
   exporter свързват artefact-а с текущата TLS сесия.

Нито една от трите сама не е достатъчна. Public repository без reproducible
build не доказва binary. Quote без release manifest доказва само measurement.
Signed manifest без fresh quote не доказва кой изпълнява текущата сесия.

Attacker model-ът включва:

- root/admin контрол над ordinary backend, host, hypervisor, database, DNS,
  load balancer или L7 reverse proxy;
- malicious cloud operator и hostile control plane;
- compromise на registry, CDN, mirror или един CI/rebuilder;
- forged, replayed или relayed quote и cuckoo attack;
- rollback към по-стар, някога валиден release;
- stale или revoked CPU/firmware TCB;
- host-injected disk, environment, executable или configuration;
- compromise на един release signing key;
- TLS termination извън TEE;
- plaintext exfiltration към downstream service;
- mobile parser bug, verifier bypass и malicious policy input.

Не приемаме като покрити едновременен compromise на две release keys,
approved malicious source release, break на AMD attestation root/firmware или
пълен compromise на wallet device. Те остават explicit residual risks.

## 6. Source-to-session доказателствена верига

```text
official public source commit
  → hermetic reproducible build
  → two independent rebuild statements
  → artefact and configuration digests
  → TUF-authorized release manifest
  → public release commitment and witnesses
  → immutable measured CVM/workload
  → fresh SEV-SNP report
  → exact TLS-session binding
  → local wallet verification
  → sensitive request
```

### 6.1 Hermetic build

Build-ът:

- започва от normalized source-tree digest, не само от Git commit label;
- pin-ва toolchain, dependencies, base artefacts и build recipe по digest;
- няма network достъп след material acquisition;
- генерира SBOM, SLSA provenance и in-toto statements;
- създава byte-for-byte еднакъв guest image при двата независими rebuild-а;
- произвежда OCI/workload digest, `dm-verity` root hash, configuration digest и
  очаквания launch measurement;
- подписва само metadata; unsigned artefact digest остава content identity;
- не съдържа secret, credential или production endpoint в build input.

Двата rebuild-а се изпълняват от отделни identities, runners и administrative
domains. Несъвпадение на един byte блокира release-а. Само „успешен CI build“
или SBOM без reproduction не удовлетворява профила.

TUF delegated `rebuilders` role разрешава exact rebuilder public keys,
`operator_id`, credential issuer, administrative domain и допустим build
profile. Всеки rebuilder подписва in-toto statement с subjects, materials,
source-tree digest, recipe/toolchain digests, runner image и получените guest,
workload, configuration и measurement digests.

Две statements образуват quorum само ако machine-checkable policy потвърди
различни legal/operator identities, signing roots, CI control planes, cloud
accounts, runner pools и artefact caches. Те не могат да споделят write access
до source mirror или build output. Roster, key rotation и revocation се
разрешават от TUF root/targets roles; statement digests се публикуват със
същия release commitment. Claimed independence се проверява и организационно
при release review — self-asserted field не е достатъчно evidence.

Този слой конкретизира, но не заменя
[`SUP-001`](../requirements/cross-cutting.md#sup-001) и
[`ACC-014`](../requirements/acceptance-criteria.md#acc-014).

### 6.2 Release manifest

Canonical manifest-ът съдържа поне:

- schema и protocol version;
- canonical repository URI, Git commit и normalized source-tree SHA-256;
- build recipe, toolchain, dependency и base-image digests;
- provenance, SBOM и independent-rebuild statement digests;
- authorized rebuilder-roster digest, required quorum и independence policy;
- guest image, workload, `dm-verity` и configuration digests;
- expected launch measurement и measured-supervisor policy digest;
- `service_id`, allowed DNS names и operation/schema identifiers;
- minimum firmware/TCB и забранени debug/migration flags;
- валидност, release sequence и monotonic `security_epoch`;
- predecessor, permitted upgrade edges и explicit revoked releases;
- AMD endorsement/collateral policy;
- transparency commitment и witness references.

TUF root и release-targets roles използват 2-of-3 keys в отделни fault
domains. Root keys са offline. Snapshot и timestamp са отделни short-lived
online roles и не могат сами да разрешат нов artefact. Wallet-ът пази
highest accepted root version и `security_epoch`, проверява expiry и забранява
rollback и mix-and-match metadata. Freeze не е мигновено откриваем; той се
ограничава чрез short-lived timestamp expiry и шестчасовия maximum validity.

Manifest digest и provenance reference се публикуват само като public
`release` commitment чрез съществуващия
[`SVC-TLOG`](../components/svc-tlog.md) и witness model. Transparency показва
какво е било разрешено и прави скритата подмяна откриваема; тя не заменя TUF
authorization и не съдържа session/user data.

## 7. Immutable measured runtime

V1 guest има минимален launch-measured kernel, initramfs и supervisor.
Supervisor-ът, а не host-ът:

- проверява `dm-verity` root преди mount;
- проверява exact workload и configuration digests;
- финализира configuration и mount namespace преди quote и ги заключва за
  целия lifetime на attested session;
- разрешава само manifest-declared executable, schema и egress policy;
- генерира boot-scoped service-authentication/TLS private key вътре в TEE,
  не предоставя export interface и доказва CSR key binding;
- извлича TLS exporter от собствената си TLS state machine;
- създава attestation report само след успешна local policy проверка;
- стартира отделен sandboxed workload process за всяка операция;
- освобождава plaintext към workload-а само през typed in-guest interface;
- прекратява process-а и best-effort zeroize-ва bounded plaintext buffers;
- нулира TLS 1.3 ECDHE, traffic и exporter secrets след session termination.

Production image-ът няма SSH, interactive shell, package manager, runtime
`git clone`, runtime compilation, mutable image tags, plugin loading, JIT,
host-mounted executable volume или Docker/Podman socket. Root filesystem е
read-only. Единствените host-facing interfaces са минимален network device,
attestation device и предварително описан encrypted state/output channel.

SEV-SNP policy забранява debug и live migration. Report се приема само от
VMPL 0 и при exact report/version policy. Scale-out става чрез ново стартиране
на същия разрешен image; всеки instance получава собствен quote и session.

Service secrets се освобождават от KMS/HSM само към report и policy, които
съвпадат с разрешения release, TCB и `service_id`. Това е допълнителен
server-side gate. Телефонът продължава да проверява raw evidence самостоятелно
и не приема KMS verdict като заместител.

Отделна service CA с HSM-held issuer key издава X.509 certificate с максимум
два часа валидност само за boot-scoped CSR key, генериран в успешно атестиран
guest. CA root-ът и допустимият certificate profile са TUF-authorized.
Certificate-ът улеснява стандартния TLS bootstrap, но не заменя raw report-а
и exact exporter binding-а. Отделните TLS 1.3 ECDHE/traffic secrets са
per-session и се унищожават при затваряне на connection-а.

## 8. Phone-to-TEE протокол

### 8.1 Session establishment

1. Wallet-ът проверява най-новите налични TUF root, timestamp, snapshot,
   targets, revocation и AMD collateral metadata.
2. Отваря provisional TLS 1.3 connection към service DNS name. Изпълнява
   стандартно X.509 name/path/validity validation към TUF-authorized service
   CA; още не се изпращат чувствителни данни.
3. TLS terminates вътре в TEE. Външен load balancer може само да прави L4/TCP
   passthrough. TLS 0-RTT е забранен.
4. Wallet-ът генерира cryptographically random 256-bit nonce и изпраща nonce,
   `service_id` и supported protocol version.
5. Wallet verifier-ът и measured supervisor-ът независимо извличат точно
   RFC 9266 `tls-exporter` channel binding от същата TLS сесия: ASCII label
   `EXPORTER-Channel-Binding`, zero-length context и 32-byte output.
6. Supervisor-ът създава deterministic canonical-CBOR binding:

   ```text
   protocol_version
   nonce
   tls_exporter
   tls_spki_sha256
   service_id
   release_manifest_digest
   workload_digest
   configuration_digest
   security_epoch
   ```

7. SEV-SNP `REPORT_DATA` получава точно 64 bytes:

   ```text
   SHA-512(
     "BG-EUDI-ATTESTED-WORKLOAD-v1"
     || canonical_CBOR(binding)
   )
   ```

8. Service връща evidence bundle: binding, raw SNP report, AMD certificate
   chain, stapled CRL/TCB collateral, release ID, measured-supervisor evidence
   и optional provider token.
9. Wallet-ът изпълнява всички проверки в 8.2. Само при PASS verifier core
   връща opaque `VerifiedAttestedChannel`, който притежава същата TLS сесия.
10. Sensitive API приема един payload само през този handle. След typed
    response TLS connection-ът се затваря. При FAIL сесията се затваря и
    plaintext не се изпраща.

Quote от реален TEE, препратен през malicious TLS endpoint, има различен TLS
exporter. Quote за същия release, но за друг `service_id`, configuration,
nonce или session също не се приема.

### 8.2 Задължителни local проверки

Rust verifier core валидира атомарно:

- AMD root/intermediate/VCEK или approved VLEK certificate chain;
- report signature, report structure и критичните reserved fields;
- fresh 256-bit nonce и exact `REPORT_DATA` recomputation;
- exporter-а от собствената TLS state и текущия TLS SPKI hash;
- expected `service_id`, DNS name, operation и protocol version;
- manifest, workload, configuration, `dm-verity` и supervisor digests;
- expected launch measurement и policy bits;
- debug disabled, VMPL 0 и migration policy disabled;
- reported/platform TCB не по-нисък от manifest minimum;
- certificate, CRL, TCB и release validity; revoked value винаги fail-ва;
- TUF signature thresholds, versions, expiry, delegated paths и anti-rollback;
- две независими matching rebuild statements и transparency commitment;
- monotonic `security_epoch` и allowed upgrade edge;
- липса на unknown critical claim или non-canonical encoding.

Няма режим „warning, но продължи“ за sensitive request. Всяка липсваща,
неразпозната, stale, ambiguous или противоречива critical стойност е failure.

### 8.3 Freshness и lifetime

- Всеки нов TLS connection има нов nonce, exporter и quote.
- `VerifiedAttestedChannel` е валиден за точно една high-level операция и
  никога повече от две минути.
- Handle-ът не може да се serialise-ва, споделя между processes или възстанови
  след reconnect.
- TUF timestamp metadata се издава най-малко веднъж на час и изтича най-късно
  шест часа след издаване. Wallet-ът прави refresh при startup и преди
  attestation, ако последният успешен refresh е по-стар от един час.
- След шест часа без валидна policy refresh sensitive flow fail-ва, дори ако
  кеширан release още изглежда разрешен.
- Vendor collateral никога не се приема след собствените му `nextUpdate` или
  expiry граници.

Verifier-ът използва OS trusted wall clock, monotonic clock за текущото
стартиране и rollback-protected high-water marks за TUF root/timestamp version,
`security_epoch` и последно прието време. Clock rollback или загуба на тези
marks блокира offline use. След reinstall, restore или local-state loss
wallet-ът прави online bootstrap от два независимо оперирани mirrors и приема
само current, непросрочена, threshold-verified metadata; mirror consensus не
заменя signature и expiry проверките.

Тези стойности са v1 protocol constants. Ако драфтът бъде приет, те заменят
за този profile общите pilot TTL стойности в canonical
[remote-attestation текста](../architecture/security-and-privacy.md#remote-attestation-protocol).

## 9. Mobile verifier и API boundary

`attestation-core` е малка Rust library с memory-safe default, exact-pinned
dependencies и изолиран, одитиран `unsafe`/FFI boundary. Тя притежава TLS
connection, quote parsing, certificate/path validation, canonical CBOR/COSE
decoding, TUF state и anti-rollback storage. Android и iOS получават тесен FFI
interface.

Application layer няма API `is_attested: bool`. Той може само:

- да поиска connection за известен compile-time `service_id`;
- да получи opaque `VerifiedAttestedChannel` след пълен PASS;
- да подаде typed request през този handle;
- да получи typed response или структурирана локална failure причина.

Така случаен bypass не може да използва обичайния HTTP client за същия
sensitive endpoint. Release build забранява alternate endpoint, dynamic
trust root, remote JWKS от token claim и debug override. Rust core се fuzz-ва
самостоятелно и споделя едни и същи vectors между Android, iOS, CLI и CI.

Проверката на server TEE не изисква телефонът сам да има специален TEE. Тя е
ordinary public-key verification. Поддържаните wallet устройства продължават
да се определят от отделните EUDI/WSCD/mobile assurance изисквания; този
профил не добавя нов hardware cutoff.

## 10. Plaintext, secrets и egress boundary

Чувствителният request се decrypt-ва само от TLS endpoint вътре в TEE и се
предава само на measured workload-а. Допустимият резултат е schema-limited и
purpose-bound. Всичко извън guest-а получава само:

- ciphertext;
- публични release/attestation artefacts;
- минимален typed output, изрично одобрен за конкретната операция;
- coarse operational counters без subject или transaction identifier.

Ако workload-ът изпрати plaintext към ordinary backend, гаранцията е
невалидна. Downstream processing се допуска само в същия measured guest или
през отделен mutually attested, cryptographically bound channel с собствен
manifest и threat model.

Secrets никога не се поставят в source, OCI layer, Docker build argument,
environment baked into image, CI log, release manifest или public
transparency record. Persistent sensitive state е извън v1. Бъдещ stateful
profile изисква отделно решение за sealing, anti-rollback, backup, recovery и
mutually attested migration.

Този boundary допълва, но не заменя
[`SRV-014`](../requirements/services.md#srv-014) и
[`ACC-038`](../requirements/acceptance-criteria.md#acc-038).

## 11. Privacy правила

Attestation е доказателство за сървъра към телефона, не telemetry за
гражданина към vendor.

- Raw quote се проверява локално в wallet-а.
- Service staple-ва AMD chain, CRL и TCB collateral; wallet-ът не прави
  per-session заявка по citizen IP към AMD или cloud verifier.
- TUF metadata и vendor collateral се теглят от interchangeable untrusted
  mirrors и се приемат само след cryptographic validation.
- Refresh timing използва bounded random jitter и не носи wallet, citizen,
  document, credential или transaction identifier.
- Nonce и binding не съдържат user ID, document hash или wallet instance ID.
- Raw quote и stable platform identifiers не се изпращат в telemetry, не се
  пазят в local history и не се публикуват.
- Public transparency съдържа само release metadata, никога per-session
  attestation evidence.
- Operational logs пазят само coarse result code, release ID и
  `security_epoch`; не пазят request, response, nonce, quote, TLS exporter,
  credential data или cross-service identifier.
- Central verifier е допустим само за offline diagnostics/operations и никога
  не е sole positive trust root за wallet decision.

Network path все още вижда IP адрес, timing и размер. Този residual metadata
risk се описва в DPIA и retention controls; документът не твърди anonymity.

## 12. Update, revocation и degraded behavior

### 12.1 Normal release

1. Двата rebuild-а съвпадат.
2. Security tests, SBOM, provenance и review gates са PASS.
3. 2-of-3 release-targets signers разрешават manifest-а.
4. Release commitment, inclusion proof, checkpoint и witness evidence са
   налични преди rollout.
5. Нов instance стартира без production traffic и произвежда sample report.
6. Wallet test fleet проверява exact session binding и upgrade edge.
7. Едва тогава release-ът се добавя към active policy.

### 12.2 Emergency revocation

Компрометиран measurement, release, signer или TCB води до:

- ново TUF targets/revocation metadata и по-висок `security_epoch`;
- незабавен operator-side block на нови certificate/secret releases;
- wallet-side block веднага след получаване на новата verified policy; ако тя
  е задържана или недостъпна, старото разрешение изтича и flow-ът fail-ва
  най-късно в шестчасовия metadata exposure bound;
- изтичане/termination на active channel най-късно в двуминутната му граница;
- KMS/HSM secret-release deny за revoked policy;
- public release incident commitment без user/session data;
- recovery само към изрично разрешен successor, никога downgrade.

Compromise на един release key не е достатъчен за нов release. Compromise на
две keys е security incident: root recovery/rotation ceremony и нов wallet
policy са задължителни; transparency помага за detection, но не отменя вече
издаден malicious authorization.

### 12.3 Availability failure

При недостъпен quote, verifier, valid policy, current collateral или approved
TEE capacity wallet-ът не изпраща чувствителния plaintext. Допустимото UX
поведение е retry, локална операция или отделен standard flow, който не
получава същите sensitive data и не претендира същата гаранция. Няма silent
fallback към ordinary HTTPS service.

## 13. Гаранции при компромис

| Компрометиран компонент | Какво остава защитено | Какво нападателят още може |
|---|---|---|
| DNS, L4 load balancer или reverse proxy | workload/session identity и request plaintext | block, delay, traffic analysis и L4 relay |
| Ordinary application backend/API | attested channel и TEE plaintext | DoS, false non-sensitive responses извън protected flow |
| Host, hypervisor или cloud admin | guest memory/confidential session при валиден SNP model | stop VM, starve resources, attempt rollback или side channel |
| Database, queue или backup | v1 няма persistent plaintext state | delete/reorder ciphertext и metadata |
| Registry/CDN/mirror | content identity и signed policy | deny delivery или freeze до metadata expiry |
| Един CI/rebuilder | byte identity чрез независим rebuild | DoS на release pipeline |
| Един TUF release key | 2-of-3 authorization | block собственото участие и trigger incident |
| Approved workload | няма confidentiality от самия workload | вижда request plaintext и може да злоупотреби в рамките на правата си |
| AMD root/firmware | не е обещана защита | може да наруши hardware authenticity/confidentiality claim |
| Wallet application/device | server attestation не защитава local decision | bypass, disclosure или неподходящ request от името на local user |

TEE не елиминира [`R-08`](../governance/risks.md#r-08),
[`R-09`](../governance/risks.md#r-09) или
[`R-18`](../governance/risks.md#r-18). Той прави допусканията им explicit и
проверими.

## 14. Acceptance gates

Production-candidate profile няма право да бъде разрешен, докато всички
следващи machine-checkable scenarios не са PASS:

### 14.1 Source и release

- един bit различен source, dependency, toolchain, image или configuration се
  отхвърля;
- mutable tag, network-fetched runtime dependency и unsigned manifest се
  отхвърлят;
- двата независими rebuild-а произвеждат byte-identical artefact;
- unauthorized/revoked rebuilder, shared independence domain, wrong
  provenance, TUF role/path или signature threshold fail-ва;
- stale/expired metadata, freeze след шестчасовия bound, rollback и
  mix-and-match fail-ват;
- revoked release и lower `security_epoch` fail-ват;
- clock rollback, lost high-water state и offline reinstall bootstrap fail-ват;
- transparency inclusion/checkpoint/witness gate е завършен преди rollout.

### 14.2 Hardware и runtime

- forged report, wrong chain и attacker-controlled `jku` fail-ват;
- wrong measurement, `dm-verity` root, workload или configuration fail-ва;
- debug-enabled, wrong VMPL, forbidden migration и stale/revoked TCB fail-ват;
- host-injected executable, volume, environment или egress target fail-ва;
- post-quote configuration, mount или executable mutation fail-ва;
- secret release преди успешна policy evaluation е невъзможен;
- parser fuzzing и unknown critical fields fail-ват безопасно.

### 14.3 Session и application

- replayed quote и reused nonce fail-ват;
- quote от друга TLS сесия, SPKI, DNS name или `service_id` fail-ва;
- TLS termination в proxy и quote relay/cuckoo attack fail-ват;
- application code не може да конструира фалшив
  `VerifiedAttestedChannel`;
- втори request върху използван handle fail-ва и connection-ът се затваря;
- unavailable evidence никога не води до silent fallback;
- plaintext не достига ordinary backend, logs, queue, database или
  downstream service;
- per-operation process teardown и bounded-buffer zeroization са verified;
- compromise на ordinary backend не променя УЕП/КЕП trust boundaries.

### 14.4 Review и recovery

- threat model, data-flow review, DPIA, cryptographic review и supply-chain
  review нямат unresolved Critical/High finding;
- red-team test включва malicious host, CI, network, rollback и verifier
  bypass scenarios;
- emergency release/TCB revocation, root rotation и recovery drill са PASS;
- protocol state machine и critical binding properties са моделирани с
  Tamarin, ProVerif или еквивалентен formal analysis tool;
- Android и iOS използват същите normative vectors и дават еднакъв verdict.

## 15. Оценени open-source проекти

### 15.1 `aapp-toolkit`

`comrade-coop/aapp-toolkit` е полезен proof of concept за идеята „app показва
attestation evidence“, но pinned snapshot
[`0e52fe7`](https://github.com/comrade-coop/aapp-toolkit/tree/0e52fe7107bf1e676400fdbf73f71344998a1d0b)
е **REFERENCE ONLY**, не production dependency.

При този snapshot:

- README го определя като
  [pre-alpha](https://github.com/comrade-coop/aapp-toolkit/blob/0e52fe7107bf1e676400fdbf73f71344998a1d0b/README.md#L8-L9);
- bootstrap-ът прави
  [runtime source checkout/build](https://github.com/comrade-coop/aapp-toolkit/blob/0e52fe7107bf1e676400fdbf73f71344998a1d0b/bootstrap/init.sh#L120-L160),
  което не дава immutable source-to-measurement chain;
- browser verifier-ът приема
  [token-provided `jku`](https://github.com/comrade-coop/aapp-toolkit/blob/0e52fe7107bf1e676400fdbf73f71344998a1d0b/azure-attestation/web/index.html#L40-L73);
- server-side peer flow-ът
  [не е равен на local wallet verification](https://github.com/comrade-coop/aapp-toolkit/blob/0e52fe7107bf1e676400fdbf73f71344998a1d0b/bootstrap/server.js#L76-L115).

Използваме концепцията, но заменяме runtime build, hosted reference values и
untrusted verifier inputs с immutable image, TUF policy, direct raw-report
verification и exact session binding.

### 15.2 `teesa-aapp`

`comrade-coop/teesa-aapp` pinned snapshot
[`e566bc6`](https://github.com/comrade-coop/teesa-aapp/tree/e566bc6a614ef24af012f73d15471810916ad424)
също е **REFERENCE ONLY**.

Наблюдаваният
[UI badge/report link](https://github.com/comrade-coop/teesa-aapp/blob/e566bc6a614ef24af012f73d15471810916ad424/packages/web-app/app/game/_components/side-panel.tsx#L95-L114)
не е криптографски verdict, свързан с текущата client session. Release
[workflow-ът](https://github.com/comrade-coop/teesa-aapp/blob/e566bc6a614ef24af012f73d15471810916ad424/.github/workflows/release-tag.yaml#L35-L80)
и
[Dockerfile-ът](https://github.com/comrade-coop/teesa-aapp/blob/e566bc6a614ef24af012f73d15471810916ad424/deploy/Dockerfile#L61-L84)
подават sensitive material чрез build arguments/environment — модел, който
този profile изрично забранява.

### 15.3 Приемлив reusable prior art

[Contrast attestation](https://docs.edgeless.systems/contrast/architecture/attestation/overview)
и неговият
[attested TLS модел](https://docs.edgeless.systems/contrast/next/architecture/attestation/atls)
са полезен implementation precedent. Не ги приемаме автоматично като
dependency или certification evidence; exact version, licence, platform
coverage, verifier semantics и supply chain минават отделен adoption review.

## 16. Certification и interoperability граница

Този механизъм не е отделен правен вид подпис и не е изискване recipient или
RP да валидира нов project-defined evidence. Външните EUDI, OID4VCI,
OpenID4VP, PAdES, X.509, OCSP/CRL и QTSP contracts остават стандартни. TEE
evidence се използва само вътрешно от wallet-а преди изпращане на чувствителен
request.

Ако проектът прави нормативно security/privacy claim, зависещо от този
profile, в TOE/dependency analysis влизат поне:

- AMD CPU attestation root, firmware и collateral lifecycle;
- guest kernel, measured supervisor и workload;
- Rust verifier, FFI boundary, embedded roots и anti-rollback state;
- source/build/rebuilder/release pipeline;
- TUF keys, transparency/witness и emergency revocation;
- KMS/HSM secret-release policy;
- provider hosting, operations и disaster recovery.

Това е допълнителен certification scope, не shortcut. Ограничаването до една
платформа и един малък stateless worker прави claim-а оценим. Преди canonical
adoption се изискват security, privacy/DPIA, cryptographic, supply-chain,
operations и certification pre-assessment спрямо приложимата национална
scheme и
[Регламент за изпълнение (ЕС) 2024/2981](https://eur-lex.europa.eu/eli/reg_impl/2024/2981/oj/eng).

Open-source publication подпомага transparency и independent review, но quote
сам по себе си не доказва source. Правната и privacy рамка остава тази на
[консолидирания eIDAS](https://eur-lex.europa.eu/eli/reg/2014/910/2024-10-18/eng).

## 17. Implementation artefacts и ред

Реализацията се разделя на следните atomic deliverables, без календарни или
budget оценки:

1. Normative threat model, protocol state machine, CDDL/EAT claim profile и
   deterministic test vectors.
2. Shared Rust `attestation-core` с raw SNP verification, TLS ownership, TUF,
   FFI и fuzz targets.
3. Minimal immutable SEV-SNP guest, measured supervisor, `dm-verity` image и
   stateless synthetic worker.
4. Hermetic build, два independent rebuilders, SBOM/provenance, release
   manifest и TUF key ceremonies.
5. `SVC-TLOG` release commitment, checkpoints, witnesses и offline audit tool.
6. Android/iOS integration чрез opaque `VerifiedAttestedChannel`.
7. Adversarial harness, formal model, red team, privacy review и recovery
   exercises.
8. Certification pre-assessment и atomic canonical promotion.

Всеки deliverable произвежда signed, content-addressed evidence. Следващият
не започва production integration, докато предишният няма machine-checkable
PASS.

## 18. Promotion към canonical документация

Приемането изисква едно DEC/ADR, което:

1. затваря exact platform/profile частта на
   [`Q-09`](../governance/decision-register.md#q-09) и hosting/dependency
   частта на [`Q-25`](../governance/decision-register.md#q-25);
2. фиксира first protected service, data-flow и TOE;
3. стеснява общия TEE текст в
   [security and privacy](../architecture/security-and-privacy.md);
4. запазва server TEE като изключен signing trust anchor в
   [УЕП/КЕП архитектурата](signing-architecture-and-certification.md#12-изрично-изключени-механизми);
5. добавя controlled requirements, risks, acceptance mappings и component
   contracts без да преизползва EUDI attestation термините;
6. добавя protocol schema, verifier policy, release manifest и negative
   vectors в една reviewable промяна;
7. записва provider, region, AMD offering, collateral и DR evidence без да ги
   вгражда в public application contract.

Докато това не е изпълнено, драфтът остава предложение и не разрешава
production deployment или публично твърдение „wallet-verified open-source
backend“.

## 19. Основни технически източници

- [RFC 9334 — Remote ATtestation procedureS Architecture](https://www.rfc-editor.org/rfc/rfc9334.html)
- [RFC 9711 — Entity Attestation Token](https://www.rfc-editor.org/rfc/rfc9711.html)
- [RFC 9266 — Channel Bindings for TLS 1.3](https://www.rfc-editor.org/rfc/rfc9266.html)
- [AMD SEV-SNP Attestation: Establishing Trust in Guests](https://www.amd.com/content/dam/amd/en/documents/developer/lss-snp-attestation.pdf)
- [Linux SEV guest API](https://docs.kernel.org/6.2/virt/coco/sev-guest.html)
- [Microsoft Azure confidential-VM guest attestation](https://learn.microsoft.com/en-us/azure/confidential-computing/guest-attestation-confidential-vms)
- [SLSA Provenance](https://slsa.dev/spec/v1.2/provenance)
- [Reproducible Builds definition](https://reproducible-builds.org/docs/definition/)
- [in-toto](https://in-toto.io/)
- [The Update Framework specification](https://theupdateframework.github.io/specification/latest/)
- [RFC 9943 — SCITT Architecture](https://www.rfc-editor.org/rfc/rfc9943.html)
- [Sigstore overview](https://docs.sigstore.dev/about/overview/)
