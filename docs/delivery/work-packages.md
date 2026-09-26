# Implementation work packages

[← Изпълнение и assurance](README.md) · [Wiki начало](../README.md)

> **Статус:** executable planning model за разрешена `SYNTHETIC_E2E_V1`
> technical implementation; G4–G6 promotion остава gated
>
> Feature task или independently owned work-package slice не се стартира, ако
> приложимият domain-specific readiness projection по-долу не е изпълнен. Един
> package може да движи готовите си slices, докато отделен decision-gated final
> pass остава unassigned. `WP-00` е semantic foundation package: първият му
> independently reviewed semantic-foundation milestone консумира текущите
> canonical docs/baseline като immutable inputs и материализира executable
> contracts/profile locks и deterministic reference traces в implementation
> paths; това отключва `WP-10`. След `WP-10 build-foundation READY` същият
> `WP-00` owner
> довършва executable oracle/simulator slice под `packages/testkit/`; целият
> `WP-00` не е prerequisite за старта на `WP-10`. Двата owner-а не пишат
> едновременно по shared root paths.

Тази страница разделя целевото решение на независимо притежавани промени.
Първият pilot release profile е интеграционен етап, а не граница на target
архитектурата. Независимото ownership позволява ясни task граници; първият lean
agent runtime ги изпълнява serial, по една implementation задача наведнъж.

`READY` не е общ status за всички артефакти. Readiness projection-ът е
изпълнен само когато:

| Input domain | Изискван gate |
|---|---|
| Requirement/control | independently testable canonical atomic child with one concrete accountable component, owner and ACC mapping, plus G1 control-plan entry with exact row/snapshot digest, executable oracle and expected evidence. Canonical norm/applicability status may remain `NOT_ASSESSED`/`PLANNED` for an explicitly excluded promotion claim; conjunctive parent without canonical children or incomplete bijective join does not pass. |
| Controlled baseline/profile | exact implementation source snapshot е `ADOPTED_FOR_SYNTHETIC_IMPLEMENTATION`; every executable source artefact used by the slice has a non-placeholder immutable checksum, and slice-specific option/contract/dependency pins are resolved. Missing execution option/schema/decomposition or executable input is task-local `SPEC_FROZEN`. A licensed normative artefact may retain `artifact_checksum=PENDING` only when an accepted project-only machine profile exhaustively fixes the invoked wire options and project test oracle; then external compatibility/conformity is `PROMOTION_BLOCKED`, the synthetic contract may be `READY` only against that exact profile, and every standards/conformance claim rejects. ISO 18013-5 follows this rule; its licensed edition/review is required before promotion, not before exact project synthetic G2/G3. A disabled standard such as ISO 18013-7 may remain unpinned only with exact `DISABLED_GATE`/no-route evidence and no code/runtime dependency. Production/conformance state may remain `PENDING`/`NOT_ASSESSED` when the task makes no such claim. |
| Governing question | всеки въпрос, приложим към exact task stage/capability, е `DECIDED` с linked accepted `DEC-###`; open production-only въпрос е неприложим само чрез exact accepted overlay и disabled/external-boundary gate |
| Interface contract | exact G1 contract-readiness manifest has one row-digest-bound candidate `READY` entry for every contract invoked by the task: versioned artifact, exact profile/digest, owner, required reviewer role, compatibility result and immutable passing candidate contract-test evidence. Effective readiness additionally requires the later fresh `PASS` bound to exact G1 candidate and the evidence-bearing G1 `Done` task commit; the candidate cannot self-report that future review. Canonical `PLANNED` remains immutable planning state; an unresolved active execution choice/input is `SPEC_FROZEN`, while disabled canonical boundaries are `DISABLED_GATE` and unresolved production/conformity admission is `PROMOTION_BLOCKED`. A `READY` synthetic contract may coexist with a separate `PROMOTION_BLOCKED` external-standard disposition only when the machine profile is exhaustive and forbids the external claim. Only effective `READY` contracts may be invoked. |
| Work-package task/slice | всички горни gates, приложими за този independently testable slice, плюс Definition of Ready са изпълнени |

Временен Q-default не минава нито един от тези gates. Само `WP-00` може да го
използва за schema/contract design и isolated synthetic fixtures в
implementation paths; campaign candidate не редактира canonical `docs/`,
`baseline/` или gitlinks под `upstream/`.
Accepted [`SYNTHETIC_E2E_V1`](../architecture/release-profiles.md#engineering-execution-overlay) и `SYNTHETIC_FULL_V1` по `DEC-030`
са explicit selected governing engineering profiles; нито един не прави contract или feature task
автоматично `READY`.

## Dependency graph

```mermaid
flowchart LR
    WP00A["WP-00 semantic foundation"]
    WP00B["WP-00 executable onboarding testkit"]
    WP10[WP-10 Build and platform]
    B10{"WP-10 build-foundation READY"}
    G2{"G2 executable testkit READY"}
    WP20[WP-20 Android wallet]
    WP21[WP-21 iOS wallet]
    WP30[WP-30 Wallet activation and lifecycle]
    WP40[WP-40 PID and authentic sources]
    WP50[WP-50 RP registry and verifier]
    WP60[WP-60 Presentation, trust and status]
    WP70["WP-70 Conditional QES/payment and validation"]
    WP80[WP-80 Recovery, migration, support and incidents]
    WP90BASE[WP-90 Security and operations implementation]
    WP99RC[WP-99 Release-candidate materialization]
    WP90INDEX[WP-90 Evidence index, signature and binding]
    WP99FINAL[WP-99 Final engineering decision and handoff]

    WP00A --> WP10
    WP10 --> B10
    WP00A --> WP00B
    B10 --> WP00B
    WP00B --> G2
    G2 --> WP20
    G2 --> WP21
    G2 --> WP30
    G2 --> WP40
    G2 --> WP50
    G2 --> WP90BASE
    WP10 --> WP90BASE
    WP20 --> WP60
    WP21 --> WP60
    WP30 --> WP60
    WP30 --> WP80
    WP20 --> WP80
    WP21 --> WP80
    WP40 -->|issuer reissuance and provenance dependency| WP80
    WP40 --> WP60
    WP50 --> WP60
    WP50 -->|payment-SCA RP/SDK dependency| WP70
    WP60 -->|trust/status/representation dependency| WP70
    WP50 -->|TS7 RP lookup dependency| WP80
    WP20 --> WP70
    WP21 --> WP70
    WP70 --> WP99RC
    WP60 --> WP99RC
    WP80 --> WP99RC
    WP90BASE --> WP99RC
    WP99RC --> WP90INDEX
    WP90INDEX --> WP99FINAL
```

`WP-00 semantic-foundation READY` е междинен milestone в `WP-00`: reviewed
executable shared schemas/profile locks, data-only scenario manifests and
deterministic reference traces, derived from the immutable current canonical
snapshot. Той отключва `WP-10`, без да
твърди, че целият `WP-00` или executable onboarding lab е завършен. След
`WP-10 build-foundation READY` същият `WP-00` owner материализира semantic
oracle и protocol simulators заедно под `packages/testkit/onboarding/`; така
няма цикъл `WP-00 ↔ WP-10`.

G1 task-ът е `Done`, когато schemas/validators/manifests са пълни и честно
разделят unresolved execution input (`SPEC_FROZEN`) от production/conformity
evidence (`PROMOTION_BLOCKED`). Приетият exact project-only ISO 18013-5
QR/BLE profile може да materialise-не `READY` synthetic contracts и G2/G3
oracles от machine profile/DEC/upstream locks, но отделният external-standard
disposition остава `PROMOTION_BLOCKED`, докато controlled licensed artefact и
independent clause/compatibility review липсват. Никой резултат не може да
твърди ISO conformity/interoperability. Disabled ISO 18013-7 не се изисква от
G1/G2, защото active overlay го доказва само чрез no-route gate.

`WP-10 build-foundation READY` е междинен, independently verified milestone,
не завършване на целия `WP-10`. Той изисква root Gradle/npm/Go workspaces,
`Makefile`, canonical devcontainer/DinD entry point, repository-owned component
Docker Compose profiles, Backlog.md config,
canonical roles/skills, generated native
adapters с drift check, clean build, baseline lock consumption, минималния
GitHub Actions workflow и passing local/CI verification върху empty component
skeleton. Той отключва само G2 task-а; едва след independently verified
`G2 executable testkit READY` активният manager може да dispatch-не
`WP-20`–`WP-50`. Production hosting, edge, backup/DR и Q-25-gated slices на
`WP-10` продължават отделно и не блокират feature development след G2.

WP-10 lock handoff-ът е отделен от post-RC evidence indexing. BGOW-001.01
материализира common component-manifest schema и registry/schema validators.
За `SYNTHETIC_E2E_V1` BGOW-001.02 създава exact 38 tracked `COMPONENT.yaml` файла и Git-tracked
native-lock discovery, а BGOW-001.04 добавя release canonicalizer/publication fixtures. Първите FULL foundation задачи materialise-ват [registry delta](../../baseline/test-profiles/synthetic-full-v1.yaml): 39 total / 35 active / 4 inactive, exact selected-profile manifests и closed schema; E2E фактът остава 38 / 29 / 9.
В `SYNTHETIC_E2E_V1` BGOW-001.50 активира един late release run и материализира седмия
accepted owner lock за exact run/bootstrap/context. BGOW-001.48/.49 и final
Trivy activation bind-ват immutable context primitives; controlled `.44`
workload deployment е разрешено, но accepted run остава live през `.45` и
`.46`, а teardown tests са само в disposable clones. `.50` schedule-ва
неизменяем exact-horizon cutover, а `.47` след него е sole terminal observation
и final-review owner; няма post-teardown runtime signing. `.02` е единственият
producer на byte-identical Android/iOS MobSF tool/policy/config/command/rule row
и сочи двата G1-owned assessment-request/normalized-result schema path/digest
чифта. MobSF allowlist-ът е празен; command-ът получава exact artifact,
request, qualification/toolchains locks и trusted-time proof; request/result/
redaction/time-proof closure-ът и пълният OCI manifest/config/layer closure се
пазят content-addressed offline.
Mobile owner locks съдържат само stable pre-build/pre-sign inputs; exact-C
outputs и DSSE qualification results се генерират external от `.45`.
Android lock-ът използва fixed source-ID→root tree projections, exact decided
toolchain и fixed retrievable runner harness/policy; `.45` materialize-ва raw
apksigner report преди qualification result и native evidence. iOS lock-ът
използва trusted post-provisioning `input_qualified_at`, full certificate
paths, exact signed-device hash membership и complete xcarchive→IPA entitlement
projection. Публичната Apple trust review DSSE съдържа fresh unlinkable
bundle-scoped approval refs и signed distinct-approver outcome; actual workforce
mapping е protected audit object за точно 180 дни. Physical IPA plaintext
никога не влиза в public `/objects/` или indefinite archive, защото embedded
profile съдържа raw device identifiers. `.04/.44/.45/.49` реализират отделен
release flow, но `.23` е единственият runtime owner на отделния per-object
encrypted `OPS-EVIDENCE` mTLS path; `.04` доставя tooling, `.49` е producer, а
`.44/.45` го интегрират и проверяват. Path-ът изисква exact runner/reviewer и
matching run/digest/purpose, `private,no-store`, без cache/temp/backup/export/
hold, с delete+crypto-erasure след по-късния от teardown+31d и last manifest
expiry; public остават digest/SBOM/provenance/redacted result/native evidence.
BGOW-001.44 генерира exact
`infra/platform/release/synthetic-e2e-v1-lock-index.json` от immutable
`baseline/versions.lock` digest и exact union-а на седемте fixed owner locks,
техните седем indexed schemas, exact component registry и recognized tracked
native locks, без source commit или self-reference. Row-ът е само normalized
`path`,`sha256`,`lock_kind`; ownership остава в fixed profile registry и task
ledger. Trivy owner schema има exact pending/accepted variants и bind-ва
an acyclic preactivation projection plus indefinitely retained exact
official-source offline OSV/Trivy feed bundle; candidate cut и manifest остават
в strict 24h freshness спрямо всеки authenticated fetch row. BGOW-001.45
публикува exact index, baseline, indexed schema/lock bytes и complete Trivy
activation/image/feed/time-proof plus MobSF manifest/config/layer/input closure
content-addressed, bind-ва digest-а
му в signed release manifest и използва exact two ordered provenance
descriptors: source commit, после един complete-index descriptor. Липсваща
registration/schema, unregistered recognized lock, path/symlink problem,
placeholder, stale/post-index mutation или mismatch reject-ва.
Context/material loss или stale feed reopen-ва засегнатите `.45/.44/.49/.48`
в reverse order и изисква нов run/locks/index/build/evidence без stale `Done`.
По-късният WP-90 `implementation-evidence-index.json` остава различен acyclic
completion-evidence artefact и никога не се вкарва обратно в release manifest-а.

## Work package catalog

| ID | Резултат | Implementation ownership / read-only inputs | Основни gates |
|---|---|---|---|
| <a id="wp-00"></a>`WP-00` | first a headless semantic foundation derived from the exact-pinned immutable baseline/upstream snapshot: executable shared schemas, control/source locks, profile-qualified contract-readiness manifest, provider-neutral onboarding projection and reference traces; after the WP-10 build foundation, versioned semantic oracle, protocol simulators and negative fixtures | `scripts/`, `packages/contracts/`, `packages/testkit/`, `packages/policy-model/`; read-only inputs: `baseline/`, `upstream/` | M0; explicit semantic-foundation milestone before WP-10; generated child-control/evidence index without editing canonical traceability; row/snapshot-bound readiness for every CTR, with all invoked contracts `READY` and all others exact disabled/promotion dispositions; `GOV-004` suites/gates; only the accepted exact synthetic profile may unlock feature slices after G1/G2/DOR |
| <a id="wp-10"></a>`WP-10` | reproducible build/CI/SBOM/provenance and the exact `synthetic-release-manifest-v1` producer/verifier, active runtime/distribution foundation and separately gated production platform/backup/DR mechanics | root `AGENTS.md`, `CLAUDE.md`, `Makefile`, Gradle wrapper/settings/version catalog and `gradle/`, npm workspace/lock, Go workspace; `automation/`, `backlog/`, `.devcontainer/`, `.agents/`, `.claude/`, `.codex/`, `.github/`, `infra/platform/local/`, `infra/platform/staging/`, `infra/platform/pilot/`, `infra/platform/production/`, `infra/platform/edge/`, `infra/platform/backup-dr/` | SYNTHETIC_E2E_V1: exact embedded Docker Engine 29.6.2 DinD, manager-only lifecycle, component Docker Compose profiles, no workload socket, isolated projects/networks/volumes and exact OCI smoke/contract evidence. Verified one-use bootstrap is the sole immutable run horizon: exact `generated_at<run_start<expires_at`, with run duration >24h/≤30d. Bootstrap terminal transition and sole-`NEXT` staging commit strictly before start; initial projection is signed/issued exactly at start, and a missed deadline recreates the run without backdating. All components block before start and verification, reject local override/in-run extension and preserve signed horizons on early shutdown. ES256 `.test` manifest tooling binds one `artifact_set_digest` for the exact 21 rows/20 active families and minimum/blocked/compatible rollback; every row binds exact stored artifact/SBOM/provenance/signature evidence. OCI is one schema-2 single-platform manifest (no index/nesting/artifactType/subject), exact linux/amd64 config with user `65532:65532`, `/opt/bgow/bin/entrypoint`, empty Cmd/Env/history, `/opt/bgow` workdir and exact labels, plus the byte-identical embedded JCS profile at `/opt/bgow/profile/active-local-profile-manifest.json`; ordered rootfs diff IDs, every layer and safe filesystem changeset are verified through the complete digest closure. Android/iOS identity uses full 32-nybble decoded-run suffix and rejects cross-run upgrade. iOS simulator ustar pins 100/155-byte name/prefix unique split and exact two-block termination. All five chain heads have exact 24h validity and current response cap 262,144 bytes. Release manifest changes publish immediately; unchanged policy gets a ≤720m same-version/build/artifact-set successor only after new Rekor and 2/3 witness bindings. Missed heartbeat expires/fail-closes and recovers by normal chain link. Unsigned/stale/chain-break/downgrade/template/digest/closure mismatch rejects. The exact integrated instance is materialised by the later WP-99 RC task. Android APK/`adb`, deterministic iOS `.app.tar` safe verification/extraction/`simctl`, and exact qualified-runner development/ad-hoc physical `.ipa` only. `ACC-015` active recovery is clean rebuild/reseed/regenerate with no application/key backup or production RTO/RPO claim; `ACC-026` owns source/licence/SBOM/provenance disposition. Full transparency verdict remains WP-90/99; Rocky10/Podman5.8/Quadlet/Ansible, stores and production backup/DR stay Q-25/promotion-gated. SYNTHETIC_FULL_V1 uses the inherited isolated runtime/run-horizon controls with its 39-component/35-active/4-inactive delta, admitted internal peers and portal artefacts; Android SDK 37 x86_64 KVM emulator and iOS core+web rendering replace any universal E2E native-iOS/21-row ceiling, with FULL UI/final evidence rules per DEC-030. |
| <a id="wp-20"></a>`WP-20` | Android wallet shell, secure storage and shared wallet-domain contract | `apps/android-wallet/` | WAL requirements; exact `synthetic-history-export-v1` five-segment compact JWE with PBES2-HS256+A128KW/A128GCM, `p2c=600000`, 16-octet `p2s`, 96-bit IV, 128-bit tag, exact RFC 7518 salt/KDF fixture, 14–128 Unicode-scalar NFC password≤512 UTF-8 bytes, 1–10,000 visible-ASCII IDs≤128 octets, exact RFC 8785 header/scope/plaintext, 4KiB/1MiB/2MiB limits, pre-PBKDF2 rejection/streamed no-temp import and success/cancellation/failure residue negatives; ACC-066 backup/screen/clipboard gates; exact `bg.openwallet.synthetic.r{32-nybble-run-suffix}.wallet` APK signed by `android-synthetic-apk-signer`, verified and clean-installed/upgraded by `adb`, with cross-run and exact manifest negatives; no Play/store/self-update claim |
| <a id="wp-21"></a>`WP-21` | iOS wallet shell, secure storage and shared wallet-domain contract | `apps/ios-wallet/` | WAL requirements; SYNTHETIC_E2E_V1 uses the same exact `synthetic-history-export-v1` five-segment compact JWE/header/scope/plaintext/password/residue contract as WP-20 and ACC-028; ACC-066 backup/screen/clipboard gates; exact run-derived bundle ID, deterministic simulator `.app.tar` with 100/155-byte ustar split and exactly two terminal zero blocks safely verified/extracted before `simctl`, plus exact `.ipa` bytes in the separate qualified-runner development/ad-hoc physical lane with exact artifact-set negatives; no App Store/TestFlight/self-update claim. SYNTHETIC_FULL_V1 delivers the iOS core plus web rendering of SwiftUI screens and its admitted synthetic flows, without native/platform claim or an E2E native-signing qualification prerequisite |
| <a id="wp-30"></a>`WP-30` | active Wallet Provider onboarding, wallet-unit activation, per-issuance WUA/WIA/KA and lifecycle; optional Wallet Unit Service remains disabled | active ownership: `services/wallet-provider/`; future target `services/wallet-unit-services/` receives no active implementation | ACC-001/008/038/039/044/055/056; `DEC-029` WebAuthn account/recovery bootstrap and SYNTHETIC_E2E_V1 one operational unit; FULL DEC-013 at most two independent units with fresh keys/activation and separate lifecycle; activation verifies a separate keystore/user-control challenge and authorises future attestation capability but does not pre-issue credential-flow WIA/KA. Actual one-process WIA and every nonce-bound/one-use KA are issued only after target-issuer `c_nonce`. Q-13 gates real multi-unit entitlement/funding; the accepted FULL DEC-013 branch has no primary/cloning or WUS route; `DEC-004` synthetic device profile and per-keystore KA/key-control matrix. `SVC-WUS` is represented actively only by WP-00 schema/models and negative `CTR-025` no-route fixture: no module/process/image/endpoint/database/role/credential/queue/journal/state is built. ACC-011 applies only after future matching `CAP-050` promotion. Real LoA-High WSCA/WSCD evidence remains G5/G6 promotion-only; `CAP-005` is inactive only in SYNTHETIC_E2E_V1; SYNTHETIC_FULL_V1 executes the accepted DEC-013 two-independent-unit branch. |
| <a id="wp-40"></a>`WP-40` | canonical dual-format PID plus exact narrow Proof-of-Age pool; SYNTHETIC_E2E_V1 generic/matching remains gated; FULL DEC-022/DEC-030 adds synthetic membership and exact generated matching | active ownership: `services/pid-provider/`, narrow-PoA profile in `services/attestation-provider/`, `adapters/authentic-sources/`, `adapters/identity-proofing/`, `integration/onboarding/`, `integration/attestation/`; SYNTHETIC_E2E_V1 has no `adapters/identity-matching/` implementation; FULL owns its isolated matching module and the separate SVC-ATTEST generic-membership branch | ACC-002/003/016/019/039/046/054/059; PID uses one authorization/token transaction and one one-process WIA plus two ordered exact single-format subflows: issuer Nonce → fresh nonce-bound single-key KA under that WIA → standard Credential Endpoint. One authenticated `invalid_nonce` restarts only the affected three-leg subflow with the same still-unissued target key; PAR/token/other format are not repeated, while second/other/ambiguous failure, expiry or insufficient time fails closed and runs partial compensation. Initial PID authorization supplies a narrow teardown-expiring rotating DPoP refresh family, inactive until PID-pair activation and prohibited for ordinary PID. Every PoA epoch is strict ATTEST standard unprotected `c_nonce` via exact empty request → fresh WP WIA+30-key-bound KA exchange bound to the same nonce (WIA has no nonce claim; KA has `nonce=<exact c_nonce>`) → PID atomic token rotation → PID grant (`CTR-002`) → one standard ATTEST Credential Endpoint request (`CTR-026`) for 30 credentials. Its one `proofs.jwt` has exact JOSE `alg=ES256`, `typ=openid4vci-proof+jwt`, `jwk=<exact crv/kty/x/y-only public projection of KA attested_keys[0]>`, `key_attestation=<exact KA>`, exact body `aud`/`iat`/`nonce`, matching KA nonce and an `attested_keys[0]` signature; no top-level/separate KA is accepted. Daily admitted-true adds `CTR-010` retirement after 120s. Exact body pairs in that order are 16,384/16,384, 65,536/65,536, 65,536/32,768, 16,384/16,384, 65,536/1,048,576 and 32,768/32,768 with exact DPoP/proof headers, 16KiB DATA frames and 5,000–5,100ms release. Admitted-true initial/daily counts are five/six; false/unknown stops after grant leg 4 outside the pool oracle. UTC-minute recovery applies to nonce/WIA/token/grant; retirement alone uses UTC-five-minute recovery. Token Endpoint rejects expired WIA/KA and committed-token replay ends at earliest first-request+24h/teardown/pre-rotation refresh absolute expiry/`WIA.exp`/`KA.exp`. A committed credential body replays only in its first next UTC-minute slot while access token, KA, `c_nonce` and proof (`iat+60s`) remain valid and nonce is unused or identical-digest committed. Starts precede teardown−150s/−300s; daily has no reconnect catch-up. Credential later/expired/different binding is fixed terminal, fails the run and invalidates committed-unclaimed credentials; there is no recovery endpoint or 24h credential replay. Token idempotency never revives expired WIA/KA, and no request/commit/replay occurs at/after teardown. Exact WIA/KA+30 PoA status refs are durable before release and invalid upstream state cascades every unexpired PoA. Generation cutover retires all 30 prior indices and crash-recovers without second active/reuse. SYNTHETIC_E2E_V1 generic EAA/PuB-EAA/QEAA and ADP-MATCH remain no-route fixtures; FULL DEC-022/DEC-030 has positive/negative membership/matching suites and distinct catalogue/status state. Real source/qualification/matching authority remains promotion-gated. |
| <a id="wp-50"></a>`WP-50` | verifier/RP registry/RP SDK, exact synthetic access CA, ReaderAuth fork/adapter and accessible alternative route; FULL provider registry/catalogue/synthetic TS2 are admitted; SYNTHETIC_E2E_V1 keeps them gated, and registration-certificate CA remains disabled in both | active ownership: `apps/verifier/`, `services/verifier/`, `services/rp-registry/`, `adapters/rp-access-ca/`, `packages/rp-sdk/`, `integration/verifier/`; SYNTHETIC_E2E_V1 future target paths `services/provider-registry/`, `services/catalogue/`, `adapters/rp-registration-ca/`, `adapters/provider-notifications/` and `integration/provider-registry-catalogue/` receive no E2E implementation; FULL admits provider-registry/catalogue/provider-notifications/integration/provider-registry-catalogue under DEC-030, with APP-OPERATOR owned by WP-80 | ACC-003–007/020/025/036/040/047/052/053/062/063/064/067; ES256 monotonic RP projection, P-256 reader leaf+CRL, 5m/15m one-time verifier state; Android fork must replace null/unset ReaderAuth with Keystore ES256 signer and iOS must require validated ReaderAuth; `synthetic-assisted-web-v1` covers both RP fixtures. `SVC-PREG`, runtime/source-worker `SVC-CATALOG`, `ADP-RP-REGCERT-CA` and `ADP-PROVIDER-NOTIF` in SYNTHETIC_E2E_V1 are represented only by WP-00 schemas/models and negative no-route fixtures: no component process/image/endpoint/credential/egress/queue/cache/state is built. FULL DEC-022/DEC-030 catalogue/provider/TS2 branches use only internal fixtures and their own G1/smoke/negative suites; registration-certificate CA remains no-route. Real registrar/CA/alternative procedure remains G4–G6. |
| <a id="wp-60"></a>`WP-60` | online and exact QR/BLE proximity presentation, local history, active synthetic trust/status/time core; SYNTHETIC_E2E_V1 other channels remain gated; FULL scoped browser/intermediary/W2W and generic/PSP/provider status are admitted by DEC-022/DEC-026/DEC-030; real external trust/status ingestion remains gated | `services/trust-publication/`, `services/status-service/`, `integration/presentation/` | ACC-003–007/017/018/024/027/028/030/032/036/039/047/048/049/051/063/064; exact ES256 trust/status/CRL projections, signed-UTC+monotonic time, single-use PoA and full ReaderAuth/transport/termination/no-phone-home matrix. Every status list reserves 4,096 exact decoys, allocates among 12,288 UNUSED only and seals/rolls over at assignment 9,216. RP/trust/PID-status/time chains publish immediate change and ≤15m unchanged heartbeat with durable due/single-writer recovery; PID republishes both full list sets/new epoch before snapshot CAS, missed expiry fail-closes. One-use bootstrap signer is durably stored then destroyed/retired with zero active successor and its terminal row enters initial projection. Active units are the synthetic publishers/validators/readers only; no `trust-fetch-worker`, `status-fetch-worker`, external-source credential or external egress is built. Enabled `CAP-055` requires the project portable suite now; independent OpenID/ISO suites are a separate promotion gate before an external interoperability or conformity claim. Other inactive owners unchanged. |
| <a id="wp-70"></a>`WP-70` | active typed validation and bounded synthetic device-held PAdES signing, plus SYNTHETIC_E2E_V1 payment-SCA negative gates and FULL DEC-030 synthetic SCA/AgeAtLeast18V1 validation; external QES/seal/preservation remain disabled in both | active ownership: `services/validation-service/`, `integration/qes/`; `adapters/qtsp/` remains no-route; SYNTHETIC_E2E_V1 payment-sca paths receive no implementation, while FULL DEC-030 owns `adapters/payment-sca/` and `integration/payment-sca/` with internal PSP fixtures | Parent SYNTHETIC_E2E_V1 implements `synthetic-device-signing-v1`, final typed validation and exact external-QES/payment-SCA no-route gates. `ADP-QTSP` remains WP-00 schema/model/no-route in both profiles, with no process/image/endpoint/provider credential/egress/queue/state. `ADP-SCA` is schema/model/no-route only in `SYNTHETIC_E2E_V1`; `SYNTHETIC_FULL_V1` deploys it solely for `synthetic-ts12-sca-v1` with internal PSP fixtures. Future V1-B requires at least two independently accepted external providers, equal admission criteria, neutral explicit user choice and no switch/downgrade; WAL-027/WAL-032/WAL-035, SRV-032; ACC-009/010/032/034/037/038/050/060/061 only for selected domain profiles and otherwise their disabled/gate results; ACC-011 only when matching `CAP-050` is enabled; ACC-031 only if `DEC-011` enables it. SYNTHETIC_E2E_V1 inactive-gate owner: CAP-033; FULL admits only synthetic-ts12-sca-v1 with four schemas/type-separated status and independent emulator factors. In both profiles inactive/gated owners: `CAP-034`, `CAP-037` (conditional for qualified timestamps; its inherited synthetic trusted-time support stays active), `CAP-038`, plus disabled `CAP-035/qualified-seal` and `CAP-035/qualified-timestamp`. |
| <a id="wp-80"></a>`WP-80` | WebAuthn self-care/lost-unit recovery plus internal `.test` notification, rights, DPA, support and incident handoffs; SYNTHETIC_E2E_V1 migration remains gated, FULL DEC-027 migration and DEC-013 multi-unit self-care are admitted; real notification channels stay gated | active ownership: `apps/selfcare-portal/`, FULL-only `apps/operator-portal/`, `services/incident-orchestration/`, `adapters/incident-notifications/`, `adapters/support-reporting/`, `integration/recovery-migration-incidents/`; the active notification mailbox implementation is the WP-00-owned `PKG-TESTKIT` fixture, while future `adapters/notifications/` receives no active implementation | ACC-008/019/022/023/044/045/055/057/066/068/069; notification exact retries/24h/30d and `synthetic-institutional-handoffs-v1` states/TTL/no-backup/no-authority-claim. No active `ADP-NOTIF` process/image/provider endpoint/credential/external queue or real e-mail/SMS/push plug-in exists; queue/state is confined to the isolated `.test` mailbox. Q-13/Q-27 retain SYNTHETIC_E2E_V1 negative gates and real-authority promotion only; FULL DEC-013/DEC-027 uses its accepted unit/migration branches, while ACC-031 optional QES remains disabled. |
| <a id="wp-90"></a>`WP-90` | release transparency/witness plus exact synthetic IAM/key/observability/evidence control plane; after the accepted RC, a separate exact evidence-index/signature/binding task; identity transparency, certified custody and production HA remain gated | `services/transparency-service/`, `services/witness-service/`, `docs/evidence/artifacts/`, `docs/threat-models/`, `docs/data-inventories/`, `infra/iam/`, `infra/key-management/`, `infra/observability/`, `infra/evidence/`, `integration/control-plane/` | Pre-RC implementation tasks deliver `synthetic-control-plane-v1`. `SYNTHETIC_E2E_V1` roles are exactly `MAKER`, `CHECKER`, `KEY_CUSTODIAN`, `AUDITOR`. `SYNTHETIC_FULL_V1` roles are exactly those four plus `REGISTRAR`; REGISTRAR supplies registrar scope only, maps to exactly one approval side, and lifecycle mutation requires distinct MAKER and CHECKER principals and keys. Both profiles retain two-role approval, no superadmin/key reuse and SPIFFE ≤24h SVID. Implement `synthetic-key-management-v1` with provider `synthetic-key-provider-v1`: separate domain SoftHSM2 tokens and typed `OPS-KEYS` broker as sole general cryptographic direct PKCS#11 caller, except the exact pinned Nginx/OpenSSL3 single-key edge path for TLS 1.3 `CertificateVerify`; applications/wrappers/one-shot jobs receive opaque operations only, active SPIRE uses the broker and direct SPIRE CA PKCS#11 remains production-only. The separate manager initializer/OpenBao exception accesses only `openbao-seal`; OpenBao is auto-unseal/wrapping-only and never a general signing route. Full catalogue/lifecycles, edge-only ACL/PIN partition, non-export/no-backup/no-fallback and `NONE` assurance are mandatory; production manifest rejects it. `.23` owns the public typed evidence runtime and exactly two encrypted protected exceptions: physical IPA through later-of teardown+31d/last-manifest expiry and Apple review workforce mapping through 180d, both with purpose-bound mTLS, no public oracle/cache/temp/backup/export/hold and deletion+crypto-erasure receipts. Default `synthetic-evidence-v1` stores only SHA-256 digest+typed outcome. `.66` implements the caller-pinned external reviewer trust-set and `FINAL_REVIEW_VERDICT_DSSE_V1` verifier plus the `final-review-keyholder-challenge-proof-v1` offline verifier consumed by `.50`; its three reviewer private keys are never run/`OPS-KEYS` keys. The RC task exercises those already implemented services and captures `ACC-014` transparency/witness evidence. The unique later `Evidence gate: INDEX` task only aggregates prior accepted results, then produces the unsigned index, detached evidence DSSE and release-binding DSSE without changing the accepted manifest. Evidence gates are ACC-012/013/014/021/029/033/035/038/041/042/043/058/062/065. Public D0 release proof is indefinite, op journal30d/security180d; Q17 is 2/3≤15m/no bypass. Certified HSM/ceremonies/continuity remain Q-25; inactive owners `CAP-050`, `CAP-053`. |
| <a id="wp-99"></a>`WP-99` | two uniquely marked gates around the post-candidate evidence step: integrated `SYNTHETIC_E2E_V1` RC materialization, then final engineering decision/handoff; additional integration slices, if needed, are pre-RC; production release/handoff is a separate G4–G6 outcome | `integration/release/`; без component ownership | The unique `Release gate: RC` task runs after every implementation task. Its exact candidate commit C exists first; only then does it obtain a fresh trusted-time proof, create the external candidate-cut record and build content-addressed distributables, SBOM, provenance and manifest with `source_commit=C`; it exercises transparency/witness, verifies the D0 archive twice and captures immutable `ACC-014` result evidence before teardown. Those source-bound bytes are never stored in tree C. Fresh review and the Done checkpoint bind C to their exact digests. As the first pre-activation steps inside `.50`, the manager reserves the fresh run ID and immutable horizon, materializes and validates the run-bound exact three-row external Ed25519 reviewer trust set, has the caller pin its digest out of band and proves all keyholder handoffs reachable with challenges whose signed projections bind that same run ID/start/expiry; only then may the horizon be bootstrap-signed and activated, with the trust-set digest in the context. The later WP-90 `Evidence gate: INDEX` signs the pre-teardown evidence index/binding while run signers remain current. The immutable `.50` scheduler then performs exact-horizon teardown without extension, and its precommitted controller exports complete purge/non-resurrection receipts through one-shot inventory-bounded adapters to a separate caller-controlled external handoff store before destroying internal access. The unique `Release gate: FINAL` probes static/GONE through the frozen public edge and verifies purge receipts plus archive fully offline, commits exactly the teardown observation plus final-review request bound to its and the trust-set digest, and only then obtains ordered `PRIVACY`, `SECURITY` and `TECHNICAL` `FINAL_REVIEW_VERDICT_DSSE_V1` envelopes. Each has one matching out-of-run signature and binds the exact FINAL candidate/request; exactly three current `PASS` verdicts are prerequisite to FINAL Done, while runtime/shared/cross-scope keys or missing/extra/duplicate/stale/different-candidate/`FAIL` reject. No post-teardown runtime signing or trusted-time refresh is permitted. Every applicable `ACC-001`–`ACC-070` receives an exact scoped verdict; each conditional/future capability has a disabled/gate test. The synthetic result is never relabelled as LoA, certification or production pass. |

The compact WP-10 catalog phrase “same-version/build/artifact-set successor” is
only shorthand for the complete machine-profile identity below. It never
permits `source_commit`, `implementation_lock_index_digest` or
`candidate_cut_record_digest` to change in a policy-only successor.

`WP-10` release implementation additionally enforces one immutable exact-JCS
transparency bundle, addressed by exact compact-manifest SHA-256, for every
recovered sequence and rollback target. Before signing each sequence it also
creates one ≤1 MiB immutable content-addressed release-verification trust
capsule containing only the exact bootstrap, its SPKI digest, exact initial
trust projection, exact manifest-required trust head and exactly the nine
ordered machine-profile release/log/witness project+external key IDs; manifest
and bundle bind the capsule digest. Intervening trust projections are separate
immutable content-addressed compact-JWS objects, each ≤262,144 bytes, retrieved
backward by `previous_digest` and verified forward from sequence zero; a long
heartbeat history is never embedded in the capsule. Historical verification requires a caller-held
independent bootstrap SPKI pin, never trusts capsule discovery/content as its
own anchor, and never uses expired capsule material for a current install,
update, policy or runtime decision. External C2SP checkpoint and three
domain witness signers are distinct from the project JWS signers and use the
exact pinned note/checkpoint/cosignature formats, key names and trust-projection
key versions. Verification binds parsed origin/tree-size/root-hash and exact
note/cosignature bytes, enforces
`issued_at≤integrated_at≤witnessed_at≤expires_at`, exact key intervals/run
horizon and durable 2-of-3 quorum by `issued_at+15m` before current-head CAS.
Policy-only successors preserve the
exact version/build/source-commit/artifact-set/implementation-lock-index/
candidate-cut-record tuple;
artifact-changing successors strictly increase both version and build and bind
exact source/index/cut record. Rollback selects the complete tuple's earliest accepted
genesis/artifact-changing origin and its original verified bundle; a later
same-tuple policy/heartbeat cannot replace either. The complete transitive
digest closure, including candidate-cut record/proof, index/baseline/every
indexed lock, remains
byte-identical/retrievable until the later of
teardown+31d and last referencing manifest expiry and until no head/rollback
reference remains; manifest/transparency/bound-capsule D0 history is indefinite.
Policy-head acceptance remains separate from
artifact admissibility, so a valid signed emergency kill is accepted into the
chain but puts every client in explicit `KILLED` and blocks install/update/run
until a later valid signed restore or admissible artifact successor.

`WP-40` also implements the initial dedicated PoA-family DPoP bootstrap. Before
PAR the wallet creates a protected P-256 key distinct from the ordinary PID
authorization-transaction key. PAR carries ordinary `dpop_jkt` plus exact
release-bound `proof_of_age_replenishment_dpop_jkt` and
`proof_of_age_replenishment_dpop_proof`; the compact proof binds both JKTs and
the exact client/profile/run/scope/PAR endpoint. Consent, accepted PAR,
authorization code and token transaction retain both JKTs and the proof digest.
The Token Request carries the ordinary RFC 9449 proof plus a fresh dedicated
proof for the exact Token Endpoint. The PID access token binds only the ordinary
JKT and the narrow refresh family only the dedicated JKT. Wrong endpoint/time/
JKT, proof replay/substitution or one key in both roles produces no family;
denied/abandoned authorization destroys the dedicated key.
Every PID/PoA issuance path also enforces WIA `client_status.exp` and KA
`key_storage_status.exp` at exact teardown+31d (status-root capped, at least 31
days after WIA/KA issuance/use and strictly after maximum credential
`validUntil`); the maximum-61-day public-key exception never extends issuance
or identity retention past teardown.

`WP-40` first implements strict leg gating and durable ambiguity journals for
nonce/WIA+KA/token/grant: UTC-minute retry uses the same padded body plus fresh
request-bound proof/DPoP headers, never pool state; token rotation atomically
consumes prior refresh token and stores successor/access token/response, with
same-binding replay only until the earliest of first-request+24h, teardown,
pre-rotation refresh-token absolute expiry, WIA.exp and KA.exp; expired WIA or KA
never returns stored success. Conflict revokes the family and fails the run. WIA+KA exchange-ът е bound към issued nonce-а; WIA няма
nonce claim, а KA има `nonce=<exact c_nonce>`. Standard Credential Endpoint
request-ът има exactly one `proofs.jwt`, signed by `attested_keys[0]`, с exact
JOSE `alg=ES256`, `typ=openid4vci-proof+jwt`, exact crv/kty/x/y-only public
`jwk` projection of KA `attested_keys[0]`, `key_attestation`, exact
body `aud`, `iat`, `nonce` и equality между issued/KA/proof nonce; top-level/
separate non-standard KA reject-ва. False/unknown terminates after leg 4 and does not enter
the pool/count oracle. `WP-40` implements its fixed padded HTTP 200
`PREDICATE_NOT_SATISFIED` + request-ID/no-grant response, atomic PID terminal
result+family revocation, one idempotent cleanup command, SVC-WP ownership of
the `CTR-010` WIA/per-KA invalidation outbox and PID's wait for the committed
receipt before response storage/release. Wallet commit atomically becomes non-
enrolled, destroys all 30 target keys/WIA/KA/access+refresh tokens/dedicated
DPoP key and disables scheduling; same-binding ambiguity replays without
reevaluation/duplicate cleanup and re-enrollment requires fresh explicit
authorization/current PID policy/family material. It then
implements two separate durable terminal recovery state machines. `CTR-026`
binds profile/run/grant `jti`/ordered 30 keys, prepares exact credential/status/
padded-response bytes, durably associates status and atomically commits the
batch plus grant consumption; same binding replays the response body
byte-identically at most once at the first UTC-minute boundary strictly after
the ambiguous attempt, only while the original access token, KA, c_nonce and
credential proof (iat+60s) remain valid, with fresh matching DPoP and the identical
committed request digest. Nonce is unused or consumed only by that digest.
Later, expired or conflicting committed access is fixed terminal, fails the run,
invalidates committed-unclaimed credentials and deletes raw response bytes;
no credential24h replay or recovery endpoint is admitted. Един authenticated padded
OpenID4VCI `400 invalid_nonce`, който доказва zero credential/status/grant/batch
commit, разрешава най-много един full five-leg recovery restart. Преди error
response SVC-ATTEST terminalize-ва uncommitted request-а и command-ва old grant
terminalization и old WIA/KA invalidation; след authentication wallet-ът
destroy-ва old 30 private keys/WIA/KA/nonce/access token/grant, но пази current
successor refresh token и dedicated family DPoP key. Само ако преди първата
restart connection остават ≥150s initial или ≥300s daily и всеки преизчислен
leg gate побира целия restart, а за daily и barrier+retirement, wallet-ът
генерира 30 new keys и изпълнява fresh nonce→nonce-bound WIA/KA→token rotation
от current successor→grant→Credential Endpoint. Нито един old nonce/WIA/KA/
access token/grant/key/proof не се reuse-ва. Друг protocol error, недостатъчен
deadline, втори `invalid_nonce` или ambiguous restart error terminalize-ва и
cleanup-ва epoch-а без adaptive retry; петте recovery connections не променят
normal 5/6 count.
Nonce/WIA+KA/token/grant ambiguity follows each operation's UTC-minute schedule;
committed credential recovery is at most once at the first-next UTC-minute slot
under all four validity gates. Prior-generation retirement alone retries on fixed
UTC five-minute boundaries strictly before teardown. Unresolved bounded-horizon
ambiguity fails the run and blocks PoA presentation. `CTR-010` retirement
binds profile/run/generation/ordered 30 status refs, atomically commits all 30
transitions+outbox+response and retains the exact binding/response through
confirmation+24h. Its same-binding HTTP recovery replays byte-identically on
the fixed schedule only strictly before teardown; at/after teardown it is
terminal `GONE`. Presentation and every later batch cutover/new generation remain
blocked until retirement confirmation; no adaptive retry, partial success or
stacked prior generation is allowed.

`WP-90` key catalogue implements separate project and external transparency
logical keys/private objects. The external log note uses P-256 C2SP type `0x02`;
each of the three witness domains has its own Ed25519/`CKM_EDDSA` C2SP type
`0x04` key in addition to its project P-256 JWS key, with exact workload,
policy, token and administration boundaries and an executable non-exporting
broker sign/verify proof. Only the `OPS-KEYS` broker process performs general
domain SoftHSM PKCS#11 operations; wrappers and jobs use the typed opaque API.
The exact pinned Nginx/OpenSSL3 edge exception can read/sign only with its
single-key token for TLS 1.3 `CertificateVerify`, while the separate seal
initializer/OpenBao exception can access only `openbao-seal`; both partition
escapes and a general OpenBao signing route are proven impossible. Active SPIRE
uses the broker and direct SPIRE CA PKCS#11 remains production-only.

`WP-60` trust rotation starts from a sequence-zero projection issued at exact
`run_start` that prepublishes the only system-wide `NEXT`, for
`trust-projection-signer`; this successor is generated/staged only after durable
bootstrap-signer destruction and terminal retirement, never pre-authorized by
the bootstrap, and all those pre-run transitions commit strictly before
`run_start`. Before bootstrap signing, exact immutable sequence-zero RP-registry,
PID-status-snapshot and trusted-time JWS bytes are staged with effective
`issued_at=run_start`; their three exact digests enter the bootstrap, but their
current publication/acceptance before start is prohibited. The projection is
signed/issued exactly at start; a missed deadline
rejects and recreates the run without backdating. Every pre-cutover accepted projection retains that
same row; atomic cutover is exact `run_start+24h`, with equal predecessor
`signing_not_after`/successor `signing_not_before`, zero old-key operation and a
strictly positive successor interval before teardown. A run of 24 hours or less
is inadmissible; injected test time cannot rewrite signed timestamps, and early
shutdown before cutover yields failed rotation evidence rather than a synthetic
cutover.

`WP-60` also implements the terminal status exception: status root and four
type-separated leaves cover exact `run_start..teardown+31d` (maximum 61 days),
then one exact-teardown atomic commit freezes allocation, invalidates every
assigned WIA/KA/PID/PoA index, preserves decoys, and publishes the final JWT set
plus shared-epoch PID snapshot with `exp=teardown+31d`. It prepares the final
trusted-time anchor and exact-predecessor final trust-projection successor that
digest-binds the complete set; only SVC-TRUST head CAS after every referenced
byte is durable/fetchable makes it current, and consumers atomically accept the
whole candidate or keep the prior complete unexpired snapshot. Private keys are policy-sealed after commit,
only exact stored bytes replay through expiry, and no allocation/issuance/
reactivation/nonidentical successor is possible. Early shutdown removes
identity state but retains only anonymous status/trust/time/static-transport
publication material to the original signed horizon. At teardown dynamic routes
are removed; exact read-only GET/HEAD final/history bytes remain available over
the static TLS edge only through +31d, then its listener/key custody ends.

`WP-70` rotation implementation stages a non-selectable fresh signing key/CSR/
certificate, drains predecessor operations for at most 120 seconds, then commits
one wallet-local active-handle cutover plus certificate-revocation command.
`PKG-TESTKIT` idempotently consumes predecessor/orphan revocations and publishes
CRL within 15 minutes; completion evidence waits for the fresh CRL. Handle and
private-operation overlap is zero, while an unexpired old status cache may
temporarily validate the predecessor; after the fresh CRL an untimestamped B-B
signature is `INVALID_REVOKED`, with no inferred pre-revocation time.

The final path is intentionally acyclic:
`all implementation tasks (including non-index WP-90) → WP-99 RC → WP-90
INDEX → WP-99 FINAL`. `WP-10` owns the build and release-controller producer
mechanics. The unique `Release gate: RC` candidate commit C exists before its
external/content-addressed distributables, SBOM/licence/provenance and release
manifest are generated; manifest `source_commit=C`, so none of those
self-referentially source-bound bytes is stored in tree C. The RC execution then
uses the already implemented `SVC-TLOG`/`SVC-WIT` services to capture the
inclusion, checkpoint and witness evidence required by `ACC-014`; fresh review
and Done evidence bind C to all exact digests. The unique `Evidence gate: INDEX`
task only aggregates those and all other prior accepted control results into
the canonical unsigned evidence index, its detached DSSE and the release
binding; it neither rebuilds nor changes/promotes the accepted release
manifest. The unique
`Release gate: FINAL` task waits for the immutable cutover, records the exact
static/GONE public-probe roots, offline archive root and offline-verified
controller-exported purge root without run signing, commits only their
digest-bound observation and review request, and requires three distinct
external `PRIVACY`/`SECURITY`/`TECHNICAL` PASS verdicts before the integrated
engineering distribution/handoff decision. Likewise,
`WP-30`, `WP-40` and `WP-70` do not depend on transparency unless their
separately gated `CAP-050` event type is enabled.

Shared-root ownership е изчерпателно: `WP-00` притежава shared
contract/testkit/policy implementation source и може само да чете `baseline/`
и `upstream/`; `WP-10` притежава root
build/workspace/verification files, agent-delivery automation и GitHub
configuration. Onboarding oracle/simulator semantics live only under
`packages/testkit/onboarding/`. Feature WP
не редактира тези paths директно: предлага отделен commit към съответния owner,
след което променя своя consumer path. Няма foundation handoff на един и същ path
и няма паралелен owner.

Таблицата описва и текущите shared agent-delivery paths, и бъдещите product
paths. Automation/backlog tooling-ът сам по себе си не създава campaign;
създаването на product implementation directories продължава да се управлява
от M0 workspace decision и изричния implementation start.

Целият stage-0 tracked snapshot под canonical `docs/` и `baseline/`, exact
`.gitmodules`, upstream gitlink path/object IDs и hashed repository-owned
`upstream/README.md`/`upstream/member-states/README.md` е immutable input за
implementation campaign candidates —
включително `docs/architecture/adr/`, `docs/governance/decisions/`,
`docs/requirements/`, `docs/architecture/interfaces.md` и
`docs/evidence/traceability.csv`. Unexpected tracked non-gitlink под
`upstream/` се отхвърля. Нито ordinary, нито `controlled-change` candidate може
да редактира този input set. `WP-00` материализира contract code, schemas,
source/profile locks, test vectors и reference traces само в декларираните
`packages/`/`scripts/` implementation paths. `WP-90` може да записва derived,
immutable run evidence само под разрешените `docs/evidence/artifacts/`,
`docs/threat-models/` и `docs/data-inventories/`; това не променя canonical
requirement/traceability registry и не установява compliance status.

Ако implementation или review открие, че canonical semantics, source pin,
allocation или traceability mapping трябва да се промени, manager-ът не допуска
candidate-а: записва exact gap/blocker в Backlog.md, спира засегнатия dispatch и
не интегрира зависим code. Промяната се разглежда извън candidate workflow като
отделна human-controlled specification/baseline промяна. След нейното reviewed
интегриране manager-ът задължително чете новия current snapshot, replans всички
remaining tasks, обновява dependencies/contracts/locks и повтаря full coverage,
G1/G2 и dispatch preflight; никога не patch-ва canonical truth като страничен
ефект на implementation task.

`integration/` директориите съдържат orchestration, cross-component contracts и
tests, а не втори owner на component code или reusable testkit assets. Shared
oracles, fixtures, manifests and simulators остават в owning package. Consumer
commits в mobile apps за `WP-60`, `WP-70` и `WP-80` остават собственост на
`WP-20`/`WP-21`; consumer промените в Wallet Provider остават собственост на
`WP-30`. Integration owner-ът ги разделя в последователни commits, за да няма
едновременно ownership върху един path.

## Onboarding implementation track

[Onboarding implementation plan](onboarding-implementation-plan.md) дефинира
`G0`–`G6` за semantic freeze, synthetic contracts/lab, mobile vertical slice,
provider sandbox, real-data/pre-production и production admission. Gates са
bounded subtrack, а не нови stable `WP-*` identifiers.

| Onboarding slice | Existing work-package integration point |
|---|---|
| G0–G1 — decisions, contracts, synthetic profile, manifests and reference traces | `WP-00`; accepted technical decisions и headless semantic-foundation milestone unlock WP-10; unresolved applicable Q/contract remains blocked |
| G2 — executable semantic oracle and protocol simulators | `WP-00`; materialised together under `packages/testkit/onboarding/` after the WP-10 build foundation; exact testkit/contract/profile versions live in manifests and released artefacts |
| G3 — Android/iOS + self-care → Wallet Provider → PID synthetic vertical slice | consumer code остава `WP-20`/`WP-21`; account/Wallet Unit semantics са `WP-30`; proofing/source/PID semantics и `integration/onboarding/` test orchestration са `WP-40`; independent self-care/lost-unit consumer остава `WP-80` |
| G4 — provider sandbox | exact adapter остава `WP-40` за proofing/source и съответният mobile `WP-20`/`WP-21` за `CTR-043`; shared contract/profile change се връща към `WP-00` |
| G5–G6 — real-data/pre-production/production evidence | `WP-90` проверява privacy/security/operations evidence; `WP-99` взема integrated release decision без да relabel-ва synthetic/sandbox result |

До завършен G1 и executable G2 няма feature implementation permission. След
тях exact `SYNTHETIC_E2E_V1` slices и admitted `SYNTHETIC_FULL_V1` delta slices се разрешават по normal DOR спрямо собствения profile и effective contract readiness. Няма
one-off provider branch, production `mock=true` или automatic simulator
fallback; provider profile-ът заменя само adapter/configuration слоя и минава
същата portable suite.

## Own-QTSP implementation track

[Поетапният план за собствен QTSP](qtsp-implementation-plan.md) дефинира
release profiles `V1-A SYNTHETIC_SIGNING_ONLY`, `V1-B EXTERNAL_QES`,
`V2 OWN_QTSP_CANDIDATE` и `V3 OWN_QTSP_PRODUCTION`, както и delivery
workstreams `QTSP-00`–`QTSP-80`. Те са bounded subtrack, а не нови stable
`WP-*` identifiers и не променят catalog/count-а по-горе.

| Own-QTSP slice | Existing work-package integration point |
|---|---|
| `QTSP-00`–`QTSP-10` — scope, allocation, normative baseline и contracts | `WP-00`; G0 решава component/contract allocation преди stable IDs или permanent implementation paths |
| `QTSP-20`–`QTSP-40` — security design, certified-product qualification и isolated candidate | conditional QES slice на `WP-70`, с `WP-10` build/runtime inputs; production `V1-A`/`V1-B` routing не се променя |
| `QTSP-50`–`QTSP-70` — independent evidence, CAB/supervisory path и production operations | `WP-90`; engineering или CAB-preparation success не разрешава qualified claim |
| `QTSP-80` — staged rollout, migration, rollback и lifecycle | `WP-99`, само след всички formal и operational gates за exact service/configuration |

До QTSP G0 allocation-ът остава без own-QTSP addition: `SYNTHETIC_E2E_V1` пази 38 components / 20 integrations; `SYNTHETIC_FULL_V1` има 39 components / 20 integrations по DEC-030, с 35 active / 4 inactive и `ADP-QTSP` inactive:
`V1-B` използва external `ADP-QTSP`/`EXT-QTSP` boundary, `V2` е изолиран
candidate без production claim, а `V3` не се активира преди independently
verified qualified-status, trusted-list, QSCD/configuration и production
readiness evidence.

## Component repository contract

Всеки active component repository dossier ТРЯБВА като цяло да документира owner и
backup owner; source/upstream и licence; runtime/toolchain; interfaces; data и
retention; secrets/keys/trust; dependencies/consumers; verification; threat
model; deployment и deviations чрез файловете по-долу. Това е dossier contract,
не field list на release-discovery файла.

`COMPONENT.yaml` е минимална machine declaration и съдържа точно
`schema_version`, `component_id`, `profile_id`, `execution_overlays` и
`implementation_locks`. Файлът е RFC 8785 JCS JSON, съхранен като валиден YAML
1.2 JSON subset без tags/aliases/anchors/merge/duplicate members и се валидира
с common Draft 2020-12 schema
`packages/contracts/generated/implementation-locks/component-manifest-v1.schema.json`
без remote refs/extra properties. В `SYNTHETIC_E2E_V1` всеки active component има `profile_id=onboarding-synthetic-v1`, exact
`execution_overlays=["SYNTHETIC_E2E_V1"]` и поне един sorted unique
`{path,lock_kind:"NATIVE_LOCK"}` ред за консумиран tracked native lock; всеки
inactive component има два празни масива. В `SYNTHETIC_FULL_V1` всичките 39 manifests имат `profile_id=synthetic-full-v1`: 35 active с exact `execution_overlays=["SYNTHETIC_FULL_V1"]` и поне един такъв native-lock ред, 4 inactive с празни overlay/lock списъци. Mixed-profile или activation drift reject-ва. Owner/interface/data/key/deployment
metadata не се дублира в този release index input.

Общите задължителни component files за active component repositories са:

```text
README.md
COMPONENT.yaml
CHANGELOG.md
LICENSE / NOTICE
SECURITY.md
THREAT_MODEL.md
data-inventory.yaml
VERIFICATION.md
adr/
tests/
```

За деветте inactive repositories в `SYNTHETIC_E2E_V1` се изисква само exact
tracked `COMPONENT.yaml` с празни `execution_overlays` и `implementation_locks`; runtime/build dossier не се материализира за E2E-inactive component.
В `SYNTHETIC_FULL_V1` тази забрана остава само за четирите inactive `ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-NOTIF` и `SVC-WUS`.
FULL добавя active `APP-OPERATOR` и активира `ADP-MATCH`, `ADP-PROVIDER-NOTIF`, `ADP-SCA`, `SVC-CATALOG` и `SVC-PREG`; техните runtime/build dossiers се материализират по приетия FULL delta и applicable DOR, без да чакат real-authority promotion.

Interface artefact-ът е **kind-specific**, а не фиктивен универсален API файл:

| Component kind | Задължителен interface/source artefact, когато е приложим |
|---|---|
| Project-owned business HTTP service или adapter | reviewed OpenAPI 3.1 `api/openapi.yaml` over HTTPS/JSON; gRPC/protobuf не е допустим project transport |
| External-protocol adapter | exact official binding; protobuf/service definition се допуска само когато външният договор го изисква изрично или accepted ADR pin-ва binding-а |
| event producer/consumer | `api/asyncapi.yaml` и/или versioned event JSON Schema |
| mobile/web application | protocol/client bindings, deep-link/intent/reader and OS/WSCA/WSCD manifest; не се изисква несъществуващ server OpenAPI |
| shared package/SDK | package manifest, exported API/type/schema sources, compatibility and consumer fixtures |
| platform/operations component | infrastructure-module interface, policy/configuration schemas, runbook and health/reconciliation contract |
| pure UI/reference tool | navigation/input/output and external-boundary contract plus deterministic test fixtures |

Всеки declared `CTR-*` трябва да сочи точния kind-specific artefact и version;
ако component няма network/event interface, repository dossier-ът записва
`none` с обосновка вместо празен `openapi.yaml`/`asyncapi.yaml`.

Целевите component paths са в
[Architecture](../architecture/README.md#целева-workspace-структура), а shared
interface contracts са в
[Interfaces and contracts](../architecture/interfaces.md).
Каноничният [implementation technology
baseline](../architecture/implementation-technology-stack.md) е единственият
product-allocation authority за нова implementation. Това не прави
автоматично задача `READY`: applicable exact source/version/digest,
licence, security, contract и conformance gates остават задължителни.
Агентът не може да замества selected product family, да избира
непинован artefact или да активира disabled release capability.

## Task contract за агент

Всяка task instance се създава и променя само чрез публичните Backlog.md CLI
полета и секции; няма custom YAML/run/schema модел:

| Backlog.md поле/секция | Съдържание |
|---|---|
| title, type, labels, milestone, dependencies | bounded outcome, work package и dependency graph; exact G1/B10/G2 tasks use `foundation`; every task implementing `WP-20`–`WP-99` uses `feature`; `controlled-change` is only for a manager-executed control-path task |
| Description | exactly one machine-readable `Work package: WP-##` line; unabridged controlled IDs optionally grouped by textual labels such as `requirement_ids:`, `acceptance_ids:` and `contract_ids:` (not custom front matter); plus exact `Blocking decisions: none` or `Blocking decisions: Q-..` line. Exact foundation tasks additionally carry one `Foundation gate: G1`, `Foundation gate: B10` or `Foundation gate: G2` line. |
| References | точните текущи `docs/`/`baseline/` файлове и anchors |
| Modified files | позволените project-relative worker paths |
| Acceptance Criteria / Definition of Done | observable result и приложимите verification/evidence gates |
| Implementation Plan | конкретният подход за текущата задача |
| Implementation Notes | monotonic attempt, worker branch и verification commands/results |
| Final Summary | exact `Attempt`, `Assigned base`, `Candidate commit`, `Reviewed candidate`, `Review verdict`, `Verification result` и `Integration commit` evidence lines |

Използват се `automation/bin/backlog task create` и `task edit` с `--ref`,
`--modified-file`, `--ac`, `--dod`, `--plan`, `--notes` и `--final-summary`.
Manager-ът никога не използва task `archive` или `complete`, защото те могат да
скрият работа или да прескочат evidence-bearing `task edit` прехода.

Manager-ът първо commit-ва active-task checkpoint `A` и едва тогава прочита
неговия SHA като base; `A` не може да се self-reference-не в самия checkpoint.
Final Summary записва `Assigned base: A` след exact candidate integration. Ако
текущите canonical docs се променят извън candidate workflow, manager-ът спира
dispatch-а и replans remaining work спрямо новия reviewed snapshot вместо да
избира стара documentation версия. Agent не обновява dependency, правен mapping
или protocol profile като страничен ефект на feature задача.

## Agent autonomy boundary

Агент може самостоятелно да променя компонент само когато:

- входният contract е пинован;
- acceptance criteria са машинно проверими;
- няма промяна на trust boundary, legal interpretation, cryptographic profile
  или public API major version;
- тестовите данни са synthetic;
- промяната не изисква production secret или институционален достъп.

За active campaign тези условия се оценяват спрямо exact selected
`SYNTHETIC_E2E_V1` или `SYNTHETIC_FULL_V1` и неговите accepted scoped decisions; open real-authority promotion decision не се „решава“ от agent и не се
включва в execution path. Task-ът продължава само ако неговият `Blocking
decisions` declaration и accepted profile доказват неприложимостта.

Промяна извън тези граници създава ADR/decision request и не се „довършва“ чрез
скрито допускане.

## Verification interface

Всеки компонент излага следните root targets, директно или чрез wrapper:

```bash
make bootstrap
make format-check
make lint
make unit-test
make contract-test
make integration-test
make security-test
make sbom
make provenance
make verify
```

`make verify` е non-interactive, deterministic и връща non-zero при failure.
Няма тест, който зависи от лични данни, production account или ръчно натискане
в UI. Manual tests са отделни и генерират подписан result record.

## Definition of Ready

Каноничният checklist с устойчиви `DOR-###` identifiers е в
[Definition of Ready и Definition of Done](quality-gates.md#definition-of-ready).
Той не се дублира в work-package graph-а или в конкретни task instances.

## Definition of Done

Каноничният checklist с устойчиви `DOD-###` identifiers е в
[Definition of Ready и Definition of Done](quality-gates.md#definition-of-done).
`DONE` не установява compliance или certification status.

## Agent delivery protocol

Оперативният lifecycle се поддържа еднократно в
[`automation/`](../../automation/README.md): един main-session manager,
един serial Backlog.md task-scoped worker, independent reviewer и deterministic
gates. Campaign `HEAD` остава на active checkpoint `A`, докато descendant
candidate `C` бъде validated и reviewed; няма pre-integration `Review` commit.
При `PASS` manager-ът fast-forward-ва точно `A → C` и след това commit-ва
`Done`/evidence state. При interruption review-ът се повтаря.
Изричното user start request е единствената нормална campaign approval граница;
след нея няма per-task approvals.
Worker claim не установява reviewer `PASS`, task `DONE`, campaign `COMPLETE` или
traceability/compliance статус. `IMPLEMENTED`, `VERIFIED` и `COMPLIANT` остават
отделни evidence namespaces; правният/CAB/DPO gate остава човешки.

## Contract и ownership правила

1. Само `WP-00` променя executable shared protocol/data contract artefacts под
   `packages/contracts/` по подразбиране; canonical contract text под `docs/` и
   baseline остават immutable campaign inputs.
2. Feature agent може да предложи contract change, но я отделя в самостоятелен
   commit и записва всички consumers.
3. Един path има точно един активен owner. Cross-cutting промяна се разделя на
   contract commit и последващи consumer commits.
4. Използваната crypto library и profile консумират immutable canonical
   product-family/source/protocol input и точния `baseline/versions.lock`
   digest. Exact executable version/module/image/dependency pins се
   independently resolve-ват и записват само в разрешения owner-local/native
   implementation lock и SBOM. Feature/foundation candidate не редактира и не
   изисква implementation pin в `baseline/versions.lock`; missing, placeholder
   или mismatched applicable local lock fail-ва closed. Всеки active
   `COMPONENT.yaml` регистрира native lock inputs; recognized Git-tracked lock
   без registration и declared path, който не е tracked regular exact input,
   fail-ват closed.
5. Failure path е част от feature-а, а не отделен backlog: timeout, cancel,
   replay, stale status, partial commit и dependency outage имат deterministic
   result.
6. Ново изискване или отклонение спира засегнатата задача. Следва отделна
   human-controlled requirements/traceability промяна извън candidate-а, full
   replan върху новия snapshot и едва тогава нов implementation attempt.

## Забранени агентни анти-модели

- нов crypto protocol или „по-проста“ JWT схема вместо пинования стандарт;
- копиране на production-like personal data в fixtures;
- floating dependencies или unpinned containers;
- заобикаляне на failing security test;
- mock/synthetic adapter в production release profile; `SYNTHETIC_E2E_V1` и `SYNTHETIC_FULL_V1` допускат само собствените exact manifest-selected synthetic peers, без runtime fallback;
- „temporary“ admin bypass;
- direct DB integration между services;
- one-off provider branch вместо plug-in contract;
- telemetry, добавена без data inventory;
- твърдение за compliance само защото happy path работи.

## Commit и review правила

Използват се Conventional Commits с ясен scope:

```text
docs(requirements): clarify PID activation requirements
feat(wallet): add local transaction history export
feat(rp-registry): validate signed intended-use records
test(qes): reject replayed authorization evidence
fix(status): avoid stable subject lookup keys
chore(baseline): pin PID rulebook profile
```

Един commit носи една reviewable промяна. Generated evidence, dependency pin и
feature code не се смесват, освен ако reproducible build изисква атомарността.

## Human decision gates

Следните решения не се делегират мълчаливо на implementation agent:

- институционални роли, legal mandate и controllers/processors;
- lawful basis, retention и реални лични данни;
- certification boundary и приемане на CAB findings;
- trust anchors, production keys и key ceremony;
- QTSP договор, free-QES entitlement и liability;
- отклонение от приложим акт, ARF или пинован стандарт;
- production incident suspension, withdrawal или public notification.

## Integration order

Първо се изпълнява G1 semantic foundation task на `WP-00`, след това B10
build-foundation slice-ът на `WP-10`, а после G2 executable testkit task-ът на
`WP-00`. Backlog plan-ът съдържа точно по една задача с Description marker
`Foundation gate: G1`, `Foundation gate: B10` и `Foundation gate: G2`; B10
зависи транзитивно от G1, G2 — от G1 и B10. Всяка задача, която реализира
`WP-20`–`WP-99`, има `feature` label и зависи транзитивно от G2. Липсващ или
погрешно поставен `feature` label, незавършена dependency за active/Done task и
всеки orphan gate се валидират fail-closed от automation preflight, а не
остават само prose convention.

Всеки non-campaign task има точно един `Work package: WP-##` Description ред;
arbitrary WP mention в prose не участва в mechanical coverage. G1/G2 markers
са допустими само с `Work package: WP-00`, B10 — само с `WP-10`. Допълнителен
post-B10 `WP-10` platform task зависи транзитивно от B10, но не получава
`feature` label и не е принуден да чака G2. Друг `WP-00` task извън exact G1/G2
markers не е допустим.

Само след independently verified G2 `WP-20`, `WP-21`, `WP-30`, `WP-40` и
`WP-50` могат да се изпълняват; останалите platform slices на `WP-10`
продължават независимо. `WP-60`, `WP-70` и `WP-80` интегрират тези вертикали;
non-index `WP-90` tasks първо реализират transparency, witness, IAM, keys,
observability и evidence control plane. Планът съдържа точно по един
`Release gate: RC` (`WP-99`), `Evidence gate: INDEX` (`WP-90`) и `Release gate:
FINAL` (`WP-99`) marker. RC зависи транзитивно от всяка друга non-campaign
task освен exact RC/INDEX/FINAL, включително foundation/platform tasks,
non-index `WP-90` и евентуален pre-RC `WP-99` integration slice;
INDEX зависи от RC; FINAL зависи от INDEX. Така manifest source commit-ът е
strict prior ancestor на index candidate-а, а final review/handoff остава извън
index result rows. При active synthetic campaign candidate-ът е engineering
result; G4–G6 са отделен provider/real-data/production admission и не се
подразбират.

## SYNTHETIC_FULL_V1 — Run 2 allocation

`DEC-030` и [delta profile](../../baseline/test-profiles/synthetic-full-v1.yaml)
добавят APP-OPERATOR към WP-80; WP-00 притежава mailbox receiver/viewer, scoped
contract/schema/oracle profiles и current control-plan derivation. WP-50
материализира общия provider registry/catalogue и интегрира WP-00-owned
PKG-TESTKIT synthetic TS2 receiver
преди J-14/J-18 и browser/intermediary consumers. WP-20 притежава Android
Compose wallet shell и координира KVM SDK 37 x86_64 emulator qualification;
verifier APK-ът е собственост на APP-VERIFIER/WP-50;
WP-21 — iOS core/web rendering без platform claim. WP-70 включва synthetic
TS12 SCA и JVM ZKP validation, но не J-25/J-26.

FULL следва [overlay quality gates](quality-gates.md); human demo/smoke и
web axe са mandatory. UI/final delivery няма E2E DSSE/qualification/MobSF/
index/external-keyholder tail prerequisite. Native owner locks и code-side
component registries се обновяват от първите Run 2 tasks; числата и task
references за Run 1 по-горе описват само E2E и не се преписват като FULL
implementation evidence. Няма worker dispatch от тази canonical промяна.

## FULL Tier B contract-first allocation

`WP-00` материализира [FULL delta](../../baseline/test-profiles/synthetic-full-v1.yaml)
и [execution contracts](../architecture/synthetic-full-v1.md): exact source,
wire/transcript/circuit/SDK/container locks и generated schemas преди build.
`WP-40` изпълнява DEC-022 generic issuer и DEC-030 matching; `WP-50` свързва
общия catalogue, browser/intermediary, TS12 RP request и minimal proof result.
`WP-60` свързва Android local ProofEngine, two-emulator W2W, multi-unit и
migration, както и iOS core/web ceiling. `WP-70` притежава isolated JVM ZKP
verifier/startup circuit check и synthetic SCA adapter; `WP-80` притежава
operator modules и lifecycle UX. `WP-90` запазва IAM/platform ownership,
а `WP-00`/PKG-TESTKIT — mailbox receiver/viewer ownership. Manager-ът
координира demo exposure и internal final review през тези граници.

AgeAtLeast18V1 admission изисква contract vectors, source/native/circuit
provenance, synthetic threat/data checks, startup-tamper, resource и lifecycle
negatives от canonical profile. Physical-device/native-iOS и independent
external interop доказателства остават promotion gates; не се маркират като
PASS от KVM/web results. J-25/J-26/ADP-QTSP не се включват в Run 2 tasks.
