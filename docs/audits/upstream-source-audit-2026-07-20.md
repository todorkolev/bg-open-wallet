# Upstream source audit — 20 July 2026

[← Audit records](README.md) ·
[Original repository audit](repository-audit-2026-07-20.md) ·
[Upstream adoption map](../upstream/README.md)

**Audit basis:** clean `main` at
`b84cf7f952d2d1a27d00ade35bb380ce7f2d954c`, with every actual root and nested
gitlink checked out at its superproject-pinned commit.

**Assessment type:** read-only static source, manifest, licence-indicator,
repository-hygiene, security-pattern and architecture-comparison review.

**Important limitation:** this is not legal advice, certification, a conformity
assessment, a penetration test, a vulnerability-database result or production
approval. An upstream finding is an **adoption blocker**, not a vulnerability in
BGOW: this repository still contains no integrated or deployed product code.

## Executive conclusion

Making the upstream source available strengthens the first audit's main
conclusion rather than reversing it:

- the existing [candidate adoption map](../upstream/README.md#candidate-component-adoption-map)
  is source-accurate and appropriately conservative;
- no reviewed EC or Member-State repository is a complete, certified,
  production-ready Bulgarian wallet implementation;
- bounded protocol libraries, test artefacts and selected application/service
  slices are useful, but whole demo services must not be deployed directly;
- several source-confirmed fail-open, non-validating or development-only paths
  make a clean production fork and a maintained security delta mandatory;
- the Member-State code supports BGOW's logical security boundaries, but it
  does **not** demonstrate that the proposed physical topology—four separate
  Ceph roles, three three-node Keycloak domains, SPIRE, OpenBao,
  Rekor/OmniWitness, gVisor and Quadlet—is necessary or proportionate for the
  first pilot;
- the optimal mobile foundation and event topology remain open engineering
  decisions. Native EC forks are defensible, but the Netherlands' Flutter/Rust
  split, Austria's Kotlin Multiplatform work and Italy's React Native approach
  deserve a measured bake-off. PostgreSQL outbox/jobs are a good default, not a
  permanent ban on a broker.

The highest-value path is therefore **selective reuse behind BGOW-owned
adapters**, with exact profile, licence, dependency, build and security gates.
The source does not support importing an upstream deployment wholesale or
relaxing the unresolved legal, privacy, certification and institutional gates
from the [original audit](repository-audit-2026-07-20.md).

## What was actually available

| Item | Source-available result |
|---|---:|
| Root gitlinks | 115/115 exact, initialised and clean: 85 EC + 30 Member-State |
| Actual nested gitlinks | 2/2 exact, initialised and clean under Austria `vck` |
| Recursive Git status | 117 entries; 0 uninitialised, changed or conflicted |
| Root-repository tracked index entries | 51,070 |
| Additional tracked files in the two nested repositories | 104 |
| Root repositories with commits in the preceding 30 days | 60 |
| Root repositories with pins older than 180 days | 27 |
| Unmaterialised Git LFS pointers | 42 objects; 1,310,975,195 declared bytes (about 1.22 GiB) |
| Third-party code executed | none |

All root repositories are shallow source snapshots. Their complete histories,
unfetched release objects and deleted historical content were not reviewed.
Pin age is a maintenance signal, not proof of abandonment; some old pins are
deliberately archived, documentation-only or metadata repositories.

### Materialisation gaps

The Git tree is recursively complete, but the full upstream payload is not:

- 40 LFS pointers under the age-verification iOS
  [`FaceMatchSDK.xcframework`](https://github.com/eu-digital-identity-wallet/av-app-ios-wallet-ui/tree/543957429d3b072f64776531f82b4359e895a008/Frameworks/FaceMatchSDK.xcframework)
  represent 558,434,597 bytes of binaries, models and related files. The
  LFS-tracked licence texts are also absent, so that entire third-party/binary
  slice is blocked from adoption;
- two LFS-backed APK fixtures under the
  [functional testing application](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/tree/142ffed5d41f57fc42d6ab245c208e58df76eaa2/src/test/resources/app)
  represent 752,540,598 bytes and were not scanned;
- [PoDoFo's `.gitmodules`](https://github.com/eu-digital-identity-wallet/eudi-lib-podofo/blob/726147530e544a8ca57b5f633a1aa8568f2bb93b/.gitmodules)
  declares `extern/deps` and `extern/resources`, but its pinned tree contains no
  gitlink for either path even though tests/playground files refer to them;
- the nested Gradle conventions repository declares a `dokka` submodule but
  likewise has no `dokka` gitlink in its pinned tree.

The last two are incomplete/stale upstream declarations, not initialisable
Git objects in this snapshot. No claim about those absent resources is made.

## Method and limits

The review inspected tracked files and Git metadata only. It included manual
review of shortlisted components; repository-wide manifest, workflow, Docker,
key-material and policy-file inventories; high-confidence credential-pattern
searches; and cross-country architecture comparison. It deliberately did not
run third-party builds, tests, install hooks, containers or workflows.

No local `osv-scanner`, Trivy, Grype, Syft, Semgrep, Gitleaks,
`detect-secrets`, Bandit or equivalent advisory/scanning tool was available.
No dependency metadata was sent to an external service. Consequently:

- there is no valid “zero CVEs”, malware-free or transitive-dependency claim;
- manifest and lock counts are reproducibility indicators, not vulnerability
  findings;
- pattern matches for test keys/defaults are classification findings, not
  evidence that a live production secret was exposed;
- filename presence is not licence compatibility, copyright ownership or
  legal clearance;
- public source cannot prove the private deployment, certification or current
  operational status of a national wallet.

## Source-confirmed adoption blockers

These findings apply if the named upstream code is considered for reuse. BGOW
has not integrated or deployed it.

### U-01 — trust-list authenticity is stubbed to success

The EC trust-validator service supplies `verifyJwtSignature = { Verified(it) }`
in
[`LoTESources.kt`](https://github.com/eu-digital-identity-wallet/eudi-srv-trust-validator/blob/ac4b9f5e7dd019f63316733a95de99b458e36b73/src/main/kotlin/eu/europa/ec/eudi/trustvalidator/config/LoTESources.kt),
so a LoTE JWT reaches the service as “verified” without a cryptographic
signature decision. Direct deployment is prohibited. Any adopted slice needs
mandatory issuer, chain, signature, freshness and negative-test enforcement.

### U-02 — PID status-token authenticity is non-validating

The EC PID issuer constructs its Statium status client without a signature
verifier in
[`IssuerContext.kt`](https://github.com/eu-digital-identity-wallet/eudi-srv-pid-issuer/blob/765b8473302d0dae91009fb3b4b5b848282435eb/src/main/kotlin/eu/europa/ec/eudi/pidissuer/IssuerContext.kt).
The default in
[`GetStatusListTokenWithStatium.kt`](https://github.com/eu-digital-identity-wallet/eudi-srv-pid-issuer/blob/765b8473302d0dae91009fb3b4b5b848282435eb/src/main/kotlin/eu/europa/ec/eudi/pidissuer/adapter/out/status/GetStatusListTokenWithStatium.kt)
is explicitly non-validating. A production fork must require a signed, fresh,
authoritatively scoped status projection and fail closed as `STATUS_UNKNOWN`.

### U-03 — attestation client trust can fail open

The experimental Keycloak ABCA extension presents enabled validation defaults,
but a blank trust URL becomes an ignored trust validator in
[`AttestationBasedClientAuthenticator.kt`](https://github.com/eu-digital-identity-wallet/keycloak-client-attestation-auth-ext/blob/0cdd980f6846f0e2fe30500a72ac30ffad761068/src/main/kotlin/eu/europa/ec/eudi/keycloak/ext/abca/authenticator/AttestationBasedClientAuthenticator.kt).
Production artefacts must remove ignored modes, require explicit anchors/source
configuration and include restart, replay, status, SSRF and trust-negative
tests.

### U-04 — wallet-provider challenge consumption inserts instead of updating

The wallet-provider locks and reads a challenge, then calls
`store(challenge.copy(unused = false))` in
[`ValidateChallenge.kt`](https://github.com/eu-digital-identity-wallet/eudi-srv-wallet-provider/blob/ea9cd96c1d91fc3cf42c4169c99f190305616202/wallet-provider-service/src/main/kotlin/port/output/challenge/ValidateChallenge.kt).
The repository's
[`Challenges.kt`](https://github.com/eu-digital-identity-wallet/eudi-srv-wallet-provider/blob/ea9cd96c1d91fc3cf42c4169c99f190305616202/wallet-provider-service/src/main/kotlin/adapter/persistence/challenge/Challenges.kt)
implements `store` only as an insert into a table whose challenge value is
unique. A valid consume therefore appears to collide instead of atomically
marking the row used. Replace it with one conditional update/delete-returning
operation and test cross-node replay, expiry and races. The same project
explicitly says its default is a MOCK, performs no platform-key-attestation
validation and is not production-grade in its
[`README`](https://github.com/eu-digital-identity-wallet/eudi-srv-wallet-provider/blob/ea9cd96c1d91fc3cf42c4169c99f190305616202/README.md).

### U-05 — EC issuer and verifier shells are demo-grade

The EC PID issuer combines sensitive INFO logging, Keycloak Admin API/password
grant access, permissive wallet-provider trust when its service is absent,
in-memory deferred state and committed development keystores/credentials. The
verifier endpoint combines in-memory presentation sessions, wildcard CORS,
request-detail logging, optional hostname-verification bypass and a UI events
route capable of serialising raw request and wallet-response material.

These sources remain useful protocol/domain references, but their deployment
shells and defaults must be replaced. The existing shortlist correctly treats
the PID and verifier as partial candidates rather than production services.

### U-06 — mobile defaults require hard production overrides

The iOS wallet kit defaults issuer metadata handling to `.ignoreSigned` in
[`OpenId4VCIConfiguration.swift`](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/blob/926124c528b2c3217d4f0d2942c45b3fbb0803eb/Sources/EudiWalletKit/Models/OpenId4VCIConfiguration.swift)
and creates software as well as Secure Enclave secure areas when none are
provided. Production must force signed metadata/anchors, hardware-backed keys,
fresh user presence and no software fallback.

Across Member-State code, trust-all or hostname-bypass paths are present in
Sweden's
[`NetworkModule.kt`](https://github.com/diggsweden/wallet-app-android/blob/4beb6de24524e4deb76751e89c5d2c13250e382d/app/src/main/java/se/digg/wallet/core/di/NetworkModule.kt),
Estonia's PoC trust manager, Greece's Android client and Python issuer, and the
Greece wallet mock. These projects identify themselves as local development,
PoC, derivative or test material; the code confirms that those labels must be
enforced at the adoption boundary.

### U-07 — Python registry/trust services disable TLS verification

The EC relying-party registration and trusted-list manager services call EJBCA
with TLS server verification disabled in their respective
`EJBCA_and_DB_func.py` files. RP registration also generates relying-party
private keys server-side and handles P12 material in process memory. Their
workflow/data model can inform design, but neither service is an acceptable
production custody boundary.

## Supply-chain and repository-hygiene findings

The following aggregate covers the 115 root repositories. The two newly
initialised nested repositories were reviewed separately and show the same
Gradle/action-pinning risks.

| Indicator | Result | Interpretation |
|---|---:|---|
| GitHub workflow files | 396 in 90 repositories | Upstream CI is untrusted input, not a BGOW execution plan. |
| Workflow `uses:` occurrences | 1,354 | 179 full-SHA, 1,135 mutable tag/branch and 40 local-action references. |
| Dockerfiles / `FROM` instructions | 72 / 100 | Of 77 external bases, only 2 are digest-pinned; 73 use tags and 2 implicit `latest`. |
| Repositories with a standard-location licence file | 99 | 16 need owner/licence clarification before copying code or assets. |
| `SECURITY.md` / `CONTRIBUTING` / `CODEOWNERS` | 74 / 80 / 64 repositories | Positive governance indicators only, not assurance. |
| Dependency manifest files / recognised lock files | 674 / 108 | Lock coverage varies substantially by ecosystem and monorepo. |
| Complete PEM private-key files | 37 files in 19 repositories | Mostly test/demo fixtures; classify and quarantine every one before reuse. |
| JKS/P12/PFX/keystore files | 39 files in 17 repositories | Do not allow fixture or static keys into derived images/releases. |
| Weak-default configuration files | 23 files in 9 repositories | Explicit dev/test separation and fail-closed production config required. |
| High-confidence AWS/GitHub/Slack/Stripe-live token hits | 0 | Pattern result only; not a complete secret scan. |

The 37-file PEM figure is the classified subset containing complete key
material. A broader `BEGIN ... PRIVATE KEY` marker search also finds source,
test and documentation snippets; those marker-only hits are not counted as
complete key files.

Mutable workflow references affect 82 root repositories. Imported workflows
must be disabled until every external action is allowlisted at a reviewed
commit SHA. The two nested repositories add four workflows and fifteen action
uses; thirteen use mutable tags/branches. The conventions plugin even invokes a
repository-writing action at `@main`. None of these workflows was executed.

That nested conventions build also searches `mavenLocal()` before public
repositories and publishes generated artefacts through a mutable GitHub action
to a mutable `mvn` branch. Standalone consumers are instructed to resolve the
plugin from that raw-GitHub branch. The nested mobile-driving-licence library
uses the same source and has neither Gradle locking nor dependency-verification
metadata. Consume these dependencies from the exact source pins or an
internally mirrored, signed and digest-verified artefact—never from the mutable
branch.

Only two of 77 external root Docker bases are digest-pinned, both in the
Netherlands stack through its registry proxy. A BGOW fork must rebuild from
reviewed source with digest-pinned bases; copying an upstream Dockerfile is not
a reproducible release process.

Dependency inventory also shows why adoption must be per component:

- Node: 23 repositories with manifests; 19 have some recognised lock file;
- Python: 24 repositories with manifests; only one has a resolver lock;
- Gradle: 43 repositories; none commits Gradle dependency locks or dependency
  verification metadata, and no inspected wrapper pins `distributionSha256Sum`;
- SwiftPM: 24 repositories; 20 have a `Package.resolved`, while some branch
  dependencies remain;
- Rust and Go roots in the sample have recognised locks/checksums;
- Maven has no universal native lockfile, so its graphs still require a
  resolved SBOM and repository mirror/provenance policy.

These repo-level counts are upper bounds on package-level coverage: one
monorepo lock may not govern every manifest. Missing locks do not prove a
vulnerability, but they prevent a reproducibility claim until the exact
resolved graph is captured and independently scanned.

The 16 standard-location licence gaps are the eleven EC metadata/demo/code
repositories identified by the inventory plus Italy `io-wallet`,
`io-react-native-wallet` and `io-eudiw-app`, and the German `animo` and `ubique`
aggregations. Manifest declarations or nested component licences are not a
substitute for repository-level clearance. In particular:

- Netherlands is comparatively strong with EUPL/CC0 and REUSE metadata, but
  `non-free` paths remain `LicenseRef-NOASSERTION`;
- Italy's two JavaScript libraries declare MIT in package metadata but lack a
  root licence text at these pins;
- German aggregation snapshots require component-by-component provenance and
  do not retain all original component histories/signatures;
- PoDoFo combines LGPL library code, GPL tools and a static iOS library, so
  linkage, notices and source-offer obligations require specialist review;
- the missing FaceMatch LFS licence payload blocks that binary slice entirely.

## Effect on the EU legal and policy assessment

This source pass does not change the legal-currentness findings or registered
EU sources from the [original audit](repository-audit-2026-07-20.md#eu-legal-and-technical-currentness-review).
Code repositories are implementation evidence, not binding law, an approved
national actor allocation or a conformity certificate. The exact applicable
acts, incorporated standards, ARF/rulebook profile and Bulgarian institutional
decisions still have to be mapped independently.

The EC organisation's pinned
[reference-implementation disclaimer](https://github.com/eu-digital-identity-wallet/.github/blob/3b6098a15c6c42951bec78491d8ab97c594b32ca/profile/reference-implementation.md)
describes initial development with reduced security, privacy and reliability
and recommends additional engineering before production. Fifty-two root
READMEs repeat an experimental/non-production warning. The source-confirmed
non-validating and demo paths are therefore consistent with the repositories'
declared reference purpose; they are not evidence that EU recommendations
permit those controls in a production wallet.

Conversely, reuse of EC or national source does not transfer EUDI conformity,
certification, trust-mark entitlement, GDPR lawfulness, accessibility
conformance or qualified-trust-service status. BGOW's immutable legal/profile
mapping, independent tests and competent approvals remain mandatory regardless
of source origin.

## Member-State source comparison

This is a source-architecture comparison of the nine represented countries,
not an exhaustive survey of all 27 Member States and not a certification
register.

| Country | Useful source-backed pattern | Main adoption caution |
|---|---|---|
| Netherlands | The most complete public national monorepo: Flutter UI, Rust wallet core/backends, PostgreSQL, EUPL/CC0/REUSE, explicit logging and release controls. Rust services report modest memory needs. | Public availability is targeted for 2027; the repository explicitly remains pre-production and is periodically published from a private development fork. `non-free` assets are excluded. |
| Sweden | Native apps plus modular account/provider/client-gateway services, OpenAPI-first generation and strong examples of SHA-pinned CI. | The ecosystem repository is a local Podman Compose environment using Keycloak, Kafka and Valkey; it is not production-topology evidence. Android also contains an explicitly unsafe HTTP client. |
| Italy | Operational IO super-app UX, React Native wallet work, Azure Functions/CosmosDB/Terraform backend and candid security/privacy analysis. | The stable national IT-Wallet and future EUDI lines are separate. Licence gaps and analytics/telemetry choices require independent review. |
| Latvia | National onboarding/signing/API adapter shapes and native shells around shared UI. | Older OpenID drafts, unpublished locally built dependencies, missing claimed release workflow at the pin and reference-security disclaimers. |
| Germany | Strong architecture material for remote WSCA/WSCD/HSM, hardware-bound possession, revocation and one-time credential semantics. | Official implementation code is not yet public; `animo`/`ubique` are prototype aggregations with provenance constraints. |
| Austria | VC-K libraries and Valera offer useful Kotlin Multiplatform/interoperability experiments. The two actual nested VCK dependencies are now locally available and Apache-2.0. | Testbed status, moving drafts, mutable CI, no Gradle integrity metadata and one stale nested `dokka` declaration. |
| Greece | EC-derived go-live checklists and reusable security-workflow intent. | Demo/reference code contains TLS-verification bypasses, test key material and workflows called at mutable `@main`. |
| Estonia | Useful LOTL and local/remote cryptographic experiments. | Explicit PoC, persisted trust-all mode and disabled StrongBox workaround; reference only. |
| Portugal | Mature citizen-card/CMD middleware and cryptographic-migration experience. | Not an EUDI holder wallet; legacy/manual build and dependency model. |

No reviewed Member-State source tree refers to the complete BGOW combination
of Ceph, OpenBao, SPIFFE/SPIRE, Rekor/OmniWitness, gVisor and Quadlet. Keycloak
appears mainly in Netherlands development/deployment material and Sweden's
local compose. That absence cannot prove what private national infrastructure
uses, but this source sample provides no empirical validation for BGOW's exact
control-plane count.

Germany's design deliberately uses a durable, at-least-once revocation queue;
Sweden's local environment includes Kafka and Valkey; Netherlands centralises
substantial state in PostgreSQL. The defensible conclusion is workload-based:
start with PostgreSQL outbox/jobs for bounded pilot flows, then introduce a
broker only when measured fan-out, latency, replay, ordering or independent
consumer-recovery requirements justify it.

## Are the proposed BGOW solutions optimal?

### Directionally sound

- keeping protocol libraries behind project-owned ports and adapters;
- separating holder, issuer and workforce identity domains logically;
- hardware-backed keys, fresh user presence and no software fallback;
- external, provider-neutral QTSP integration rather than operating a QTSP;
- signed/fresh trust and status projections with fail-closed unknown states;
- synthetic-data-first delivery, alternative channels and staged claims;
- one authoritative write owner, transactional outbox and explicit lifecycle
  evidence;
- treating EC and national source as candidates, never inherited conformity.

### Not yet proven optimal

1. **Physical infrastructure count.** Logical custody and recovery boundaries
   do not automatically require a separate cluster for every boundary. Compare
   the current topology with a minimal shared-control-plane pilot and a managed
   alternative using measured SLO/RTO/RPO, blast radius, deletion-safe restore,
   staffing and five-year TCO.
2. **Mobile foundation.** Run a time-boxed native-vs-Flutter/Rust-vs-KMP spike
   on StrongBox/Secure Enclave, attestation, proximity, DC API, accessibility,
   build reproducibility, binary size, upgrade effort and protocol conformance.
3. **Permanent broker exclusion.** Keep PostgreSQL outbox as the default but
   define objective escalation thresholds instead of a categorical ban.
4. **Fork breadth.** Prefer libraries and narrow protocol slices. A full EC UI
   fork is justified only if its hardening delta and ongoing upstream merge
   burden beat a smaller national shell.
5. **Binary age-verification slice.** Do not select FaceMatch until the actual
   binaries/models/licences are present, independently analysed and covered by
   an approved privacy, biometric, export and supplier-exit decision.
6. **Exact protocol profile.** Latvia, Estonia, Austria and Italy demonstrate
   real draft/profile divergence. Freeze the exact ARF, HAIP, OpenID4VCI/VP,
   SD-JWT, mdoc, status and trust versions before choosing a fork.

## Recommended reuse posture

| Posture | Candidate material |
|---|---|
| Consume as a pinned dependency after gates | EC Android wallet core and embedded document/transfer modules; iOS/JVM OpenID libraries; iOS wallet/protocol slices with hard overrides; KMP ETSI 1196x2 and Statium with mandatory signature callbacks; mobile rQES/CSC; Android verifier core. |
| Selectively fork | Android/iOS UI shells, Keycloak ABCA extension, verifier UI and bounded endpoint protocol/domain slices. Maintain a machine-readable local security delta and upstream-diff review. |
| Use as test/specification input | EC ITB/conformance artefacts; Netherlands release/privacy patterns; Sweden API compatibility patterns; Italy UX/threat material; Germany WSCA/WSCD/revocation design; Austria VC-K interoperability tests; Portugal national eID/QES adapter lessons. |
| Reference only / do not deploy directly | Python issuers/frontends/RP-registration/trusted-list/status-list services; default EC PID/verifier/wallet-provider configurations; demos and mocks; Estonia PoC; experimental ZKP/age services; discontinued repositories and incomplete placeholders. |

Every adopted component must satisfy the same gate: exact source/release pin;
profile and conformance mapping; file-level licence and notice disposition;
transitive dependency lock, SBOM and current advisory scan; reproducible clean
build; wrapper/action/image digest pinning; fixture/private-key quarantine;
threat model and data inventory; negative security tests; maintenance owner;
and an explicit exit/fork policy.

## Obvious corrections completed in this pass

- all 115 root and both actual nested gitlinks were materialised at exact pins;
- this dated source audit records the new state without rewriting the original
  audit's point-in-time evidence;
- the canonical upstream page now states the full materialisation boundary and
  the cross-cutting adoption gate;
- the audit index and root upstream page link to this review;
- no third-party upstream file or gitlink commit was changed.

## Items requiring explicit discussion

1. Select the mobile bake-off candidates and measurable decision criteria.
2. Approve a pilot topology/cost exercise before treating physical cluster
   separation as adopted implementation scope.
3. Define broker-escalation criteria for revocation, notification, audit and
   incident fan-out.
4. Name the authority that can approve the root project licence and clear each
   upstream/transitive licence obligation.
5. Decide whether third-party/biometric FaceMatch is in scope; if yes, obtain
   and review the missing payload and licence before any design dependency.
6. Fund current advisory, secret, SAST and binary analysis on the exact selected
   dependency graph; the present static pass cannot close that gate.
7. Freeze the exact normative technical profile before fork selection.
8. Assign long-term owners for every fork and define upstream-sync/security
   response SLAs.

Until those decisions and the original legal/privacy/certification blockers
are closed, the accurate status remains: **strong and source-informed design,
with useful upstream candidates, but no implemented, certified or
production-ready Bulgarian wallet**.
