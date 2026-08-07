---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: Done
assignee:
  - '@codex-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-08-06 08:53'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/platform/local
  - scripts/platform
  - .github/workflows/synthetic-runtime.yml
parent_task_id: BGOW-001
type: task
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement manager-owned Docker Compose runtime, immutable run bootstrap/horizon, exact .test DNS/TLS edge, startup/teardown policy and fail-closed synthetic admission.
requirement_ids: OPS-001; SEC-001; SUP-001; SRV-030; SRV-033; DAT-001
control_ids: OPS-001-C01–C02; SEC-001-C01–C02; SRV-030-C01–C05; SRV-033-C01–C05; DAT-001-C01–C08
acceptance_ids: ACC-013; ACC-015; ACC-038; ACC-042; ACC-043; ACC-058; ACC-068; ACC-069
contract_ids: CTR-021; CTR-035–CTR-038; CTR-042
capability_ids: CAP-001; CAP-047; CAP-048; CAP-053
journey_ids: J-10; J-22; J-27
risk_ids: R-17; R-21; R-22; R-25; R-26
delivery_gate_ids: DOD-009; DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Docker Engine 29.6.2 Compose projects implement isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress; the validator for infra/platform/local/locks/synthetic-run-transport-v1.lock.json enforces its indexed G1 path-specific schema and common envelope, requires owner BGOW-001.05 and status ACCEPTED_TRANSPORT_INPUT, binds the immutable baseline digest and fails closed on a missing/placeholder/mismatched instance without baseline mutation; no accepted instance is written at this gate, and the two canonical obstacles are recorded verbatim rather than worked around: the closed G1 schema carries no CoreDNS artifact field although canon requires that digest in this lock, and no task in the current graph can honestly write an accepted instance because the roots are created by OPS-KEYS whose custody is BGOW-001.22, which itself depends on this task and consumes this lock read-only
- [x] #2 The one-use bootstrap validator and transition state machine implement exactly the pinned bootstrap transition table in the Plan section: its closed state set, its closed event set, and every row's guard, next state and guard-failure outcome, with no row widened, merged or added; every accepted transition and every refused transition is exercised individually, an event outside the closed set is refused, and rules the table marks as inferred closure rather than canonical are implemented as stated without being presented as canon; the row's pinned obligation count in the Plan is matched exactly by one named declared condition each, and every condition is proved by deleting exactly its own enforcement and requiring exactly its own case to fail by name
- [x] #3 CoreDNS and TLS-edge code implements exactly the pinned TLS proof matrix in the Plan section, each row proved by its own positive case admitted and its own negative case refused, with no row widened, merged or added; the authority inventory comes solely from synthetic_transport.exact_https_dns_authorities and is validated as exactly 24 distinct lowercase ASCII-sorted entries suffixed .bg-open-wallet.test; rows marked UNRESOLVED are not implemented and no behaviour is inferred for them, since canon does not decide them and a guess cannot be reconstructed from the specification; a row marked PARTLY UNRESOLVED implements and proves exactly the part canon decides, stated in its own positive and negative cases, and infers nothing for the part its text names as undecided; the row's pinned obligation count in the Plan is matched exactly by one named declared condition each, the evidence contract accepts exactly the observations those conditions require and nothing else, and where a condition names a property of a value the row also receives the observation is that value and never a boolean asserting the property; before OPS-KEYS exists the brokered issuance and Nginx handshake paths use task-local non-deployable fixtures generated under infra/platform/local with declared paths, a validation contract and non-deployable markers, owned by this task rather than by the G2 tree, and neither can enter active admission, release output or runtime fallback
- [x] #4 Real-data, production, external-provider, production-root, backup and fallback configuration is rejected; fixture loss/rebuild and edge partition-escape tests pass, active admission fails closed without the real OPS-KEYS broker plus real edge token/PIN/ACL custody, and this task makes no operational key-custody or active-runtime READY claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the isolated Compose transport and admission plane over Docker Engine 29.6.2, the G1 owner-lock validator, the bounded bootstrap transition table, and the CoreDNS plus TLS-edge substrate, with task-local non-deployable broker and SoftHSM fixtures kept strictly out of active admission.

Three independent reviews ran before any implementation, and the criteria below are their result rather than a first draft. The first returned six blocking items, three of which were my own errors. The second returned two more, both criteria I had called finite while they were still prose. A triage then classified forty-two ambiguities in the extracted tables: nine decidable from artifact bytes at this gate, twelve operational and deferred to the tasks that exhibit them, and twenty-one canonically underspecified. Of those twenty-one, sixteen were narrowed without losing a requirement, two were deferred to tasks whose own criteria were read and can satisfy them, and three remain unresolved because canon does not choose.

Questioning one narrowing found a hole nothing else would have shown: canon requires the exact public edge certificate chain to be mounted read-only, and no row graded the mount. A deliberate search for the rest of that class then added four more rows. A missing row is invisible to every later review that reads the table as authoritative, which is why the tables below are the specification and a worker may not widen, merge or add a row.

## Corrections to my own earlier claims

Canon does enumerate the authority inventory. `synthetic_transport.exact_https_dns_authorities` at profile lines 83 to 107 lists exactly 24 entries, distinct, lowercase, ASCII-sorted and all suffixed `.bg-open-wallet.test`; I verified that count myself. My earlier claim that canon states the count but not the members was wrong, and it was wrong because I searched for a pattern instead of reading the declared sequence, which is why two scans returned 17 and 25.

`make verify-workload` does not fail to reach this code because the container is sealed; the repository is mounted read-only at `/workspace`. The accurate statement is that the gate does not execute or validate `scripts/platform` or this runtime unless explicitly wired. `verify-security.sh` reads only `implementation.yml` among workflows but also reads Dockerfiles, the Makefile, the runner and the entrypoint.

## Three canon gaps, unresolved and marked in the tables

The tables mark three rows `UNRESOLVED — canon does not decide`, each with the minimal canonical addition that would close it: ALPN semantics, the comparison algorithm for `:authority` and `Host`, and the connection leg at which upstream identity must be established. A worker implements neither the rule nor a guess; the row is not gradeable until the addition is adopted.

## Two canonical obstacles, recorded rather than worked around

The accepted-lock lifecycle is cyclic with no eventual writer. The schema is closed, requires all twelve fields and fixes `pin_state` to `RESOLVED`, so an instance is fully resolved or absent. Canon assigns both `producer_task` and `release_acceptance_task` for this lock to BGOW-001.05 at profile line 5260, yet the root and edge certificates are created pre-run by OPS-KEYS, whose custody is BGOW-001.22, and BGOW-001.22 depends on this task and consumes this lock read-only. No task in the current graph can write a canonically accepted instance, and writing syntactically valid placeholders under `RESOLVED` would be the fixture-as-fallback AC#4 forbids.

The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. The generator is in `packages/contracts`, outside this task's scope, and BGOW-001.01 which owns it is Done.

## Two requirements deferred to tasks that can satisfy them

BGOW-001.05 proves only that admission remains closed unless presented with a schema-valid `ACCEPTED_RELEASE_RUN_CONTEXT` lock whose signed horizon, bootstrap, initial-projection and transport bindings verify; BGOW-001.50 owns creation and durable read-back of that evidence and the one-time activation operation that opens real admission, in its AC#1, AC#2 and AC#5.

BGOW-001.05 reserves a fail-closed post-teardown default route but makes no accepted-byte claim for `GONE`; BGOW-001.36 owns generation and verification of one fixed HTTP 410 status, header and body contract in its AC#6, and later topology may consume only that accepted contract byte-for-byte.

## Gates outside the declared scope

`component_compose.py` discovers standard Compose basenames repository-wide and requires exactly the 29 existing profiles, so a new runtime file must use a nonstandard basename invoked with `docker compose -f`. `component_registry.py` rejects an unregistered recognized lock under `infra/` except at exact owner paths and never validates owner-lock contents.

## Proof standard

Every negative fixture is refused for its own named reason, each control is proved by deleting exactly its own enforcement and requiring its own case to fail, and every expectation is read from the profile rather than from the implementation under test.

## Pinned canon tables — manager-owned, never edited by a worker

The two tables below preserve the original numbering. Added TLS rows use letter suffixes so existing references do not move.

Source abbreviations:

- `ONB`: `baseline/test-profiles/onboarding-synthetic-v1.yaml`
- `CONF`: `baseline/conformance-profile.md`
- `CC`: `docs/requirements/cross-cutting.md`
- `TASK`: BGOW-001.05 Plan

## 1. Corrected TLS proof matrix

### Profile and handshake

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 1 | For this gate, the active HTTPS authority set is exactly the 24 distinct entries in `synthetic_transport.exact_https_dns_authorities`; every entry uses the complete `synthetic-run-transport-v1` profile, no other field or discovered hostname is admitted as an authority source, and public-CA, public-DNS or production-trust reuse is prohibited. | CC 90–92; ONB 48–51, 83–109 | All 24 enumerated authorities use the exact profile and no other authority or production trust input is admitted. | Missing profile coverage for an enumerated authority, another authority source, partial profile, or public/production trust reuse. |
| 2 | TLS is exactly 1.3 and the only cipher suites are `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. | CC 92–94; ONB 52–56 | TLS 1.3 connection selecting either named suite. | Older/newer protocol or any other suite. |
| 3 | The ALPN values are exactly `h2` and `http/1.1`, and a successful negotiation selects one of them. **PARTLY UNRESOLVED — canon does not decide** whether list order expresses server preference, or how a client offering no ALPN is handled. Required canonical addition for the undecided part: “ALPN is a required exact ordered server advertisement `[h2, http/1.1]`; list order is server preference, and missing ALPN rejects.” | CC 93–94; ONB 57–59; CONF 159, 174 | Negotiation selects `h2` or `http/1.1`, and no other value is negotiable. | A negotiated value other than `h2` or `http/1.1`, or either value absent from the offer. Ordering, preference and missing-ALPN handling are not graded and a worker must not infer them. The value set is closed by the same rule that closes the KeyUsage set at row 8: ONB 57–59 is an exact list and CONF 159 forbids extending the allowlist. |
| 4 | PoA cover traffic is `h2` only. | CC 93–95; ONB 60 | PoA cover traffic over `h2`. | PoA cover traffic over HTTP/1.1 or another protocol. |
| 5 | TLS 0-RTT is disabled. | CC 94–95; ONB 61 | Full handshake with no early data. | Any accepted 0-RTT data. |
| 6 | Session resumption is disabled. | CC 94–95; ONB 62 | A new full handshake. | Resumed session or accepted resumption ticket/PSK. |
| 7 | Every new connection performs exactly one fresh server `CertificateVerify` signature. | CC 94–95; ONB 62 | Every new connection produces exactly one fresh server proof. | A connection admitted without a fresh `CertificateVerify`, or with a count other than exactly one. |

### Root, leaf, bootstrap, and client trust

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 8 | `TRANSPORT_TLS` is a distinct domain with exactly one `ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE` under logical key `transport-tls-root-ca`, self-signed with P-256/SHA-256, `CA=true`, `pathLen=0`, `keyCertSign` and `cRLSign`. | CC 97–98; ONB 64–68, 4411–4413; CONF 159 | Exactly one root with the exact domain, IDs, algorithm, constraints and key usages. | Shared/wrong domain, missing/extra root, wrong IDs, non-self-signed root, wrong curve/hash, `CA=false`, wrong path length, or a missing, extra or substituted key usage. The KeyUsage set is exactly `keyCertSign` and `cRLSign`: ONB 4411–4413 carries it as an exact two-entry list and CONF 159 states the allowlist may not be extended through library defaults, so an additional bit is a failure. |
| 8A | The transport root has `notBefore=run_start`, `notAfter=planned_environment_teardown+31 days`, and maximum validity 61 days. | ONB 69–70 | Exact encoded root validity bounds satisfying the maximum. | Earlier/later bound or validity longer than 61 days. |
| 9 | There is exactly one `CREDENTIAL_SYNTHETIC_TRANSPORT_TLS_EDGE_CERTIFICATE` under logical key `transport-tls-edge-signer`: a direct P-256/SHA-256 `CA=false` leaf with `digitalSignature`, `serverAuth`, required AKI/SKI, and an exact leaf-plus-root chain with no intermediate. | CC 98–99; ONB 74–79 | Exactly one root-signed leaf with the exact identifiers, profile, usages and two-certificate chain. | Wrong IDs, curve/hash, CA bit, usage, AKI/SKI, multiple leaves, intermediate CA, missing root, extra certificate or reversed/wrong chain. |
| 9A | The edge receives the exact public edge certificate chain through a read-only mount. | ONB 126–130 | The exact leaf-plus-root chain is mounted read-only at the edge and is the chain used for TLS. | Missing/different chain, writable mount, copied mutable substitute, or TLS use of bytes other than the mounted exact chain. Canon fixes the chain the edge serves and its read-only mounting; it does not prohibit an additional source that TLS never uses, so such a source is not a failure of this row. |
| 9B | The edge certificate serial is a positive 128-bit X.509 integer generated from the OS CSPRNG. | ONB 80 | Exact positive 128-bit OS-CSPRNG serial. | Zero, negative, wrong-width, fixed, deterministic or non-CSPRNG serial. Canon fixes how the serial is generated and does not state a uniqueness obligation, so this row does not grade serial reuse. |
| 10 | The leaf DER has `notBefore=run_start`, `notAfter=planned_environment_teardown+31 days`, and `notAfter-notBefore≤61×24h`; ordinary certificate-time validation applies, while final transport cutoff is graded by rows 69–77. | CC 98–100; ONB 77–78, 144, 156 | Exact encoded bounds, maximum duration and successful ordinary time validation. | Earlier/later bound, excessive duration, expired/not-yet-valid acceptance, or locally rewritten validity. |
| 11 | `OPS-KEYS` issues the leaf, and the typed broker is the sole caller directly invoking the domain PKCS#11 token, the single exception being the pinned edge handshake-signing path. | CC 99–100; ONB 82, 7487–7488; CONF 177 | The leaf is issued by `OPS-KEYS` through the brokered path, exercised at this gate against the task-local non-deployable fixture. | Leaf issued by another actor, or issued through a direct non-broker caller of the domain token. Real key custody is owned by BGOW-001.22 AC#2 and is not regraded here; this row grades the actor and the caller shape its own fixture can exhibit, so that a direct-caller issuance cannot pass by being someone else's obligation. |
| 12 | It is the sole machine-profile edge leaf. | CC 99–100; ONB 82 | Exactly one leaf for the profile. | Additional machine-profile edge leaf. |
| 13 | The leaf SAN set is exactly the 24 entries in `synthetic_transport.exact_https_dns_authorities`, in the canonical inventory, with no DNS/IP/URI/email/wildcard SAN outside that source. | CC 99–101; ONB 83–109 | SAN set exactly equals the enumerated inventory. | Missing, extra, wildcard, IP, URI, email, case-changed or non-profile SAN. |
| 13A | The subject CN is exactly `BGOW_SYNTHETIC_RUN_EDGE_NON_AUTHORITATIVE_NAME_ONLY` and is never a hostname-validation authority. | ONB 63, 110 | Exact non-authoritative CN present while validation uses DNS SAN only. | Different/missing required CN or any CN fallback for hostname validation. |
| 14 | The leaf is issued before `run_start`. | CC 99–101; ONB 82 | Issuance completed before `run_start`. | Issuance at or after `run_start`. |
| 15 | The pre-run private operations of `transport-tls-root-ca` are exactly two — one root self-signature and one signature over the single declared-SAN edge leaf — after which policy sealing permits no further private operation; canon does not require a particular sealing mechanism. | CC 100–101; ONB 82, 7527–7529 | Exactly the self-signature and the one edge-leaf signature occur pre-run, and every later private operation fails under sealed policy. | A third pre-run root private operation of any kind, including an extra signature between the self-signature and leaf issuance; a second edge leaf; or any root private operation succeeding after leaf issuance. |
| 15A | Compromise, a wrong transport certificate, or an invalid transport private operation invalidates and reseeds the whole run; there is no online CRL or OCSP recovery path. | ONB 81 | Injected compromise/wrong-certificate/private-operation condition rejects the run and requires a fresh run. | Continuing the run, online revocation workaround, certificate substitution, or reuse of the old run. |
| 16 | Exact `transport-root.der` is distributed out of band with the bootstrap JWS. | CC 101–102; ONB 71–73 | Exact root DER accompanies the bootstrap through the out-of-band channel. | Missing/different DER, wrong filename/encoding, or delivery outside that channel. |
| 17 | The root is never obtained through network discovery. | CC 101–103; ONB 71 | Client uses only the out-of-band root. | Download, discovery, AIA, DNS or another network-derived root. |
| 18 | Client first verifies the bootstrap against its independent bootstrap-signer SPKI pin. | CC 102–104; ONB 72 | Correct bootstrap verified against the independent pin before sidecar trust. | Sidecar accepted, matched or installed first, or bootstrap checked using sidecar-derived trust. Canon orders bootstrap verification before the sidecar requirement and acceptance procedure; it does not prohibit reading sidecar bytes beforehand, so inspection alone is not a failure of this row. |
| 19 | Sidecar acceptance requires an exact SHA-256 DER digest match. | CC 103–105; ONB 72 | The SHA-256 digest of the exact DER matches the authenticated value. | Missing digest, mismatched digest, or a digest computed with any algorithm other than SHA-256. |
| 20 | Sidecar acceptance requires parsed-SPKI matching. | CC 103–105; ONB 72 | Parsed SPKI matches its authenticated expectation. | Parse failure or SPKI mismatch. |
| 21 | Sidecar acceptance requires validity matching against the authenticated trust data. | CC 104–105; ONB 72 | Encoded certificate validity matches the authenticated trust data. | Missing or mismatched validity. Current-time validation is a separate canonical obligation at ONB 144 graded by row 10, so this row grades only the match against authenticated data. |
| 22 | Sidecar acceptance requires logical-key matching. | CC 104–105; ONB 72 | Logical-key identity matches. | Missing or mismatched logical key. |
| 23 | Sidecar acceptance requires purpose matching. | CC 104–105; ONB 72 | Required transport purpose matches. | Missing or wrong purpose. |
| 24 | Sidecar acceptance requires bootstrap trust-row matching. | CC 104–105; ONB 72 | Sidecar matches the bootstrap `TRANSPORT_TLS` trust row exactly. | Missing row or any row mismatch. |
| 25 | Trust is scoped to the exact run. | CC 105–106; ONB 143–150 | Certificate is used only in its authenticated run. | Reuse across runs. |
| 26 | Trust is scoped to the exact 24-authority set. | CC 105–106; ONB 83–109, 143–150 | Only an enumerated authority is admitted. | Authority outside the exact set. |
| 27 | System/global trust-store mutation is prohibited. | CC 106–107; ONB 143–150 | Private scoped verifier leaves global stores untouched. | Installing the root globally or mutating a system/JVM-global store. |
| 28 | User bypass is prohibited. | CC 106–107; ONB 150–151 | Failed trust verification remains failed. | Click-through, warning override, disabled verification or equivalent bypass. |

### DNS, edge termination, keys, and upstream identity

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 29 | CoreDNS is exactly version 1.14.6. | CC 109–110; ONB 111–112 | CoreDNS 1.14.6. | Any other version. |
| 30 | CoreDNS is an official binary or OCI artifact exact-digest locked by BGOW-001.05 at `infra/platform/local/locks/synthetic-run-transport-v1.lock.json`. | CC 109–110; ONB 112 | Official CoreDNS 1.14.6 artifact matching the lock digest. | Unofficial source, missing lock, absent digest or digest mismatch. |
| 31 | The private split zone is the exact canonical lowercase FQDN-sorted zone input whose SHA-256 is recorded in the run manifest; from activation through the final horizon, those bytes and observable answers remain unchanged. | CC 111–114; ONB 113–120 | Exact recorded zone digest remains stable, with invariant owner, address set, TTL and response classification. | Public/shared zone, digest drift, record/target/TTL change, serialization change affecting canonical bytes, or changed observable answer. |
| 31A | The canonical zone is served with authority for exactly the apex `bg-open-wallet.test`. | ONB 113–114 | CoreDNS is authoritative for the apex `bg-open-wallet.test` and serves the canonical zone input under it. | Root-zone authority for these names, a different apex, a more-specific zone replacing or partitioning the canonical zone, or serving the records without authority for the exact apex. Canon does not restrict unrelated authoritative zones on the same instance, so an unrelated zone is not a failure of this row. |
| 32 | The zone contains exactly the 24 lowercase machine-profile authorities. | CC 112–113; ONB 83–109, 114 | Exactly the enumerated 24 names. | Missing, extra, case-different or non-profile name. |
| 33 | Every exact authority has an exact A record and may have one declared AAAA record, all pointing to the one run-scoped edge address. | CC 112–113; ONB 114 | Each authority resolves only to the designated single run edge using the declared A/optional-AAAA shape. | Missing A, undeclared/extra address record, different edge target or authorities split across edges. |
| 34 | DNS TTL is exactly 30 seconds. | CC 112–113; ONB 116 | Response carries TTL 30 seconds. | Any other TTL. |
| 35 | There is no wildcard. | CC 113–114; ONB 117 | Only exact names resolve. | Wildcard record or wildcard-derived success. |
| 36 | There is no delegation. | CC 113–114; ONB 119 | Zone answers authoritatively without delegating. | NS/delegation path for an in-scope name. |
| 37 | There is no public fallback. | CC 113–114; ONB 119 | Private authoritative failure remains a failure. | Forwarding, fallthrough or retry through public DNS. |
| 38 | There is no in-run DNS change. | CC 113–114; ONB 115, 120 | Canonical zone digest and answers remain invariant. | Record, target, TTL, authority, canonical-zone-byte or digest change. |
| 39 | Unknown zone names return authoritative `NXDOMAIN`. | CC 113–114; ONB 118 | Unknown in-zone name receives authoritative `NXDOMAIN`. | Success, referral, fallback, `NODATA` or non-authoritative failure. |
| 39A | Compose clients use the exact run CoreDNS address as the only resolver for the `bg-open-wallet.test` split zone. | ONB 121 | Every Compose client resolves the exact zone only through run CoreDNS, while unrelated DNS stays outside the run-zone rule. | Another resolver for the zone, multiple eligible run-zone resolvers, container-default or public fallback, or direct public resolution. |
| 39B | Host browser and CLI clients use a manager-owned ephemeral network namespace or split-resolver rule pointing to run CoreDNS, and that configuration is removed at the final horizon. | ONB 119, 122 | Host browser and CLI traffic uses the declared ephemeral scoped resolver, and the rule is absent at and after the horizon. | Global or permanent resolver mutation, another zone resolver, public fallback, early removal, or retained host resolver state after the horizon. |
| 39C | Resolver configuration outside the isolated run and post-run publication scope is prohibited. | ONB 125 | An independently declared inventory, taken without reading the installer, shows no resolver state outside the isolated run and its bounded static-publication scope. | Resolver state created or left outside that scope: unrelated host or container scope mutation, orphan resolver state, or persistence after the final horizon. Canon prohibits configuration outside the scope, not reuse that stays inside both applicable scopes, so in-scope reuse is not a failure of this row. |
| 40 | `OPS-PLATFORM` owns the pinned Nginx/OpenSSL3 TLS terminator on the one run-scoped edge address at TCP 443. | CC 114–115; ONB 126–129 | Exact owner, terminator, crypto stack, single edge address and port are declared and exercised. | Wrong, shared, missing or ambiguous component ownership; different terminator or crypto stack; multiple edge addresses; different transport or port. |
| 41 | The only edge signing key is opaque, non-exportable `transport-tls-edge-signer`; it appears in no PEM/JKS/PKCS12 file, environment, command line, image layer, volume, backup or evidence copy. | CC 115–116; ONB 131–132 | TLS signing uses the sole opaque key without material escaping through any forbidden channel. | Extra/wrong key, exportability, file/memory fallback or private material in any forbidden channel. |
| 42 | The key resides in the isolated transport SoftHSM token. | CC 115–116; ONB 131 | Correct key in the isolated transport token. | Missing/wrong token or key outside the token. |
| 43 | Edge access is the exact narrow persistent direct PKCS#11 exception: read/sign-only object ACL, run-scoped PIN delivered as a `0600` tmpfs secret, and TLS 1.3 ECDSA P-256/SHA-256 `CertificateVerify` as the only signature purpose. | CC 116–117; ONB 133–134 | Only the declared key, ACL, secret delivery and `CertificateVerify` operation are available. | Write, generate, import, export, delete, administrative/general-sign access, broad token visibility, wrong secret mode/location, or another signature purpose. |
| 43A | The edge process cannot enumerate or sign with the transport root or any non-edge token key, and application processes cannot load the PKCS#11 module, read the edge PIN or obtain the edge private key. | ONB 152, 157–158 | Isolation probes prove only the edge process can read/sign with its one key and applications have no module/PIN/key path. | Root/non-edge enumeration or signing by the edge, or module/PIN/private-key access by an application. |
| 44 | **UNRESOLVED — canon does not decide** normalization for HTTP/2 SNI/authority comparison. Required canonical addition: “Parse `:authority` as an authority; userinfo is prohibited, an explicit port is permitted only when decimal 443 and is removed before comparison, and the remaining host must be one exact lowercase ASCII authority with no trailing dot or Unicode transformation; that host must byte-equal SNI.” | CC 117; ONB 135–136 | Not gradeable until the canonical addition is adopted. | A worker must not choose raw comparison, port stripping, IDNA, case folding or trailing-dot handling. |
| 45 | **UNRESOLVED — canon does not decide** normalization for HTTP/1.1 SNI/Host comparison. Required canonical addition: “Parse `Host` as an authority; userinfo is prohibited, an explicit port is permitted only when decimal 443 and is removed before comparison, and the remaining host must be one exact lowercase ASCII authority with no trailing dot or Unicode transformation; that host must byte-equal SNI.” | CC 117; ONB 135–136 | Not gradeable until the canonical addition is adopted. | A worker must not choose raw comparison, port stripping, IDNA, case folding or trailing-dot handling. |
| 46 | Static routes use SPIFFE mTLS upstream. | CC 117–118; ONB 137 | Static route reaches an upstream authenticated by the required SPIFFE mTLS identity. | Plaintext, unilateral TLS, non-SPIFFE or mismatched SPIFFE identity. |
| 47 | The static route uses SPIFFE mTLS upstream with no forwarded identity trust: a forwarded identity claim never establishes or changes upstream identity, and carriage of a non-authoritative copy is not graded here. | CC 118; ONB 137 | Forged, missing or altered forwarded headers have no effect on upstream identity. | Treating `Forwarded`, `X-Forwarded-*` or an equivalent claim as an identity. Canon prohibits trusting forwarded identity; it does not make SPIFFE identity the exclusive input to every access decision, so a non-identity use of a forwarded header is not a failure of this row. |
| 48 | Missing or mismatched root is exercised at client-side verification using bootstrap-authenticated out-of-band `transport-root.der`; failure occurs before the client sends an HTTP request or accepts an HTTP response. Canon requires an exact edge chain and OPS-KEYS provenance separately, but does not require edge self-validation of root or provenance at startup. | CC 101–105, 118–121; ONB 79, 82, 143–156 | Client validates the exact root and chain before HTTP. | Missing/wrong root, untrusted leaf or root substitution reaches HTTP. |
| 49 | Missing or mismatched SAN closes the connection before HTTP. | CC 119–121; ONB 63, 153–156 | Exact SAN passes. | Missing/mismatched SAN, CN fallback or wildcard reaches HTTP. |
| 50 | Missing or mismatched SNI closes the connection before HTTP. | CC 119–121; ONB 135–136 | Exact SNI under the eventual canonical normalization passes. | Missing/mismatched SNI reaches upstream or HTTP. |
| 51 | Missing or mismatched hostname closes the connection before HTTP. | CC 119–121; ONB 63, 143–156 | Exact DNS-SAN hostname validation passes. | Wrong hostname, CN fallback, disabled hostname verification or wildcard substitution reaches HTTP. |
| 52 | Missing or mismatched PKCS#11 provider closes the connection before HTTP. | CC 119–121; ONB 128, 138–159 | Exact pinned provider is present and usable. | Missing/wrong provider or provider loss permits a handshake or fallback. |
| 53 | Missing or mismatched PIN closes the connection before HTTP. | CC 119–121; ONB 133, 138–159 | Exact run-scoped PIN arrives only through the `0600` tmpfs secret. | Missing/wrong/exposed PIN permits a handshake or fallback. |
| 54 | Missing or mismatched token closes the connection before HTTP. | CC 119–121; ONB 131, 138–159 | Exact isolated token is present. | Missing/wrong token or token loss permits a handshake or fallback. |
| 55 | Missing or mismatched key closes the connection before HTTP. | CC 119–121; ONB 131–138 | Exact logical/private key is present and authorized. | Missing/wrong key or broader key access permits a handshake or fallback. |
| 56 | Missing or mismatched upstream identity closes the connection with no file-key or plaintext fallback. **PARTLY UNRESOLVED — canon does not decide** only the connection leg and the exact HTTP boundary at which that closure must occur. Required canonical addition for the undecided part: “The edge may parse downstream HTTP only far enough to select the static route; before forwarding any HTTP byte upstream it must establish SPIFFE mTLS and verify the route’s exact expected SVID. Failure closes the downstream connection without forwarding an upstream request; ‘before HTTP’ means before upstream HTTP forwarding.” | CC 117–121; ONB 137–138 | On an injected upstream-identity failure the request is not served and the failing connection is closed, and that failure causes no file-key or plaintext fallback. | The request is served despite the failure, the failing connection stays open, or the failure itself causes a file-key or plaintext fallback. Which leg closes and the exact HTTP boundary are not graded and a worker must not choose them, so the negative case must not assert whether an upstream request was forwarded. General fallback prohibitions are graded by rows 59 and 60; this row grades only fallback attributable to the injected identity failure. |
| 57 | Before traffic, independently require the server bootstrap digest to match `server_pin`, `transport-root.der` to match the signed `TRANSPORT_TLS` trust row, and initial projection sequence zero to carry the expected bootstrap binding and match its embedded digest. | CC 119–121; ONB 72, 143–150, 4289–4299 | Every enumerated bootstrap/root/projection check passes. | Failure of any one check reaches HTTP or is treated as an aggregate success. |
| 58 | Before traffic, independently require release-manifest `trust_bootstrap_digest` and `initial_trust_projection_digest` to match their exact compact-JWS digest formulas. | CC 119–121; ONB 150, 4295–4299 | Both independently mandatory release bindings match. | Either field missing/mismatched, or one valid field masks the other’s failure. |
| 59 | There is no file-key fallback. | CC 120–121; ONB 132, 138–159 | HSM-backed key is available and used. | PEM, filesystem, memory-imported or other file-key fallback. |
| 60 | There is no plaintext fallback. | CC 120–121; ONB 138–159 | Required encrypted/authenticated path succeeds. | Downgrading failed TLS or mTLS to plaintext. |

### Teardown and static-publication horizon

For rows 69–77, the surviving publication interval is half-open:

`planned_teardown ≤ current_time < planned_teardown+31 days`.

| # | Exact canonical rule | Canon | Positive case admitted | Negative case refused |
|---:|---|---|---|---|
| 61 | Exact teardown is the route-admission linearization point: every decision observes either the complete pre-teardown set or complete static/GONE set, never a mixture, and no request admitted at or after teardown reaches a dynamic upstream. | CC 123; ONB 139 | Concurrent probes observe one complete side of the cutover only. | Early/late removal, surviving dynamic admission, or any observable mixed route set. |
| 62 | Read-only `GET`/`HEAD` for exact final status bytes remains. | CC 123–125; ONB 139 | Exact final status byte via GET or HEAD. | Mutation method, non-final/non-exact status or dynamic route. |
| 63 | Read-only `GET`/`HEAD` for exact final trust bytes remains. | CC 123–125; ONB 139 | Exact final trust byte via GET or HEAD. | Mutation method or non-final/non-exact trust response. |
| 64 | Read-only `GET`/`HEAD` for exact final time bytes remains. | CC 123–125; ONB 139 | Exact final time byte via GET or HEAD. | Mutation method or non-final/non-exact time response. |
| 65 | Read-only `GET`/`HEAD` for exact final certification bytes remains. | CC 123–125; ONB 139 | Exact final certification byte via GET or HEAD. | Mutation method or non-final/non-exact certification response. |
| 66 | Read-only `GET`/`HEAD` for exact final release bytes remains. | CC 123–125; ONB 139 | Exact final release byte via GET or HEAD. | Mutation method or non-final/non-exact release response. |
| 67 | Read-only `GET`/`HEAD` for content-addressed-history bytes remains. | CC 123–125; ONB 139 | Existing exact content-addressed byte via GET or HEAD. | Mutable/non-addressed history or a write method. |
| 68 | **RECORDED — NOT GRADED HERE. Owner: BGOW-001.36.** BGOW-001.05 reserves a fail-closed post-teardown default route but makes no accepted-byte claim for `GONE`; BGOW-001.36 owns generation and verification of one fixed HTTP 410 status/header/body contract, and later topology may consume only that accepted contract byte-for-byte. | CC 125–126; ONB 139; BGOW-001.36 AC 6 | No positive byte-level acceptance at this gate. | BGOW-001.05 must not invent or accept concrete GONE bytes, and later topology must not substitute different bytes for the BGOW-001.36 contract. |
| 69 | DNS serves only the static-publication plane while `teardown≤time<horizon`. | CC 126–127; ONB 120, 140–142 | DNS serves only the surviving static plane before the horizon. | Dynamic/non-static DNS service, early stop or service at/after the horizon. |
| 70 | TLS handshakes continue only for the static-publication plane while `teardown≤time<horizon`. | CC 126–127; ONB 140–142 | Profile-conformant handshake to surviving static content before the horizon. | Dynamic-plane handshake, early stop or handshake at/after the horizon. |
| 71 | Edge-key custody continues only for the static-publication plane while `teardown≤time<horizon`. | CC 126–127; ONB 140–142 | Key remains solely for the static plane before the horizon. | Use for another purpose, early destruction or custody at/after the horizon. |
| 72 | At the exact horizon, the listener stops. | CC 127–128; ONB 140–142 | Listener becomes unavailable exactly at the horizon. | Listener stops early or remains at/after the horizon. |
| 73 | At the exact horizon, the exact `bg-open-wallet.test` zone/view and every associated split-resolution rule stop; unrelated resolver processes need not terminate. | CC 127–128; ONB 120–125, 140–142 | No in-scope run answer or fallback is available at/after the horizon. | Scope stops early, remains available, or falls through after the horizon. |
| 74 | At the exact horizon, after listener shutdown, edge private custody is irreversibly destroyed. | CC 127–128; ONB 142 | Listener stops and the private key is then destroyed at the same canonical horizon. | Early destruction, destruction before listener shutdown, or surviving custody. |
| 75 | No new connection is accepted at or after the horizon. | CC 128–129; ONB 141, 162 | New connection is refused at the boundary and afterward. | Any new connection accepted at or after the horizon. |
| 76 | No route is accepted at or after the horizon. | CC 128–129; ONB 161–162 | Route evaluation/use is refused at the boundary and afterward. | Any route remains accepted. |
| 77 | At and after the horizon, no operation involving `transport-tls-edge-signer` or its isolated token succeeds, including `CertificateVerify`, general signing, generation, import, export, derivation or another private-key use; unrelated key domains retain their separate rules. | CC 128–129; ONB 131–142, 162 | Every edge-key private operation is refused and the private object is absent. | Any edge-key private operation succeeds or custody survives. |

## 2. Corrected bootstrap transition table

### Inference rules

These remain explicitly inferred rather than canonical:

1. Each ordered `generation_order` operation becomes an event and advances the lifecycle phase.
2. Separately timed publication and horizon facts become finite state dimensions; canon does not order them relative to client building.
3. Explicit constraints become guards.
4. Explicit `REJECT_RUN` and reseed outcomes are preserved exactly.
5. Other guard failures use “refuse; state unchanged” only as an inferred table-closure rule, not canonical recovery.
6. Events outside the closed set are refused; this is inferred closure, not canonical language.
7. A `generation_order` list item supplies ordered obligations, not an implicit transaction boundary. The table requires only atomicity canon expressly states.

### Closed state set

State:

`(lifecycle, horizon, publication[artifact], disposition)`

Lifecycle values:

| Value | Meaning | Provenance |
|---|---|---|
| `L0_NEW_RUN` | New run/triple allocated; no run material generated. | Inferred entry state from ONB 4259 and CONF 176 |
| `L1_INITIAL_MATERIAL` | Every key covered by `key_history.coverage` has exactly one initial `CURRENT`, zero `NEXT`, and only initial certificates bound to those current keys exist. | ONB 4215, 4536–4586; narrowed Bootstrap item 2 |
| `L2_GENESIS_STAGED` | Exact sequence-zero genesis compact-JWS bytes are immutable and durably staged. | ONB 4216, 4242–4250 |
| `L3_BOOTSTRAP_SIGNED` | Bootstrap signed at exact `generated_at`. | ONB 4217 |
| `L4_BOOTSTRAP_STORED` | Exact signed bootstrap durably stored. | ONB 4218 |
| `L5_BOOTSTRAP_TERMINAL` | In one atomic transition the bootstrap private key has been destroyed, `signing_not_after` equals the exact destruction time, its row has become terminal `RETIRED_VALIDATION_ONLY`, and the logical key has zero `CURRENT` and zero `NEXT`. No private use or replacement is permitted after the bootstrap signature; the public validation row remains through bootstrap expiry and the release-history validation horizon. | ONB 4287, 4587–4595; CONF 177–178 |
| `L6_SUCCESSOR_STAGED` | The only `NEXT` in complete covered history is the trust-projection successor. | ONB 4219, 4607–4613; narrowed Bootstrap item 8 |
| `L7_PROJECTION_PREPARED` | Initial projection payload prepared. | ONB 4255–4256 |
| `L8_PROJECTION_ISSUED` | Initial projection signature and `issued_at` completed at run-start second. | ONB 4220, 4257–4259 |
| `L9_DIGESTS_EMBEDDED` | Required exact bootstrap/projection build inputs embedded. | ONB 4221, 4289–4298 |
| `L10_CLIENTS_BUILT` | Clients and distributables built. | ONB 4222 |
| `L11_RELEASE_BOUND` | Exact bootstrap and initial-projection digests bound in release manifest. | ONB 4223, 4295–4298 |

Additional dimensions:

- `horizon ∈ {UNVERIFIED, VERIFIED_INPUT_ONLY, VERIFIED_ACTIVE}`.
- BGOW-001.05 may reach only `VERIFIED_INPUT_ONLY`.
- `VERIFIED_ACTIVE` is created only by BGOW-001.50’s accepted run-context activation.
- Artifacts:
  - `PROJECTION_RP_REGISTRY`
  - `STATUS_PID_PAIR_SNAPSHOT`
  - `TRUSTED_TIME_SIGNED_ANCHOR`
- `publication[a] ∈ {NOT_PUBLISHED, INITIAL_EXACT_BYTES_PUBLISHED, FIRST_SUCCESSOR_PUBLISHED}`.
- `disposition ∈ {ACTIVE, REJECTED, REJECTED_RESEED_REQUIRED}`.
- Rejected dispositions are terminal except that `REJECTED_RESEED_REQUIRED` admits `RESEED_NEW_RUN`.
- Active admission/public activity requires `VERIFIED_ACTIVE`, not merely `VERIFIED_INPUT_ONLY`.

### Closed event set

1. `GENERATE_INITIAL_CURRENT_MATERIAL`
2. `GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS`
3. `SIGN_BOOTSTRAP`
4. `DURABLY_STORE_BOOTSTRAP`
5. `DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW`
6. `GENERATE_AND_STAGE_TRUST_SUCCESSOR`
7. `PREPARE_INITIAL_PROJECTION`
8. `SIGN_AND_ISSUE_INITIAL_PROJECTION`
9. `VERIFY_SIGNED_HORIZON_INPUT`
10. `ACTIVATE_ACCEPTED_RUN_CONTEXT`
11. `EMBED_BUILD_DIGESTS`
12. `BUILD_CLIENTS_AND_DISTRIBUTABLES`
13. `BIND_RELEASE_MANIFEST`
14. `PUBLISH_INITIAL_GENESIS(a)`
15. `PUBLISH_FIRST_SUCCESSOR(a)`
16. `PUBLISH_SUBSEQUENT_CURRENT_HEAD(a)`
17. `ACCEPT_TRAFFIC`
18. `ISSUE_CREDENTIAL`
19. `CONSUMER_ACCEPT`
20. `DETECT_MISSED_PRE_RUN_DEADLINE`
21. `RESEED_NEW_RUN`
22. `ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT`

`ACTIVATE_ACCEPTED_RUN_CONTEXT` is recorded for BGOW-001.50 ownership and is not gradeable by BGOW-001.05. Anything else is refused under the inferred closure rule.

### Transitions

| # | State | Event | Guard | Next state | Outcome on guard failure | Canon/status |
|---:|---|---|---|---|---|---|
| 1 | `(L0, UNVERIFIED, all NOT_PUBLISHED, ACTIVE)` | `GENERATE_INITIAL_CURRENT_MATERIAL` | For every logical key in `key_history.coverage`—every asymmetric static catalogue row except native iOS distribution, plus the bootstrap signer—generate exactly one initial `CURRENT`, zero `NEXT`, and only certificates bound to those covered current keys. Scope is not limited to the three genesis signers. | `(L1, *, *, *)` | Refuse; unchanged. | ONB 4214–4215, 4536–4586; narrowed item 2 |
| 2 | `(L1, *, *, ACTIVE)` | `GENERATE_AND_STAGE_SEQUENCE_ZERO_GENESIS` | Generate sequence-zero `PROJECTION_RP_REGISTRY`, `STATUS_PID_PAIR_SNAPSHOT`, and `TRUSTED_TIME_SIGNED_ANCHOR`. Before bootstrap signature, all three are exact immutable compact-JWS bytes, durably staged, with `issued_at=run_start` as effective publication time, `expires_at=run_start+24h`, and a signer `CURRENT` at private signing and through run start. | `(L2, *, *, *)` | Refuse; unchanged. A later missing, mutated or early-publication condition uses row 13. | ONB 4216, 4242–4254 |
| 3 | `(L2, *, *, ACTIVE)` | `SIGN_BOOTSTRAP` | Validate the exact bootstrap profile/artifact/signer/ES256/compact-JWS contract, then require exactly the top-level `payload_exact_fields`. Validate `trust_roots`, `key_history`, and `initial_monotonic_chain_genesis_digests` against their named exact-field, ordering, cardinality and value-source contracts; reject duplicate names, missing/null required values, unknown members in declared-closed structures and noncanonical encoding. Signature occurs during the exact `generated_at` RFC3339 second, before client build, with `generated_at<run_start<expires_at` and gap≤15m. | `(L3, *, *, *)` | Encoding/payload mismatch: refuse, unchanged. Missed signature second or invalid signed horizon: `REJECTED_RESEED_REQUIRED`. | ONB 4207–4247, 4260–4286; CONF 166, 176; narrowed item 10 |
| 4 | `(L3, *, *, ACTIVE)` | `DURABLY_STORE_BOOTSTRAP` | Store the exact signed bootstrap durably before key destruction. The list item supplies ordering, not an inferred transaction boundary. | `(L4, *, *, *)` | Refuse; unchanged. | ONB 4218 |
| 5 | `(L4, *, *, ACTIVE)` | `DESTROY_BOOTSTRAP_KEY_AND_RETIRE_ROW` | Durable storage is complete. Strictly after `generated_at` and before `run_start`, perform one atomic transition that destroys the bootstrap private key, sets its exact `signing_not_after` to the destruction time, changes its row to terminal `RETIRED_VALIDATION_ONLY`, and leaves zero `CURRENT` and zero `NEXT`; retain the public row through bootstrap expiry and the release-history validation horizon. | `(L5, *, *, *)` | Wrong ordering while the deadline can still be met — for example an attempt at or before `generated_at` — is refused with state unchanged, per the Plan's inference rule for noncanonical guard failures. Only a missed pre-run deadline uses row 19, which is the sole reseed trigger canon states. An injected crash or observation exposing key-present/row-retired, key-destroyed/row-current, nonmatching destruction and `signing_not_after` times, or any other intermediate state fails the transition; recovery may expose only the complete pre-transition or the complete post-transition state. | ONB 4218, 4587–4595; CONF 177–178 |
| 5A | `(lifecycle≥L3, *, *, *)` | `ATTEMPT_POST_SIGNATURE_BOOTSTRAP_PRIVATE_OPERATION_OR_REPLACEMENT` | No post-signature private operation or in-run replacement is permitted, including a second signature before destruction, use after destruction, generation or import of a replacement, or authorization of another private version. | State unchanged; the attempted operation is refused. | The negative case attempts a second private operation and an in-run replacement separately; success of either is canonical nonconformance, not an inferred unknown-event refusal. | ONB 4287, 4595 |
| 6 | `(L5, *, *, ACTIVE)` | `GENERATE_AND_STAGE_TRUST_SUCCESSOR` | Strictly before `run_start`, generate the `trust-projection-signer` successor and stage its public row. Across the complete covered key history it is the only `NEXT`; every other covered logical key has zero `NEXT`, and it is destined for initial projection sequence zero and exact `run_start+24h` cutover. | `(L6, *, *, *)` | Wrong order: refuse. Missed deadline: `REJECTED_RESEED_REQUIRED`. | ONB 4219, 4584–4613; CONF 177–178; narrowed item 8 |
| 7 | `(L6, *, *, ACTIVE)` | `PREPARE_INITIAL_PROJECTION` | After bootstrap terminalization and next-key staging, but before `run_start`, prepare the projection carrying bootstrap digest, terminal bootstrap row, current trust signer and prepublished next trust signer. | `(L7, *, *, *)` | Wrong order: refuse. Missed deadline: `REJECTED_RESEED_REQUIRED`. | ONB 4220, 4255–4256; CONF 176, 178 |
| 8 | `(L7, *, *, ACTIVE)` | `SIGN_AND_ISSUE_INITIAL_PROJECTION` | Private signature operation occurs during the exact UTC second `[run_start,run_start+1s)` and the encoded `issued_at` equals the exact RFC3339 `run_start` literal; no intra-second ordering is asserted. `expires_at=run_start+24h`, and the payload is exactly the prepared row-7 payload. | `(L8, UNVERIFIED, *, *)` | Reject and require new run ID/bootstrap triple without backdating. | ONB 4220, 4255–4259; narrowed exact-second wording |
| 9A | `(lifecycle≥L8, UNVERIFIED, *, ACTIVE)` | `VERIFY_SIGNED_HORIZON_INPUT` | Validate immutable RFC3339 UTC-seconds triple, strict timestamp order, gap≤15m, teardown=`expires_at`, duration>24h and≤30d, every machine literal equal to that triple, no local derivation/rewrite/extension, and exact initial projection signature present. | `(*, VERIFIED_INPUT_ONLY, *, *)` | Canonical duration/gap/deadline failure: `REJECTED_RESEED_REQUIRED`; other mismatch: refuse. | ONB 4225, 4239–4241; CONF 176 |
| 9B | `(*, VERIFIED_INPUT_ONLY, *, ACTIVE)` | `ACTIVATE_ACCEPTED_RUN_CONTEXT` | **RECORDED — NOT GRADED HERE. Owner: BGOW-001.50.** “BGOW-001.05 proves only that admission remains closed unless presented with a schema-valid `ACCEPTED_RELEASE_RUN_CONTEXT` lock whose signed horizon, bootstrap, initial-projection and transport bindings verify; BGOW-001.50 owns creation and durable read-back of that evidence and the one-time activation operation that opens real admission.” | `(*, VERIFIED_ACTIVE, *, *)` | No active transition at this gate. | BGOW-001.50 AC 1, 2, 5; deferred Bootstrap item 13 |
| 10 | `(L8, *, *, ACTIVE)` | `EMBED_BUILD_DIGESTS` | Embed exact `bootstrap_compact_jws`, `bootstrap_signer_spki_sha256`, `initial_trust_projection_jws_sha256`, and `transport_tls_root_der`; the bootstrap already exists and all formulas match canon. | `(L9, *, *, *)` | Refuse; unchanged. | ONB 4221, 4224, 4288–4298 |
| 11 | `(L9, *, *, ACTIVE)` | `BUILD_CLIENTS_AND_DISTRIBUTABLES` | Required exact bootstrap/projection/root inputs are embedded and bootstrap generation preceded the build. | `(L10, *, *, *)` | Refuse; unchanged. | ONB 4222, 4224 |
| 12 | `(L10, *, *, ACTIVE)` | `BIND_RELEASE_MANIFEST` | Bind exact bootstrap compact-JWS digest in `trust_bootstrap_digest` and exact initial-projection compact-JWS digest in `initial_trust_projection_digest`, using their canonical lowercase SHA-256 formulas. | `(L11, *, *, *)` | Refuse; unchanged. | ONB 4223, 4295–4298 |
| 13 | `(lifecycle≥L8, VERIFIED_ACTIVE, publication[a]=NOT_PUBLISHED, ACTIVE)` | `PUBLISH_INITIAL_GENESIS(a)` | `a` is one of the three exact IDs; time≥run_start; active horizon and exact projection signature verified; bytes equal immutable pre-staged bytes; no traffic, issuance, current-head publication or consumer acceptance preceded the gate. | `publication[a]=INITIAL_EXACT_BYTES_PUBLISHED` | Missing, mutated or early publication: `REJECTED`. If the same facts also establish one of the finite pre-run deadlines, invoke row 19. | ONB 4242–4254; CONF 176, 178 |
| 14 | `(publication[a]=INITIAL_EXACT_BYTES_PUBLISHED, ACTIVE)` | `PUBLISH_FIRST_SUCCESSOR(a)` | Publish by `run_start+15 minutes` for each of `PROJECTION_RP_REGISTRY`, `STATUS_PID_PAIR_SNAPSHOT`, and `TRUSTED_TIME_SIGNED_ANCHOR`. | `publication[a]=FIRST_SUCCESSOR_PUBLISHED` | Missing successor: `REJECTED`; no reseed is inferred for this post-start failure. | ONB 2305–2317, 4253–4254; narrowed item 17 |
| 15 | `(lifecycle≥L8, VERIFIED_ACTIVE, *, ACTIVE)` | `PUBLISH_SUBSEQUENT_CURRENT_HEAD(a)` | Time≥run_start, active horizon verified and exact initial projection present; artifact-specific rules continue to apply. | Unchanged unless this is row 14’s first successor. | Before active gate: refuse; no general rejection consequence inferred. | ONB 4251; CONF 176 |
| 16 | `(lifecycle≥L8, VERIFIED_ACTIVE, *, ACTIVE)` | `ACCEPT_TRAFFIC` | Time≥run_start, accepted active horizon evidence and exact initial-projection signature present. | Unchanged. | Prohibit/refuse before any prerequisite. | CONF 176 |
| 17 | Same as row 16 | `ISSUE_CREDENTIAL` | Same active public gate. | Unchanged. | Prohibit/refuse before the gate. | CONF 176 |
| 18 | Same as row 16 | `CONSUMER_ACCEPT` | Same active public gate. | Unchanged. | Prohibit/refuse before the gate. | CONF 176 |
| 19 | Any active pre-run state | `DETECT_MISSED_PRE_RUN_DEADLINE` | The finite deadline set is: immutable genesis not staged before bootstrap signature; bootstrap not signed during `generated_at` second; bootstrap not stored before destruction; bootstrap key not destroyed/retired before `run_start`; trust successor not staged before `run_start`; initial projection not prepared before `run_start`; or initial projection not signed/issued during `run_start` second. No other prose obligation becomes a deadline in this table. | `REJECTED_RESEED_REQUIRED` | Not applicable. | ONB 4216–4220, 4242–4259; CONF 176, 178; narrowed item 14 |
| 20 | `REJECTED_RESEED_REQUIRED` | `RESEED_NEW_RUN` | Allocate new `run_id` and new immutable signed triple/bootstrap triple without reuse or backdating. | `(L0, UNVERIFIED, all NOT_PUBLISHED, ACTIVE)` | Refuse reused/backdated values. | ONB 4259; CONF 176, 178 |
| 21 | Any state | Any event outside the closed set, or a listed event in an unlisted state | None | State unchanged. | Refuse. | **Inferred closure only; not canonical.** Row 5A now grades the post-signature bootstrap-key prohibition canonically, so this row no longer carries it. |

## 3. Rows whose grading changed

### Bootstrap

- **State set:** `VERIFIED` split into `VERIFIED_INPUT_ONLY` and `VERIFIED_ACTIVE`.
- **Row 1:** key scope bound to complete `key_history.coverage`.
- **Row 3:** recursive encoding narrowed to the named closed structures; static bootstrap profile checks made explicit.
- **Rows 4–5:** list-item atomicity no longer inferred.
- **Row 6:** “only NEXT” bound across complete covered key history to `trust-projection-signer`.
- **Row 8:** exact-second handling made explicit without intra-second ordering.
- **Original row 9:** split into **9A** input validation and **9B** recorded BGOW-001.50 activation.
- **Row 10:** complete canonical client-embedded field set made explicit.
- **Row 12:** exact release-manifest field names/formulas made explicit.
- **Row 13:** requires `VERIFIED_ACTIVE`.
- **Row 14:** all three first-successor intervals pinned to 15 minutes.
- **Original row 19:** now row 19 with the finite deadline set.
- **Closure row 21:** remains expressly inferred.

### TLS

- **Row 1:** narrowed to the exact 24-authority source and production-trust prohibition.
- **Row 3:** marked unresolved pending ALPN canon.
- **Row 8:** expanded to the full root profile.
- Added **8A:** root validity.
- **Row 9:** expanded to the full leaf/chain profile.
- Added **9A:** exact public chain mounted read-only.
- Added **9B:** certificate serial.
- **Row 10:** exact encoded validity versus final-horizon grading separated.
- **Row 13:** exact SAN source applied.
- Added **13A:** non-authoritative CN/no CN fallback.
- **Row 15:** narrowed to observable root sealing.
- Added **15A:** compromise/wrong-certificate/private-operation reseed.
- **Rows 16–28:** canonical ONB sources made explicit.
- **Row 30:** official artifact plus exact digest lock.
- **Rows 31 and 38:** canonical zone bytes/digest added.
- **Row 33:** one-address A/optional-AAAA shape applied.
- **Row 34:** TTL unit pinned to seconds.
- **Row 40:** one run-scoped listener address added.
- **Rows 41 and 43:** full key-visibility, secret-delivery and allowed-operation restrictions applied.
- Added **43A:** edge/application PKCS#11 isolation.
- **Rows 44–45:** marked unresolved pending hostname-normalization canon.
- **Row 47:** narrowed to non-reliance on forwarded identity.
- **Row 48:** corrected to client-side root validation; the false edge-startup destination was removed.
- **Row 56:** marked unresolved pending the upstream/downstream HTTP-boundary addition.
- **Rows 57–58:** bootstrap and release bindings independently enumerated.
- **Row 61:** atomicity defined at externally observable route admission.
- **Row 68:** replaced by the BGOW-001.36 recorded deferral.
- **Rows 69–77:** half-open horizon semantics applied.
- **Row 73:** resolver scope narrowed to the exact zone/view.
- **Row 74:** destruction ordered after listener shutdown.
- **Row 77:** private operation narrowed to the transport edge key/token.

## Pinned obligation counts

Four attempts and four independent reviews on this task each found the same
defect at new sites: the evidence contract was invented by the implementation,
so a row accepted whatever fields the implementer chose. Three consequences
followed and all three occurred — a caller assertion could mask a concrete
failure, retiring a field silently removed an obligation nothing noticed, and a
row acquired an enforcement its own text declines to grade. A syntactic guard
cannot see any of them, and a suite whose fixtures only ever supply agreeing
values cannot represent the first.

The counts below are ledger data. They are extracted from the negative case of
each TLS row and the guard of each bootstrap row, decomposed and never merged,
because two conditions checkable by one comparison are still two and merging is
how an obligation disappears unnoticed. Where the extraction offered a compound
and a decomposed reading, the decomposed reading is pinned: it over-counts at
worst, while merging loses a requirement outright.

**TLS proof matrix — 356 conditions across 87 rows**

- 1 = 5 | 2 = 3 | 3 = 3 | 4 = 2 | 5 = 1 | 6 = 3
- 7 = 2 | 8 = 13 | 8A = 3 | 9 = 13 | 9A = 5 | 9B = 6
- 10 = 6 | 11 = 2 | 12 = 1 | 13 = 8 | 13A = 3 | 14 = 2
- 15 = 3 | 15A = 4 | 16 = 5 | 17 = 5 | 18 = 4 | 19 = 3
- 20 = 2 | 21 = 2 | 22 = 2 | 23 = 2 | 24 = 2 | 25 = 1
- 26 = 1 | 27 = 3 | 28 = 4 | 29 = 1 | 30 = 4 | 31 = 8
- 31A = 5 | 32 = 4 | 33 = 5 | 34 = 1 | 35 = 2 | 36 = 2
- 37 = 3 | 38 = 6 | 39 = 5 | 39A = 5 | 39B = 6 | 39C = 4
- 40 = 9 | 41 = 14 | 42 = 3 | 43 = 11 | 43A = 7 | 44 = 0
- 45 = 0 | 46 = 4 | 47 = 3 | 48 = 4 | 49 = 4 | 50 = 4
- 51 = 4 | 52 = 6 | 53 = 6 | 54 = 6 | 55 = 6 | 56 = 4
- 57 = 8 | 58 = 6 | 59 = 4 | 60 = 2 | 61 = 4 | 62 = 4
- 63 = 3 | 64 = 3 | 65 = 3 | 66 = 3 | 67 = 3 | 68 = 0
- 69 = 5 | 70 = 4 | 71 = 4 | 72 = 3 | 73 = 3 | 74 = 3
- 75 = 2 | 76 = 1 | 77 = 8

**Bootstrap transition table — 150 conditions across 23 rows**

- 1 = 5 | 2 = 11 | 3 = 28 | 4 = 3 | 5 = 11 | 5A = 5
- 6 = 6 | 7 = 8 | 8 = 4 | 9A = 13 | 9B = 5 | 10 = 6
- 11 = 4 | 12 = 4 | 13 = 9 | 14 = 3 | 15 = 4 | 16 = 3
- 17 = 3 | 18 = 3 | 19 = 7 | 20 = 5 | 21 = 0

Total pinned: **506 conditions**.

**Every proof runs through the public entry point, and an audit is not a proof.**
Any claim that a condition is owned, reached or refused is made through the
public entry the system itself uses, with its schema step and its ordering
between a row's positive contract and its named conditions. A static audit of
which predicate reads which field may inspect predicates directly, because the
public path returns one refusal rather than the set of readers and the property
is otherwise unobservable; such an audit must be labelled an audit and must
never be the basis of an ownership assertion. A harness that validates a
lower-level path proves ownership of something the system does not use: the
registry can be perfectly owned while the public validator intercepts a
condition or never reads a field, and the proof stays green throughout. This is
the same defect as taking an expectation from the object under test, one level
up, and it is why the ordering between the positive contract and the negative
conditions must be exercised by the proof rather than bypassed by it.

**Every accepted field is read or declared.** A field the contract accepts is
either read by a predicate or by the positive contract, or declared as an
observation the row does not grade. There is no third category: a field that is
accepted and never read admits a contradictory value with no effect, which is
absence-satisfiability wearing a value.

**Absence is graded by the positive case, not by a negative condition.** The
counts enumerate each row's negative column. A row whose required element is
absent — no serial, no surviving read method, no signing key — fails that row's
positive case, which every row must independently admit, and the refusal is
named for the row rather than borrowing one of its negative conditions. Adding a
negative condition for absence would raise a pinned count above what the row
states, and refusing absence under a neighbouring condition would let that
condition do another's work while the count still passed. Both are defects; the
positive contract is the third thing, and it is not a condition.

One count was corrected after independent verification of a 32-row sample. TLS row 14 was pinned at 1 and states two conditions: issuance *at* `run_start` and issuance *after* it. One comparison enforces both, which is exactly why the no-merge rule exists — at a count of 1 an implementation could cover the strict case and leave the boundary permanently uncovered while the count still passed. The other 31 sampled rows agreed, including bootstrap row 3 at 28, the largest count in either table.

Rows 44, 45 and 68 and bootstrap row 21 carry zero because they are unresolved,
recorded elsewhere or inferred closure; a nonzero count for any of them means
something was implemented that must not be.

**What the counts oblige.** The implementation declares, per row, one named
condition per pinned condition, and the evidence contract accepts exactly the
observations those conditions require and nothing else. A count that falls
means an obligation was dropped; a count that rises means a redundant or
invented field entered. Each declared condition is proved by deleting exactly
its own enforcement and requiring exactly its own case to fail by name — not
that the run was unsuccessful, and not some other assertion in the same test.

Where a condition names a property of a value the row also receives, the
observation is the value, never a boolean asserting the property.

That rule governs **inputs to a decision**. A row that expressly records
something as *not* a failure names an observation it does not grade, and such
an observation is not a decision input. The evidence contract therefore carries
a second, declared category: observations a row accepts and provably ignores.
Refusing them as unknown fields makes the row's own "X is not a failure of this
row" clause impossible to submit and therefore impossible to test, which
converts a permission into a prohibition. Every such observation is declared per
row, admitted, and proved admitted by a case that supplies it. That single
rule is what four attempts failed to hold: a contract of caller-supplied
assertions let a caller mask real failures while the suite stayed green.

If a pinned count is wrong, say so by name with the row and the reading that
makes it wrong, and leave the row failing. Do not adjust an implementation to
match a count, and do not adjust a count to match an implementation; the count
is the manager's to correct.

## Coverage audit

The declared extraction ranges are ONB 4214–4259, CC 90–129, and CONF 176 and 178 in full. CONF 177 is deliberately **not** a full extraction range, although rows 5, 6 and others cite it: it is an omnibus line covering key state and custody across the whole system, and only three of its fragments fall inside this task — the transport-edge PKCS#11 exception, the bootstrap terminal row, and the trust-successor rotation that the bootstrap table must not contradict. Its remaining normative rules are outside this task and are recorded here so the exclusion is explicit rather than silent: general producer/verifier key-state and signing-interval admission, every other online and witness signer's cardinality and reseed behaviour, status/trust/time signer teardown custody, external-transparency key separation, the `OPS-KEYS` broker, SPIRE and OpenBao direct-caller and PIN rules, and generic root and leaf horizons belong to BGOW-001.22 and BGOW-001.06; external transparency key separation to BGOW-001.08; and the Android and iOS identity and signing-profile constraints to BGOW-001.48 and BGOW-001.49. This task grades none of them and claims no coverage of them.

Within those declared ranges every normative requirement is now either:

- graded by a row;
- expressly marked inferred;
- recorded and deferred to BGOW-001.36 or BGOW-001.50; or
- marked unresolved with the required canonical addition.

The deliberate audit of the parallel `synthetic_transport` profile found nine ONB-only substrate requirements that the original CC-derived matrix did not fully grade. They are now covered by rows 8A, 9A, 9B, 13A, 15A, 31/38, 33, 41/43, 43A and the corrected row 74.

The client half of ONB's transport section divides into what this task can grade and what only a live client lane can produce. The division is recorded per canon line so that neither side is silently claimed.

**Graded here, as configuration rules.** Rows 39A, 39B and 39C grade the Compose resolver, the host browser/CLI ephemeral resolver and its removal, and the prohibition on resolver configuration outside the bounded scope — ONB 121, 122 and 125 — within this task's declared `infra/platform/local` and `scripts/platform` scope, on the fixture clock already used by rows 69, 73 and 76. Rows 25, 27, 28, 48 and 58 grade the trust *policy* every installation must satisfy: run scoping, the prohibition on system or global trust-store mutation, the prohibition on user bypass, rejection before HTTP, and the release-binding digests.

**Not graded here; owned elsewhere.** These require a live client lane against the activated BGOW-001.50 context, which does not exist at this gate:

- ONB 121–125 real installation across all four resolver surfaces, ONB 147 the claimed-HTTPS system-association fetcher lane, ONB 148 the fresh browser profile or NSS store, ONB 149 the backend/CLI read-only CA bundle, and ONB 160 the combined five-lane positive and negative run: **BGOW-001.54**.
- ONB 145 the generated Android network security configuration: **BGOW-001.28 AC#6**.
- ONB 146 the bundled iOS root and `SecTrustSetAnchorCertificates` anchors-only evaluation: **BGOW-001.31 AC#6**.
- ONB 123 the Android physical managed-device split-DNS and reversible accepted-run-root provisioning, including teardown removal: **BGOW-001.48 AC#2**.

BGOW-001.05 can provide fixtures for these but cannot produce real platform-lane evidence, and must not present a fixture as one.

A closure sweep over every enumerable set in both tables returned bootstrap row 21 as over-closure under a strict canon-only taxonomy, because canon does not declare the Plan’s event vocabulary exhaustive. That is the intended reading and the row is retained as written: it is expressly marked inferred closure rather than canonical, AC#2 requires inferred rules to be implemented without being presented as canon, and row 5A now grades canonically the one prohibition that previously depended on it. Row 21 must never be cited as the reason a canonical requirement fails.

Finally, CONF 176’s early-shutdown lifecycle rule remains deliberately ungraded by the bootstrap table, exactly as the Plan’s “Canon material judged out of scope” section records. It is not a hidden omission, and it is no longer an unowned obligation: BGOW-001.21 AC#4 owns both halves of the rule — immediate prohibition of new issuance and operations, and the guarantee that neither early shutdown nor teardown rewrites, backdates or extends a signed certificate, credential, status, key-history or retention horizon.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 11
Worker branch: codex/bgow-001-05-attempt-11
Verification commands: python3 -B -m unittest discover -s scripts/platform -p 'test_*.py' && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 11
Assigned base: c424f1dda3e22fc8760360c018819a7117815853
Candidate commit: 6e70d24f850e8b781e8fa51b615e1a77e39cd41c
Reviewed candidate: 6e70d24f850e8b781e8fa51b615e1a77e39cd41c
Review verdict: PASS
Verification result: PASS
Integration commit: 6e70d24f850e8b781e8fa51b615e1a77e39cd41c
<!-- SECTION:SUMMARY:END -->
