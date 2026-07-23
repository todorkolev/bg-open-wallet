# OPS-KEYS — Backend Key and Secret Management

[← Component catalog](README.md) · [External HSM/KMS](../integrations/ext-hsm-kms.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/key-management/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-036` |

## Purpose and boundary

`OPS-KEYS` brokers backend HSM/KMS/secret operations for project services. It is
separate from wallet WSCA/WSCD/keystores and from an external QTSP rQSCD. A
generic HSM label never proves the assurance required for another boundary.

For the active `SYNTHETIC_E2E_V1` profile the provider is no longer open:
`synthetic-key-management-v1` selects `synthetic-key-provider-v1` as the only
permitted active-runtime implementation: OpenBao 2.6.x integrated Raft with
checksum-pinned `openbao-plugin-kms-pkcs11`, backed only by SoftHSM2. G1 locks
that selection, the exact pin schema and stage owners, and rejects active
execution while any applicable runtime pin is unresolved; it does not execute
provider binaries or claim runtime key evidence. Exact non-placeholder image,
module and plugin digests are owned by
`infra/key-management/locks/synthetic-key-provider-v1.lock.json`, while the
read-only Nginx/OpenSSL3 transport inputs come from
`infra/platform/local/locks/synthetic-run-transport-v1.lock.json`; both bind the
immutable `baseline/versions.lock` digest. Their component-runtime proofs are
mandatory before BGOW-001.22 admits the active runtime; BGOW-001.22 never edits
the canonical baseline. The typed `OPS-KEYS` broker is the sole general
cryptographic caller and directly invokes each exact non-seal domain SoftHSM
PKCS#11 token except the single-key `transport-tls-edge` token. The exact narrow
persistent exception is pinned Nginx/OpenSSL3: it may read and sign only with
`transport-tls-edge-signer` for TLS 1.3 server `CertificateVerify`, and has no
generate, import, export, delete, CA or general-sign operation. Active SPIRE
uses the typed broker; direct SPIRE CA PKCS#11 access is production-only.

The separate direct bootstrap exception is the pinned OpenBao plugin, which can
access only the `openbao-seal` token for auto-unseal/wrapping and is never a
general signing/CA/MAC/derive/encrypt/decrypt API. Before OpenBao starts, the
manager generates one run-scoped 256-bit OS-CSPRNG seal PIN; a minimized
manager-owned one-shot initializes only the empty seal token and cannot
enumerate or operate on any other token. The PIN is a read-only `0600` tmpfs
Compose secret mounted only in the plugin process for cold start and same-run
restart, never an image/env/CLI/log/volume/OpenBao/evidence/backup value, and is
destroyed at teardown. Missing/wrong/lost seal PIN fails closed and rebuilds the
whole run with a new ID, keys and bootstrap. OpenBao generates and protects every
non-seal run PIN and releases each only to its exact `OPS-KEYS` broker, except
the distinct edge-token PIN, which is delivered only to the synthetic edge as a
read-only `0600` tmpfs secret. Plugin, initializer, brokers and edge cannot cross
their exact token partitions. The manager starts them in the canonical
DinD/Compose runtime. Each token/domain in
the broker-managed inventory below has a separate SoftHSM token directory,
token, role, broker namespace and Docker volume. The sole platform-native
exception, `ios-synthetic-app-signer`, is tracked in the same catalogue but
stays in the qualified macOS runner Keychain and never enters OpenBao or
SoftHSM. Application and wrapper workloads receive only a SPIFFE-mTLS typed
artefact operation and opaque logical key ID; none can load the PKCS#11 module,
enumerate token/slot, obtain a PIN/private handle or use the OpenBao plugin as a
signing route. Other one-shot jobs use that same typed broker path. Only the
typed `OPS-KEYS` broker, the exact seal-token initializer/plugin boundary and
the exact persistent edge handshake exception above may load the PKCS#11
module or directly access SoftHSM; no other process obtains a token PIN/private
handle.

Every broker-managed private/symmetric object is generated from the OS CSPRNG with
`CKA_EXTRACTABLE=false`; its token volume is excluded
from snapshot, backup, archive and artefact export. Only public keys,
certificates, CRLs and signed public history may leave the boundary. The
manifest admits exactly this provider, `assurance_claim: NONE` and
`production_admission: REJECT`; outage or configuration drift fails closed and
there is no file/JWK/software/production-HSM fallback. SoftHSM storage remains
copyable by a privileged host in principle, so these controls are engineering
contract evidence, never an HSM or certification claim.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-KEYS-001` | authorised key operation | key is generated or signs/decrypts inside its non-export and approved cryptographic-policy boundary | `SEC-001`, `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-002` | authorised secret request | workload-bound static/dynamic secret is issued with explicit expiry/policy | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-003` | approved lifecycle/ceremony action | activation, rotation, revocation or destruction has quorum and evidence | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-004` | approved certificate/public-key workflow | CSR, certificate and key-history outputs remain bound to key purpose/owner | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |
| `CAP-OPS-KEYS-005` | each key/secret operation | usage limit, approval and immutable audit policy produces an explicit result | `SRV-014`, `SRV-030` | `ACC-038`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-KEYS-001` | Cryptographic operation broker | validates purpose/caller and invokes non-export key operations | protected service plus `EXT-HSM-KMS` boundary |
| `ELM-OPS-KEYS-002` | Secret broker | issues workload-scoped secrets and dynamic credentials | encrypted secret metadata/control plane |
| `ELM-OPS-KEYS-003` | Lifecycle and ceremony controller | manages hierarchy, activation, rotation, revocation and destruction | key metadata and approval store |
| `ELM-OPS-KEYS-004` | Certificate/history publisher | handles CSR/certificate integration and approved public history | protected publication store |

## Active synthetic key catalogue

The identifiers below are stable configuration identifiers, not PKCS#11
labels supplied by callers. ES256 means ECDSA over P-256 with SHA-256; X.509
CA signatures and the C2SP type-`0x02` log-note signature use that primitive.
External C2SP witness cosignatures use Ed25519 through exact `CKM_EDDSA` and
timestamped type `0x04`. AES entries use AES-256-GCM with a
broker-generated unique 96-bit nonce and 128-bit tag. Private-key use is fixed
by purpose (`sign`, `CA-sign`, `ECDH-decrypt` or `AEAD`) and cross-purpose key
reuse is rejected.

Lifecycle shorthand matches the machine profile exactly:

The immutable run horizon comes only from verified bootstrap fields:
`generated_at < run_start < expires_at`, with preparation gap at most 15 minutes
and duration strictly greater than 24 hours and at most 30 days from run start.
Every lifecycle literal resolves to that signed triple; no component derives or
extends it. A missed preparation/signature deadline creates a new run without
backdating. Early shutdown stops issuance
immediately but does not rewrite already signed validity/key-history/retention
horizons.

- `CA-31`: ECDSA P-256/SHA-256 synthetic CA, scoped to one profile/run. It is
  non-rotating within that run and uses the exact template-specific validity
  from run start through no later than the teardown+31-day final status/static-
  publication horizon, capped at 61 days. No certificate is issued after
  teardown; compromise fails closed and reseeds the whole domain in a new run.
- `SIGN-30`: ECDSA P-256/SHA-256 (ES256 where encoded as JOSE/COSE), capped by
  planned teardown by default. The explicit final status/trust/time and static
  transport exceptions may keep only their declared public validation interval
  through teardown+31 d/maximum 61 d and only their narrowly typed final or TLS
  private operations. Active overlay otherwise keeps one `CURRENT` version
  through teardown and prohibits scheduled in-run replacement, except for the
  single explicit trust-projection rotation drill with authenticated cutover
  exactly at `run_start+24h`; it is not time-compressed. Compromise/unplanned expiry
  revokes, fails the run closed and reseeds the domain only in a new run.
- `C2SP-30`: Ed25519 through `CKM_EDDSA`, used only for the exact C2SP
  tlog-cosignature v1.0.1 timestamped type-`0x04` witness signature. Each of the
  three external witness domains has one `CURRENT` version through teardown,
  no scheduled in-run replacement or backdated retired signing. Compromise
  removes that domain's vote and fails closed when quorum is lost.
- `AEAD-30`: AES-256-GCM, maximum life 30 days, replacement at seven days
  remaining and class-default old-key decrypt-only overlap of at most 15
  minutes. An explicit catalogue-row value replaces, rather than adds to, that
  default and may never exceed 24 hours.
- `MAC-30`: HMAC-SHA-256, maximum life 30 days, replacement at seven days
  remaining and old-key verify-only overlap of at most 24 hours.
- `EPHEMERAL-P256`: one P-256 ECDH-ES response key per request, at most 15
  minutes and one atomically bound ciphertext digest; no rotation or reuse.
- `RECORD-AEAD`: a fresh AES-256-GCM key and nonce per record, 96-bit nonce and
  128-bit tag; no rotation or reuse, with destruction at the row's bounded TTL
  or earlier terminal event.
- `IOS-NATIVE`: Apple-issued profile-bounded development/ad-hoc identity only in
  the qualified macOS runner Keychain. G1 materializes only its exact schema,
  required fields, BGOW-001.49 ownership and unresolved/substitution rejection;
  it neither possesses nor claims an issued identity. BGOW-001.49 resolves the
  real issued leaf public-key algorithm/parameters and certificate signature
  algorithm together with the exact DER digest, chain, code-signing EKU, Team
  ID, bundle ID, provisioning profile and entitlements into
  `integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json`.
  Missing evidence or substitution with a project-assumed P-256, RSA or other
  algorithm rejects. The lock is bounded exact RFC 8785 JCS with fixed
  run/release-context/profile/owner/status; exact six verifier-tool rows;
  lowercase hashes and a separate exact-digest MobSF OCI assessment row;
  UTC-second times; identical inner/outer DER AlgorithmIdentifier; independently
  reviewed official Apple anchors; exactly-one fully verified code-signing and
  mobileprovision CMS chain with every intermediate; trusted
  `input_qualified_at` after run-derived provisioning and certificate/profile
  coverage through context expiry; Team/application-prefix/bundle binding;
  exact `{domain,run_id,device_ids_sha256:[...]}` one-to-one projection of all
  signed profile devices plus one member `qualified_device_id_sha256`; separate
  `{domain,entitlements}` profile and
  `{domain,relative_path,entitlements}` projected xcarchive→IPA code-object
  digests; and exact export-options binding. Runner-local roots,
  unknown/duplicate/placeholder values and every private key, PKCS#12/password,
  profile byte or raw device ID reject.
  Production admission rejects this identity.

Every catalogue `key_id` is a stable logical authorization identifier. Each
asymmetric version gets immutable wire `key_version_id = logical_key_id + "." +
base64url(SHA-256(exact SPKI DER))`; this version ID, not the logical ID, is the
JOSE `kid`. Rotation retains the logical ID, creates a new `key_version_id` and
sets `replacement_key_version_id`; lifecycle actions require `MAKER` plus a
distinct `CHECKER`, and destruction requires
`KEY_CUSTODIAN` plus a distinct `CHECKER`. Recovery never restores key bytes: it
fails closed and reseeds the whole affected synthetic domain from the signed
non-secret manifest.

Bootstrap generation is deliberately two-phase within the signed preparation
gap. Before the bootstrap signature the catalogue projection contains only each
initial `CURRENT` version and zero `NEXT`; immutable sequence-zero RP-registry,
PID-status and trusted-time bytes are also staged with effective
`issued_at=run_start`, digest-bound by the bootstrap and unavailable for public
or consumer acceptance before then. The bootstrap is signed at exact
`generated_at` with explicit future `run_start`/`expires_at`. After the exact JWS
is durable and strictly before run start, the bootstrap private object is
destroyed and its row atomically becomes terminal `RETIRED_VALIDATION_ONLY`.
Only then is the trust successor generated/staged as sole `NEXT`; initial trust
projection sequence zero is signed and issued at exact `run_start` with current
and next trust rows plus the terminal bootstrap row. A missed deadline rejects
and recreates the run without backdating.

Only `trust-projection-signer` runs one explicit replacement: its `NEXT` public
material is present in initial trust-projection sequence zero at
`issued_at=run_start`, remains valid in every accepted pre-cutover projection,
and one atomic chain-preserving sequence at exactly `run_start+24h` makes it
`CURRENT`, retires the predecessor with zero old-key signing overlap and gives
the successor a strictly positive interval before planned teardown. A run of
24 hours or less rejects at admission; an early shutdown before cutover records
failed rotation evidence and never synthesizes a cutover.
Every other `SIGN-30` producer has exactly one `CURRENT` version through
teardown, no `NEXT`, in-run replacement or backdated retired signing, except
the four exact status leaves and the trust/time signers whose sole teardown
operations are the final atomically committed publication set defined below.
The transport edge key is the separate narrow TLS 1.3 `CertificateVerify`
exception through the static-publication horizon and cannot sign an application
artefact. `CA-31` also has no successor inside a run. Compromise/unplanned expiry revokes, fails
the whole affected synthetic domain closed and reseeds it in a new run.
Certificate chains, public keys, CRLs and signed key history remain available
through maximum referenced expiry; release history remains indefinitely.
Retained material verifies old bytes but never reactivates private use.

| Key ID / purpose | Owner and isolated token/domain | Primitive | Lifecycle cutover and verification-material retention | Revocation, destruction and recovery |
|---|---|---|---|---|
| `spire-upstream-ca` — workload X.509 SVID issuance | `OPS-IAM`; domain/token `workload-identity` | `CA-31` | one non-rotating run root with template-specific validity through maximum referenced certificate expiry and never later than teardown+31 d/maximum 61 d; SVID leaves and issuance are capped by teardown, issuer `notAfter` and their own ≤24 h validity | revoke stops issuance; destroy private object only after the last referenced verification horizon. Loss reseeds the whole trust domain in a new run and re-enrols every workload. |
| `workforce-realm-signer`, `wallet-provider-realm-signer`, `pid-provider-realm-signer` — isolated OIDC realms | `OPS-IAM`, `SVC-WP`, `SVC-PID`; domains/tokens `workforce-iam`, `wallet-provider-iam`, `pid-provider-iam` | `SIGN-30` / ES256 | one `CURRENT` through teardown, no in-run replacement; JWKS/history through maximum token expiry | revoked key cannot mint tokens; compromise fails the run closed and a new-run domain reseed invalidates outstanding tokens/sessions. |
| `pid-provider-abca-mac` — ABCA client-status association reference | `SVC-PID`; domain/token `pid-provider-abca` | `MAC-30` | 30 d / rotate at 7 d / old key verify-only for at most 24 h | revocation invalidates outstanding associations; no secret export/recovery. |
| `wp-wua-root-ca` — WIA/KA synthetic trust root | `SVC-WP`; domain/token `wallet-provider` | `CA-31` | one non-rotating run root with template-specific validity through maximum referenced WIA/KA verification expiry and never later than teardown+31 d/maximum 61 d; signing leaves and issuance are capped by teardown and root `notAfter` | revoke blocks the WIA/KA chain; whole wallet-provider synthetic domain is reseeded in a new run. |
| `wp-wia-signer`; `wp-ka-signer` — separate WIA and KA JWT signing | `SVC-WP`; domain/token `wallet-provider`, distinct objects/purposes | `SIGN-30` / ES256 | one `CURRENT` through teardown, no in-run replacement; material through maximum referenced JWT expiry | revocation blocks the affected artefact type, fails the run closed and requires a new-run domain reseed; no in-run replacement. |
| `pid-mdoc-iaca`; `pid-jwt-root-ca`; `pid-mdoc-document-signer` — PID mdoc IACA, SD-JWT root and IssuerAuth | `SVC-PID`; domain/token `pid-issuer`, distinct objects/purposes | two `CA-31`; `SIGN-30` / ES256 | roots and DS are non-rotating through teardown; DS has one `CURRENT`, no in-run replacement, and MSO `signed=validFrom` is its authenticated activation timestamp; chain/history through maximum PID expiry | revoke/publish trust-history and stop issuance; compromise fails closed and domain reseed in a new run reissues the synthetic PID pair. |
| `pid-sd-jwt-signer` — PID SD-JWT VC issuer | `SVC-PID`; domain/token `pid-issuer` | `SIGN-30` / ES256 | one `CURRENT` through teardown, no in-run replacement; material through maximum PID expiry | revoke blocks issuance/use and fails the run closed; new-run reseed/reissue, never copy key. |
| `pid-activation-receipt-signer`; `pid-poa-grant-signer` — atomic PID-pair activation receipt and one-time PoA derivation grant | `SVC-PID`; domain/token `pid-issuer`, two distinct purposes | `SIGN-30` / ES256 | each has one `CURRENT` through teardown/no in-run replacement; receipt material through 24 h expiry plus retained digest/lineage, grant material through 5 min expiry/idempotency horizon | revoke blocks activation/grant issuance and fails the run closed; cross-run/expired receipt never lifts a gate. |
| `poa-mdoc-iaca`; `poa-mdoc-document-signer` — Proof-of-Age IACA and IssuerAuth | `SVC-ATTEST`; domain/token `attestation-issuer`, distinct objects/purposes | `CA-31`; `SIGN-30` / ES256 | root and DS are non-rotating through teardown; DS has one `CURRENT`, no in-run replacement, and MSO `signed=validFrom` is its authenticated activation timestamp; chain/history through maximum PoA expiry | revoke/purge pool and fail the run closed; domain reseed in a new run creates a new root/pool. |
| `status-root-ca`; `wia-status-signer`, `ka-status-signer`, `pid-status-signer`, `poa-status-signer` — one synthetic status root and four type-separated status-list leaves; `pid-status-signer` also signs `STATUS_PID_PAIR_SNAPSHOT` | `SVC-STATUS`; root domain/token `status-trust`, plus separate leaf domains/tokens `wia-status`, `ka-status`, `pid-status`, `poa-status` | `CA-31`; each leaf `SIGN-30` / ES256 and producer state `CURRENT` | root and all four leaf certificates are non-rotating and exact-valid `run_start→teardown+31d` (maximum 61 d). At exact teardown the leaves perform one atomic final operation: all created WIA/KA/PID/PoA lists become all-invalid except unchanged fixed decoys, and one PID snapshot is signed with `iat=teardown`, `exp=teardown+31d`. The final status set, final trusted-time anchor and final trust-projection head are prepared and fetchable before an exact-predecessor compare-and-swap makes the whole candidate current. After durable commit custody is policy-sealed, stored bytes only are replayed, and private objects are destroyed at expiry. Verifiers atomically accept the whole fresh candidate or retain the prior complete unexpired set | no post-final signing, allocation, issuance, reactivation or non-identical successor. Missed exact teardown signing fails evidence/availability without backdating. Early shutdown retains only anonymous list bits/signers/outbox through the original horizon; revoke/cross-type/stale/unknown rejects. |
| `rp-access-ca` — synthetic Reader/RP access certificate issuance and CRL | `ADP-RP-ACCESS-CA`; domain/token `rp-access` | `CA-31` | one non-rotating run root with template-specific validity through maximum leaf/CRL verification expiry and never later than teardown+31 d/maximum 61 d; each RP leaf and all issuance are capped by teardown/root | revoke leaf/CA and publish CRL; loss recreates RP fixtures/leaves under a reseeded new-run domain. |
| `verifier-request-signer` — private key of the online `RP-SYN-EGOV-LOGIN` access-certificate leaf and remote JAR signer | `SVC-VERIFIER`; domain/token `verifier-request`; its SPKI/leaf-DER digests and key ID must match the signed RP projection | `SIGN-30` / ES256; JAR `typ=oauth-authz-req+jwt`, leaf-to-root `x5c` without root | one `CURRENT` through teardown/no in-run replacement; material through maximum JAR/request/certificate expiry | wrong binding/status blocks the request; compromise fails the run closed. Proximity ReaderAuth uses a distinct device-local leaf key outside `OPS-KEYS`. |
| `rp-projection-signer` | `SVC-RPREG`; domain/token `rp-registry` | `SIGN-30` / ES256 | one `CURRENT` through teardown/no in-run replacement; material through maximum referenced projection expiry | revocation stops publication and fails the run closed; no in-run replacement. |
| `trust-projection-signer` | `SVC-TRUST`; domain/token `trust` | `SIGN-30` / ES256 | sole explicit rotation drill: `NEXT` in initial sequence zero at run start, exact cutover at run start+24 h, zero old signing overlap and non-zero successor interval before teardown. Its public key/history is exact-valid `run_start→teardown+31d`/maximum 61 d; at teardown it performs only the one final exact-predecessor projection-head signature with `issued_at=teardown`, `exp=teardown+31d`, then custody is policy-sealed and only stored bytes replay | run≤24 h rejects; early shutdown before cutover records failed drill and never fabricates a cutover. Missed final signature fails closed without backdating; post-final successor/current decision or private operation rejects; destroy at final expiry. |
| `synthetic-run-bootstrap-signer` — one-use initial run trust bootstrap | `OPS-PLATFORM`; isolated domain/token `trust-bootstrap` | `SIGN-30` / ES256, used exactly once | `CURRENT` only through one signature; durable JWS write then private destruction and atomic `RETIRED_VALIDATION_ONLY`, zero `CURRENT`/`NEXT`; initial trust projection carries terminal row; public material remains through validation horizon | any later private operation/replacement is prohibited; signature/SPKI/profile/run/expiry/release mismatch blocks traffic. |
| `trusted-time-signer` — signed UTC/monotonic anchor | `SVC-TRUST` is producer/consumer owner; `OPS-KEYS` holds/operates key in domain/token `trusted-time` | `SIGN-30` / ES256 | one `CURRENT`, no in-run replacement, with public key/history exact-valid `run_start→teardown+31d`/maximum 61 d. At teardown it signs only the final anchor with `issued_at=teardown`, `exp=teardown+31d`; after the final-set commit custody is policy-sealed and exact stored bytes replay | revoke/chain break fails the run closed. Missed final signature fails without backdating; no post-final private operation, replacement or offline acceptance; destroy at final expiry. |
| `transport-tls-root-ca` — isolated synthetic HTTPS trust root | `OPS-PLATFORM`; domain/token `transport-tls-ca` | `CA-31` / P-256 SHA-256 | exact one self-signed root valid `run_start→teardown+31d`, maximum 61 d; pre-run it self-signs and signs exactly one declared-SAN edge certificate, then is policy-sealed before run start. Exact root DER is distributed only as the bootstrap-verified out-of-band sidecar | any later CA operation, public/production trust reuse, compromise or mismatch fails the run and requires a new run/root/edge; no CRL/OCSP fallback. |
| `transport-tls-edge-signer` — exact synthetic TLS edge `CertificateVerify` key | `OPS-PLATFORM`; distinct domain/token `transport-tls-edge`, visible only to the edge process | `SIGN-30` / ES256, TLS 1.3 `ecdsa_secp256r1_sha256` only | exactly one edge key/certificate valid `run_start→teardown+31d`, maximum 61 d, no rotation. It is the sole narrow persistent direct-PKCS#11 exception and may perform only TLS 1.3 server `CertificateVerify`; after teardown handshakes serve only the exact read-only final status/trust/time/certification/release/content-addressed-history GET/HEAD routes | missing PIN/provider/token/key/certificate or compromise fails new handshakes closed with no file-key/broker/plaintext fallback; listener stops and key is destroyed exactly at teardown+31 d. |
| `device-signing-ca` — non-qualified `synthetic-signing-ca-v1` | `PKG-TESTKIT`; custody through `OPS-KEYS` in domain/token `device-signing`; `SVC-VAL` is read-only verifier | `CA-31` | one non-rotating run root with template-specific validity through maximum synthetic leaf/CRL verification expiry and never later than teardown+31 d/maximum 61 d; each device leaf and all issuance are capped by teardown/root and maximum 30 d | testkit revokes/publishes CRL; validator cannot mint its own validation chain; reseed in a new run invalidates/reissues synthetic leaves. |
| `supply-chain-tool-signer` — trusted release-gate tool image | `OPS-PLATFORM`; custody through `OPS-KEYS` in domain/token `supply-chain-tooling` | `SIGN-30` / ES256 through the typed broker and Cosign | one `CURRENT` through teardown/no in-run replacement; public history retained indefinitely; authenticated signing time is exact predicate `activated_at` | only `RELEASE_SUPPLY_CHAIN_TOOL_IMAGE` after clean independent rebuild, review and two-distinct-role approval may be signed under the exact machine-profile DSSE/predicate contract. Generated fixture keys are test-only and cannot activate a release trust lock; wrong source/review/internal digest, time/key interval or revoked key blocks release use. |
| `release-manifest-signer` — `.test` minimum/blocked/rollback policy | `OPS-PLATFORM`; domain/token `release` | `SIGN-30` / ES256 | one `CURRENT` through teardown/no in-run replacement; public history retained indefinitely | revoke blocks install/upgrade and fails the run closed; no in-run replacement. |
| `release-provenance-signer` — Cosign/in-toto/DSSE candidate, SBOM, provenance and acyclic evidence-index release binding | `OPS-PLATFORM`; domain/token `release-provenance` | `SIGN-30` | one `CURRENT` through teardown/no in-run replacement; public history retained indefinitely | digest-bound one-shot signing only; revoked key/unapproved digest fails the run closed and blocks promotion. |
| `android-synthetic-apk-signer` | `OPS-PLATFORM`; domain/token `android-distribution` | `SIGN-30` through one-shot `apksigner` | exactly one identity/run and no rotation; public history retained indefinitely | compromise invalidates the run; destroy and reseed only in a new run/application ID. Never a Play signing/upload key. |
| `ios-synthetic-app-signer` | `OPS-PLATFORM`; domain `ios-distribution`, qualified macOS runner Keychain | `IOS-NATIVE` | Apple-issued development/ad-hoc profile lifetime; public release history retained indefinitely | revoke/clean runner identity and rebuild physical lane; no SoftHSM, App Store or production-key substitution. |
| `transparency-log-signer`; `transparency-log-c2sp-note-signer` | `SVC-TLOG`; same exact workload/access boundary in domain/token `transparency-log`, but two distinct logical keys/private objects | project `SIGN-30`/ES256 JWS; external C2SP signed-note type `0x02` P-256/SHA-256 | one `CURRENT` each through teardown/no in-run replacement; public histories retained indefinitely; external key name/key ID/version resolve from exact trust projection at `integrated_at` | key reuse, wrong C2SP name/type/key ID/version or direct application PKCS#11 access rejects; revoke stops checkpoint publication and fails the run closed. |
| `witness-release-operator`, `witness-independent-review`, `witness-audit` plus paired `*-c2sp` keys | architecture component `SVC-WIT`; three distinct identities, policies, control domains, admin roles and domain/token/broker processes; exactly two distinct logical keys/private objects inside each domain | project `SIGN-30`/ES256 JWS plus external `C2SP-30`/Ed25519 `CKM_EDDSA` type `0x04` | one `CURRENT` per key/domain through teardown/no in-run replacement; public histories retained indefinitely; external key name/key ID/version resolve at `witnessed_at` | cross-key/domain/policy/PIN/admin reuse or revoked external/project key removes the vote; fewer than two valid distinct domains blocks release. |
| `audit-dsse-signer` — protected operational/security audit batch | `OPS-OBS`; domain/token `operations-audit` | `SIGN-30` / ES256 | one `CURRENT` through teardown/no in-run replacement; public history through maximum 180-day batch expiry | revoke stops signed batch closure and fails the run closed; unsigned batch rejects. |
| `evidence-dsse-signer` — `synthetic-evidence-v1` object/result and separately authorized implementation-index signature | `OPS-EVIDENCE`; domain/token `evidence` | `SIGN-30` / ES256; DSSE PAE separates payload types | one `CURRENT` through teardown/no in-run replacement; public history through maximum 180-day object expiry | exact artefact-ID/payloadType binding applies; revoke blocks signing and fails the run closed, with no replacement re-signing. |

`EVIDENCE_FINAL_REVIEW_VERDICT_DSSE` умишлено не е в този run catalogue.
В първата pre-activation фаза на `.50`, след резервиране на fresh `run_id` и
horizon, caller-ът pin-ва out of band exact three-row reviewer trust set;
всеки scope използва distinct external Ed25519 private key и public
institutional-role ID. Преди bootstrap signing всеки key подписва exact
five-minute one-use JCS challenge за същия
`run_id`/`reserved_run_start`/`reserved_expires_at`/trust-set/scope; отделното
proof `expires_at` затваря five-minute interval-а. Bootstrap signing, trigger
installation, nonce consumption, activation и context-lock write завършват
strictly преди всички proof expiry стойности.
Private keys не влизат в `OPS-KEYS`, Compose, Git,
manager runtime или run key history. След teardown verifier-ът приема една
signature само ако DSSE `keyid` е SHA-256 на matching caller-pinned SPKI и
отхвърля `evidence-dsse-signer` и всеки друг catalog key.

The separate `synthetic-device-signing-v1` wallet-key renewal drill does not
rotate an online `SIGN-30` signer. A fresh target key/CSR/leaf is staged
non-selectably. The wallet blocks new signing and waits at most 120 seconds for
predecessor operations to become terminal; a remaining ambiguous/nonterminal
operation aborts, keeps the predecessor active, destroys the staged key and
durably emits an orphan-certificate revocation command. Otherwise one local
atomic transaction selects exactly one successor handle, makes predecessor
terminal and writes its certificate-revocation outbox. The predecessor handle
is destroyed/verified absent before successor signing. `PKG-TESTKIT`
idempotently revokes predecessor or orphan certificate and publishes a fresh
CRL within 15 minutes; cutover completion/evidence waits for that CRL. There is
no selectable-handle/private-operation overlap. Certificate status converges
within 15 minutes: a verifier may temporarily use only its prior unexpired
cache, then the fresh CRL makes the predecessor `INVALID_REVOKED`. Because
Baseline B-B has no trusted timestamp, no pre-revocation signing time is
inferred. Crash recovery is predecessor-only before commit and successor-only after it,
with durable key-deletion/revocation-outbox replay.

### Executable artefact bindings

The machine profile's `artefact_key_bindings` is the allowlist used at runtime.
An artefact producer requests its stable artefact ID, never an arbitrary key ID;
the broker resolves the exact key, operation, class, owner and domain below. A
missing, extra, unknown or mismatched binding is an admission error. `ROOT`,
`CREDENTIAL`, `STATUS`, `PROJECTION`, `TRUSTED_TIME`, `CONTROL`, `IDENTITY`,
`TRUST_BOOTSTRAP` and `EVIDENCE` bindings retain public verification/trust
material through the maximum expiry of every referencing artefact. `RELEASE`
bindings retain it indefinitely. The ABCA MAC is the only secret verification binding and its old
secret is verify-only through association expiry, bounded to 24 hours.

| Artefact ID | Exact key ID |
|---|---|
| `ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE` | `wp-wua-root-ca` |
| `CREDENTIAL_WIA_JWT`; `CREDENTIAL_KA_JWT` | `wp-wia-signer`; `wp-ka-signer` |
| `ROOT_PID_MDOC_IACA_CERTIFICATE`; `ROOT_PID_SD_JWT_CA_CERTIFICATE`; `CREDENTIAL_PID_MDOC_ISSUER_AUTH`; `CREDENTIAL_PID_SD_JWT_VC` | `pid-mdoc-iaca`; `pid-jwt-root-ca`; `pid-mdoc-document-signer`; `pid-sd-jwt-signer` |
| `CONTROL_PID_PAIR_ACTIVATION_RECEIPT`; `CONTROL_PROOF_OF_AGE_DERIVATION_GRANT` | `pid-activation-receipt-signer`; `pid-poa-grant-signer` |
| `ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE`; `CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH` | `poa-mdoc-iaca`; `poa-mdoc-document-signer` |
| `ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE`; `STATUS_WIA_TOKEN_STATUS_LIST_JWT`; `STATUS_KA_TOKEN_STATUS_LIST_JWT`; `STATUS_PID_TOKEN_STATUS_LIST_JWT`; `STATUS_PID_PAIR_SNAPSHOT`; `STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT` | `status-root-ca`; `wia-status-signer`; `ka-status-signer`; `pid-status-signer`; `pid-status-signer`; `poa-status-signer` |
| `ROOT_RP_ACCESS_CA_CERTIFICATE`; `STATUS_RP_ACCESS_CRL` | `rp-access-ca`; `rp-access-ca` |
| `PROJECTION_RP_REGISTRY`; `PROJECTION_TRUST`; `TRUST_SYNTHETIC_RUN_BOOTSTRAP` | `rp-projection-signer`; `trust-projection-signer`; `synthetic-run-bootstrap-signer` |
| `CONTROL_REMOTE_VERIFIER_JAR_REQUEST`; `TRUSTED_TIME_SIGNED_ANCHOR`; `CONTROL_TRUSTED_TIME_REFRESH_PROOF` | `verifier-request-signer`; `trusted-time-signer`; `trusted-time-signer` |
| `ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE`; `STATUS_SYNTHETIC_DEVICE_SIGNING_CRL` | `device-signing-ca`; `device-signing-ca` |
| `RELEASE_SUPPLY_CHAIN_TOOL_IMAGE` | `supply-chain-tool-signer` |
| `RELEASE_SIGNED_MANIFEST`; `RELEASE_SBOM_AND_PROVENANCE_DSSE`; `RELEASE_EVIDENCE_INDEX_BINDING_DSSE`; `RELEASE_ANDROID_SYNTHETIC_APK`; `RELEASE_IOS_SYNTHETIC_APP` | `release-manifest-signer`; `release-provenance-signer`; `release-provenance-signer`; `android-synthetic-apk-signer`; `ios-synthetic-app-signer` |
| `RELEASE_TRANSPARENCY_CHECKPOINT` | `transparency-log-signer` |
| `RELEASE_WITNESS_OPERATOR_COSIGNATURE`; `RELEASE_WITNESS_INDEPENDENT_REVIEW_COSIGNATURE`; `RELEASE_WITNESS_AUDIT_COSIGNATURE` | `witness-release-operator`; `witness-independent-review`; `witness-audit` |
| `RELEASE_EXTERNAL_C2SP_CHECKPOINT_NOTE` | `transparency-log-c2sp-note-signer` |
| `RELEASE_EXTERNAL_WITNESS_OPERATOR_C2SP_COSIGNATURE`; `RELEASE_EXTERNAL_WITNESS_INDEPENDENT_REVIEW_C2SP_COSIGNATURE`; `RELEASE_EXTERNAL_WITNESS_AUDIT_C2SP_COSIGNATURE` | `witness-release-operator-c2sp`; `witness-independent-review-c2sp`; `witness-audit-c2sp` |
| `EVIDENCE_SYNTHETIC_RESULT_DSSE`; `EVIDENCE_IMPLEMENTATION_INDEX_DSSE`; `EVIDENCE_OPERATIONAL_AUDIT_DSSE` | `evidence-dsse-signer`; `evidence-dsse-signer`; `audit-dsse-signer` |
| `EVIDENCE_FINAL_REVIEW_VERDICT_DSSE` | exact caller-pinned external `PRIVACY`/`SECURITY`/`TECHNICAL` Ed25519 scope key; never an `OPS-KEYS` key |
| `IDENTITY_WORKFORCE_OIDC_TOKEN`; `IDENTITY_WALLET_PROVIDER_OIDC_TOKEN`; `IDENTITY_PID_PROVIDER_OIDC_TOKEN` | `workforce-realm-signer`; `wallet-provider-realm-signer`; `pid-provider-realm-signer` |
| `CONTROL_PID_PROVIDER_ABCA_ASSOCIATION_REFERENCE` | `pid-provider-abca-mac` |
| `ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE` | `spire-upstream-ca` |

`STATUS_PID_PAIR_SNAPSHOT` is verified against its authenticated `issued_at`;
`CONTROL_TRUSTED_TIME_REFRESH_PROOF` against its authenticated `server_time`;
`RELEASE_TRANSPARENCY_CHECKPOINT` against project-JWS `integrated_at`; and each
project `RELEASE_WITNESS_*_COSIGNATURE` against project-JWS `witnessed_at`.
The external checkpoint key/version is resolved at that same `integrated_at`;
each external Ed25519 witness key/version and parsed C2SP timestamp is resolved
at and must equal its paired project-JWS `witnessed_at`. These fields
must be inside the exact binding artefact, not copied from HTTP metadata or an
external unchecked object. The trusted-time proof additionally binds the fresh
client challenge and exact current-anchor sequence/digest. A
`RETIRED_VALIDATION_ONLY` version cannot produce any of these objects;
verification uses it only under the interval/freshness rule above.

The three witnesses share only the architectural component label `SVC-WIT`.
They do not share an authorization boundary:

| Witness domain | Project JWS key | External C2SP key | Exact workload identity | Access policy | Control domain | Admin role |
|---|---|---|---|---|---|---|
| `release-operator` | `witness-release-operator` | `witness-release-operator-c2sp` | `spiffe://bg-open-wallet.test/witness/release-operator` | `WITNESS_RELEASE_OPERATOR_EXACT_PROJECT_JWS_AND_C2SP_ARTEFACT_SIGN_ONLY` | `RELEASE_OPERATOR_CONTROL` | `WITNESS_RELEASE_OPERATOR_ADMIN` |
| `independent-review` | `witness-independent-review` | `witness-independent-review-c2sp` | `spiffe://bg-open-wallet.test/witness/independent-review` | `WITNESS_INDEPENDENT_REVIEW_EXACT_PROJECT_JWS_AND_C2SP_ARTEFACT_SIGN_ONLY` | `INDEPENDENT_REVIEW_CONTROL` | `WITNESS_INDEPENDENT_REVIEW_ADMIN` |
| `audit` | `witness-audit` | `witness-audit-c2sp` | `spiffe://bg-open-wallet.test/witness/audit` | `WITNESS_AUDIT_EXACT_PROJECT_JWS_AND_C2SP_ARTEFACT_SIGN_ONLY` | `AUDIT_CONTROL` | `WITNESS_AUDIT_ADMIN` |

Every domain has exactly two distinct logical keys/private objects. All
workload, access-policy, control-domain and admin-role columns contain three
distinct values. No key, role, policy, SPIFFE ID, broker namespace, token
directory, token PIN or administrative credential may be reused across domains.
The synthetic control plane declares these three scoped witness-admin roles as
mutually exclusive with separate credentials; they do not replace the
`MAKER`/`CHECKER` quorum for ordinary key lifecycle actions.
The release gate rejects a shared value or fewer than two valid cosignatures;
calling all three workloads `SVC-WIT` does not establish operational
independence and must never be used as the authorization subject.

Active symmetric and ephemeral encryption objects follow the same isolation and
no-backup rule:

| Key ID / purpose | Owner and isolated token/domain | Primitive | Lifetime / rotation overlap | Destruction and recovery |
|---|---|---|---|---|
| `syn-openbao-seal` — synthetic OpenBao seal | manager-owned minimized initializer plus pinned OpenBao plugin; exact `openbao-seal` token only | `AEAD-30`; run-scoped 256-bit OS-CSPRNG token PIN via read-only `0600` tmpfs Compose secret | 30 d / rotate at 7 d / explicit old-key decrypt-only overlap of at most 60 min; plugin only auto-unseal/wrapping | destroy PIN/token after verified rewrap/teardown. Missing, wrong or lost PIN fails closed and rebuilds the whole run with new ID/keys/bootstrap; never restore/export/fallback. |
| exact `syn-data-*` envelope rows — active store encryption | one concrete owner and isolated domain per row: `wallet-provider→SVC-WP`, `pid-issuer→SVC-PID`, `attestation-issuer→SVC-ATTEST`, `verifier→SVC-VERIFIER`, `rp-registry→SVC-RPREG`, `status→SVC-STATUS`, `trust→SVC-TRUST`, `validation→SVC-VAL`, `incident→SVC-INCIDENT`, `rp-access-ca→ADP-RP-ACCESS-CA`, `support→ADP-SUPPORT`, `incident-notification→ADP-INCIDENT-NOTIF`, `testkit→PKG-TESTKIT`, `iam→OPS-IAM`, `platform→OPS-PLATFORM`, `observability→OPS-OBS`; each uses its correspondingly named `*-data` token/domain | `AEAD-30` | 30 d / rotate at 7 d / explicit old-key decrypt-only overlap of at most 24 h | destroy old key after authorised data rewrap. Loss rebuilds and reseeds only the named synthetic domain; cross-domain owner selection, plaintext and provider fallback are prohibited. |
| `syn-pid-transient-{transaction}`; `syn-attestation-transient-{transaction}` — PID or PoA transient-result encryption | respectively `SVC-PID`/`pid-transient` and `SVC-ATTEST`/`attestation-transient` | `RECORD-AEAD` | maximum 15 min; fresh key and nonce per transaction, with no rotation or reuse | destroy on committed consume, expiry or failure cleanup. Loss terminates only the exact transaction and requires safe reissuance. |
| `syn-verifier-transient-{transaction}` — raw wallet-response encryption | `SVC-VERIFIER`; domain/token `verifier-transient` | `RECORD-AEAD` | maximum 15 min; fresh key and nonce per transaction, with no rotation or reuse | destroy on committed parse/final result or expiry. Loss terminates the presentation. |
| `syn-verifier-response-ecdh-{transaction}` — OpenID4VP response decryption | `SVC-VERIFIER`; domain/token `verifier-response` | `EPHEMERAL-P256`/ECDH-ES deriving the selected allowlisted content key: 256 bits for A256GCM or 128 bits for A128GCM; project wallet prefers A256GCM | maximum 15 min; first ciphertext-digest binding atomic; same digest may retry until final CAS, different digest rejects | destroy on final compare-and-swap or expiry. Only public JWK leaves the boundary; wrong/unadvertised `enc` or CEK size rejects; loss terminates the transaction. |
| `syn-selfcare-session-{session}` — holder/self-care session encryption | `SVC-WP`; domain/token `holder-selfcare` | `RECORD-AEAD` | maximum 15 min; fresh key and nonce per session, with no rotation or reuse | destroy on logout or expiry. Loss ends the session without account-state mutation. |
| `syn-{notification,rights,dpa,support,incident}-handoff-{request}` — purpose-separated synthetic hand-off payload encryption | exact custody is respectively `PKG-TESTKIT`, `PKG-TESTKIT`, `PKG-TESTKIT`, `ADP-SUPPORT`, `ADP-INCIDENT-NOTIF`; five separate `*-handoff` token/domains | `RECORD-AEAD` | maximum 24 h; fresh key and nonce per request, with no rotation, reuse or cross-type access | destroy on delivery deletion or expiry. Loss fails only that hand-off closed; no plaintext or other-owner retry. |
| `syn-ops-audit-{batch}` — protected audit-batch encryption | `OPS-OBS`; domain/token `operations-audit` | `RECORD-AEAD` | maximum 180 d; fresh key and nonce per batch, with no rotation or reuse | destroy on expiry or approved deletion. Loss is an evidence finding, never plaintext fallback. |
| `syn-evidence-object-{object}` — synthetic evidence-object encryption and crypto-erasure | `OPS-EVIDENCE`; domain/token `evidence` | `RECORD-AEAD` | maximum 180 d; fresh key and nonce per object, with no rotation or reuse | destroy on expiry or approved crypto-erasure. Loss makes the object unavailable and never extends retention. |

### Runtime inventory projection

The catalogue and runtime inventory are two representations of the same keys,
not independent ledgers. Each runtime record contains exactly, and only,
`logical_key_id`, `key_version_id`, `source_catalogue`, `source_reference`, `purpose`, `key_class`,
`algorithm`, `service_owner`, `domain`, `boundary`, `created_at`, `expires_at`,
`status` and `replacement_key_version_id`. The same ordered schema is declared by the
synthetic control plane and the key-management profile.

| Runtime field | Derivation |
|---|---|
| `source_catalogue` / `source_reference` | `KEY_CATALOG` plus the exact static `key_id`, or `SYMMETRIC_AND_EPHEMERAL_CATALOG` plus the exact `key_id_pattern` |
| `logical_key_id` | static catalogue `key_id`, or a validated single instantiation of the recorded pattern |
| `key_version_id` | asymmetric: `logical_key_id + "." + base64url(SHA-256(exact SPKI DER))`; symmetric: the same prefix plus base64url of exactly 16 fresh OS-CSPRNG octets |
| `purpose` / `key_class` | copied exactly from that source row |
| `algorithm` | resolved from `classes[key_class].algorithm`; callers cannot override it |
| `service_owner` | exact concrete static or pattern-row owner; runtime owner selectors are prohibited |
| `domain` | exact static domain or one member of the pattern row's declared `domains` list |
| `boundary` | native class boundary only for `ios-synthetic-app-signer`; pinned OpenBao plugin plus exact seal token only for `syn-openbao-seal`; pinned Nginx/OpenSSL3 PKCS#11 provider plus isolated single-key `transport-tls-edge` token only for `transport-tls-edge-signer`; otherwise exact typed `OPS-KEYS` broker namespace plus the domain's isolated non-seal SoftHSM token |
| `created_at`, `expires_at`, `status`, `replacement_key_version_id` | runtime-assigned lifecycle fields; initial replacement is the explicit `NONE` literal, never an omitted field |

Static rows must contain exactly `key_id`, `purpose`, `key_class`,
`service_owner` and `domain`. Pattern rows must contain at least the corresponding
`key_id_pattern`, `purpose`, `key_class` and `service_owner`, and exactly one of
`domain` or `domains`. The declared class, concrete owner and domain sets must be
the exact projection used by the catalogues. Unknown source references,
owner/domain mismatch, missing or extra inventory fields, and an undeclared
class/owner/domain all fail closed before any cryptographic operation.
Every application-data, transient and hand-off pattern names one concrete
owner and one domain in the source row. A caller cannot choose or substitute
an owner at runtime; notification, rights and DPA `.test` sink custody belongs
to `PKG-TESTKIT`, support to `ADP-SUPPORT`, and incident dispatch to
`ADP-INCIDENT-NOTIF`. The future-only `ADP-NOTIF` has no active key permission.

The catalogue deliberately excludes wallet credential/device keys, PoA mdoc
DeviceKeys, EDeviceKey/EReaderKey session keys and the RP ReaderAuth leaf private
key: those are generated and used in the declared mobile/device boundary, not
by `OPS-KEYS`. The deterministic iOS simulator `.app.tar` makes no
platform-signing claim; the
physical synthetic lane uses an Apple development/ad-hoc identity only in the
qualified macOS runner Keychain. QES/QTSP, Play, App Store/TestFlight, public
edge and real national/production CA keys are absent from this provider. Every
broker-managed listed domain is one SoftHSM token; multiple keys in one domain
remain distinct objects and purpose policies, while no token is shared across
domains. The `ios-distribution` Keychain exception remains a separate native
boundary and is not represented as a SoftHSM token.

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-035` | read | `OPS-IAM` | `001`–`005` | unknown/unauthorised workload or operator blocks the operation |
| `CTR-036` | bidirectional | key-bearing components and `EXT-HSM-KMS` | `001`–`005` | wrong purpose, quorum failure, disabled key or provider outage fails closed |
| `CTR-037` | publish | `OPS-OBS` | `003`–`005` | audit delivery loss is visible; secret/key material is never logged |

Public trust/status publication is an explicit consuming flow, not an automatic
side effect of key creation.

## State, data and trust

Private key material remains inside its approved cryptographic boundary. Stored
metadata includes key ID/purpose, algorithm, owner, assurance profile, lifecycle,
policy and evidence references. Secret values never enter logs or evidence.

The signed asymmetric key-history state machine is `CURRENT`, optional
prepublished `NEXT`, `RETIRED_VALIDATION_ONLY`, or `REVOKED`; runtime custody
may subsequently destroy the private object without deleting the history row.
A producer may use only `CURRENT`. Only `trust-projection-signer` executes one
explicit drill: initial projection sequence zero at run start already contains
`NEXT`; every accepted pre-cutover head preserves it, and the exact
run-start+24h atomic chain-preserving sequence activates it, closes the prior
signing interval with zero overlap and leaves a non-zero successor interval
before teardown. Every
other online signer has one `CURRENT` through teardown and no in-run
replacement; compromise/unplanned expiry revokes and invalidates the run. A
verifier may use `RETIRED_VALIDATION_ONLY` only when
the exact authenticated time selected for that artefact is inside the key
version's inclusive `signing_not_before` and exclusive `signing_not_after`, and
the artefact is independently fresh/valid. `NEXT`, `REVOKED`, unknown or
outside-interval material rejects. `REVOKED` denies every private operation
immediately. Destruction of a private object does not delete its separately
published verification material: ordinary history remains through maximum
referenced-artefact expiry and release history remains indefinitely. Historical
verification never re-enables private use or makes a revoked artefact current.

## Security, privacy and failure handling

Wrong purpose/audience, unauthorized caller, token/domain mismatch, algorithm
or operation mismatch, quorum failure, key disabled, nonce reuse, rate/usage
breach, provider outage and key-version/sequence rollback fail closed. Unknown
key IDs are never generated on demand. A caller cannot select token, algorithm
or fallback. A synthetic token/provider identifier in a production manifest is
a startup/admission failure.

## Deployment and operations

Routine operations are workload-authorised by exact caller/purpose/input schema
and budget. Create, activate, rotate and revoke require `MAKER` plus a distinct
`CHECKER`; destruction requires `KEY_CUSTODIAN` plus a distinct `CHECKER`. The
auditor is read-only and no superadmin role exists. The manager owns
bootstrap/teardown but cannot turn a failed private operation into success.

There is intentionally no private-key recovery in the active synthetic
profile. Scheduled replacement applies only to the explicitly listed symmetric
AEAD/MAC rows; asymmetric online signers follow the one-current exception above.
Loss/restore mismatch fails closed and reseeds
the whole affected domain from the signed non-secret manifest. Certified HSM selection,
production partitions, offline roots, escrow/backup, quorum ceremonies,
continuity and attested destruction are separate Q-25 production admission and
must not reuse synthetic tokens, keys or evidence.

## Verification and traceability

Tests enumerate every catalogue row and reject a missing/extra key or required
metadata field, a non-derivable runtime projection, shared token directory,
sequence rollback and provider outage. Mutation tests swap valid-looking
artefact signers, duplicate witness boundaries, shorten public-history
retention, introduce unknown classes/owners/domains, broker-bind the direct
transport edge, grant a non-edge key a direct-PKCS#11 boundary and create
ambiguous or overlong decrypt overlap; every case must fail with a semantic
diagnostic.
The machine-verifiable negative-oracle set is exactly
`UNBOUND_OR_MISMATCHED_ARTEFACT_KEY_REFERENCE_REJECTED`,
`UNKNOWN_KEY_CLASS_OWNER_OR_DOMAIN_REJECTED`,
`TRANSPORT_TLS_EDGE_BROKER_BOUNDARY_OR_NON_EDGE_DIRECT_PKCS11_BOUNDARY_REJECTED`,
`SHARED_WITNESS_IDENTITY_POLICY_CONTROL_OR_ADMIN_DOMAIN_REJECTED`,
`VERIFICATION_MATERIAL_REMOVED_BEFORE_MAX_REFERENCED_ARTEFACT_EXPIRY_REJECTED`,
`RELEASE_VERIFICATION_HISTORY_DELETION_REJECTED`,
`STABLE_ARTEFACT_ID_USED_AS_JOSE_KID_REJECTED`,
`UNKNOWN_NOT_PREPUBLISHED_OR_NON_CURRENT_SIGNING_KEY_VERSION_REJECTED`,
`WRONG_ARTEFACT_ID_AND_DSSE_PAYLOAD_TYPE_PAIR_REJECTED`,
`BOOTSTRAP_SPKI_DIGEST_SIGNATURE_OR_RELEASE_BINDING_MISMATCH_REJECTED`,
`RUNTIME_INVENTORY_PROJECTION_DRIFT_REJECTED`,
`AMBIGUOUS_OR_EXCESS_DECRYPT_OVERLAP_REJECTED`,
`PLAINTEXT_OR_PRIVATE_EXPORT_REJECTED`,
`WRONG_CALLER_PURPOSE_DOMAIN_OR_TOKEN_REJECTED`,
`DUPLICATE_PUBLIC_KEY_ACROSS_PURPOSES_REJECTED`,
`DETERMINISTIC_RUNTIME_KEY_MATERIAL_REJECTED`,
`AES_GCM_NONCE_REUSE_REJECTED`,
`DISABLED_EXPIRED_REVOKED_OR_DESTROYED_KEY_REJECTED`,
`ROTATION_WITHOUT_DISTINCT_APPROVAL_REJECTED`,
`OLD_KEY_SIGNING_AFTER_CUTOVER_REJECTED`,
`DECRYPT_AFTER_BOUNDED_OVERLAP_REJECTED`,
`RESTORE_OR_PROVIDER_FALLBACK_REJECTED`,
`DIRECT_APPLICATION_OR_WRAPPER_PKCS11_ACCESS_REJECTED`,
`OPENBAO_PLUGIN_GENERAL_SIGNING_ROUTE_REJECTED`,
`SEAL_INITIALIZER_OR_PLUGIN_TOKEN_PARTITION_ESCAPE_REJECTED`,
`SEAL_PIN_PERSISTENCE_EXPOSURE_OR_NON_0600_TMPFS_DELIVERY_REJECTED`,
`MISSING_WRONG_OR_LOST_SEAL_PIN_REQUIRES_WHOLE_RUN_REBUILD`,
`FINAL_STATUS_TOMBSTONE_MISSING_LATE_RESIGNED_OR_NONIDENTICAL_REJECTED`,
`POST_TEARDOWN_STATUS_SIGN_ALLOCATE_ISSUE_OR_REACTIVATE_REJECTED`,
`PROJECT_EXTERNAL_C2SP_KEY_OR_PRIVATE_OBJECT_REUSE_REJECTED`,
`WRONG_C2SP_KEY_NAME_TYPE_KEY_ID_VERSION_OR_TIMESTAMP_REJECTED`,
`FEWER_THAN_TWO_VALID_WITNESS_DOMAINS_BLOCKS_RELEASE` and
`SYNTHETIC_KEY_OR_ROOT_IN_NON_SYNTHETIC_PROFILE_REJECTED`. Lifecycle tests prove
the bootstrap-authoritative run duration is strictly >24h and ≤30d; CA
validity is template-specific from exact run start through no later than the
teardown+31-day final publication horizon, maximum 61 d, with no independent
local horizon, within-run root rotation or post-teardown issuance. Trust `NEXT` is in
initial sequence zero at run start, cutover is exactly +24h with non-zero
successor interval and zero old signing overlap; every other P-256/Ed25519
online signer remains one-current/no-replacement through teardown, except the
status/trust/time exact final operations and the transport edge's narrowly
typed post-run TLS handshakes. Status root/leaves and trust/time public
key histories cover exact `run_start→teardown+31d`, maximum 61 d. Tests require
one atomically committed final status/PID/time/trust set with exact teardown
times and +31-day expiry; final bytes replay without resigning, custody is
sealed after commit and destroyed at expiry, and early shutdown retains only
the anonymous publication plane to the original horizon. The transport root
and sole edge certificate cover the same interval; the root is sealed before
run start, and the edge can do only P-256 TLS 1.3 `CertificateVerify` for the
read-only post-run static routes until listener/key destruction at +31 d. G1
materialises and self-tests the exact pin schema, stage ownership, 33-item
negative-oracle inventory and fail-closed
`UNPINNED_ACTIVE_EXECUTION_INPUT` mutation; it neither executes provider
binaries nor claims component-runtime key evidence. G2 executes only portable
semantic/model oracles with non-deployable fixtures. BGOW-001.22 resolves and
consumes the exact non-placeholder runtime pins and proves exact P-256
`CKM_ECDSA` and Ed25519 `CKM_EDDSA` key-ID/non-export sign/verify through the
typed broker, application/wrapper/ordinary-one-shot PKCS#11 exclusion and the
exact seal bootstrap exception: empty-state seal-only initialization,
cold start/same-run restart with the read-only `0600` tmpfs PIN, non-seal PIN
delivery only to exact brokers, strict plugin/broker/initializer token
partitions and whole-run rebuild on missing/wrong/lost PIN. Its component tests
also cover authenticated-time interval enforcement, maximum-expiry or
indefinite verification retention, replacement precedence of the row-specific
15-minute, 60-minute or 24-hour decrypt bound and
generate/publish/activate/revoke/destroy crash boundaries. BGOW-001.09 replays
the complete integrated startup, partition, fallback and teardown matrix,
including removal of token directories/private objects while required public
history remains. Non-synthetic startup rejects SoftHSM and every catalogue
key/root.

Primary coverage: `SEC-001`, `SRV-014`, `SRV-030`, `ACC-038`, `ACC-058`, `J-22` and
`CTR-036`.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: provider, algorithm, purpose, token/domain,
  lifetime, overlap, revocation, destruction and no-recovery behavior are fixed
  by `synthetic-key-management-v1`, its `synthetic-key-provider-v1` selection
  and the catalogue above.
- `OPEN` only for Q-25 production admission: certified HSM model/assurance,
  partitions, production key hierarchy, custodians, offline/online root
  ceremonies, backup/continuity and destruction attestation.
- Risk: an apparently available software/provider fallback can violate the
  component assurance profile; fallback remains prohibited unless explicit.

## Upstream references

- [Trust-provider signer HSM/EJBCA reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustprovider-signer-java)

This upstream service is a development reference, not the selected national HSM,
KMS, CA or assurance profile.
