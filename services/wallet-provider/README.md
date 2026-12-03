# Wallet Provider

This module is the active `SVC-WP` control plane for the synthetic profile. It
implements direct `CTR-001` account/unit activation and per-issuance WIA/KA.
`CTR-025` remains an immediate no-route; this module does not create a Wallet
Unit Service process, database, credential, queue, journal, or state.

It also implements the PostgreSQL-backed terminal lifecycle aggregate. `PROJECT_LOCAL_HOLD` is
kept outside `UnitState`: authenticated user holds and evidence-based risk
holds are different command types, records, and provenance fields. Terminal
revocation atomically commits the unit state, every unexpired WIA/KA invalidation, the
complete associated unexpired PoA cascade expectation, and the synthetic
notification outbox in `wp_lifecycle_state` and materialized
`wp_lifecycle_outbox` rows. An incomplete staged outbox
does not publish the unit transition; an incomplete downstream cascade stays
pending and retryable after the terminal commit.

Completion accepts only MAC-authenticated, durably recorded downstream
receipts; a caller cannot acknowledge the expected collections itself.
Successor admission requires an active project hold, independent authentication,
complete predecessor terminalization, a new unit and device, a fresh recovery
credential, and an authenticated bootstrap receipt for fresh WIA/KA,
account-approved keys/attestations and issuer-driven PID reissuance. The replacement command has no
private-key, wallet credential, history, subject-mapping, or application-backup
input, removing the restoration hazard from the API rather than filtering it
after receipt. Notification delivery is bound to the exact
`https://mailbox.bg-open-wallet.test` authority and a run-scoped opaque
destination; its durable retry queue is deleted after delivery and remains
independent from revocation.

## Ownership and interfaces

The Wallet Provider owns the opaque account/unit association, activation state,
trusted issuer-nonce receipts, one-process WIA state, per-KA key use, and status
references. The public Ktor routes include bootstrap, activation, issuance and
lifecycle challenge/hold/revocation/status operations, plus liveness and
readiness. Internal issuer-nonce and lifecycle-receipt callbacks require an HMAC made with a
deployment secret. Lifecycle-obligation calls instead require detached ES256 proof by a configured
workload credential whose server-side authorization fixes the workload ID, audience, capability,
account and unit. A credential for one account/unit therefore cannot address a second account/unit,
and caller-supplied identity or role values do not grant authority. The obligation surface durably
acquires canonical PoA associations, opaque certificate handles and evidence-based risk holds from
their later producers; it does not implement those producers. PoA associations and certificate
handles are refused with the typed `UNIT_TERMINAL` result after terminal commitment; the service
never accepts a late obligation that the committed terminal operation would not track. Issuance
uses the same lifecycle-owned gate before nonce consumption or signing, and WIA/KA status-source
registration is one atomic append protected by that gate. JDBC lifecycle commits also update the
matching `wp_unit` state in the same transaction, so repository reads cannot retain `OPERATIONAL`
after terminal commitment. The only obligation append points are WIA/KA status-source registration,
PoA association registration and opaque certificate-handle registration; each uses the shared
lifecycle terminal guard. Callers
cannot select the notification destination, set
receipt identifiers or set nonce times. The `Main` application installs the durable notification
worker and its fixed synthetic-mailbox HTTP sink.
The workload-proof audience is anchored to the Wallet Provider recipient
`https://wallet-provider.bg-open-wallet.test`, as well as being bound into the signature; a
credential configured with any other audience is rejected rather than redefining the recipient.
Issuance requires the service-minted, 15-minute unit session and accepts only
handles for keys previously authenticated by signed `CTR-043` device evidence.

## Closed caller-controlled surface

Every route rejects query/path parameters and application headers outside its
exact allowlist. JSON objects reject duplicate, missing, incorrectly typed and
unknown members, including caller assertions such as `nonce`, `client_id`,
`target_jwk`, `issued_at` and `expires_at` outside their declared source.
Every POST route requires the `application/json` media type (parameters are
allowed); an absent, malformed or different type returns a stable HTTP 415
response before business logic. The declaration parser implements the RFC 9110
`media-type = type "/" subtype parameters` shape with ASCII `token` type,
subtype and parameter names, and token or `quoted-string` parameter values.
Quoted content accepts `qdtext` and valid backslash `quoted-pair` escapes, so a
comma inside a quoted parameter is data; separators, trailing semicolons,
missing names/values, unterminated quotes and stray commas do not match the
grammar. Type and subtype comparison is case-insensitive, and unknown, quoted,
empty-quoted and multiple well-formed parameters are accepted. Health routes
deliberately accept no body, and any non-empty body returns the stable
`WUA_HEALTH_REQUEST_REJECTED` HTTP 400 response rather than entering
liveness/readiness evaluation.

| Route | Caller-carried values | Establishment |
|---|---|---|
| `GET /livez`, `GET /readyz` | no body or application parameter | all asserted application values reject; the response is server-produced |
| `POST /v1/bootstrap` | empty initial object; a retry may echo `attempt_id,binding_secret` | the server mints both; retry verifies the secret against its stored hash |
| `POST /v1/bootstrap/activate` | exact `attempt_id,binding_secret,client_data_json,attestation_object,device_evidence,device_evidence_signature` | attempt/secret match server state; WebAuthn values match the server challenge and fixed RP/origin/policy; device values verify under the configured adapter public key and match the stored unit/challenge |
| `POST /internal/v1/issuer-nonces` | timestamp/signature headers and exact account/unit/session/kind/issuer/nonce/maximum-validity body | exact bytes and timestamp verify under the deployment HMAC; account matches the stored unit; session is server-minted and live; kind maps to one configured issuer; receipt/times are server-minted |
| `POST /v1/issuance` | bearer plus exact `kind,nonce_receipt_id,target_key_handles` and optional prior `process_id` | bearer hash resolves one live server session; receipt resolves one bound nonce; the first process ID is server-minted and only its exact stored value is accepted for PID format two; key handles resolve only signed device-evidence keys |
| `POST /internal/v1/lifecycle-poa-associations` | exact unit, WIA, KA and canonical ordered PoA status references signed by the configured PoA-producer workload credential | workload proof and server-side capability/account/unit binding precede mutation; the WIA/KA sources must already belong to the unit; partial, duplicate-binding, conflicting or post-terminal associations reject before state |
| `POST /internal/v1/lifecycle-certificate-handles` | unit and opaque certificate handle signed by the configured certificate-producer workload credential | workload proof and server-side capability/account/unit binding precede mutation; the unit must be non-terminal and only the opaque handle enters the terminal revocation set |
| `POST /internal/v1/lifecycle-risk-holds` | unit, evidence reference and assessing authority signed by the configured risk workload credential | workload proof and server-side capability/account/unit binding precede mutation; creates only the separate evidence-based hold record, reports no accepted user request and leaves ARF unit state unchanged |
| `POST /internal/v1/lifecycle-notifications/status` | revocation command ID signed by the configured notification-status workload credential | the command resolves its account/unit server-side before exact workload capability binding; observes delivery independently of the immutable revocation result and cannot trigger delivery or select a destination |
| `POST /v1/wus` | any value | rejected before call or state |

Transport framing is consumed only by Ktor's bounded HTTP parser and never
becomes application state or an attestation claim. Unmatched methods and paths
have no handler.

Every minted bootstrap binds attempt, binding-secret hash, account, unit, both
challenges, issue/expiry and disposition. Every session binds account, unit,
session handle, bearer hash, WebAuthn credential, signed device-key set, state,
issue time and expiry. Every nonce receipt binds receipt ID, account, unit,
session, issuance kind, configured expected issuer, exact nonce, issue/expiry,
maximum credential validity and one-use disposition. Every issuance process
binds its server-minted ID to account, unit, session, issuer, permitted kind
sequence, WIA, used keys and completed kinds. WIA/KA records additionally bind
wire bytes, issue/expiry, status class/index/horizon; KA binds the exact nonce
and ordered target public keys.

### Mobile credential attestations

The authenticated `/v1/unit/credential-attestations/wallet-instance` route accepts
the enrolled unit PoP key. Enrolling a fresh WIA key requires its possession
proof (`proof_jwt` or `key_proof`) and `unit_authorization_proof`, an ES256 JWS
signed by the enrolled unit key. The co-signature uses
`typ=bgow-wallet-key-authorization+jwt` with `ath` (base64url SHA-256 of the live
session bearer), `iat`, `exp`, and `jkt` (the RFC 7638 thumbprint of the fresh
key). It is valid for at most 60 seconds. The unit retains up to four additional
instance keys and uses the enrolled unit key for session recovery.

The authenticated `/v1/unit/credential-attestations/key` route takes an issuer
`nonce` and an ordered array of up to 12 `keys`. Fresh holder keys need matching
`key_proofs`, verified `hardware_attestation`, or both. The ES256 proof type is
`bgow-wallet-key-proof+jwt`. Its claims are `ath` (base64url SHA-256 of the live
bearer token), `iat`, and `exp` within 60 seconds of `iat`. Holder proofs also
include the exact `nonce`. Android Key Attestation binds to SHA-256 of a compact
nonce or to the decoded bytes of an opaque nonce. Apple App Attest uses the
active session handle in the canonical client-data transcript. The Wallet
Provider evaluates verified platform evidence and issues BASIC for possession
proofs alone. The 256-key active quota counts additional holder enrollments
until their key attestation expires after 15 minutes. The provider keeps the
fingerprint of every attested holder key in its permanent reuse history.
Verified Android StrongBox evidence supports `HIGH` key storage, and hardware
enforcement of strong biometric authentication supports `HIGH` user
authentication. Android verification uses the configured Google trust roots,
verified locked boot, package and signing pins, and the bound nonce. Android
TEE can reach `ENHANCED_BASIC`. Apple possession-only proof is `BASIC`.

Deployments can configure the PID and extended issuers to sign `c_nonce`s using
`BGOW_PID_NONCE_SIGNER_{PUBLIC_KEY_X509,PRIVATE_KEY_PKCS8}` and
`BGOW_ATTEST_NONCE_SIGNER_{PUBLIC_KEY_X509,PRIVATE_KEY_PKCS8}`. The Wallet
Provider pins the corresponding P-256 keys through
`BGOW_WP_PID_NONCE_PUBLIC_KEY_X509` and `BGOW_WP_ATTEST_NONCE_PUBLIC_KEY_X509`.
Use the same `BGOW_PID_PUBLIC_ORIGIN` configured on PID Provider. Set
`BGOW_WP_ATTEST_NONCE_ISSUER` when the extended issuer uses a different HTTPS origin.
It verifies the issuer and expiry and consumes each issuer's `jti` once when
committing the Key Attestation. Setting `BGOW_WP_INTERNAL_BASE_URL` on an issuer
enables HMAC-authenticated preregistration using `BGOW_WP_ISSUER_CALLBACK_SECRET`.
Configure the same callback URL and secret on SVC-ATTEST for the standard PoA
exchange. SVC-ATTEST registers the opaque nonce before returning it to the
wallet. SVC-WP consumes the registration when issuing the nonce-bound WIA and
30-key KA. Session-bound HMAC registrations remain supported. The signed-nonce
mobile path carries the exact compact issuer nonce JWS in the KA `nonce` claim
and in every holder proof.

Standalone PID and extended mDL/EHIC issuance use the configured minimum
assurance from `BGOW_PID_STANDALONE_MINIMUM_KEY_ASSURANCE` and
`BGOW_ATTEST_EXTENDED_MINIMUM_KEY_ASSURANCE`. A deployment must explicitly
admit the assurance level it intends to accept. Both settings default to HIGH.

The WebAuthn RP and HTTPS origin use `BGOW_SELFCARE_HOST`. Set it to the TLS
hostname in production. The non-production default is `selfcare.bg-open-wallet.test`.
Activation validates a WebAuthn
Level 2 `none` attestation, RP hash, user-presence/user-verification flags,
ES256 COSE key, and a separately signed keystore/user-control challenge. The
WebAuthn key must differ from every device key. Activation calls no signing
operation and returns zero credential-flow WIA and KA values.

Lifecycle requests use a separate WebAuthn Level 2 assertion (`webauthn.get`)
over a server-minted 256-bit challenge. The verifier checks the stored
account-bound credential, exact RP-ID hash and origin, UP/UV flags, ES256
signature, monotonic sign counter, five-minute expiry and single-use state
before command idempotency. HTTP derives the rate-limit source from the
observed connection rather than request JSON. Durable independent limits are
20 source attempts per 15 minutes and a 30-minute account lockout after five
failed assertions in 15 minutes; responses remain anti-enumerating.

### Physical device evidence

Set `BGOW_WP_HARDWARE_ATTESTATION_ENABLED=true` on the Wallet Provider
entrypoint to enable physical activation. Configure both platform identities
and apply Flyway migrations through V8 before serving these requests. V7 adds
App Attest state and V8 adds unit session recovery challenges.

| Environment variable | Value |
|---|---|
| `BGOW_WP_ANDROID_ATTESTATION_TRUST_ROOTS` | Comma-separated Base64 DER root certificates |
| `BGOW_WP_ANDROID_ATTESTATION_PACKAGE_NAMES` | Comma-separated Android application package names |
| `BGOW_WP_ANDROID_ATTESTATION_SIGNING_CERT_SHA256` | Comma-separated hex SHA-256 digests of Android signing certificates |
| `BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS_PATH` | Path to an Android Key Attestation status-list JSON file with non-empty `entries` |
| `BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS` | Comma-separated hexadecimal certificate serial numbers to reject |
| `BGOW_WP_APPLE_APP_ATTEST_TRUST_ROOTS` | Comma-separated Base64 DER root certificates |
| `BGOW_WP_APPLE_APP_ATTEST_APP_ID` | Apple app ID in `TeamID.bundleID` format |
| `BGOW_WP_APPLE_APP_ATTEST_ALLOW_DEVELOPMENT` | Optional `true` to allow development and sandbox credentials |

Configure at least one Android revocation source. The provider loads both
configured sources at startup and rejects any Android attestation chain
containing a listed serial with a status other than `VALID` or `OK`, or a
serial listed directly in the environment.

For a physical activation, replace `device_evidence` and
`device_evidence_signature` with `physical_device_evidence`. The server
verifies the attested app identity and the unit key's signature against the
stored bootstrap challenge. Accepted physical evidence carries assurance
`NONE`. Apple App Attest is stored as an app-integrity risk signal with a
separate key and an initial counter of zero.

An active unit can use its bearer session to request a five-minute, single-use
challenge at `POST /v1/device-evidence/apple-assertion/challenge`. Submit
`challenge_id`, `key_id`, the Base64 CBOR `assertion_object`, and optionally a
lowercase hex `request_sha256` to `POST /v1/device-evidence/apple-assertion`.
The server consumes the unit's challenge and accepts a verified assertion
only if the enrolled environment is still allowed and the assertion advances
the stored counter.

A unit can recover a bearer session by posting `unit_handle` to
`POST /v1/unit/session/challenge`. The response contains a five-minute,
single-use `challenge` and its `challenge_id`. Submit `unit_handle`,
`challenge_id`, the enrolled unit `key_id`, and `proof_signature` to
`POST /v1/unit/session/reauthenticate`. The signature is standard Base64
encoding of the DER ECDSA-SHA256 signature over the UTF-8 transcript
`bgow-unit-session-v1\n<unit_handle>\n<challenge_id>\n<challenge>`.
A successful response rotates the bearer and returns the new `session_token`.

## WIA, KA, keys, and trust

WIA and KA are signed only through the typed external `OPS-KEYS` boundary; this
process holds no signing private key. The exact TS3 profile comes from
`docs/governance/decisions/DEC-007.md:54-123` and
`baseline/test-profiles/onboarding-synthetic-v1.yaml:3737-3898`:

- WIA uses ES256, `oauth-client-attestation+jwt`, exact `x5c`, no `kid` or
  `iss`, the server-configured OAuth client ID, a 15-minute expiry, no nonce,
  and one issuance-process lifetime.
- KA uses ES256, exact `key-attestation+jwt`, exact issuer-authenticated nonce,
  a 15-minute expiry, exact four-member P-256 public JWKs, one-use key binding,
  and synthetic-only `iso_18045_high` wire values with assurance `NONE`.
- Ordinary PID enforces mdoc then SD-JWT VC under one still-valid WIA and fresh
  nonce/KA/key for each format. Proof of Age requires 30 unique ordered keys.
- Status indices are allocated against persisted and in-flight selections.
  Status expiry is teardown +31 days and issuance fails on root-cap, 31-day
  maintenance, or maximum credential-validity horizon conflicts.

## FULL Self-Care enrollment

Set `BGOW_EXECUTION_OVERLAY=SYNTHETIC_FULL_V1` only in the isolated synthetic
FULL deployment. Apply the SQL migrations through the migration job before
starting the provider. The Self-Care BFF reaches the
fixed `/v1/selfcare/` operations over the isolated network.

FULL activation accepts `attempt_id`, `binding_secret`, `device_evidence`
and `device_evidence_signature`. The provider reads the public recovery
credential from the verified enrollment for that same bootstrap. It checks
the independent recovery key against Wallet Unit keys before committing.
Enrollment produces a public-key record only. A browser session requires a
separate assertion after activation, and a governed lifecycle action requires
another fresh assertion. The existing lifecycle worker delivers the existing
synthetic revocation notice.

For an additional unit, start a fresh wallet bootstrap and submit its attempt
and binding secret to `/v1/selfcare/activation/start` with the account's
authenticated session. A new assertion at `activation/complete` binds the
bootstrap to the existing account. Activation still requires fresh device
evidence and distinct keys. Two operational units may coexist. A hold keeps
the slot occupied until terminal revocation commits. The inventory and
lifecycle actions use opaque unit references.

## FULL verifier-wallet fixture

Provision the ReaderAuth key on each verifier device and supply its public
certificate chain in `BGOW_WP_VERIFIER_READER_FIXTURES` as semicolon-delimited
`unit_reference|leaf,intermediates` entries. Set
`BGOW_WP_VERIFIER_FIXTURE_RUN_ID` to the deployment run ID and supply the
base64 trust root in `BGOW_WP_VERIFIER_READER_ROOT`. Configure
`BGOW_WP_VERIFIER_STATUS_X5C` and `BGOW_WP_VERIFIER_STATUS_ROOT` for the
separate `wp-verifier-status-signer` in OPS-KEYS.

The periodically signed snapshot is available to the lab publication
pipeline at `GET /internal/v1/w2w/verifier-unit-status`. The verifier can
fetch its provisioned public chain with its unit bearer token at
`POST /v1/w2w/verifier-provisioning` with an empty JSON object. Provisioning
has persistent per-unit sliding limits of 5 per hour, 20 per day and 50 per
week. TS9 presentation requests use the wallet's local quota and cached
trust and status inputs. Both provider operations refuse E2E.

## State and deployment boundary

Durable state is PostgreSQL. The service process performs no DDL; the schema is
provided under `src/main/resources/db/migration/` for the separate Flyway
migration job and credential required by canon. The JDBC driver
is `org.postgresql:postgresql:42.7.8`.
Canon selects PostgreSQL 18 and Flyway 12 but does not pin a JDBC driver version
(`docs/architecture/implementation-technology-stack.md:71` and
`baseline/versions.lock:402`); the driver coordinate is therefore a scoped,
digest-verified implementation pin rather than a canonical product-version
claim. Ktor `3.5.1` is canonically pinned at
`docs/architecture/implementation-technology-stack.md:70`.

### Flyway V14/V15 migration recovery

`V14__retire_legacy_secondary_keys.sql` retains its original `f64d4eb5` SQL
(Flyway checksum `554711943`), and `V15__retire_legacy_fallback_pop_keys.sql`
idempotently reserves legacy fallback PoP key fingerprints in
`wp_mobile_holder_key_history` without removing keys used for unit PoP
authentication. Databases at `V13` or original `V14` (`554711943`) upgrade
directly with `flyway migrate`. Any pre-release or development database that
applied the unreleased `da871748` version of `V14` (recorded checksum
`-982351836`) must run `flyway repair` first to align the recorded `V14`
checksum to `554711943`, followed by `flyway migrate` to apply idempotent `V15`.

`/readyz` is ready only when both PostgreSQL and `OPS-KEYS` answer their probes.
PostgreSQL availability means a bounded connection completes, configured
credentials authenticate, the required `wp_*` tables resolve in the active schema,
and bounded validation/schema queries respond. `OPS-KEYS` availability means a
bounded authenticated request to its `/readyz` endpoint returns HTTP 200. Both
probes run concurrently under one 2.5-second total readiness-evaluation
deadline. Each service admits at most one in-flight probe for each dependency;
an overlapping evaluation fails closed without starting another call. The
PostgreSQL probe has 2-second connect, socket/read, network and query timeouts,
and the `OPS-KEYS` probe has a 2-second connect timeout and a 2-second request/
read timeout. Deadline interruption is therefore not the reclamation mechanism:
each real transport returns on its own, while even an interruption-hostile test
double remains bounded to one outstanding call per dependency.
Static configuration and the trusted adapter public key are startup
prerequisites; malformed or missing values stop startup. SVC-WUS is absent and
is not a runtime dependency.
`BGOW_WP_LIFECYCLE_WORKLOAD_AUTHORIZATIONS` is a required semicolon-separated
startup allowlist. Each record is
`credential-id|workload-id|audience|account-handle|unit-handle|capability[,capability]|p256-x|p256-y`.
The private key remains with the workload. Requests bind the exact body to the credential,
workload ID, audience, capability and a 30-second timestamp using ES256; Main accepts no
deployment-wide fallback credential for this surface.
Liveness does not imply readiness. The component intentionally has no embedded
database, signing-key fallback, synthetic signing fallback, or unconditional
readiness path. The existing repository Compose file remains the bounded build
scaffold because the current component-profile gate admits no unresolved image;
the deployable image/digest and full runtime topology settle in the release
runtime task.

## Data, threats, and verification

Stored data is D2–D3 opaque state: account/unit handles, WebAuthn public keys,
attested device public keys, token hashes, nonce receipts, status indices, and
issued compact public attestations. PID attributes, civil identifiers, private
keys, credential payloads, and presentation history are rejected by
construction. Stable public errors provide anti-enumeration at the HTTP edge.

Primary threats covered by compiled regressions are bootstrap conflict/replay,
cancel/abandon activation, wrong RP/origin/UV, WebAuthn/device-key overlap,
forged or replayed issuer callbacks, unauthenticated issuance, caller-added
client/time fields, nonce/key/status reuse, PID order errors, 30-key PoA
binding, constant-allocator collision, 100-run concurrent nonce replay,
dependency loss, and WUS invocation. The 61-row observation ledger records 19
schema-fixed observations and 42 explicitly owned runtime deferrals. Every
observed comparison runs the four-step control/mutation/disabled-enforcement/
restored-enforcement proof without an expected-answer store.

Verification:

```text
make provision-jvm-dependencies
./scripts/build/run-target.sh verify
git diff --check
```

## Static Self-Care portal

Signed-out `POST /api/selfcare/rights` enqueues the validated request in the
selected synthetic controller's inbox before returning its `202` receipt.
`WalletProviderService.rightsIntakeQueues` gives in-process controller fixtures
a read seam for their own inbox. Entries expire after 24 hours and carry no
account reference or client address.

Include `portal-nginx.conf` in the TLS virtual host for the hostname configured
by `BGOW_SELFCARE_HOST` and mount `apps/selfcare-portal/static` at
`/srv/bgow/selfcare` read-only. The hostname `selfcare.bg-open-wallet.test` is
the non-production default only. The JVM serves the browser API in FULL under
`/auth/selfcare/` and `/api/selfcare/`. Sign-in returns a CSRF token and sets
a 15-minute Secure, HttpOnly, SameSite=Strict cookie. Enrollment completion has
its own challenge CSRF token. Revocation requires a new assertion bound to the
chosen unit. The migration endpoint returns guidance for the selected scope;
the wallet performs the encrypted TS10 export and import on-device.

`BGOW_SELFCARE_TRUSTED_PROXY_CIDRS` accepts comma-separated CIDRs of immediate
HTTP proxy peers. The default trusts no forwarding headers. A trusted proxy
must overwrite the forwarded address, host and scheme with single values.
Validate SNI and Host at the TLS edge and restrict access to the upstream
listener.
