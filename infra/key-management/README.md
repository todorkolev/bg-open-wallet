# OPS-KEYS component

This module implements the typed `CTR-036` synthetic key boundary.  Its public
API accepts opaque logical key IDs and typed operations; it has no private-key,
PIN, PKCS#11 handle, backup, provider-selection, or fallback return path.

The checked-in tree contains the accepted key-provider lock
`locks/synthetic-key-provider-v1.lock.json` with its receipts, produced by
`owner_lock_producer.py` from the accepted transport lock it binds, in the owner
order documented in `infra/platform/local/locks/README.md`.  Its four pins are
the CURRENT producer set's OpenBao image (`OPENBAO_IMAGE`, entrypoint `bao`) and
SoftHSM2 token-tool image (`SOFTHSM2_IMAGE`, entrypoint `softhsm2-util`, the
seal-init image that initializes every SoftHSM2 token), and the SoftHSM2 module
and OpenBao PKCS#11 plugin by their Dockerfile checksum pins; the receipts bind
each image's by-digest base pull.  `ProviderLockAdmission` reads both locks,
validates their indexed G1 schemas and canonical bytes, binds the immutable
baseline and transport-root digests, and independently refuses every unresolved
provider or transport digest at the decisive active-admission boundary.
`ProviderLockMaterializer` returns canonical bytes only
after callers supply actual artifact digests and canonical transport-lock bytes
that pass the exact transport schema, immutable-baseline binding,
generated-root binding and no-placeholder checks; it never creates or
substitutes the transport lock.  Separate negative regressions exercise
materialisation, production admission and the explicitly non-deployable G1
fixture helper, so no placeholder path relies on another path's refusal.  For
absent owner paths, the catch-all around owner-lock reads is the real
enforcement: the preliminary `isRegularFile` check is redundant defence in
depth, and the missing-lock test asserts the fail-closed outcome rather than an
isolated mutation kill for that guard.
The admission attack uses canonical, schema-valid provider and transport bytes
with correct baseline, transport-lock and root bindings but zero edge-image and
provider-module digests.  Those bytes exist only below the ignored test build
directory and are refused by `ProviderLockAdmission`; no accepted owner-path
lock is manufactured.  The 36 schema mutation checks consume the existing
canon-generated G1 semantic fixture.

`TransportRootCustody` creates a P-256 self-signed root and atomically seals
root signing before the sole edge-certificate signature.  The returned opaque
edge custody retains that certificate's exact JCA P-256 key and can perform
only the TLS 1.3 `ecdsa_secp256r1_sha256` server `CertificateVerify` signing
operation from an exact 32-byte transcript hash; it constructs the RFC 8446
context input itself and never returns the private key.  This is
non-export-through-contract JCA custody, not provider-enforced
non-extractability.  The root surface exposes only DER and its DER/SPKI SHA-256
digests.  `certifyExactEdge` is the run path: through the same single issuance
and seal it certifies an edge key generated non-extractable in the isolated
`transport-tls-edge` PKCS#11 token, given only that key's exact P-256 SPKI, for
the selected profile's exact ascending authority list (CA false,
digitalSignature, serverAuth, CN `BGOW_SYNTHETIC_RUN_EDGE_NON_AUTHORITATIVE_NAME_ONLY`,
authority and subject key identifiers; the root carries its own).  It refuses a
non-P-256 or off-curve key and an unsorted, duplicate, non-lowercase, wildcard
or out-of-zone list without consuming the issuance.  `OwnerLockProducer`'s
`issue` step runs it once per run and exits, so the root private key ends with
that process; the transport lock binds the root with the edge image and OpenSSL
provider module.  Generic catalogue provisioning
skips both dedicated transport identities, so it cannot create an unrelated
second root or edge key under either logical key ID.

The catalogue resource is the exhaustive 45-row static and 29-row pattern
projection from the active profile, including `supply-chain-tool-signer` in
`supply-chain-tooling` and the `RELEASE_SUPPLY_CHAIN_TOOL_IMAGE` binding.

## Selected-profile catalogue

The broker takes its build/deployment profile only from an explicit `BGOW_PROFILE_ID`
(`onboarding-synthetic-v1` selects `SYNTHETIC_E2E_V1`, `synthetic-full-v1` selects `SYNTHETIC_FULL_V1`). The image
sets no default: a missing, blank or unknown value refuses the start before any token access (DEC-030
`select_at: BUILD_AND_DEPLOYMENT`, `runtime_fallback: PROHIBITED`), and `KeyCatalogue.load(path)`, which defaults to
the parent for tests, is never called by a broker path. An E2E start loads exactly `catalogue.json` (45 static rows,
29 patterns, 33 negative oracles, one artefact binding) and never reads `catalogue-full-v1.json`. A FULL start loads
that parent plus the seven `catalogue-full-v1.json` key rows and seven `SIGN` artefact bindings through
`KeySelection.SYNTHETIC_FULL_V1`; each added key is alone in its own domain, so it has its own SoftHSM2 token and
PIN, with the same OS-CSPRNG generation, `CKA_EXTRACTABLE=false`, no backup, export or fallback, and typed
owner/purpose rules as every parent key. The image ships both files; the registry manifest binds both digests.
The broker refuses a token domain the selected catalogue does not declare (a FULL domain under an E2E start), and
it prepares only a run whose profile and overlay equal its own selection. An absent, extra, unknown or
cross-purpose FULL row, a FULL row in an E2E catalogue, and any extra, missing or non-`SIGN` binding are each
refused with a typed `SelectedCatalogueRefusal`. The SPIRE bootstrap credential scope (`SYNTHETIC_E2E_V1`, checked
by the pinned Go KeyManager plugin and the bootstrap endpoint, one run, one use) is the parent workload-identity CA
scope under both selections; this task does not change the plugin.

`profile_refusal_smoke.py` runs the shipped image: no default selection, missing/blank/unknown selections refused,
each FULL domain refused under E2E and admitted under FULL (before any token, key or network exists).
`runtime_smoke.py --focus full_selected` runs a connected FULL-selected run: the parent `supply-chain-tooling`
domain and the seven added domains each get their own token, OpenBao-issued PIN and broker; the live token object
inventory equals the selected catalogue; each added key signs through typed mTLS with distinct PINs and public
keys; wrong identity, wrong purpose and cross-token requests are refused; every focus also shows that a run of the
other profile is refused by the selected broker. Those drives and the model-level refusals in `OpsKeysTest`
(`selected-full-*`, `selected-profile-start`) are the only place the five FULL catalogue oracle names are
exercised; they are not registry rows (the registry stays the 33 canonical rows, 26 live plus seven producer-pending
provider results) and never a live provider PASS. The provider lock has no catalogue field (its schema is closed): the
catalogue digests are bound through the CURRENT producer set its receipts name (the registry manifest's `config_files`).

Teardown declaration for BGOW-001.148 and BGOW-001.128: per run, every non-seal domain has one token volume
`bgow-<run>-<domain>`, one broker container `<run>-broker-<domain>` and one PIN directory under the tmpfs run root;
a FULL-selected run adds those three surfaces for `membership-issuer`, `membership-status`, `provider-status`,
`browser-intermediary-request`, `membership-rp-a-request`, `membership-rp-b-request` and `payment-rp-request`, next
to the seal token volume, OpenBao data and the run state. A token, unseal material or broker state that survives
teardown fails the drive (`cleanup()` reports every surface; the FULL focus also fails if any declared FULL
surface is missing from that report).

Per-object evidence custody resolves `syn-evidence-object-{object}` through the
pattern catalogue rather than static provisioning. The first authorised
`OPS-EVIDENCE` wrap for one logical object atomically materialises one fresh
`PER_RECORD_AEAD_AES256` custody key and refuses every reuse, including after
destruction. `wrap` generates a fresh 256-bit DEK and distinct 96-bit object and
wrapping nonces inside the broker, streams AES-256-GCM encryption with exact
caller AAD, and returns only ciphertext plus the wrapped DEK. `unwrap` performs
both authenticated decryptions internally and returns object plaintext, never
a DEK, `SecretKey`, provider handle or exportable key object. Exact SVID,
purpose and domain checks apply to wrap, unwrap and crypto-erasure; destruction
removes the key material and leaves a non-reusable tombstone so stale restore
fails closed.

The condition ledger contains the manager-pinned 763 identifiers. Every row
names its settling artefact and a manager-controlled backlog owner. An open
owner keeps the deferral live. Once that owner is `Done`, the terminal artefact
observed by this gate is the manager-authored discharge record in the owner's
backlog task: every acceptance and Definition-of-Done item is checked, and the
single final summary records matching candidate, reviewed and integrated
commits plus `PASS` review and verification results. `Cancelled`, nonexistent,
self and completed-without-discharge owners fail closed; the 763 rows and
identifiers remain unchanged.

This is intentionally a process assertion, not an inspection of the completed
owner's output bytes: it proves that the manager recorded independent review,
verification and integration of one exact candidate, but it does not prove that
the candidate's artefacts are semantically adequate. Candidate-writable paths,
including `modified_files`, are never settlement evidence, so arbitrary content
and symlink layout cannot promote a row. The 36 G1 schema mutation checks are
regression tests, not settlement evidence; no candidate-authored evidence
marker, path content or reason is used to promote a row.

Backlog front matter is resolved by the repository-pinned SnakeYAML 2.6 safe
constructor with duplicate keys rejected. Values consumed as `id`, `status` or
a `modified_files` item must resolve to strings; YAML nulls, booleans, integers,
special floats and structured values therefore fail closed instead of being
reinterpreted as path text. This removes the hand-written-reader hazard rather
than adding another syntax guard: the nine retained syntax points — mapping
keys, sequence entries, scalar values, block indicators, comments, null,
quoting, numeric forms and YAML-equivalent duplicate keys — are all resolved by
one conforming reader.

The test-only SnakeYAML coordinate and artefact digest were already present in
the repository's dependency verification metadata and provisioned offline
repository. The gate differentially checks all current task front matter plus
the retained syntax-complete synthetic corpus: every admitted result must agree
with the pinned PyYAML reference, and a value that cannot satisfy the task
record's string types is explicitly declined.

## Temporal inputs of the running broker

**Time authority.** After a run's horizon is verified the broker's only time is the signed UTC and monotonic
reading of the latest `TRUSTED_TIME_SIGNED_ANCHOR` (`SIGNED_UTC_PLUS_MONOTONIC_DELTA`). An anchor is accepted
only if the run's `trusted-time-signer` public key, taken from the already verified bootstrap history, verifies
it (and the key row's signing interval contains the link's `issued_at`); its chain continues the durable head
(sequence zero equals the bootstrap genesis digest, issued exactly at run start, never before it; a successor's
`issued_at` is greater than or equal to its predecessor's); and its last link is unexpired and within the
profile skew of the pre-run clock. The seed lives in process memory, so a restart, a stale anchor or a missing
anchor refuses with `UNAUTHENTICATED_TIME`. No request carries time. After a restart a contiguous chain from
`head+1` re-seeds it atomically; intermediate links are verified with their time predicates deferred (the
baseline's `live_refresh_bootstrap` rule) and only the last link must be fresh.

**Exact validity.** The three sequence-zero objects and every trusted-time anchor the broker accepts expire exactly
`issued_at + 24 h` (`monotonic_signed_chain_contract.expires_at_rule`). The one exception is the single final head
signed at the exact planned teardown: `issued_at` is the teardown and it expires 31 days later; nothing may follow
it, and nothing is issued after the teardown. One rule (`ChainWindow`) decides this for the genesis route, for
anchor acceptance and for the trusted-time key's final operation (op 22 signs only that exact final anchor, the
next link of the durable chain, and refuses everything else without spending the one-shot operation). So an
object of any other validity is never signed by the genesis route (op 26) or the one-shot final operation (op 22),
and every broker accept path (ops 25 and 27) refuses one. Ordinary signing (op 1) by the CURRENT trusted-time key
signs the producer's bytes without parsing them (the same key also signs the refresh proof), so anchor integrity at
signing time is the producer's (SVC-TRUST, BGOW-001.134); a pre-minted final-shaped head fails the five-minute skew
gate until the teardown second, so no broker state advances early. The final payloads of the other final signers
(status lists, trust projection head) are producer-owned and not parsed by the broker. An anchor's key-row signing
interval is inclusive at its start and exclusive at its end. Every chain and projection timestamp the broker
verifies is RFC3339 UTC seconds (`…:SSZ`); a fractional second is refused.

**Scope of the platform clock.** The platform UTC clock (monotonic-projected, refusing a wall step of more than
one second) decides only the pre-run window (prospective preparation, genesis signatures, the exact bootstrap
second, retirement, NEXT staging) and the skew gate of an accepted anchor. SVID validity, envelope rotation and
overlap, and agreement leases still read the platform clock; none of them extends anchor authority. Production
timing of the pre-run window is exercised live with the real wall clock by every `runtime_smoke.py` focus
(the bootstrap is signed in its exact second). The token drives behind rows 12, 13, 17, 19 and 21 construct the
real broker with an injected test clock and nonce source, and the key-uniqueness drive behind rows 2, 15, 16 and 22
with an injected test clock (the baseline requires an injectable clock); their rows say so (`input_labels`:
`INJECTED_TEST_CLOCK`, `INJECTED_TEST_RNG`), as do the seven non-live temporal rows, and their production-clock
timing is not claimed live. Every runtime row whose drive opens its run through `activate_run` carries the label
`TASK_LOCAL_NON_LIVE_RUN_SETUP`: its horizon, roots, lock and bootstrap are task-local manager inputs
(`NON_LIVE_CONTRACT_ONLY`), and the canonical signed genesis and producers remain BGOW-001.86/.134.

**Key lifetimes (BGOW-001.168).** Every RECORD-AEAD key and EPHEMERAL-P256 response key the broker instantiates from
the twelve lifetime-bearing catalogue rows is bound at instantiation to the lifetime its row or class states
(`expires_at = created_at + lifetime`: four 15 minute rows, five 24 hour hand-off rows, two 180 day rows and the
15 minute ECDH row; a record row without exactly one positive `lifetime_*` field is refused when the catalogue is
admitted) and is refused for every operation from that instant. A durable single-instantiation record
(`.bgow-lifecycle` on the token volume: 0700/0600, atomic and fsynced, written before the token object and never
erased) holds `created_at`, the original `expires_at` and how the key ended, so a restart neither resets nor extends a
lifetime and a destroyed or expired id is never re-instantiated or re-adopted from the token; an unexpired key is not
re-attached after a restart either, it stays unknown to the new broker until it is destroyed at its original expiry.
The broker destroys the token object itself at expiry through the one destruction path an explicit `destroy`, a
committed consume or a final compare-and-swap also uses (a 250 ms daemon expiry trigger, and a sweep before it
serves anything after a restart); an earlier destroy ends the key and expiry then does nothing. Every lifetime reads
the one platform clock seam, which tests drive independently of the SVID clock. A superseded AEAD-30 key is destroyed
when its overlap ends. MAC-30 (`pid-provider-abca-mac`) is a durable ring like AEAD-30: `mac` computes with the
current key until created+23 d, then needs the approved `rotateEnvelope` (distinct MAKER and CHECKER, never an
automatic successor), and is refused from created+30 d; `macLookup` (typed op 28, the lookup form of `mac`: same class,
purpose, domain and opaque id) returns the current key's tag first and then at most one verify-only predecessor's tag,
each 32 octets, until the earlier of rotation+24 h and the predecessor's own 30 days, and refuses entirely (no tag) from
the current key's day 30 and after a revoke or destroy. The broker bounds the predecessor at 24 h; a caller's own
association expiry is the caller's to enforce (BGOW-001.154).

Limits and handovers of the lifetimes. A current AEAD-30 or MAC-30 key that was never rotated is refused from created+30 d
but never destroyed or replaced without the approved `destroy`/`rotateEnvelope` (no automatic successor). Refusal at
the expiry instant is exact and inline; only the destruction can trail it, by at most one 250 ms tick. The lifecycle
clock is the trusted platform clock: when it refuses (an invalid reading) nothing is decided, `mac`, `macLookup` and
every other operation fail closed and the expiry tick decides nothing (the production clock refuses until a restart; a
start under a refusing clock fails closed too), and once the clock answers the sweep destroys what is due against the
original `created_at`/`expires_at` (no private clock). The tombstones in `.bgow-lifecycle` are never erased
(a logical id is instantiated once), so that store, and the small in-memory marker per ended key that keeps its refusal
reason, grow with the number of keys ever instantiated; the expiry tick only looks at the records that have not ended.
A crash between destroying a superseded key's object and persisting its ring leaves a ring whose retired version has
no object once its overlap is over; the next start reads that as the destroyed state and keeps the current key usable
(a missing current key, or a retired key missing inside its overlap, still refuses the whole ring). A destroyed
superseded version is refused with `DECRYPT_OVERLAP_EXPIRED` while this process remembers its id and with
`UNKNOWN_KEY` after a restart (the broker keeps no durable list of destroyed ids); both refuse and return no plaintext.
The in-process `TypedKeyBroker` double refuses `macLookup` with `WRONG_OPERATION`, enforces no lifetime and still
serves `mac` for a static HMAC key without a ring, so tests of BGOW-001.154 need the token-backed broker or their own double.

**Executed classes.** The token, envelope, key-uniqueness and temporal-contract drives run the shipped broker
image's own production classes: `/opt/bgow/classes` leads the class path, the drive refuses to start unless the
broker classes load from there, and the JVM's class-load log must show every `bg.openwallet.infra.keys` class
coming from the image, from the mounted test classes, or (the in-process SVID issuer only) from the working build
of a class the image does not ship. The class-tree digest the JVM reports must equal a digest recomputed from the
cited image with `docker cp`; it is recorded in the result, together with that image's manifest digest, and in
every row built on it. The row verifier requires that manifest digest to be the manifest's broker image, so an
executed class tree cannot belong to another image. Every drive requires its image variables (`BGOW_*_IMAGE`) and
stops before any docker call when one is unset: there is no stale default tag. The client-only closure drive is
the deliberate exception: it executes a separately compiled client closure, without the image classes, to prove
that such a client cannot reach a token.

**Genesis route (pre-verification signing).** The trusted-time anchor, RP-registry projection and PID snapshot
sequence-zero objects must be signed before the bootstrap can bind their digests, when ordinary private use is
refused by design. A manager-only, one-use route (typed op 26) lets each domain's own run key sign exactly one
strictly validated sequence-zero envelope, before the horizon exists and before the bootstrap is bound; the
bootstrap may bind only the digest that token really signed, never a burned or pending one. The comparison is
made for each artefact this broker's own key signed through the route; an artefact the broker never signed is not
compared, and then no anchor can exist for it (the run stays without authenticated time, a dead run rather than a
bypass). A trusted-time broker also refuses a bootstrap whose `trusted-time-signer` row is not its own key. This
removes the anchor-chain deadlock by construction: after the horizon is verified the real trusted-time key signs
its own successor anchors. Only the two producers (`ops-platform`, `svc-trust`) may deliver a chain (op 27); the
broker decides that from the count alone and bounds every frame (anchors 16 384 bytes, genesis 262 144, other
temporal frames 1 MiB) and the whole chain before it buffers anything. Restart recovery is one complete chain from
`head+1` (the baseline's "from genesis or exact local head, all required pages, no partial acceptance"), so its
bound is the longest legal chain, not the publisher's page size of 120: at most 2 882 links (a 30-day run at the
15-minute heartbeat is 2 880 intervals, plus genesis and the final head) and 4 MiB in total; an anchor is under
1 KiB, so a legal chain is about 2 MB. A request
whose fields do not parse, or hostile JSON nesting (bounded at 64 levels), drops that connection and never stops
the listener. A broker restarted mid-run reloads its run keys from the token (`resumeRun`) before serving.

**Manager trust.** Domain brokers accept the manager-supplied signer SPKI, roots and lock that the one-use
bootstrap binds; they hold no independent copy. A compromised ops-platform identity therefore already owns the
run. This is a documented limitation of the synthetic profile, not a control this module claims.

`temporal_contract_smoke.py` runs the seven positive/refusal/restart controls for rows 05, 06, 08, 18, 20, 28
and 29 over real SoftHSM2 tokens, plus the AC3 positive-capability modes `trusted-time`, `rp-registry` and
`pid-status`, where the token key is the only private signer and public typed mTLS RPC carries every call.
Their JWS, anchors and references are controlled fixtures and are labelled `NON_LIVE_CONTRACT_ONLY`; they prove
the capability and are never a live provider result. `runtime_smoke.py` drives the same authenticated manager
route (prepare, genesis, bind, one-use bootstrap signature, retirement, accept, anchor) with task-local horizon
inputs before any ordinary operation of every focus.

## Pre-run run certificates (typed op 29, BGOW-001.169)

The seven token-held CA keys and the ten static leaves directly under them get their run certificates before
`generated_at`, when ordinary signing is closed by design. Op 29 (`signRunCertificate`: subject logical key id, subject
SPKI DER, TBSCertificate DER; result the certificate DER) is the only pre-run CA door: only the `ops-platform` SVID,
only in `PREPARED` (after op 13, before op 14) and only while the pre-run clock is not after `generated_at`; every other
identity, phase, clock reading, subject, issuer domain or key is refused with an existing reason and no state change.
Ordinary signing (op 1) stays refused for every key, CA keys included, until a verified run and a signed anchor at or
after `run_start`; the post-run ordinary CA signing by the owner SVID is the pre-existing behaviour (consumers pin the
bootstrap root DER digest). `spire-upstream-ca`, `transport-tls-root-ca` and every online signer are neither issuer nor
subject: the plan does not contain them.

**Hazard removed by construction.** `RunCertificatePlan` is one fixed seventeen-row table and the one TBS encoder that
both the manager builder (`OwnerLockProducer certificates`, JDK-only, writes only TBS files) and the broker use. The
broker reads only the serial (positive, 120 to 128 bits, unique among its issuances) and, for `verifier-request-signer`,
the six RP registry-fixture strings (printable ASCII, at most 256 characters, the sixth 64 lowercase hex, the first also
the name suffix) from a submitted TBS, re-encodes the TBS from its own row, the prospective horizon and its own keys,
and signs only if the bytes are identical. No name, date, key, issuer, extension, criticality or encoding variant of a
request reaches the token, so op 29 is no signature oracle. **Guarded, not removable here:** a cross-domain leaf's SPKI
is manager-asserted (its own token is behind another broker); the issuing broker requires an on-curve uncompressed
P-256 key that is none of its own keys and no SPKI it already certified. BGOW-001.86 checks the leaf SPKIs against op 18
before op 14, and the oracle and first x5c use catch a consistent manager error.

**One use, recovery, provenance.** The subject is burned durably (`BGOW-TEMPORAL-5`, member `certificates`: subject SPKI
digest and serial) before the token signs; the certificate is verified under the issuer key and its DER digest committed
after. A repeat, a restart replay or a crash-interrupted burn is refused `TEMPORAL_REPLAY` and never re-signed; a
`BGOW-TEMPORAL-4` or any other file fails closed in the strict loader (`AUTHENTICATION_FAILED`, nothing migrated,
rewritten or deleted: a run never spans two broker images). At op 17 a broker that issued certificates refuses a
verified bootstrap unless every certificate it signed (cross-domain leaves included) has its `key_history` row, and
every root its `trust_roots` row, with equal DER digest, SPKI digest, `valid_from` = notBefore and `valid_until` =
notAfter; a burned but uncommitted subject fails the run closed. A broker that issued none keeps op 17 unchanged.

| Field | Value | Canonical or chosen |
|---|---|---|
| notBefore, all 17 | prospective `run_start` | canonical (CA-31 from run start; status `EXACT_RUN_START`; RP `validRootProfile`; no x5c use before run start) |
| notAfter `status-root-ca`, four status leaves | T + 31 d (T = `expires_at`) | canonical (status `root_and_leaf_not_after`) |
| notAfter `rp-access-ca` | T + 31 d | canonical (`validRootProfile`) |
| notAfter `pid-mdoc-iaca`, `poa-mdoc-iaca` | `run_start` + 31 d | canonical (`synthetic_iaca.validity_days`) |
| notAfter `wp-wua-root-ca`, `pid-jwt-root-ca`, `device-signing-ca` | T + 31 d | chosen inside the canonical bound (to at most T + 31 d and 61 d) |
| notAfter document signers | T | derived: min(notBefore + 30 d, T, IACA notAfter) |
| notAfter `verifier-request-signer` | T | derived: at most 30 d and min(T, root notAfter), current through teardown |
| notAfter `wp-ka-signer`, `wp-wia-signer`, `pid-sd-jwt-signer` | T | derived: SIGN-30 capped at teardown and root notAfter, current through teardown |
| version, signature, key | X.509 v3, ecdsa-with-SHA256, P-256 | canonical |
| serial | positive, 120 to 128 bits, OS CSPRNG, unique per issuer | canonical 128-bit CSPRNG; the 120-bit floor is the task bound |
| subject `rp-access-ca` | `CN=BGOW Synthetic RP Access CA <run_id>` | the adapter's own issuer name |
| subject `device-signing-ca` | `CN=synthetic-signing-ca-v1` | canonical (CTR-044, PAdES validator) |
| subject `verifier-request-signer` | `CN=<run_id>:<rp_id>` | canonical (`RpAccessValidator`) |
| every other subject | `CN=BGOW Synthetic <logical key id>` | chosen (no canon literal) |
| name encoding; issuer name | one RDN, one UTF8String CN; the root's subject byte for byte | chosen; issuer equality canonical |
| roots | critical CA:true pathlen 0; critical keyCertSign, cRLSign | canonical |
| leaves | critical CA:false; critical digitalSignature | canonical |
| SKI, AKI | non-critical; SHA-1 of the key bits; root AKI = own SKI, leaf AKI = issuer SKI | presence and match canonical; method chosen to equal the consumers' |
| `rp-access-ca` | critical 1.3.6.1.4.1.55555.24.1: profile, profile id, run id, run_start, teardown | canonical (`RpAccessCa`) |
| `verifier-request-signer` | non-critical EKU 1.0.18013.5.1.6, non-critical CRL DP `…/rp-access/<run_id>/crl.crl`, critical 24.2 (five fixed strings, six registry strings) | canonical (`RpAccessCa`) |
| document signers | non-critical CRL DP from the mdoc template (`eu.europa.ec.eudi.pid.1`, `eu.europa.ec.av.1`) | canonical |
| time encoding; extension order | UTCTime before 2050; BC, KU, EKU, SKI, AKI, CRL DP, binding | RFC 5280; chosen |

**Independent oracle.** `CanonCertificateOracle` (test-only, never in an image) checks the seventeen DERs, and the
nine-root set when the SPIRE and transport roots are supplied, against values parsed at run time from
`baseline/test-profiles/onboarding-synthetic-v1.yaml` and literals of the accepted verifiers (`RpAccessCa.kt`,
`MdocEngine.kt`, `Primitives.kt`, `WalletAttestationEngine.kt`, `PadesEngine.kt`). Its drift guard is exact-text
presence of verifier and validator text only: no line number, file hash or builder, issuer or root-creation anchor, so a
builder-side edit (BGOW-001.135, BGOW-001.170) cannot trip it. When a guarded verifier literal legitimately changes, the
successor's plan commit declares `CanonCertificateOracle.kt` among its modified files, re-points the literal, gets an
independent review and passes the oracle again; no broker image or registry is rebuilt for it. A test fails if the
oracle names the plan, the builder or `Der`.

**Drives.** `opsKeysTest` (`run-certificate-intent`, `run-certificate-oracle`, `run-certificate-state`) covers the
plan, every one-element TBS mutation, the oracle's one-property negatives and the state rules over controlled keys;
`temporal_contract_smoke.py --mode run-certificates` runs the door, refusals, restart, crash, old schema and the op 17
isolated pairs on a real SoftHSM2 token and the real status-trust broker (controlled cross-domain leaf keys, injected
clock), and `--mode run-certs-wallet` the same-domain subject-key rule and op 17 pairs of the wallet-provider broker; all
are `NON_LIVE_CONTRACT_ONLY`. `runtime_smoke.py --focus run_certificates --classes <exact classes>` issues the seventeen
certificates on every issuing broker over SPIFFE mTLS, binds the real rows (op 14 to 17) and runs the oracle over them;
the six registry strings there are task-local stand-ins for the ones BGOW-001.86 supplies. The re-emitted producer
registry supersedes the accepted BGOW-001.168 registry (`registry_smoke.SUPERSEDED`, `smoke.sh` reads the receipts from
`BGOW_SUPERSEDED_REGISTRY`), which superseded the BGOW-001.151 one.
