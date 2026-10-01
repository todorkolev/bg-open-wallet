# OPS-KEYS component

This module implements the typed `CTR-036` synthetic key boundary.  Its public
API accepts opaque logical key IDs and typed operations; it has no private-key,
PIN, PKCS#11 handle, backup, provider-selection, or fallback return path.

The checked-in tree intentionally contains neither an accepted provider lock
nor the BGOW-001.05 transport lock.  `ProviderLockAdmission` reads both locks,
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
digests.  A later integrated-runtime owner can bind those values together with
the edge image and OpenSSL provider module.  Generic catalogue provisioning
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
provider results) and never a live provider PASS. The catalogue-digest binding in the provider lock remains
BGOW-001.85's.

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
