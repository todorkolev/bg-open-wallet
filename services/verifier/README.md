# SVC-VERIFIER

This module implements the active synthetic verifier boundary as a small Kotlin
Kotlin module. Its portal integration uses SVC-VAL and its pinned runtime for
PID credential and holder verification.

The active route allowlist contains exactly direct same-device OpenID4VP and
device-local ISO 18013-5 proof of age. A route not in that allowlist is rejected
before entropy, request creation or state mutation. Consequently browser/DC
API, combined, intermediary, ZKP, representation and payment-SCA implementations
are absent rather than guarded after routing.

`OnlineRequestBuilder` creates an ES256 `oauth-authz-req+jwt` with the RP access
leaf in `x5c`, the root omitted, the `x509_hash` client ID, exact 300-second
times and one fresh P-256 response-encryption key per request. The ephemeral
store returns the stored bytes for every pre-terminal GET and drops the JAR and
response private-key reference when the first response is accepted or the
request expires; later GETs return one fixed GONE body.

Raw response/key and minimised result state are isolated, one-time and bounded
to 15 minutes. Raw buffers are overwritten after parsing or expiry. Replay
state contains only a digest for 24 hours. The store has no backup, archive,
snapshot, export or filesystem surface. Evidence contains only the result
digest and typed outcome.

Pseudonym generation, storage, resolution and presentation were not added. The
same claim allowlist that admits the two active profiles rejects pseudonym, PID,
account-key, unit-key and protocol-metadata substitution before any state or
disclosure operation.

## Verifier portal transport

`PresentationBackend` and `VerifierHttpServer` expose the run-bound portal
control API and the frozen OpenID4VP wallet routes. The demo composition supplies
an `OnlineRequestBuilder` using the active RP access credential and signer, an
accepted `SignedRpRegistryProjection`, and `ValidatedPidPresentation` bound to
the trusted PID root and the run's verified local PID status projection. The
HTTP listener binds to loopback. Route the wallet's `GET /oid4vp/request/{id}`
and `POST /oid4vp/response/{id}` at the registered e-government RP host to that
listener. Protect `/v1/presentations` and its child paths at the verifier API
origin. Keep the run-specific control bearer at the portal BFF and verifier.

Start the portal with `npm --prefix apps/verifier start`, with these deployment
inputs. `BGOW_VERIFIER_BACKEND_URL` is the verifier API origin, served over HTTPS
outside loopback. `BGOW_VERIFIER_RUN_ID` is the canonical 16-byte run ID in
unpadded base64url. `BGOW_VERIFIER_BACKEND_TOKEN` is the server-to-server bearer.
`BGOW_VERIFIER_SESSION_DIR` is an absolute, disposable no-backup volume which
survives BFF restarts within the run. `PORT` defaults to 8080 and
`BGOW_VERIFIER_LISTEN_HOST` defaults to `127.0.0.1`.

The BFF persists only the backend request ID, registered purpose and expiration
under a hash of the browser's private reference. It receives only the typed,
minimized result. The wallet posts the encrypted response directly to the
verifier, which decrypts it for one parse, checks the signed request state,
validates the PID and holder binding through SVC-VAL, and erases the response
and key. A service restart ends outstanding online requests. The proximity
option directs the user to the device-local reader, where the age result stays.

`./gradlew :svc-verifier:verifierTest` includes a loopback smoke that runs the
portal, the SDK HTTP transport, the Kotlin verifier and SVC-VAL. The wallet test
driver signs and encrypts a PID presentation for the request served by the
backend. The smoke also drives a mismatched holder nonce, unknown status,
registry suspension, expiration and replay.
