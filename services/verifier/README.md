# SVC-VERIFIER

This Kotlin module implements the synthetic verifier boundary. Its portal
integration uses SVC-VAL and its pinned runtime for PID credential and holder
verification.

The base profile admits direct same-device OpenID4VP and device-local
ISO 18013-5 proof of age. The optional FULL composition adds browser and
intermediary membership, age predicate proof, and payment SCA. Each FULL lane
requires its registered RP, signer and validator dependencies.

`OnlineRequestBuilder` creates an ES256 `oauth-authz-req+jwt` with the RP access
leaf in `x5c`, the root omitted, the `x509_hash` client ID, exact 300-second
times and one fresh P-256 response-encryption key per request. The ephemeral
store returns the stored bytes for every pre-terminal GET and drops the JAR and
response private-key reference when the first response is accepted or the
request expires; later GETs return one fixed GONE body.

Raw response/key and minimised result state are isolated, one-time and bounded
to 15 minutes. Raw buffers are overwritten after parsing or expiry. Replay
state contains only a digest for 24 hours. Evidence contains only the result
digest and typed outcome. The verifier uses memory by default. Raw wallet responses
stay in memory.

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
origin. The RP SDK uses the run-specific control bearer on that protected API.

The Kotlin browser BFF keeps session ownership and request bindings in memory
with the running presentation backend. Replacing the portal HTTP listener
preserves those bindings. Set `BGOW_VERIFIER_PORTAL_STATE_DIR` to an
isolated tmpfs directory (mode `0700`) to resume browser-owned PID
requests after backend restart. Use the same run ID and RP access credential
for every verifier process in the run. Run `bg.openwallet.verifier.PortalStateExpiryKt`
with that directory and run ID in a separate supervised process on the same
runtime classpath. It sweeps every second and removes expired state while
the verifier is stopped. Unmount the state directory at run teardown and
exclude it from backups. The Docker demo configures both processes and teardown.

The owner-only snapshot uses explicit deadlines for browser sessions,
requests and results. It stores an HMAC of the proxy-normalized source under
a per-run key, so session limits survive restart. The wallet posts its
encrypted response directly to the verifier. If the verifier exits during
validation, the request becomes terminal on restart. The browser receives the
typed, minimized result once.

A loopback demo with an external verifier checks `GET /v1/presentations/ready`
using the run ID and control bearer before it serves the portal.

`./gradlew :svc-verifier:verifierTest` drives the protected SDK transport and
the browser BFF over HTTP. It reconstructs the presentation backend and BFF
from the run directory before wallet submission, before browser polling and
after delivery. The signed request resumes with the original cookie and CSRF
token. It also launches separate verifier JVMs with the same RP access
credential and exercises the source limit after restart. An independent
process removes expired keys and claims after the verifier is killed. The
wallet driver signs and encrypts a PID presentation. The suite also checks
concurrent polling, cancellation, a mismatched holder nonce, unknown status,
registry suspension and refresh, expiration and replay.

## Static portal and Kotlin browser API

Include `portal-nginx.conf` in the portal TLS virtual hosts and mount
`apps/verifier/static` read-only at `/srv/bgow/verifier`. The browser obtains
its CSRF token at `POST /auth/portal/session`; its session credential stays in
a host-only Secure, HttpOnly, SameSite=Strict cookie. Use
`POST /api/portal/requests` with a registered `useCaseId`, then
`GET /api/portal/requests/{id}` and `POST /api/portal/requests/{id}/cancel`.
API responses are private and uncached. Results retain the backend's one-time
delivery contract.

Install the membership UI at the separate registered
`membership.rp.bg-open-wallet.test` origin. Its signed request and encrypted
response use the existing wallet routes at `egov-login.rp.bg-open-wallet.test`.
That ingress must expose `/oid4vp/browser-response/{id}` in addition to the
request URI. Provision the real FULL lane registrations, signers and validators
for membership and age proof. An unconfigured lane returns `UNSUPPORTED`.

`BGOW_VERIFIER_TRUSTED_PROXY_CIDRS` accepts comma-separated CIDRs of immediate
HTTP proxy peers. The default trusts no forwarding headers. A trusted proxy
must overwrite the forwarded address, host and scheme with single values.
Validate SNI and Host at the TLS edge and restrict access to the upstream
listener. If a TCP relay terminates the connection to the listener, restrict
that relay to the trusted ingress before trusting its CIDR.
