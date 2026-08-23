# SVC-VERIFIER

This module implements the active synthetic verifier boundary as a small Kotlin
library with no external Maven coordinates. The Gradle build uses only the
Kotlin standard library supplied by the sealed build image.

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
