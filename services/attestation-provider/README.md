# Attestation Provider ingress and mobile issuance

The PoA ingress listens on `BGOW_ATTEST_PORT` using the canonical padded
HTTP/2 protocol. With extended issuance enabled by a document signer or
`BGOW_ATTEST_EXTENDED_ENABLED=true`, the separate standard TLS ingress
supports HTTP/1.1 and HTTP/2. It listens on `BGOW_ATTEST_EXTENDED_PORT`,
which defaults to `8444` when extended issuance is enabled. Route the
extended public authority, discovery, credential, nonce, and status routes
to that listener. Set `BGOW_ATTEST_EXTENDED_AUTHORITY` to its public DNS
authority when it differs from `BGOW_ATTEST_AUTHORITY`. Set
`BGOW_WP_ATTEST_NONCE_ISSUER` in Wallet Provider to the extended HTTPS origin.

Configure the P-256 key pair with
`BGOW_ATTEST_NONCE_SIGNER_PUBLIC_KEY_X509` and
`BGOW_ATTEST_NONCE_SIGNER_PRIVATE_KEY_PKCS8`. Production startup requires
both for extended issuance. Wallet Provider verifies the nonce against
`BGOW_WP_ATTEST_NONCE_PUBLIC_KEY_X509`. Configure `BGOW_PID_PUBLIC_ORIGIN`
to match PID Provider's access token issuer. Extended redemption requires a
live WIA status lookup through the configured Status Service lifecycle endpoint.

`BGOW_ATTEST_EXTENDED_MIN_KEY_ASSURANCE` controls the minimum for key storage
and user authentication. The default is `HIGH`. Values are `BASIC`,
`ENHANCED_BASIC`, `MODERATE`, and `HIGH`, or their `iso_18045_*` wire values.
The legacy `BGOW_ATTEST_EXTENDED_MINIMUM_KEY_ASSURANCE` remains accepted.
Requests below the threshold receive `INSUFFICIENT_KEY_ASSURANCE`.
