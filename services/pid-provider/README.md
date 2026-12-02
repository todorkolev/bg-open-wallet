# PID Provider public configuration

Set `BGOW_PID_PUBLIC_ORIGIN` to the HTTPS origin clients use to discover PID
Provider and redeem credentials, for example `https://pid.bg-open-wallet.bg`.
Use the same value in Wallet Provider and Attestation Provider. Development
defaults to the bundled profile origin. Production requires an explicit public
origin and rejects RFC 2606 names.

`POST /openid4vci/{runId}/nonce` issues a 32-byte opaque nonce for canonical
onboarding. Configure the P-256 key pair in
`BGOW_PID_NONCE_SIGNER_PUBLIC_KEY_X509` and
`BGOW_PID_NONCE_SIGNER_PRIVATE_KEY_PKCS8` to enable standalone `bgow_pid_mdoc` issuance and the signed mobile nonce.
Discovery advertises its endpoint as `mobile_nonce_endpoint` and
`signed_nonce_endpoint`. Set `BGOW_PID_MOBILE_ISSUANCE_ENABLED=false` to disable
the standalone scope and endpoint. Production requires the signer when extended
scopes or `BGOW_PID_MOBILE_ISSUANCE_ENABLED=true` are configured. Pin the public key
in Wallet Provider with `BGOW_WP_PID_NONCE_PUBLIC_KEY_X509`.

`BGOW_PID_MIN_KEY_ASSURANCE` controls the minimum for both key storage and user
authentication in PID credential and batch proofs. The default is `HIGH`.
Values are `BASIC`, `ENHANCED_BASIC`, `MODERATE`, and `HIGH`, or their
`iso_18045_*` wire values. Requests below the configured threshold receive
`INSUFFICIENT_KEY_ASSURANCE`. Standalone batch configuration also accepts the
legacy `BGOW_PID_STANDALONE_MINIMUM_KEY_ASSURANCE` when the shared setting is
absent. With `BGOW_PID_ADVERTISE_BATCH_METADATA=true`, discovery advertises a
maximum batch of 12 within the 131,072-byte batch request limit.
