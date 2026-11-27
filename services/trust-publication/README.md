# Trust publication HTTP runtime

The active WebFlux application accepts the verified run bootstrap, typed OPS-KEYS
signers and projection stores through `TrustRuntimeInputs`. It serves the
canonical projection and trusted-time current, chain-page and successor routes
over TLS 1.3. The trust projection carries the run's public trust-domain roots and
key histories. GET and HEAD use the same signed bytes and cache headers.

For the sealed public plane, start `:svc-trust:bootRun` with
`BGOW_TRUST_READ_ONLY=true` and the TLS certificate and private key for the
listener. Set `SERVER_SSL_ENABLED=true` and
`SERVER_SSL_ENABLED_PROTOCOLS=TLSv1.3`. Pass these inputs from the verified run
handoff.

- `BGOW_TRUST_RUN_ID`
- `BGOW_TRUST_BOOTSTRAP_PATH` and `BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH`
- `BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256`
- `BGOW_TRUST_PROJECTION_CHAIN_PATH` and `BGOW_TRUST_TIME_CHAIN_PATH`

The chain paths point to sealed `FileChainPersistence` snapshots. Startup binds
the initial projection signer and time genesis to the bootstrap, authenticates
the successor through the initial signed projection, and verifies the chain and
final trusted-time binding before serving requests. Archive mode uses only
public verification keys for the published objects.
