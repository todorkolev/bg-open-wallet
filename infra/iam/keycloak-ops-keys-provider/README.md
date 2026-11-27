# FULL workforce realm signer

Build with the repository's pinned JDK 21 and Kotlin 2.3.10. Set
`keycloakServerLibraries` to `/opt/keycloak/lib/lib/main` extracted from the
Keycloak 26.6.2 server image selected for the deployment. The provider compiles
against that image's SPI support and uses its gRPC and Netty runtime. The
`keycloakProviderRuntime` Gradle task stages the extension and its additional
runtime JARs for the server's `providers/` directory. `assemble` emits the
provider JAR, sources and a digested input manifest for SBOM and provenance.

Generate the import with
`PYTHONPATH=infra/iam python3 -m fixture_contract.workforce SYNTHETIC_FULL_V1 full-realm.json`.
The FULL realm expects the workforce workload API socket at
`SPIFFE_ENDPOINT_SOCKET` and the workforce-iam broker at
`BGOW_WORKFORCE_BROKER_HOST` and `BGOW_WORKFORCE_BROKER_PORT`. Provision named
workforce accounts and enrolled WebAuthn credentials separately. Registrar
accounts use a single `bgow-registrar-side` attribute set by the workforce
administrator.

`BGOW_WORKFORCE_PUBLIC_PINS` identifies a read-only public file. Its first line
is the positive generation and unpadded base64url DER SPKI of the current
P-256 key, separated by a space. A rotation adds a second line with the previous
generation, previous public key and its UTC expiration in ISO 8601 format.
Publish it atomically from the trusted key lifecycle and install it alongside
the broker cutover. Preserve the previous pin for the lifetime of outstanding
tokens (at most 15 minutes). Keep the current generation across process
restarts. JWKS serves at most two public keys. Every signature uses the
`workforce-realm-signer` handle over TLS 1.3 and is verified against the active
pin before it can leave the SPI. The two-second issuance probe cache stores
only a readiness deadline.

The workforce realm emits ES256 tokens because the OPS-KEYS catalogue binds
this handle to P-256. Portal and connector verifiers must admit ES256 with the
workforce realm JWKS and the configured module audience.
