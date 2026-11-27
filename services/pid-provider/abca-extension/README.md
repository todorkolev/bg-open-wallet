# Issuer-authorization ABCA extension

`:abca-extension:assemble` builds the Keycloak 26.6.2 provider, source archive and
hashed build-input manifest with JDK 21 and Kotlin 2.3.10. Use
`-PkeycloakJdk21` and `-PkeycloakServerLibraries` to point to the bounded toolchain
and the pinned server's `lib/lib/main` when building outside the image. Deploy the
provider JAR and the matching Kotlin stdlib together.

The issuer realm registers `bgow-attest-jwt-client-auth` as its required client
authenticator and `bgow-abca-client-status` as its response and introspection
mapper. The issuer deployment supplies the `bgow-abca-runtime` provider, applies
`db/abca/V1__abca.sql` to its isolated PostgreSQL database, and injects verified
issuer and status snapshots and the typed broker MAC client. A missing runtime
or failed proof, status check, database or MAC operation refuses the request.
Set `BGOW_PLANNED_TEARDOWN` to the run cutoff, or supply it through the runtime
provider. Keycloak's timer prunes expired challenges and status associations in
batches and clears remaining material for the bound client at teardown.

The existing PID WebFlux routes use the CTR-002 PoP with `jti` and no server
challenge. The separate ABCA challenge exchange requires a compatible issuer
route and wallet client before it can be enabled for that traffic.

Run `:abca-extension:check` for the JDK 21 boundary and extension tests.
`-PabcaTestJdbcUrl` enables the PostgreSQL concurrency test against a disposable
empty database with user `abca_test`.
