# APP-OPERATOR

The Bulgarian and English operator portal serves the synthetic FULL profile. Each module runs in its own process with a dedicated host, OIDC client, permission, backend connector and in-memory session store.

| Module | HTTPS host | Keycloak operator roles | Resource permission |
|---|---|---|---|
| Audit viewer | `audit.operator.bg-open-wallet.test` | AUDITOR | `audit.read` |
| RP registrar | `rp-registrar.operator.bg-open-wallet.test` | REGISTRAR + one of MAKER or CHECKER | `rp.lifecycle` |
| Provider registrar and catalogue | `provider-registrar.operator.bg-open-wallet.test` | REGISTRAR + one of MAKER or CHECKER | `provider.lifecycle` |
| Incident review | `incident-review.operator.bg-open-wallet.test` | MAKER or CHECKER | `incident.review` |
| Privileged approvals | `approval.operator.bg-open-wallet.test` | MAKER, CHECKER or read-only KEY_CUSTODIAN | `privileged.approval` |

## Runtime configuration

Run `./gradlew :app-operator:installOperatorBff` from the repository root to stage the Kotlin distribution. Run `npm start` in this directory with `OPERATOR_MODULE`, `OPERATOR_ISSUER` and `OPERATOR_BACKEND_ORIGIN`. The issuer is the exact Keycloak realm HTTPS issuer URL. The backend is a fixed HTTPS origin for that module. Keep port 8080 on the private side of the HTTPS edge, preserve the canonical Host header, and set OPERATOR_TRUSTED_PROXY_CIDRS to the direct ingress peers. The `synthetic-full-v1` Compose profile in [runtime.synthetic-full.yml](runtime.synthetic-full.yml) declares the five edge authorities and isolates each process on its own internal network. Each network needs a scoped HTTPS connector for its backend and the realm. The platform provides the test DNS, TLS 1.3 ingress and authenticated workload egress.

Configure a public Keycloak authorization-code client `app-operator-<module>` per module. Require PKCE S256, disable direct grants, and allow precisely the module's `/auth/<module>/callback` as its redirect URI. Configure the phishing-resistant flow for `urn:bg-open-wallet:synthetic:phishing-resistant` and require fresh interaction. Sign RS256 tokens with the exact module audience and authorized party, the one `operator:<module>` scope, the table's `operator_permission` and the closed `operator_roles` array. The access token must carry `auth_time`, `acr` and an `operator_mfa` claim with result `VERIFIED`, exact audience and scope, and `verified_at` and `expires_at` in epoch seconds. Populate these fields from verified authentication events. The portal verifies the ID token nonce and access token against the realm JWKS. The earliest token expiry, MFA expiry, five-minute freshness limit or 15 minutes ends the session.

Logout clears the local host session and transient browser view. Sign-in asks Keycloak for fresh authentication. The browser's two-minute OIDC transaction cookie uses SameSite=Lax for the IdP callback. The authenticated session cookie uses SameSite=Strict.

## Backend connector interface

The connector independently verifies each forwarded access token, including MFA, audience, scope, role and store permission. When the connector calls a source service it uses its own scoped workload identity. All responses use JSON. The field allowlists and states are in [OperatorBackend.kt](src/main/kotlin/bg/openwallet/apps/operatorportal/OperatorBackend.kt).

- `GET /v1/operator/<module>` returns the module read model. Audit returns `events`, RP registrar returns `relyingParties` and `changes`, provider registrar returns `providers`, `catalogue` and `changes`, incident review returns `incidents` and `changes`, and approval returns `changes`. Audit accepts the enumerated event and outcome filters and exposes only hop-local IDs, UTC times and enumerated events and outcomes. The catalogue connector sources its projection from the current verified release-bound snapshot. The RP connector reads authoritative projection and verifier admission status without a holder or presentation lookup.
- `POST /v1/operator/<module>/changes` accepts the typed command with action, reference, expected version and the acting principal's JWS. Selected actions additionally carry provider category, change digest, purpose and expiry. The portal relays the JWS unchanged. The backend binds each signature to the exact command and enforces distinct named MAKER and CHECKER principals, distinct keys, version, expiry, purpose, audience and one-time use. For RP lifecycle it sends the exact command and both unchanged JWS values to SVC-RPREG. For provider lifecycle it sends them to SVC-PREG. The source services own incident decisions, dispatch and privileged execution.
- A proposal returns HTTP 202 with state `PENDING` and a reference. An adjudicated refusal returns 4xx with an allowlisted reason. A committed checker action returns HTTP 200 with state `COMMITTED`, a reference and a hop-local audit reference. On an unconfirmed service response, refresh the approval queue before retrying.

This checkout tests the portal against signed-token and service fixtures. A live FULL walkthrough requires the corresponding Keycloak configuration, workload connectors, authoritative service endpoints and platform routing.

## Verification

- `./gradlew :app-operator:check` runs the component, OIDC, role, session, and command regressions.
- `npm run test:accessibility --workspace @bg-open-wallet/operator-portal` runs the repository-pinned axe 4.10.3 in Chromium on both languages and all states for all five modules, including the sign-in shell. The runner uses the sealed browser and npm archive paths by default. The optional `OPERATOR_CHROME` and `OPERATOR_AXE_ARCHIVE` settings select a local Chromium binary and byte-identical axe archive.
