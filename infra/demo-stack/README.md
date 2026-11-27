# BG Open Wallet Docker demo

**SYNTHETIC TEST / NOT CERTIFIED**

Run from the repository root with Docker Engine and Compose v2.24 or later,
a JDK 25, Node.js 24, Python 3, Bash, flock, GNU tar and OpenSSL 3. Set `JAVA_HOME`
to the JDK. The first run pulls the base images and reuses the Gradle dependency
cache. Gradle uses the repository's provisioned Maven mirror when available.

```sh
./infra/demo-stack/up.sh
node infra/demo-stack/smoke-live-docker.mjs
./infra/demo-stack/down.sh
```

Bring-up compiles the repository's Kotlin services in a temporary source tree
and builds the Docker images from staged outputs. It generates a new CA and
synthetic signing material on each fresh run. The Compose project binds only
Nginx on `127.0.0.1:443`. It keeps workload ports on an internal Docker
network and binds each canonical TLS authority to its SNI and Host. The private
workload network uses `172.30.44.0/24`, with Nginx at `172.30.44.2` so the
portal BFFs can trust only the edge when resolving forwarded client details.
Membership and Trust also use verified TLS 1.3 between Nginx and their own listeners.
PostgreSQL 18 gives Wallet Provider, ABCA, PID and Keycloak separate databases.
Flyway applies the repository SQL before dependent services start. Go
transparency and witness run on the private network.

The smoke uses the run CA directly, so it needs no host DNS, OS trust changes or
browser. It verifies TLS 1.3, hostname binding, edge headers, TLS 1.2 rejection,
and rejection with default trust and a foreign CA. It queries Flyway history and
the tables inside PostgreSQL and exercises the Go HTTP handlers from another
container on the private network.

## Portal routing

Nginx serves the repository's bilingual HTML, CSS and JavaScript from three
read-only mounts and sends HSTS, CSP, `nosniff`, `no-referrer` and
`X-Frame-Options: DENY`. Each portal's browser API and health paths go to a
non-root Java 25 container with a read-only filesystem, all capabilities
dropped, and privilege escalation disabled. The Node.js image runs the
synthetic Mailbox Viewer and TS12 PSP fixtures. The Operator authority workloads serve read projections on the private network.
They record checked RP lifecycle commands through SVC-RPREG, provider
registrations through SVC-PREG, and containment and notification handoffs
through SVC-INCIDENT.

| Portal | Static page | Browser routes |
| --- | --- | --- |
| Verifier | `/` | `/auth/portal/*`, `/api/portal/*` on `svc-verifier` |
| Self-Care | `/`, `/status`, `/recovery`, `/notices`, `/support`, `/rights` | `/auth/selfcare/*`, `/api/selfcare/*` on `svc-wp` |
| Operator | `/modules/<module>` | `/auth/<module>/*`, `/api/modules/<module>/*` on each module's BFF |

All portal hosts expose `/health`. The Self-Care demo path
`/api/full/auth/start` forwards to the same BFF challenge as
`/auth/selfcare/start`. The Operator realm registers a separate client and
exact `/auth/<module>/callback` for each host. The incident-review host uses
`incident` as its module ID. Each BFF validates its own origin and audience
and issues a host-only session cookie. The smoke verifies the deployed images
and mount options, compares served assets with the repository, and exercises
the public BFF routes over TLS.

The Verifier pins the run's RP projection key and refreshes the signed
registry chain from a read-only mount. The smoke suspends the e-government
RP with two approvals, then checks that normal admission denies it.
The Verifier and an independent expiry worker share a tmpfs volume for browser handoffs. Restarting
the verifier preserves unexpired handoffs and the run's source limits. The
smoke restarts the verifier during an encrypted PID handoff and checks one-time
delivery. The expiry worker removes overdue state while the verifier is stopped.

## Browser or emulator

Resolve the following names to the machine running Docker. On the same machine,
add this entry to the local hosts file.

```text
127.0.0.1 verifier.bg-open-wallet.test selfcare.bg-open-wallet.test mailbox.bg-open-wallet.test payment.rp.bg-open-wallet.test
127.0.0.1 identity.bg-open-wallet.test catalogue.bg-open-wallet.test attest.bg-open-wallet.test membership.issuer.bg-open-wallet.test
127.0.0.1 trust.bg-open-wallet.test status.bg-open-wallet.test pid.bg-open-wallet.test egov-login.rp.bg-open-wallet.test
127.0.0.1 audit.operator.bg-open-wallet.test rp-registrar.operator.bg-open-wallet.test provider-registrar.operator.bg-open-wallet.test
127.0.0.1 incident.operator.bg-open-wallet.test incident-review.operator.bg-open-wallet.test approval.operator.bg-open-wallet.test
```

Import `infra/demo-stack/.runtime/tls/root-ca.pem` into a dedicated browser or
emulator test trust store. On an emulator, resolve the names to the reachable
host address, such as `10.0.2.2` with the standard Android emulator. Use
`BGOW_DEMO_BIND_IP` if the edge must listen on a different host address.
`BGOW_DEMO_HTTPS_PORT` changes the port the host smoke connects to. Browser
flows use port 443 because the repository's canonical OIDC callbacks and
wallet URIs omit a port.

Lifecycle commands share a host lock. A stopped Docker container reserves the
Compose project for one checkout and run, including across failed startup
attempts. Run `down.sh` from the owning checkout to release the project. It
removes the containers, networks, volumes and `.runtime/` secrets. Docker
retains the built images as a local cache. Remove the run CA from the test
trust store after use.

## Synthetic dependencies

The FULL workforce realm imports all five roles and module clients. It uses
Keycloak's local ES256 key and builds the repository's MFA gate and claims mapper
for the actual Keycloak 26.6.2 image. A demo mapper supplies the portal's access-token
subject and encodes Keycloak's contextual replay ID. The smoke uses ephemeral synthetic WebAuthn
authenticators, completes real authorization-code exchanges and checks rejection
of foreign module cookies and an authenticated AUDITOR write. Checkers see
the canonical maker command fields and their verified digest before approval.

The Verifier proves the e-government OpenID4VP signed request path. Membership
proves issuance against local synthetic authorization and wallet attestation
keys and publishes its signed status list. Wallet Provider uses the real
JDBC-backed Self-care HTTP API with synthetic local signers. Trust and CTR-044
use run-scoped local keys. This topology provides demo evidence for the checked
paths. Production workloads require independently governed trust material,
workload identity, and the configured OPS-KEYS broker.
