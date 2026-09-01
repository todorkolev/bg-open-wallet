# Offline client resolution and trust qualification

This boundary implements BGOW-001.54 without inventing an activated run,
Android emulator, iOS simulator, or manager-owned host namespace. The exact
client surfaces are `ANDROID`, `IOS`, `BROWSER`, `BACKEND`, and `CLI`.
`unresolved-qualification.tsv` records each absent input with an artifact,
complete executable-set, or execution-evidence trigger. A run-context artifact
can clear only its own row. An executable appearing on `PATH` clears only the
row naming that exact required set. An operation row clears only when its exact
canonical DSSE receipt is bound to the run and verifies under a runner authority
configured independently of the receipt.

The shipped receipt-authority set is deliberately empty because no qualified
client-lane runner authority is established by current canon. Therefore every
execution receipt fails closed with `CLIENT-RECEIPT-NO-AUTHORITY`. Tests execute
the positive path with an explicitly injected test-only P-256 authority and
also prove that a different key fails as `CLIENT-RECEIPT-SIGNATURE`, not as an
algorithm error. No test authority is present in the shipped set.

While any applicable row remains, the executable admission command rejects a
PASS claim by lane name:

```text
python3 -m scripts.platform.client_qualification verify-unresolved
python3 -m scripts.platform.client_qualification claim-pass ANDROID
python3 -m scripts.platform.client_qualification claim-pass IOS
python3 -m scripts.platform.client_qualification claim-pass BROWSER
python3 -m scripts.platform.client_qualification claim-pass BACKEND
python3 -m scripts.platform.client_qualification claim-pass CLI
```

The Compose document carries one exact run CoreDNS resolver for each declared
lane, no second eligible split-zone resolver, no public fallback, unchanged
out-of-zone resolution, and an empty outside-scope inventory. This is committed
configuration data and is validated without claiming that a live container or
device performed resolution. The exact run address remains a required manager
input.

`validate_transport_trust` consumes real DER certificates and uses OpenSSL's
strict verifier with only the supplied root: default CA file, directory, and
store loading are disabled. It checks the authenticated run and exact canonical
authority set, exact root and edge SHA-256 digests, one-anchor cardinality,
serverAuth purpose, DNS-SAN hostname, issuer/signature adjacency, basic
constraints, key usage, pathLen, root self-signature, critical extensions,
name constraints, and RFC 5280 policy processing. The complete path is checked
at both interval endpoints. Revocation is not enabled because no authoritative
CRL or OCSP input exists for this transport profile; it is not silently treated
as successful revocation checking. Every rejection occurs before the HTTP
callback is invoked.

`ScopedClientInstaller` executes install/remove against real files under a
caller-owned scratch root. It creates one read-only exact root per lane, a fresh
browser-profile marker, backend/CLI read-only CA bundles, and separate
Android/iOS system-association OS-trust state. Its destination cannot be a
known system/global trust or resolver root. Removal walks only the exact run
subtree and succeeds only when that subtree is absent; tests also compare the
host resolver and system CA locations before and after. This file lifecycle is
not a substitute for the absent live namespace/emulator/simulator operations,
whose authenticated execution rows remain unresolved.

## Verification coverage

Run the task-owned checks with:

```text
PATH=/workspaces/bg-open-wallet/.venv/bin:$PATH \
  python3 -B -m unittest discover -s scripts/platform -p 'test_*.py'
```

These Python checks run in the path-filtered `synthetic-runtime` workflow for
changes under `infra/platform/local/**` or `scripts/platform/**`. They exercise
the real certificate validator, resolver declarations, receipt authentication,
lane PASS denial, and file install/remove lifecycle.

The sealed repository gate's `scripts/build/container-entrypoint.sh verify`
does **not** invoke `scripts/platform/test_*.py`. It exercises the existing
Gradle/npm/Go/Swift and workload-isolation build graph; the build-foundation
gate also scans `infra/` for forbidden native-lock drift, and `git diff --check`
checks patch whitespace. None of those sealed-gate steps executes this module's
Python X.509, resolver, receipt, lane-admission, or lifecycle tests. A green
sealed gate must therefore be reported separately from the Python suite and is
not evidence that these task-owned checks ran.

## Current unresolved inputs

| Oracle | Missing input | Trigger kind |
| --- | --- | --- |
| `RUN_CONTEXT` | accepted BGOW-001.50 release run context | `ARTIFACT` |
| `ANDROID_EMULATOR_TOOLS` | `adb` and `emulator` | `EXECUTABLE_SET` |
| `IOS_SIMULATOR_TOOLS` | `xcrun` | `EXECUTABLE_SET` |
| `COMPOSE_RESOLUTION_RUN` | activated-run Compose resolution receipt | `EXECUTION_EVIDENCE` |
| `HOST_SPLIT_RESOLVER_RUN` | host split-resolver install/resolve/remove receipt | `EXECUTION_EVIDENCE` |
| `ANDROID_RESOLUTION_TRUST_RUN` | Android emulator resolution/trust receipt | `EXECUTION_EVIDENCE` |
| `IOS_RESOLUTION_TRUST_RUN` | iOS simulator resolution/trust receipt | `EXECUTION_EVIDENCE` |
| `BROWSER_RESOLUTION_TRUST_RUN` | fresh browser profile resolution/trust receipt | `EXECUTION_EVIDENCE` |
| `BACKEND_RESOLUTION_TRUST_RUN` | backend bundle resolution/trust receipt | `EXECUTION_EVIDENCE` |
| `CLI_RESOLUTION_TRUST_RUN` | CLI bundle resolution/trust receipt | `EXECUTION_EVIDENCE` |
| `ANDROID_SYSTEM_ASSOCIATION_RUN` | Android OS-trust association fetch/reversal receipt | `EXECUTION_EVIDENCE` |
| `IOS_SYSTEM_ASSOCIATION_RUN` | iOS OS-trust association fetch/reversal receipt | `EXECUTION_EVIDENCE` |

This is synthetic engineering qualification only. It emits no lane PASS,
production, certification, interoperability, or compliance claim.
