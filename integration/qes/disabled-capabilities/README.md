# Disabled external-capability absence proof

This integration module proves that the active `onboarding-synthetic-v1` graph
has no executable QES, qualified seal, qualified timestamp/preservation,
device-AdES/QC, payment-SCA, identity-transparency or second-channel signing
notification path. It adds no adapter, component manifest, Compose profile,
credential, route, process or library.

## Proof modes

**Driven rejection proofs:**

- the exact seven members of the real `SVC-VAL` `DisabledCapability` enum are
  submitted to `ValidationService`; each yields its exact `UNSUPPORTED_*`
  observation and `ValidationOutcome.UNSUPPORTED`, including preservation;
- each disabled route ID is submitted to the real `SVC-VERIFIER`
  `VerifierFacade` with a poison request builder and an observed empty store;
  every call yields `UNSUPPORTED_ROUTE` before request construction or state;
- the real Android `KeyAdapterSelector` is driven with the physical-only lane,
  no physical bridge and an observed synthetic adapter; it refuses with
  `runtime fallback is prohibited` without touching key, authorization or
  signing state;
- the real `ControlPlaneComposition` is loaded and repository bindings are
  verified; its seven-component allowlist and empty external-processors,
  production-claims and admitted-fallbacks sets are asserted.

**Pure-absence proofs:**

- device-AdES/QC, second-channel signing notification and Android/iOS wallet
  QES/seal/payment entry points are absent from disabled-declaration scans;
  Swift is payload-free scan input and is not compiled;
- `ADP-QTSP` and `ADP-SCA` are inactive registry members with empty execution
  overlays, their directories contain only `COMPONENT.yaml`, and settings,
  build/Compose topology and Gradle metadata contain no disabled route or
  coordinate;
- the Go transparency gate has only the `release` event and refuses before
  `prepare`; retry shares that gate. Existing Go tests execute in the sealed
  repository gate;
- the exact `OPS-EVIDENCE` source/callable allowlist has no qualified
  preservation submit, renewal or export surface, so generic evidence storage
  cannot substitute for preservation;
- repository directory walks prove that no future identity-transparency,
  payment or QTSP-adapter directory was created while allowing unrelated active
  topology to grow.

The impossible-by-construction hazards are the missing build/runtime topology,
the closed validation enum, the two-member verifier route allowlist, and the
single selected Android key lane with no fallback edge. Source/topology guards
remain because the acceptance criteria explicitly require executable absence
evidence against later repository drift; they inspect code/topology after
comments are stripped, never prose. The module does not simulate a disabled
service.

The build scan admits reviewed Gradle project names and adapter roots. QTSP Java
and Kotlin sources must stay in the QTSP package, and its JavaExec tasks must
declare the reviewed compiler or test entry point and matching classpath.

Run `:disabled-capabilities-e2e:disabledCapabilitiesTest` for the driven and
absence suite. `:disabled-capabilities-e2e:disabledCapabilitiesMutationTest`
attacks the allowlists by adding a disabled verifier route, a capability mapped
to `VALID`, a payment control-plane component, QTSP/payment build topology, a
pre-gate transparency call, a preservation callable, wallet APIs and a future
adapter directory. Each control first passes and every mutant reddens.

The exact composition and expected results are RFC 8785 JCS files. The TSV maps
every task ACC/WAL/SRV obligation to one executing test and a failure reason
that the suite requires to be observed.
