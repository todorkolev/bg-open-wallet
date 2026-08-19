# OPS-EVIDENCE — typed public evidence and generic batch runtime

Component: `OPS-EVIDENCE` · profile `onboarding-synthetic-v1` · overlay
`SYNTHETIC_E2E_V1` · Gradle project `:ops-evidence`.

This module implements two things and nothing else:

1. a typed public-evidence surface that admits only schema-allowed SHA-256
   digests, typed outcomes and non-identity metadata; and
2. the generic immutable superseding evidence batch store with its exact
   signature, supersession, lineage and retention rules.

The two encrypted protected-object classes (physical iOS IPA and the Apple
trust-review workforce identity mapping) are **not** here. They require one
random 256-bit DEK per object wrapped only by the typed `OPS-KEYS` broker, and
that broker capability does not exist yet: `syn-evidence-object-{object}` is a
pattern key, and the broker's public surface is `sign`, `mac`, `revoke`,
`destroy`, `status` with no wrap or encrypt. Building that custody here would be
a hand-built peer of a typed component. It is `BGOW-001.70`. Offline
final-review verification tooling is `BGOW-001.66`. Neither the canonical
`INDEX` artefacts nor the `FINAL` files are produced here.

## Composition

`SyntheticEvidenceComposition.provision` is the composition root and lives in
main source, not test source. It reads the real `infra/key-management/catalogue.json`,
builds the real typed `TypedKeyBroker`, provisions the static catalogue, obtains
a PKIX-validated X.509 SVID for this component's workload identity and loads the
counterpart declaration. There is no stub signer and no test-only bean graph.
Provisioning fails closed if the deployed catalogue's purpose, domain or service
owner for a batch class has drifted from what this component expects.

## Hazards removed rather than guarded

- **Raw subject octets have no representable parameter.** The public submission
  type carries eleven typed values and no `ByteArray`, `String`, `Map` or
  `List`. `schema_version`, `profile_id` and `subject_digest_input` are profile
  constants and `retention_until` is derived, so a producer cannot influence
  them at all. Every remaining member has a bounded restricted-alphabet grammar,
  so a raw credential, presentation, document, bearer token, identity index or
  secret is not expressible anywhere in the payload.
- **Self-supersession is impossible by construction.** The content address is
  the SHA-256 of the canonical payload, and `supersedes_digest` is a member of
  that payload, so an object naming itself would have to be a SHA-256 fixed
  point.
- **Mixed-class supersession is impossible by construction.** A store is bound
  to one batch class and one workload identity, and the typed broker authorises
  one key for that identity, so a chain cannot cross a class boundary. There is
  no check, because there is no reachable state to check.
- **Overwrite is impossible by construction.** The store publishes no update,
  delete or put-by-key operation. The only mutation is append.

## Hazards that are guarded, and why they could not be removed

- **The untyped `CTR-038` ingress.** Bytes arriving over the wire cannot be made
  unrepresentable, so `PublicEvidencePayload.admit` is a closed-world validator:
  exact RFC 8785 JCS octets, exactly the fifteen canonical members, and each
  member reconstructed through the same typed value the in-process surface takes.
  Producing and admitting therefore share one oracle.
- **Retention expiry and restore.** Expiry is a state transition, not a shape,
  so it is enforced: an expired object leaves the store, its address enters the
  deletion journal, and a later restore reconciles against that journal before
  any restored object becomes visible.

## Fail-closed counterpart

`EvidenceBatchClass.OPERATIONAL_AUDIT` is declared because the batch rules are
generic across both classes, but `OPS-OBS` has no runtime: its README states
that all 84 obligations are deferred and that no runtime path produces or
accepts audit DSSE or `CTR-038` evidence. Rather than consume something that
does not exist, this component declares the exact artefact it requires in
`integration/control-plane/observability-evidence/required-counterpart-artefact.json`
and refuses the class until that artefact exists. Two independent controls hold:
the declaration is unsatisfied, and the typed broker refuses `audit-dsse-signer`
to this component's workload identity.

## Where the values come from

Implementation constants live in `EvidenceProfile`. They are deliberately not
read from `baseline/` at runtime: the tests read canon and compare it against
these constants, so corrupting either side fails a named test instead of moving
both together. The canonical sources are
`baseline/test-profiles/onboarding-synthetic-v1.yaml`
(`project_wire_formats.dsse_payloads.evidence_result`,
`project_wire_formats.dsse_payloads.operational_audit_batch`,
`project_wire_formats.sha256`, `project_wire_formats.json_payload`,
`project_wire_formats.compact_jws` and the `evidence` block),
`docs/evidence/README.md` for the typed result vocabulary and
`docs/architecture/security-and-privacy.md` for the data classification classes.

Canon fixes no vocabulary for `evidence_type` and names no single value for
`privacy_classification` on this artefact. Neither was invented: `evidence_type`
is constrained to a bounded typed token so that no prohibited class fits in it,
and public evidence admits only the two non-identity classes `D0` and `D1`,
which can only admit less than the acceptance criterion allows, never more.

## Verification

`./scripts/build/run-target.sh verify` runs `gradle check`, which runs
`:ops-evidence:opsEvidenceTest`. A single test can be selected with
`BGOW_OPS_EVIDENCE_TEST_FILTER`. Every declared obligation maps to exactly one
test, every test discharges a declared obligation, and the suite fails if a test
executes no assertion or if the test source catches anything wider than the four
named refusal types.

This is engineering evidence for one implementation task. It is not a
certification, conformance or production-readiness claim.
