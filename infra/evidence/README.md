# OPS-EVIDENCE — typed public evidence and generic batch runtime

Component: `OPS-EVIDENCE` · profile `onboarding-synthetic-v1` · overlay
`SYNTHETIC_E2E_V1` · Gradle project `:ops-evidence`.

This module implements three bounded surfaces:

1. a typed public-evidence surface that admits only schema-allowed SHA-256
   digests, typed outcomes and non-identity metadata; and
2. the generic immutable superseding evidence batch store with its exact
   signature, supersession, lineage and retention rules; and
3. a separate encrypted namespace for exactly the physical iOS IPA and Apple
   trust-review workforce mapping.

The protected namespace streams plaintext only through bounded memory and asks
the typed `OPS-KEYS` broker to generate a fresh AES-256-GCM DEK, encrypt the
object, and wrap that DEK under the uniquely resolved
`syn-evidence-object-{object}` custody key. Persistence contains only metadata,
ciphertext, nonces and wrapped-DEK bytes. It has no archive, cache, plaintext
backup, export, hold or temporary-file surface. Offline final-review tooling is
`BGOW-001.66`; neither the canonical `INDEX` artefacts nor the `FINAL` files are
produced here.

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
- **Self-supersession cannot enter through either path.** Normal submission is
  content-addressed from the canonical payload. Restore independently admits
  that payload and recomputes the address, so persisted input cannot bypass the
  same fixed-point construction.
- **Mixed-class supersession cannot enter through either path.** Normal
  submission is bound to one class-specific store; restore additionally checks
  every persisted record's class before staging it.
- **Overwrite is impossible by construction.** The store publishes no update,
  delete or put-by-key operation. The only mutation is append.
- **Deletion assertions are not caller-constructible.**
  `ProtectedDeletionReceipt` is a sealed public view whose only implementation
  is private to this file. The store derives it from the live encrypted record
  only after the exact retention boundary and observed OPS-KEYS destruction;
  no caller can supply deletion flags or a receipt digest to its issuer.

## Hazards that are guarded, and why they could not be removed

- **The untyped `CTR-038` ingress.** Bytes arriving over the wire cannot be made
  unrepresentable, so `PublicEvidencePayload.admit` is a closed-world validator:
  exact RFC 8785 JCS octets, exactly the fifteen canonical members, and each
  member reconstructed through the same typed value the in-process surface takes.
  Producing and admitting therefore share one oracle.
- **Retention expiry and restore.** Expiry is a state transition, not a shape,
  so it is enforced: an expired object leaves the store, its address enters the
  deletion journal, and a later restore reconciles against that journal before
  any restored object becomes visible. Before publishing any restored batch,
  restore also checks the class, typed admission, exact key-version/SPKI
  binding, signature, content address, metadata, predecessor uniqueness and
  lineage. The complete restore-value enumeration is `StoredEvidence`,
  `ProtectedObjectRecord` and `ProtectedDeletionReceipt`: protected records
  receive key identity, shape, retention, AEAD and plaintext-address checks;
  receipts receive address, retention-boundary and actual destroyed-key checks
  plus exact class, ciphertext, wrapped-DEK, key-version and retention matching
  whenever the named record is present. A receipt is validated before it can
  suppress that record. A destroyed or missing custody key remains authoritative
  for a stale record even when no receipt is present.
- **Protected access and cache behavior.** Those are observable protocol
  mechanisms rather than removable shapes. The public path always returns one
  constant empty not-found response. A protected read requires a live PKIX-
  validated exact SPIFFE SVID plus matching run, digest and class purpose, and
  every successful response is `private,no-store`.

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
executes no assertion or if the test source catches anything wider than the five
named refusal types.

This is engineering evidence for one implementation task. It is not a
certification, conformance or production-readiness claim.
