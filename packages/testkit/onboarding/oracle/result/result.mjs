// Builds the typed digest-bound result and validates it BEFORE anything is
// written.
//
// The eleven binding names are read from the control plan rather than restated
// here. The schema also lists them, which is deliberate duplication: the
// emitter compares the two and refuses when they disagree, so neither the plan
// nor the schema can drift alone and quietly shrink what a result must carry.
//
// Every binding says what bytes it came from. A digest with no stated
// provenance cannot be told apart from one that was invented, and this gate's
// whole difficulty is that a plausible artifact is cheap to manufacture.
//
// Nothing here discharges a control. SEC-001-C01 is the one control the plan
// assigns to this task, and this gate cannot produce its evidence; the result
// records that with the missing input named, and the schema has no DISCHARGED
// value for it to claim instead.

import { randomBytes } from 'node:crypto';

import { canonicalDigest, canonicalize, sha256Hex } from '../evaluator/jcs.mjs';
import { SchemaViolation, validateInstance } from '../evaluator/schema.mjs';

export class ResultError extends Error {}

export const OWNED_CONTROL_ID = 'SEC-001-C01';

// The observer-collusion matrix SEC-001-C01's predicate spec is about needs two
// relying parties and an issuer comparing wire-visible values across repeated
// presentations. This gate's five simulator roles are device evidence, holder
// authentication, identity proofing, authentic source and PID activation:
// there is no relying party, no verifier and no presentation, so there is no
// collusion coverage to measure. The artifacts are trivially constructible from
// the committed regression fixtures, which is exactly why constructing them
// would be a fabricated security-control discharge.
export const OWNED_CONTROL_MISSING_INPUT =
  'an observer-collusion scenario matrix from a run that has relying parties and presentations: '
  + 'two relying parties and an issuer comparing wire-visible values across repeated '
  + 'presentations of the same credential, with an effect journal from that run';
export const OWNED_CONTROL_RATIONALE =
  'this gate simulates device evidence, holder authentication, identity proofing, authentic '
  + 'source and PID activation only; it has no relying party, no verifier and no presentation '
  + 'flow, so there is no collusion coverage to measure and any artifact produced here would be '
  + 'a fabricated discharge rather than evidence';

// Read from the bytes, never from a list written here.
export function requiredBindingNames(controlPlan) {
  const declarations = new Set();
  for (const control of controlPlan.controls) {
    const names = control.executable_oracle?.binding_requirements
      ?.required_at_implementation_execution;
    if (!Array.isArray(names) || names.length === 0) {
      throw new ResultError(`control ${control.control_id} declares no execution bindings`);
    }
    declarations.add(canonicalize([...names].sort()));
  }
  if (declarations.size !== 1) {
    throw new ResultError(
      `the control plan declares ${declarations.size} different execution binding sets; `
        + 'refusing to choose one',
    );
  }
  return Object.freeze(JSON.parse([...declarations][0]));
}

function binding(value, anchoredTo) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ResultError(`a binding was given no value (anchored to ${anchoredTo})`);
  }
  return Object.freeze({ value, anchored_to: anchoredTo });
}

export function mintRunId() {
  // 128-bit opaque identifier from the platform CSPRNG, as
  // baseline/conformance-profile.md fixes for opaque identifiers. Unseeded, and
  // the only thing recorded about it is the identifier itself, which is its
  // purpose.
  return randomBytes(16).toString('hex');
}

export function buildExecutionBindings({
  controlPlan,
  ledger,
  reproducibilityManifest,
  labManifest,
  candidateBuild,
  runId,
}) {
  if (candidateBuild === undefined) {
    throw new ResultError(
      'no candidate build binding was supplied; refusing to invent one. A host run must state '
        + 'what identifies the candidate, and a container run must supply its image digest.',
    );
  }
  const control = controlPlan.controls.find((row) => row.control_id === OWNED_CONTROL_ID);
  if (control === undefined) {
    throw new ResultError(`the control plan does not carry ${OWNED_CONTROL_ID}`);
  }
  const controlPlanDigest = canonicalDigest(controlPlan);
  const executorManifestDigest = canonicalDigest(labManifest);
  const bindings = {
    CANDIDATE_BUILD_SHA256: binding(candidateBuild.value, candidateBuild.anchored_to),
    CANONICAL_INPUT_SET_DIGEST: binding(
      ledger.canonical_input_set_digest,
      'canonical_input_set_digest of packages/contracts/readiness/synthetic-e2e-v1.json',
    ),
    CONTROL_ID: binding(
      OWNED_CONTROL_ID,
      'the single control packages/testkit/control-plans/synthetic-e2e-v1.json assigns to this task',
    ),
    CONTROL_PLAN_SHA256: binding(
      controlPlanDigest,
      'JCS SHA-256 over packages/testkit/control-plans/synthetic-e2e-v1.json',
    ),
    EVALUATOR_ANCHOR_SHA256: binding(
      canonicalDigest(control.executable_oracle.evaluator),
      `JCS SHA-256 over the declared evaluator of ${OWNED_CONTROL_ID} in the control plan`,
    ),
    EXECUTOR_MANIFEST_SHA256: binding(
      executorManifestDigest,
      'JCS SHA-256 over the lab integrity manifest this run built by exhaustive walk',
    ),
    PREDICATE_SPEC_SHA256: binding(
      canonicalDigest(control.executable_oracle.predicate_spec),
      `JCS SHA-256 over the predicate spec of ${OWNED_CONTROL_ID} in the control plan`,
    ),
    PRODUCER_MANIFEST_SHA256: binding(
      canonicalDigest(reproducibilityManifest),
      'JCS SHA-256 over the G1 reproducibility manifest, which is the producer of these inputs',
    ),
    PROFILE_SHA256: binding(
      ledger.profile_sha256,
      'profile_sha256 of packages/contracts/readiness/synthetic-e2e-v1.json',
    ),
    RUN_ID: binding(runId, 'unseeded 128-bit OS CSPRNG identifier minted for this run'),
  };
  // The execution anchor is over the inputs this run actually consumed, in a
  // fixed order, so two runs over the same bytes anchor identically and a run
  // over changed bytes cannot.
  bindings.EXECUTION_ANCHOR_SHA256 = binding(
    canonicalDigest({
      candidate_build_sha256: candidateBuild.value,
      canonical_input_set_digest: ledger.canonical_input_set_digest,
      control_plan_sha256: controlPlanDigest,
      executor_manifest_sha256: executorManifestDigest,
      profile_sha256: ledger.profile_sha256,
    }),
    'JCS SHA-256 over the ordered tuple of inputs this run consumed',
  );
  return Object.freeze(bindings);
}

function assertSchemaHasNoRef(schema) {
  // This lab's schema subset implements no $ref. A $ref would therefore
  // validate NOTHING while reading like a constraint, which is the quietest
  // possible way to lose a required member. Refuse the schema instead.
  if (canonicalize(schema).includes('"$ref"')) {
    throw new ResultError(
      'the result schema contains $ref, which this validator subset does not implement; '
        + 'a referenced subschema would silently constrain nothing',
    );
  }
}

export function emitResult(result, schema, controlPlan) {
  assertSchemaHasNoRef(schema);
  // The schema and the control plan must agree on the eleven names.
  const declared = requiredBindingNames(controlPlan);
  const schemaNames = [...schema.properties.execution_bindings.required].sort();
  if (canonicalize(schemaNames) !== canonicalize([...declared])) {
    throw new ResultError(
      'the result schema and the control plan declare different execution bindings: '
        + `schema ${schemaNames.join(',')} vs plan ${[...declared].join(',')}`,
    );
  }
  // Validated BEFORE anything is written. `emitResult` returns bytes; it does
  // not touch the filesystem, so an invalid result cannot reach a file through
  // this path at all.
  try {
    validateInstance(result, schema);
  } catch (error) {
    if (!(error instanceof SchemaViolation)) throw error;
    throw new ResultError(`the result does not satisfy its own schema: ${error.message}`);
  }
  const canonical = canonicalize(result);
  return Object.freeze({ canonical, sha256: sha256Hex(canonical) });
}
