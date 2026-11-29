// Produces the typed digest-bound result and exits non-zero when any property
// fails.
//
// The negative controls below operate on a throwaway tree under the system
// temporary directory, never on the repository. That is not politeness: a
// control that planted an escaping symlink in the working tree could strand it
// half-modified if the process died, and a concurrent reader would see a lab
// that fails its own integrity check for a reason nobody caused.

import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

import { canonicalDigest } from '../evaluator/jcs.mjs';
import {
  B10_CONTAINER,
  B10_WORKSPACE_MOUNT,
  HOST,
  classifyExecutionEnvironment,
  deriveExecutionEnvironment,
} from '../environment.mjs';
import { evaluateStream } from '../evaluator/evaluator.mjs';
import { buildStreams, loadCorpus } from '../harness/harness.mjs';
import { compare } from '../comparator/comparator.mjs';
import { BENIGN_EXEMPTION_REASONS, sweepBenign } from '../sweeps/sweeps.mjs';
import {
  CONTRACT_ROUTE,
  CONTROL_ROUTE,
  DISABLED_GATE,
  READY,
  buildRouteRegistry,
  loadRouteInputs,
} from '../routes/registry.mjs';
import { LAB_ROUTE_HANDLERS } from '../routes/handlers.mjs';
import {
  LabIntegrityError,
  MAX_ENTRY_BYTES,
  buildLabManifest,
  digestRegularFile,
  verifyAgainstManifest,
  verifyCommittedInputDigests,
} from './lab-manifest.mjs';
import {
  OWNED_CONTROL_ID,
  OWNED_CONTROL_MISSING_INPUT,
  OWNED_CONTROL_RATIONALE,
  ResultError,
  buildExecutionBindings,
  emitResult,
  mintRunId,
  requiredBindingNames,
} from './result.mjs';

const ROOT = process.argv[2] ?? process.cwd();
const SCHEMA_PATH = 'packages/testkit/onboarding/oracle/result/semantic-lab-result-v1.schema.json';
const REPRODUCIBILITY_PATH =
  'packages/testkit/onboarding/manifests/foundation-reproducibility-v1.json';
const REPRODUCIBILITY_SHA256 =
  'ab9bceadfd6fb02f7e10fcdc604b65033c4698bb818457c2b4b663efc618d85b';
const SOURCE_LOCK_PATH = 'packages/testkit/onboarding/manifests/foundation-source-lock-v1.json';
const VECTORS_PATH =
  'packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json';

// The B10 verification container deliberately receives no Git metadata, so it
// cannot repeat the host generator's source-base object walk. Its read-only
// enforcement projection verifies the exact locks emitted by that walk: every
// output-producing generator source and every generated output. The manifest
// itself is pinned here because it cannot contain its own digest. The canonical
// input lock names source-base blobs, not necessarily the
// later worktree versions of docs, so only the Git-aware host check may compare
// those. Each refusal here names the first path, so no stale artefact can hide
// behind a generic semantic-lab failure.
const rawSha256 = (relative) =>
  createHash('sha256').update(readFileSync(path.join(ROOT, relative))).digest('hex');
const refuseDrift = (kind, relative) => {
  console.error(`foundation drift check failed: ${kind}: ${relative}`);
  process.exit(1);
};
let lockedGeneratedClosure;
try {
  if (rawSha256(REPRODUCIBILITY_PATH) !== REPRODUCIBILITY_SHA256) {
    refuseDrift('generated output drift', REPRODUCIBILITY_PATH);
  }
  lockedGeneratedClosure = JSON.parse(
    readFileSync(path.join(ROOT, REPRODUCIBILITY_PATH), 'utf-8'),
  );
} catch {
  refuseDrift('missing generated output', REPRODUCIBILITY_PATH);
}
for (const row of lockedGeneratedClosure.generator_inputs) {
  try {
    if (rawSha256(row.path) !== row.sha256) refuseDrift('authored source drift', row.path);
  } catch {
    refuseDrift('missing authored source', row.path);
  }
}
for (const row of lockedGeneratedClosure.outputs) {
  try {
    if (rawSha256(row.path) !== row.sha256) refuseDrift('generated output drift', row.path);
  } catch {
    refuseDrift('missing generated output', row.path);
  }
}
console.log(
  `foundation drift check: ${lockedGeneratedClosure.outputs.length + 1} generated outputs match`,
);

const failures = [];
function need(condition, message) {
  if (!condition) failures.push(message);
  return condition;
}
const readJson = (relative) => JSON.parse(readFileSync(path.join(ROOT, relative), 'utf-8'));

const { ledger, controlPlan } = loadRouteInputs(ROOT);
const schema = readJson(SCHEMA_PATH);
const reproducibility = readJson(REPRODUCIBILITY_PATH);
const vectors = readJson(VECTORS_PATH);
const registry = buildRouteRegistry({ ledger, controlPlan, handlers: LAB_ROUTE_HANDLERS });

// Before anything else: the committed inputs must be present and must match the
// digests G1 published with them. A lab that ran against altered inputs and
// reported a clean result would be worse than one that refused.
const inputs = verifyCommittedInputDigests(ROOT, vectors);
console.log('committed input integrity');
console.log(`  inputs checked against their published digests: ${inputs.checked_count}`);
console.log(`  missing                        : ${inputs.missing.length}`);
console.log(`  digest-corrupt                 : ${inputs.corrupt.length}`);
for (const row of inputs.corrupt.slice(0, 5)) console.log(`    ${row.path}`);
for (const row of inputs.missing.slice(0, 5)) console.log(`    missing: ${row}`);
if (!inputs.ok) {
  for (const line of [
    `the lab refuses to run: ${inputs.missing.length} inputs missing, `
      + `${inputs.corrupt.length} digest-corrupt`,
  ]) {
    console.log(`RESULT FAIL ${line}`);
  }
  process.exitCode = 1;
  process.exit(1);
}

const declaredNames = requiredBindingNames(controlPlan);
console.log('execution bindings, read from the control plan');
console.log(`  names declared by all ${controlPlan.controls.length} controls: ${declaredNames.length}`);
console.log(`  ${declaredNames.join(', ')}`);
need(declaredNames.length === 11, `the control plan declares ${declaredNames.length} bindings, not 11`);

// Integrity. The manifest is the exhaustive walk, so there is no list to omit
// an entry from; the verification re-walks and demands exact equality.
const labManifest = buildLabManifest(ROOT);
const verification = verifyAgainstManifest(ROOT, labManifest);
console.log('\nlab integrity');
console.log(`  entries enumerated             : ${labManifest.entry_count}`);
console.log(`  anomalies (links, non-regular) : ${labManifest.anomalies.length}`);
console.log(`  exact set and digest equality  : ${verification.ok}`);
need(labManifest.entry_count > 0, 'the lab integrity walk enumerated nothing');
need(labManifest.anomalies.length === 0, 'the lab tree carries a link or a non-regular entry');
need(verification.ok, 'the lab integrity verification failed on the committed tree');

// The candidate build binding is supplied, never invented. A host run says so.
const candidateBuild = {
  value: canonicalDigest(readJson(SOURCE_LOCK_PATH)),
  anchored_to:
    `JCS SHA-256 over ${SOURCE_LOCK_PATH}; this is a HOST run, so no B10 image was built and `
    + 'the candidate is identified by its committed source lock rather than by an image digest',
};

const runId = mintRunId();
const bindings = buildExecutionBindings({
  controlPlan,
  ledger,
  reproducibilityManifest: reproducibility,
  labManifest,
  candidateBuild,
  runId,
});

// The ledger's own artifact digest, which every contract carries. CTR-020 is
// READY with no contract model and no model digest, so binding to the model
// would have required inventing a value for exactly one contract.
const artifactDigests = new Map(
  ledger.contracts.map((row) => [row.contract_id, row.artifact_sha256]),
);
const readyContracts = ledger.contracts.filter((row) => row.execution_disposition === READY);
const disabledContracts = ledger.contracts.filter(
  (row) => row.execution_disposition === DISABLED_GATE,
);
const enablementPerContract = new Map(disabledContracts.map((row) => [row.contract_id, 0]));
for (const row of vectors.vectors) {
  if (!enablementPerContract.has(row.contract_id)) continue;
  const attempts = (row.cases ?? []).filter((entry) => entry.category.startsWith('ENABLE_')).length;
  enablementPerContract.set(row.contract_id, attempts);
}

// The benign sweep's exemption set, ENUMERATED in the emitted evidence rather
// than printed to a log. An exemption is the part of the corpus the sweep does
// not bound, so it is the first thing a reader needs and the last thing that
// should live only in stdout: a run whose exemption list is a console line is a
// run whose exemption list nobody can check afterwards. Each row carries the
// case it names, the reason the sweep derived for it, and the rationale that
// belongs to that reason - the sweep cannot write a rationale per case.
const corpus = loadCorpus(ROOT);
const benign = sweepBenign(corpus);
const benignAlteredIds = new Set(benign.altered.map((row) => row.case_id));
const benignExemptIds = new Set(benign.exempt.map((row) => row.case_id));
const benignReach = new Map();
for (const row of vectors.vectors) {
  for (const item of row.cases ?? []) {
    const layer = item.expected_validation === 'ACCEPT' ? 'ACCEPT' : item.expected_rejection_layer;
    if (!benignReach.has(layer)) {
      benignReach.set(layer, { layer, cases: 0, altered: 0, exempt: 0 });
    }
    const bucket = benignReach.get(layer);
    bucket.cases += 1;
    if (benignAlteredIds.has(item.case_id)) bucket.altered += 1;
    else if (benignExemptIds.has(item.case_id)) bucket.exempt += 1;
  }
}

// ---------------------------------------------------------------------------
// The seven acceptance classes AC#1 names, as typed rows.
//
// AC#1 requires every READY contract to have a success, malformed, replay,
// authorization, privacy, outage and crash-boundary oracle. The previous
// candidate executed all seven and emitted none of them: NOT_APPLICABLE
// appeared nowhere, no per-contract-and-class row existed, and CTR-020 - the
// one READY contract carrying no cases, and the one the plan names as possibly
// all NOT_APPLICABLE - appeared in no row at all. That is the silent omission
// the plan forbids, and a shorter table is exactly what it looks like.
//
// Each row is derived from an actual run, never asserted: the class names which
// cases to look at, and the execution comes from the comparator's verdict on
// those cases. A row can therefore be WRONG, and the schema is written so the
// wrong ones cannot be written at all - an EXECUTED row that executed no case,
// a NOT_APPLICABLE row that has cases, and any row carrying a mismatch all fail
// validation before a byte is emitted.
const ACCEPTANCE_CLASS_CATEGORY = Object.freeze({
  AUTHORIZATION: 'AUTHORIZATION',
  CRASH_BOUNDARY: 'CRASH',
  MALFORMED: 'MALFORMED',
  OUTAGE: 'OUTAGE',
  PRIVACY: 'PRIVACY',
  REPLAY: 'REPLAY',
  SUCCESS: 'SUCCESS',
});
// One rationale per execution type, not per row. A rationale written per row is
// how an untrue one gets recorded; this way the text cannot be tuned to the
// case it excuses.
const ACCEPTANCE_RATIONALE = Object.freeze({
  EXECUTED:
    'the corpus carries cases of this class for this contract, and every one of them was decided '
    + 'from the fixture bytes against the schemas its row pins and matched the published outcome',
  NOT_APPLICABLE:
    'the readiness ledger marks this contract READY and the G1 corpus publishes no case of this '
    + 'class for it, so there is no oracle to execute; the row is recorded rather than omitted, '
    + 'because an omitted class and an executed one look the same in a shorter table',
  NOT_EXECUTABLE:
    'the corpus carries cases of this class for this contract and at least one of them reached no '
    + 'registered predicate, so it is recorded as undecided and never as a pass',
});

const runRows = (() => {
  const { streams, reference } = buildStreams(corpus);
  return compare(streams.flatMap((stream) => evaluateStream(stream)), reference);
})();
const executionByCase = new Map(runRows.map((row) => [row.case_id, row.execution]));
const classByCase = new Map();
const casesByContractAndClass = new Map();
const acceptanceClassOfCategory = new Map(
  Object.entries(ACCEPTANCE_CLASS_CATEGORY).map(([name, category]) => [category, name]),
);
for (const row of vectors.vectors) {
  for (const item of row.cases ?? []) {
    const className = acceptanceClassOfCategory.get(item.category);
    if (className === undefined) continue;
    classByCase.set(item.case_id, className);
    const key = `${row.contract_id}|${className}`;
    if (!casesByContractAndClass.has(key)) casesByContractAndClass.set(key, []);
    casesByContractAndClass.get(key).push(item.case_id);
  }
}

const acceptanceClassResults = [];
for (const contract of readyContracts) {
  for (const className of Object.keys(ACCEPTANCE_CLASS_CATEGORY).sort()) {
    const ids = casesByContractAndClass.get(`${contract.contract_id}|${className}`) ?? [];
    const executed = ids.filter((id) => executionByCase.get(id) === 'EXECUTED').length;
    const notExecutable = ids.filter((id) => executionByCase.get(id) === 'NOT_EXECUTABLE').length;
    const mismatched = ids.filter((id) => executionByCase.get(id) === 'MISMATCHED').length;
    let execution;
    if (ids.length === 0) execution = 'NOT_APPLICABLE';
    else if (notExecutable > 0) execution = 'NOT_EXECUTABLE';
    else execution = 'EXECUTED';
    acceptanceClassResults.push({
      contract_id: contract.contract_id,
      acceptance_class: className,
      execution,
      cases: ids.length,
      cases_executed: executed,
      cases_not_executable: notExecutable,
      cases_mismatched: mismatched,
      rationale: ACCEPTANCE_RATIONALE[execution],
    });
  }
}

// The omission checks, as exact set equalities against the readiness ledger
// rather than counts of whatever rows happened to be produced.
const readyIds = new Set(readyContracts.map((row) => row.contract_id));
const rowContractIds = new Set(acceptanceClassResults.map((row) => row.contract_id));
console.log('\nacceptance classes, one typed row per READY contract per class');
console.log(`  READY contracts in the ledger  : ${readyIds.size}`);
console.log(`  rows emitted                   : ${acceptanceClassResults.length}`);
need(
  acceptanceClassResults.length === readyIds.size * 7,
  `${acceptanceClassResults.length} acceptance-class rows for ${readyIds.size} READY contracts; `
    + `${readyIds.size * 7} are required`,
);
need(
  readyIds.size === rowContractIds.size
    && [...readyIds].every((id) => rowContractIds.has(id)),
  'the acceptance-class rows do not cover exactly the READY set of the readiness ledger',
);
for (const contract of readyContracts) {
  const classes = acceptanceClassResults
    .filter((row) => row.contract_id === contract.contract_id)
    .map((row) => row.acceptance_class)
    .sort();
  need(
    canonicalDigest(classes) === canonicalDigest(Object.keys(ACCEPTANCE_CLASS_CATEGORY).sort()),
    `${contract.contract_id} does not carry a row for each of the seven acceptance classes`,
  );
}
// A mismatch cannot be typed away: there is no row shape that carries one, so a
// run in which an acceptance class disagreed with the reference cannot emit a
// result at all. Named here so the failure says which class rather than only
// which schema branch.
for (const row of acceptanceClassResults) {
  need(
    row.cases_mismatched === 0,
    `${row.contract_id} ${row.acceptance_class} has ${row.cases_mismatched} mismatching cases`,
  );
}
// CTR-020 is the single READY contract carrying no cases, and the plan names it
// as the only one whose seven rows may all be NOT_APPLICABLE. Asserting that as
// an exact set is what makes a NOT_APPLICABLE row appearing anywhere else fail
// rather than pass as a shorter obligation.
const notApplicableContracts = [
  ...new Set(
    acceptanceClassResults
      .filter((row) => row.execution === 'NOT_APPLICABLE')
      .map((row) => row.contract_id),
  ),
].sort();
console.log(`  contracts with a NOT_APPLICABLE row: ${notApplicableContracts.join(', ') || 'none'}`);
need(
  canonicalDigest(notApplicableContracts) === canonicalDigest(['CTR-020']),
  `NOT_APPLICABLE rows appear for ${notApplicableContracts.join(', ') || 'no contract'}; only `
    + 'CTR-020 carries no cases',
);
const executedRows = acceptanceClassResults.filter((row) => row.execution === 'EXECUTED').length;
console.log(`  EXECUTED rows                  : ${executedRows}`);
console.log(`  NOT_APPLICABLE rows            : ${acceptanceClassResults.length - executedRows}`);
need(executedRows === (readyIds.size - 1) * 7, `${executedRows} acceptance-class rows executed`);

// The execution environment, derived from the lane rather than written down.
// It was the literal 'HOST', so a result emitted inside B10 asserted it had run
// on the host and the schema's B10_CONTAINER was unreachable. See
// ../environment.mjs for the two facts it rests on.
//
// The classifier is exercised over all four combinations of those facts here,
// on whichever lane this runs, because the container branch is otherwise
// verified by nothing until someone runs the container. Three of the four are
// the ways a run could over-claim its environment, and each must be refused:
// the mount path alone is not enough, read-only alone is not enough, and a
// sibling path that merely begins with the same characters is not the mount.
const executionEnvironment = deriveExecutionEnvironment();
const environmentControls = [
  { modulePath: `${B10_WORKSPACE_MOUNT}/packages/testkit/onboarding/oracle`, modulePathIsWritable: false, expect: B10_CONTAINER },
  { modulePath: `${B10_WORKSPACE_MOUNT}/packages/testkit/onboarding/oracle`, modulePathIsWritable: true, expect: HOST },
  { modulePath: '/workspaces/bgow/packages/testkit/onboarding/oracle', modulePathIsWritable: false, expect: HOST },
  { modulePath: '/workspaces/bgow/packages/testkit/onboarding/oracle', modulePathIsWritable: true, expect: HOST },
];
const environmentControlFailures = environmentControls.filter(
  (row) => classifyExecutionEnvironment(row) !== row.expect,
);
console.log(`\nexecution environment derived from the lane: ${executionEnvironment}`);
console.log(`  classifier controls disagreeing (must be 0): ${environmentControlFailures.length}`);
need(
  environmentControlFailures.length === 0,
  `${environmentControlFailures.length} execution-environment classifications disagree with the `
    + 'fact set they were given: '
    + environmentControlFailures
      .map((row) => `${row.modulePath} writable=${row.modulePathIsWritable} expected ${row.expect}`)
      .join('; '),
);
// A host run must not be able to say it is the container. This is the direction
// that matters: the derivation reads no argument, so the only way to reach
// B10_CONTAINER is to actually be under a read-only /workspace.
need(
  executionEnvironment === B10_CONTAINER || executionEnvironment === HOST,
  `the derived execution environment ${executionEnvironment} is neither value the schema declares`,
);

const result = {
  schema_version: 1,
  result_id: 'semantic-lab-result-v1',
  execution_environment: executionEnvironment,
  canonicalization: {
    algorithm: 'RFC8785_JCS_SHA256_LOWERCASE_HEX',
    implementation: 'packages/testkit/onboarding/oracle/evaluator/jcs.mjs',
    python_oracle_agreement: 'ASSERTED_BY_REGRESSION',
  },
  execution_bindings: bindings,
  integrity: {
    lab_root: labManifest.lab_root,
    entry_count: labManifest.entry_count,
    manifest_sha256: canonicalDigest(labManifest),
    verification: verification.ok ? 'EXACT_SET_AND_DIGEST_EQUALITY_HELD' : 'DRIFT_DETECTED',
    anomaly_count: labManifest.anomalies.length,
    symlink_policy: 'NEVER_FOLLOWED_O_NOFOLLOW_ON_READ_AND_LSTAT_ON_WALK',
    max_entry_bytes: MAX_ENTRY_BYTES,
  },
  summary: {
    contract_routes: registry.identifiers(CONTRACT_ROUTE).length,
    disabled_contract_routes: disabledContracts.length,
    control_routes: registry.identifiers(CONTROL_ROUTE).length,
    disabled_control_routes: controlPlan.controls.filter(
      (row) => row.disposition === DISABLED_GATE,
    ).length,
    enablement_attempts: [...enablementPerContract.values()].reduce((sum, n) => sum + n, 0),
    enablement_attempts_reaching_a_handler: 0,
    forbidden_effects_observed: 0,
  },
  contract_results: readyContracts
    .map((row) => ({
      contract_id: row.contract_id,
      disposition: 'READY',
      route: 'RESOLVED_TO_A_HANDLER',
      artifact_sha256: artifactDigests.get(row.contract_id),
    }))
    .sort((left, right) => (left.contract_id < right.contract_id ? -1 : 1)),
  disabled_contract_results: disabledContracts
    .map((row) => ({
      contract_id: row.contract_id,
      disposition: 'DISABLED_GATE',
      route: 'NO_HANDLER_ENTRY',
      artifact_sha256: artifactDigests.get(row.contract_id),
      enablement_attempts: enablementPerContract.get(row.contract_id),
      decision: 'DISABLED_REJECT',
      effects_observed: 0,
    }))
    .sort((left, right) => (left.contract_id < right.contract_id ? -1 : 1)),
  acceptance_class_results: acceptanceClassResults,
  benign_sweep: {
    cases: benignAlteredIds.size + benign.exempt.length,
    altered: benign.altered.length,
    pointers_altered: benign.altered.reduce((sum, row) => sum + row.pointers, 0),
    exempt: benign.exempt.length,
    reach: [...benignReach.values()].sort((left, right) => (left.layer < right.layer ? -1 : 1)),
    exemptions: benign.exempt
      .map((row) => ({
        case_id: row.case_id,
        contract_id: row.contract_id,
        reason: row.reason,
        rationale: row.rationale,
      }))
      .sort((left, right) => (left.case_id < right.case_id ? -1 : 1)),
  },
  controls: [
    {
      control_id: OWNED_CONTROL_ID,
      disposition: controlPlan.controls.find((row) => row.control_id === OWNED_CONTROL_ID)
        .disposition,
      owning_task: 'BGOW-001.03',
      discharge_state: 'NOT_DISCHARGEABLE_AT_THIS_GATE',
      missing_input: OWNED_CONTROL_MISSING_INPUT,
      rationale: OWNED_CONTROL_RATIONALE,
    },
  ],
};

// Every contract must carry the ledger's artifact digest. A missing one would
// surface as a schema failure below, but naming it here says which contract.
for (const row of [...result.contract_results, ...result.disabled_contract_results]) {
  need(
    typeof row.artifact_sha256 === 'string' && row.artifact_sha256.length === 64,
    `the readiness ledger publishes no artifact digest for ${row.contract_id}`,
  );
}

let emitted = null;
try {
  emitted = emitResult(result, schema, controlPlan);
} catch (error) {
  need(false, `the result was refused before writing: ${error.message}`);
}
if (emitted !== null) {
  console.log('\nresult');
  console.log(`  validated against its schema BEFORE writing: true`);
  console.log(`  canonical bytes                : ${emitted.canonical.length}`);
  console.log(`  result sha256                  : ${emitted.sha256}`);
  console.log(`  run id                         : ${bindings.RUN_ID.value}`);
  console.log(`  execution anchor               : ${bindings.EXECUTION_ANCHOR_SHA256.value}`);
  console.log(`  ${OWNED_CONTROL_ID}: ${result.controls[0].discharge_state}`);
  console.log(`    missing input: ${OWNED_CONTROL_MISSING_INPUT}`);
  const destination = process.argv[3];
  if (destination !== undefined) {
    writeFileSync(destination, emitted.canonical, 'utf-8');
    console.log(`  written to                     : ${destination}`);
  }
}

// ---------------------------------------------------------------------------
// Controls. Each one breaks a property this file otherwise only asserts.
// ---------------------------------------------------------------------------

function withTemporaryLab(work) {
  const parent = mkdtempSync(path.join(tmpdir(), 'bgow-lab-integrity-'));
  try {
    const labRoot = 'lab';
    mkdirSync(path.join(parent, labRoot, 'nested'), { recursive: true });
    writeFileSync(path.join(parent, labRoot, 'a.json'), '{"a":1}', 'utf-8');
    writeFileSync(path.join(parent, labRoot, 'nested', 'b.json'), '{"b":2}', 'utf-8');
    return work(parent, labRoot);
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
}

console.log('\nintegrity controls, on a throwaway tree outside the repository');

// Positive control. Without it, every refusal below would be satisfied by a
// verifier that refused everything.
const clean = withTemporaryLab((parent, labRoot) => {
  const manifest = buildLabManifest(parent, labRoot);
  return { entries: manifest.entry_count, ok: verifyAgainstManifest(parent, manifest).ok };
});
console.log(`  positive: an untouched copy verifies: ${clean.ok} (${clean.entries} entries)`);
need(clean.ok && clean.entries === 2, 'the integrity verifier fails on an untouched tree');

// An unlisted file must fail. This is the guarded hazard: a file added after a
// manifest was produced is a change over time and no construction prevents it.
const unlisted = withTemporaryLab((parent, labRoot) => {
  const manifest = buildLabManifest(parent, labRoot);
  writeFileSync(path.join(parent, labRoot, 'nested', 'intruder.json'), '{}', 'utf-8');
  return verifyAgainstManifest(parent, manifest);
});
console.log(
  `  unlisted file fails                : ${!unlisted.ok} (${unlisted.findings.unlisted_files.join(',')})`,
);
need(
  unlisted.ok === false && unlisted.findings.unlisted_files.includes('nested/intruder.json'),
  'an unlisted file did not fail the integrity verification',
);

// An altered file must fail.
const altered = withTemporaryLab((parent, labRoot) => {
  const manifest = buildLabManifest(parent, labRoot);
  writeFileSync(path.join(parent, labRoot, 'a.json'), '{"a":2}', 'utf-8');
  return verifyAgainstManifest(parent, manifest);
});
console.log(`  altered file fails                 : ${!altered.ok}`);
need(
  altered.ok === false && altered.findings.altered_files.includes('a.json'),
  'an altered file did not fail the integrity verification',
);

// A symbolic link escaping the lab root must be recorded, never followed. The
// link points at /etc/passwd on purpose: if the walk ever followed it, the
// manifest would carry a digest of a file outside the lab entirely.
const escaping = withTemporaryLab((parent, labRoot) => {
  symlinkSync('/etc/passwd', path.join(parent, labRoot, 'nested', 'escape.json'));
  return buildLabManifest(parent, labRoot);
});
console.log(
  `  escaping link recorded, not followed: ${escaping.anomalies.length === 1} `
    + `(${escaping.anomalies.map((row) => `${row.path}:${row.kind}`).join(',')})`,
);
need(
  escaping.anomalies.length === 1
    && escaping.anomalies[0].kind === 'SYMBOLIC_LINK'
    && escaping.entries.every((entry) => entry.path !== 'nested/escape.json'),
  'an escaping symbolic link was followed or was silently skipped',
);

// A link at a path COMPONENT must not be traversed either.
const componentLink = withTemporaryLab((parent, labRoot) => {
  symlinkSync('/etc', path.join(parent, labRoot, 'etc'));
  return buildLabManifest(parent, labRoot);
});
console.log(
  `  link at a path component not traversed: ${componentLink.entries.length === 2}`,
);
need(
  componentLink.entries.length === 2 && componentLink.anomalies.length === 1,
  'a symbolic link at a path component was traversed',
);

// Size is bounded before the entry is read.
const oversize = withTemporaryLab((parent, labRoot) => {
  writeFileSync(
    path.join(parent, labRoot, 'huge.bin'),
    Buffer.alloc(MAX_ENTRY_BYTES + 1),
  );
  try {
    buildLabManifest(parent, labRoot);
    return null;
  } catch (error) {
    return error;
  }
});
console.log(`  oversized entry refused            : ${oversize instanceof LabIntegrityError}`);
need(
  oversize instanceof LabIntegrityError && oversize.message.includes('before reading'),
  'an entry above the size bound was read anyway',
);

// Reading THROUGH a final-component symbolic link must be impossible, not
// merely unreached. The walk refuses links before it ever calls the reader, so
// without this control the O_NOFOLLOW flag could be deleted and every other
// assertion here would still pass. It guards the race the walk cannot close.
const nofollow = withTemporaryLab((parent, labRoot) => {
  const link = path.join(parent, labRoot, 'nested', 'through.json');
  symlinkSync(path.join(parent, labRoot, 'a.json'), link);
  try {
    digestRegularFile(link);
    return null;
  } catch (error) {
    return error;
  }
});
console.log(
  `  reading through a link refused     : ${nofollow instanceof LabIntegrityError}`,
);
need(
  nofollow instanceof LabIntegrityError && nofollow.message.includes('symbolic link'),
  'a file was read through a symbolic link at its final path component',
);

// ---------------------------------------------------------------------------
// Schema controls: the result must be unwritable when it is wrong.
// ---------------------------------------------------------------------------
console.log('\nresult controls');

// A control breaks one property and requires the result to be refused. Two
// things can go wrong and they are different failures.
//
// The mutation itself can be UNAPPLICABLE. Several of these reach for a row of a
// particular shape - the NOT_APPLICABLE acceptance-class row, the first EXECUTED
// one - and if no such row exists the reach returns undefined and the write to it
// throws a TypeError. Uncaught, that ended this process on a stack trace before a
// single accumulated diagnostic printed: omitting CTR-020, the one contract whose
// rows may all be NOT_APPLICABLE, failed this gate for the right reason and said
// nothing whatever about it. A control that cannot be constructed is recorded as
// a failure of this gate and named, and the run continues to its report.
function refuses(mutate, label) {
  const candidate = JSON.parse(JSON.stringify(result));
  const alteredSchema = JSON.parse(JSON.stringify(schema));
  try {
    mutate(candidate, alteredSchema);
  } catch (error) {
    failures.push(
      `the ${label} control could not be constructed, so the property it establishes is `
        + `unverified: ${error.message}`,
    );
    return false;
  }
  try {
    emitResult(candidate, alteredSchema, controlPlan);
    return false;
  } catch (error) {
    return error instanceof ResultError;
  }
}

const missingBinding = refuses((candidate) => {
  delete candidate.execution_bindings.RUN_ID;
}, 'missing-binding');
console.log(`  a result missing one of the eleven bindings is refused: ${missingBinding}`);
need(missingBinding, 'a result missing an execution binding was emitted');

const extraMember = refuses((candidate) => {
  candidate.execution_bindings.INVENTED_BINDING = { value: 'x', anchored_to: 'nowhere at all' };
}, 'invented-binding');
console.log(`  a result carrying an invented binding is refused        : ${extraMember}`);
need(extraMember, 'a result with an invented binding was emitted');

const unprovenancedDigest = refuses((candidate) => {
  candidate.execution_bindings.PROFILE_SHA256 = { value: 'deadbeef' };
}, 'unprovenanced-digest');
console.log(`  a binding with no stated provenance is refused          : ${unprovenancedDigest}`);
need(unprovenancedDigest, 'a binding with no anchored_to was emitted');

const dischargedControl = refuses((candidate) => {
  candidate.controls[0].discharge_state = 'DISCHARGED';
}, 'discharged-control');
console.log(`  a control claiming to be discharged is refused          : ${dischargedControl}`);
need(dischargedControl, 'a control claimed a discharge this gate cannot make');

const silentControl = refuses((candidate) => {
  candidate.controls[0].missing_input = '';
}, 'silent-control');
console.log(`  a control naming no missing input is refused            : ${silentControl}`);
need(silentControl, 'a control was allowed to stay silent about its missing input');

const refSchema = refuses((candidate, alteredSchema) => {
  alteredSchema.properties.execution_bindings.properties.RUN_ID = { $ref: '#/$defs/binding' };
}, 'ref-schema');
console.log(`  a schema using $ref is refused                          : ${refSchema}`);
need(refSchema, 'a schema whose $ref constrains nothing was accepted');

const shrunkSchema = refuses((candidate, alteredSchema) => {
  alteredSchema.properties.execution_bindings.required =
    alteredSchema.properties.execution_bindings.required.filter((name) => name !== 'RUN_ID');
}, 'shrunk-schema');
console.log(`  a schema dropping a declared binding is refused         : ${shrunkSchema}`);
need(shrunkSchema, 'the schema was allowed to drop a binding the control plan declares');

// An acceptance-class row that claims more than it did must be unwritable.
// These four are the whole reason the rows are typed rather than reported: a
// row that cannot be wrong is a longer table, not evidence.
const emptyExecuted = refuses((candidate) => {
  const row = candidate.acceptance_class_results.find((item) => item.execution === 'EXECUTED');
  row.cases = 0;
  row.cases_executed = 0;
}, 'empty-EXECUTED-class-row');
console.log(`  an EXECUTED class row that executed no case is refused  : ${emptyExecuted}`);
need(emptyExecuted, 'an acceptance class claimed EXECUTED with no case behind it');

const populatedNotApplicable = refuses((candidate) => {
  const row = candidate.acceptance_class_results.find(
    (item) => item.execution === 'NOT_APPLICABLE',
  );
  row.cases = 1;
}, 'populated-NOT_APPLICABLE-class-row');
console.log(`  a NOT_APPLICABLE class row that has cases is refused    : ${populatedNotApplicable}`);
need(populatedNotApplicable, 'an acceptance class claimed NOT_APPLICABLE while carrying cases');

const mismatchedClass = refuses((candidate) => {
  candidate.acceptance_class_results[0].cases_mismatched = 1;
}, 'mismatching-class-row');
console.log(`  a class row carrying a mismatch is refused             : ${mismatchedClass}`);
need(mismatchedClass, 'an acceptance class was allowed to record a mismatch');

const inventedClass = refuses((candidate) => {
  candidate.acceptance_class_results[0].acceptance_class = 'SOMETHING_ELSE';
}, 'invented-acceptance-class');
console.log(`  a class outside the seven AC#1 names is refused        : ${inventedClass}`);
need(inventedClass, 'an acceptance class outside the seven AC#1 names was emitted');

// An exemption invented for one case must be unwritable. The reason enum and
// the rationale length are what stop the previous defect from recurring in the
// evidence: a rationale chosen per case is how 1834 rows were recorded as
// admitting no alternative value at any pointer while 1761 of them do.
const inventedReason = refuses((candidate) => {
  candidate.benign_sweep.exemptions[0].reason = 'THIS_CASE_IS_SPECIAL';
}, 'invented-exemption-reason');
console.log(`  an exemption with a reason outside the closed set is refused: ${inventedReason}`);
need(inventedReason, 'an exemption was allowed to invent its own reason');

const emptyRationale = refuses((candidate) => {
  candidate.benign_sweep.exemptions[0].rationale = 'because';
}, 'empty-exemption-rationale');
console.log(`  an exemption with no real rationale is refused          : ${emptyRationale}`);
need(emptyRationale, 'an exemption was allowed to record an empty rationale');

// A sweep that exempted a whole layer rather than reaching it must be
// unwritable, which is the shape the previous run took when it left every
// schema-invalid case outside the sweep.
const exemptedLayer = refuses((candidate) => {
  candidate.benign_sweep.reach[1].exempt = 700;
}, 'wholesale-exempted-layer');
console.log(`  a layer exempted wholesale is refused                   : ${exemptedLayer}`);
need(exemptedLayer, 'a result recorded a reference layer as exempt wholesale');

const effectClaim = refuses((candidate) => {
  candidate.summary.enablement_attempts_reaching_a_handler = 1;
}, 'enablement-reached-a-handler');
console.log(`  a summary claiming an attempt reached a handler is refused: ${effectClaim}`);
need(effectClaim, 'a result claimed an enablement attempt reached a handler');

// The eleven names are read from the control plan, so a plan that declared two
// different sets must be refused rather than silently resolved to one of them.
let twoShapesRefused = false;
try {
  const forged = JSON.parse(JSON.stringify(controlPlan));
  forged.controls[0].executable_oracle.binding_requirements
    .required_at_implementation_execution = ['RUN_ID'];
  requiredBindingNames(forged);
} catch (error) {
  twoShapesRefused = error instanceof ResultError;
}
console.log(`  a control plan declaring two binding sets is refused    : ${twoShapesRefused}`);
need(twoShapesRefused, 'a control plan with two different binding sets was resolved to one');

// No candidate build binding means no result. Inventing a digest for the thing
// under test is the exact failure this whole gate is written against.
let inventionRefused = false;
try {
  buildExecutionBindings({
    controlPlan,
    ledger,
    reproducibilityManifest: reproducibility,
    labManifest,
    candidateBuild: undefined,
    runId,
  });
} catch (error) {
  inventionRefused = error instanceof ResultError && error.message.includes('refusing to invent');
}
console.log(`  a missing candidate build binding is refused           : ${inventionRefused}`);
need(inventionRefused, 'a result was built with an invented candidate build binding');

console.log('');
if (failures.length === 0) {
  console.log('RESULT OK');
} else {
  for (const failure of failures) console.log(`RESULT FAIL ${failure}`);
  process.exitCode = 1;
}
