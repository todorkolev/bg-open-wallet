// Validates and executes the onboarding scenario manifests, and exits non-zero
// when any property fails.
//
// Everything a scenario pins is re-derived from the committed bytes and
// compared, so a pin that drifts fails rather than being carried along. The
// structural checks at the end are the ones the implementation plan states as
// properties of the shipped file set rather than of a run: the oracle imports
// nothing from a simulator, no simulator can egress, no state is shared across
// scenarios, and no executable seeding exists anywhere on this path.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import {
  B10_CONTAINER,
  B10_WORKSPACE_MOUNT,
  HOST,
  classifyExecutionEnvironment,
  deriveExecutionEnvironment,
  pathIsWritable,
} from '../oracle/environment.mjs';
import { canonicalDigest } from '../oracle/evaluator/jcs.mjs';
import { SchemaViolation, validateInstance } from '../oracle/evaluator/schema.mjs';
import { loadCorpus } from '../oracle/harness/harness.mjs';
import {
  LAB_ROOT,
  buildLabManifest,
  verifyAgainstManifest,
  verifyCommittedInputDigests,
} from '../oracle/result/lab-manifest.mjs';
import { LAB_ROUTE_HANDLERS } from '../oracle/routes/handlers.mjs';
import { CONTRACT_ROUTE, buildRouteRegistry, loadRouteInputs } from '../oracle/routes/registry.mjs';
import {
  CANONICAL_PROFILE_PATH,
  OPERATIONS_PROFILE_PATH,
  auditCapacityModel,
  readCanonicalCapacityTargets,
} from '../oracle/sweeps/load-bearing.mjs';
import {
  SimulatorError,
  createClock,
  createSecurityMaterialMinter,
  createSimulator,
} from '../simulators/runtime.mjs';
import { createAuthenticSourceSimulator } from '../simulators/authentic-source/simulator.mjs';
import { createDeviceEvidenceSimulator } from '../simulators/device-evidence/simulator.mjs';
import { createHolderAuthSimulator } from '../simulators/holder-auth/simulator.mjs';
import { createIdentityProofingSimulator } from '../simulators/identity-proofing/simulator.mjs';
import { createPidActivationSimulator } from '../simulators/pid-activation/simulator.mjs';

const ROOT = process.argv[2] ?? process.cwd();
const SCENARIOS_DIR = 'packages/testkit/onboarding/scenarios';
const SIMULATORS_DIR = 'packages/testkit/onboarding/simulators';
const ORACLE_DIR = 'packages/testkit/onboarding/oracle';
const MANIFEST_SCHEMA_PATH = `${SCENARIOS_DIR}/scenario-manifest-v1.schema.json`;
const PERSONAS_PATH = 'packages/testkit/onboarding/fixtures/onboarding-personas-v1.json';
const PERSONAS_SCHEMA_PATH = 'packages/testkit/onboarding/fixtures/onboarding-personas-v1.schema.json';
const CAPACITY_PATH = 'packages/testkit/onboarding/fixtures/onboarding-capacity-model-v1.json';
const CAPACITY_SCHEMA_PATH =
  'packages/testkit/onboarding/fixtures/onboarding-capacity-model-v1.schema.json';
const POLICY_PATH = 'packages/policy-model/onboarding/v1/policy.json';

const ROLE_FACTORIES = Object.freeze({
  'authentic-source': createAuthenticSourceSimulator,
  'device-evidence': createDeviceEvidenceSimulator,
  'holder-auth': createHolderAuthSimulator,
  'identity-proofing': createIdentityProofingSimulator,
  'pid-activation': createPidActivationSimulator,
});

const failures = [];
function need(condition, message) {
  if (!condition) failures.push(message);
  return condition;
}

const readText = (relative) => readFileSync(path.join(ROOT, relative), 'utf-8');
const readJson = (relative) => JSON.parse(readText(relative));
const rawSha256 = (relative) =>
  createHash('sha256').update(readFileSync(path.join(ROOT, relative))).digest('hex');

function walk(relative, out = []) {
  for (const name of readdirSync(path.join(ROOT, relative)).sort()) {
    const child = `${relative}/${name}`;
    if (statSync(path.join(ROOT, child)).isDirectory()) walk(child, out);
    else out.push(child);
  }
  return out;
}

// The testkit digest a scenario pins: the JCS SHA-256 over the sorted path and
// raw-digest pairs of the simulator file set plus the manifest schema. The
// scenario manifests are deliberately outside it, so pinning the value into
// them does not change it.
function testkitSourceDigest() {
  const files = [...walk(SIMULATORS_DIR), MANIFEST_SCHEMA_PATH].sort();
  return canonicalDigest(files.map((file) => ({ path: file, sha256: rawSha256(file) })));
}

const { ledger, controlPlan } = loadRouteInputs(ROOT);
const registry = buildRouteRegistry({ ledger, controlPlan, handlers: LAB_ROUTE_HANDLERS });
// The lane this run is happening on, derived once. See oracle/environment.mjs:
// it reads its own on-disk location and that location's writability, and takes
// no argument, so no invocation of this runner can assert an answer.
//
// The classifier is exercised over all four combinations of its two facts on
// whichever lane this runs, because the container branch would otherwise be
// verified by nothing until someone ran the container. Three of the four are
// the ways a run could over-claim, and each must be refused.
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
console.log(`execution environment derived from the lane: ${executionEnvironment}`);
console.log(`  classifier controls disagreeing (must be 0): ${environmentControlFailures.length}`);
need(
  environmentControlFailures.length === 0,
  `${environmentControlFailures.length} execution-environment classifications disagree with the `
    + 'fact set they were given',
);

const corpus = loadCorpus(ROOT);
const contracts = new Map(corpus.contracts.map((row) => [row.contract_id, row]));
const caseIndex = new Map();
for (const contract of corpus.contracts) {
  for (const bundleCase of contract.bundleCases) {
    caseIndex.set(bundleCase.case_id, { contract, bundleCase });
  }
}
const vectorRows = new Map(
  corpus.vectors.vectors.map((row) => [row.contract_id, row]),
);

const manifestSchema = readJson(MANIFEST_SCHEMA_PATH);
const personas = readJson(PERSONAS_PATH);
const personaSchema = readJson(PERSONAS_SCHEMA_PATH);
const policy = readJson(POLICY_PATH);
const expectedTestkitDigest = testkitSourceDigest();

console.log('inputs');
console.log(`  contract routes                : ${registry.identifiers(CONTRACT_ROUTE).length}`);
console.log(`  testkit source digest          : ${expectedTestkitDigest}`);

// The persona fixtures are committed bytes and must satisfy their own schema.
try {
  validateInstance(personas, personaSchema);
  console.log('  persona fixtures valid         : true');
} catch (error) {
  need(false, `the persona fixtures do not satisfy their schema: ${error.message}`);
}

// BGOW-001.158. The capacity model is committed bytes on the same terms, and
// both artifacts are then held against canon by an oracle that reads canon for
// itself. The trace below is the human-inspectable form of exactly that
// comparison: canon on the left, artifact on the right, nothing restated from
// the artifact's own assertions about itself.
const capacityModel = readJson(CAPACITY_PATH);
const capacitySchema = readJson(CAPACITY_SCHEMA_PATH);
try {
  validateInstance(capacityModel, capacitySchema);
  console.log('  capacity model valid           : true');
} catch (error) {
  need(false, `the capacity model does not satisfy its schema: ${error.message}`);
}

const canonicalProfileText = readText(CANONICAL_PROFILE_PATH);
const operationsProfileText = readText(OPERATIONS_PROFILE_PATH);
const canonicalCapacity = readCanonicalCapacityTargets(canonicalProfileText, operationsProfileText);
const capacityFindings = auditCapacityModel({
  canonical: canonicalCapacity, model: capacityModel, personas,
});
need(
  capacityFindings.length === 0,
  `the committed artifacts diverge from canon: ${capacityFindings.join('; ')}`,
);

// Three refusals, each driven from a copy held in memory. The canonical figure
// is never written back and neither artifact is touched; what is exercised is
// that the oracle decides from what it read rather than from what the artifact
// claims. The mutated value is derived from the value just read, so this
// control carries no second copy of a canonical constant either.
function refusesMutation(label, mutation) {
  const findings = mutation();
  need(findings.length > 0, `${label} was not refused`);
  return findings.length > 0;
}

const canonicalUnits = canonicalCapacity.targets.WALLET_UNIT_CAPACITY.value;
const mutatedProfileText = canonicalProfileText.replace(
  `\n  capacity_wallet_units: ${canonicalUnits}\n`,
  `\n  capacity_wallet_units: ${canonicalUnits + 1}\n`,
);
need(
  mutatedProfileText !== canonicalProfileText,
  'the canonical mutation control did not alter the machine profile',
);
const canonicalRefused = refusesMutation('a changed canonical capacity value', () =>
  auditCapacityModel({
    canonical: readCanonicalCapacityTargets(mutatedProfileText, operationsProfileText),
    model: capacityModel,
    personas,
  }));

const mutatedModel = JSON.parse(JSON.stringify(capacityModel));
const mutatedTarget = mutatedModel.targets.find(
  (target) => target.target_id === 'CONCURRENT_ACTIVE_SESSIONS',
);
need(mutatedTarget !== undefined, 'the artifact mutation control found no target to alter');
mutatedTarget.value += 1;
const artifactRefused = refusesMutation('a changed capacity artifact value', () =>
  auditCapacityModel({ canonical: canonicalCapacity, model: mutatedModel, personas }));

const personaCountRefused = refusesMutation('a persona count that differs from canon', () =>
  auditCapacityModel({
    canonical: canonicalCapacity,
    model: capacityModel,
    personas: { ...personas, personas: personas.personas.slice(0, -1) },
  }));

const personaDigest = canonicalDigest(personas);
const capacityDigest = canonicalDigest(capacityModel);
const canonicalTarget = (id) => canonicalCapacity.targets[id].value;
const modelTarget = (id) => capacityModel.targets.find((target) => target.target_id === id).value;
console.log('\nartifact trace (BGOW-001.158): canon read independently, then the committed artifact');
console.log(`  functional personas            : canon ${canonicalTarget('FUNCTIONAL_PERSONAS')} | model ${modelTarget('FUNCTIONAL_PERSONAS')} | committed rows ${personas.personas.length}`);
console.log(`  wallet unit capacity           : canon ${canonicalTarget('WALLET_UNIT_CAPACITY')} | model ${modelTarget('WALLET_UNIT_CAPACITY')}`);
console.log(`  concurrent active sessions     : canon ${canonicalTarget('CONCURRENT_ACTIVE_SESSIONS')} | model ${modelTarget('CONCURRENT_ACTIVE_SESSIONS')}`);
console.log(`  public service burst (req/s)   : canon ${canonicalTarget('PUBLIC_SERVICE_BURST')} | model ${modelTarget('PUBLIC_SERVICE_BURST')}`);
console.log(`  canonical sources read          : ${CANONICAL_PROFILE_PATH}, ${OPERATIONS_PROFILE_PATH}`);
console.log(`  declared identities re-derived  : ${capacityModel.relationships.length}`);
console.log(`  declared assumptions            : ${capacityModel.assumptions.length}`);
console.log(`  claim class                     : ${capacityModel.claim_class}`);
console.log(`  measurement status              : ${capacityModel.measurement_status}`);
console.log(`  persona fixture digest          : ${personaDigest}`);
console.log(`  capacity model digest           : ${capacityDigest}`);
console.log(`  changed canonical value refused : ${canonicalRefused}`);
console.log(`  changed artifact value refused  : ${artifactRefused}`);
console.log(`  changed persona count refused   : ${personaCountRefused}`);
console.log('CAPACITY AND PERSONA TRACE OK');

const scenarioFiles = readdirSync(path.join(ROOT, SCENARIOS_DIR))
  .filter((name) => name.endsWith('.scenario.json'))
  .sort();
need(scenarioFiles.length > 0, 'no scenario manifest was found');
console.log(`  scenario manifests             : ${scenarioFiles.length}`);

const seenCriteria = new Set();
let executed = 0;
let notExecutable = 0;

for (const name of scenarioFiles) {
  const relative = `${SCENARIOS_DIR}/${name}`;
  const scenario = readJson(relative);
  console.log(`\nscenario ${name}`);

  try {
    validateInstance(scenario, manifestSchema);
    console.log('  manifest satisfies the schema  : true');
  } catch (error) {
    if (!(error instanceof SchemaViolation)) throw error;
    need(false, `${name} does not satisfy the scenario manifest schema: ${error.message}`);
    continue;
  }
  seenCriteria.add(scenario.acceptance_criterion);

  // Every pinned digest is re-derived and compared.
  const pins = scenario.pinned_versions;
  need(
    pins.scenario_manifest_schema.sha256 === canonicalDigest(manifestSchema),
    `${name} pins a stale manifest schema digest`,
  );
  need(
    pins.scenario_manifest_schema.path === MANIFEST_SCHEMA_PATH,
    `${name} pins a manifest schema path that is not the shipped one`,
  );
  need(pins.testkit.sha256 === expectedTestkitDigest, `${name} pins a stale testkit source digest`);
  need(pins.policy.sha256 === canonicalDigest(policy), `${name} pins a stale policy digest`);
  need(
    pins.policy.version === policy.policy_release_version,
    `${name} pins a policy release version the policy does not declare`,
  );
  need(
    pins.profile.profile_id === ledger.profile_id && pins.profile.sha256 === ledger.profile_sha256,
    `${name} pins a profile the readiness ledger does not declare`,
  );
  for (const pinned of pins.contracts) {
    const row = vectorRows.get(pinned.contract_id);
    need(row !== undefined, `${name} pins unknown contract ${pinned.contract_id}`);
    if (row === undefined) continue;
    need(
      row.model_sha256 === pinned.model_sha256,
      `${name} pins a stale model digest for ${pinned.contract_id}`,
    );
    need(
      row.disposition === 'READY',
      `${name} pins ${pinned.contract_id}, which the ledger does not type READY`,
    );
  }

  // The synthetic environment is the fixture set, not a restatement of it.
  const environment = scenario.synthetic_environment;
  need(
    environment.fixture_set_sha256 === canonicalDigest(personas),
    `${name} pins a stale persona fixture digest`,
  );
  need(
    environment.synthetic_namespace === personas.synthetic_namespace
      && environment.provider_identifiers.join(',') === personas.provider_identifiers.join(',')
      && environment.trust_roots.join(',') === personas.trust_roots.join(','),
    `${name} declares a synthetic environment the fixture set does not carry`,
  );
  const persona = personas.personas.find(
    (row) => row.persona_id === scenario.initial_phase.persona_id,
  );
  need(persona !== undefined, `${name} names an unknown persona`);
  if (persona !== undefined) {
    const phase = scenario.initial_phase;
    need(
      phase.wallet_unit === persona.initial_wallet_unit_phase
        && phase.account === persona.initial_account_phase
        && phase.recovery === persona.initial_recovery_phase
        && phase.proofing === persona.initial_proofing_phase
        && phase.issuance === persona.initial_issuance_phase
        && phase.activation === persona.initial_activation_phase,
      `${name} declares an initial phase its persona does not carry`,
    );
  }

  // Whether this scenario runs is DERIVED for the one state whose missing
  // input is the B10 lane itself. That state used to be the constant
  // NOT_SATISFIED_AT_THIS_GATE, so the digest-bound scenario stayed undecided
  // inside the very environment it named as its missing input and no run could
  // ever record that the input had arrived.
  const precondition = scenario.execution_precondition;
  const satisfied =
    precondition.state === 'SATISFIED_AT_THIS_GATE'
    || (precondition.state === 'SATISFIED_ONLY_IN_THE_B10_CONTAINER'
      && executionEnvironment === B10_CONTAINER);
  if (!satisfied) {
    // Recorded with the input it lacks, and never a pass. This is the same
    // discipline the oracle applies to a rule it cannot decide.
    notExecutable += 1;
    console.log(`  execution                      : NOT_EXECUTABLE`);
    console.log(`  missing input                  : ${precondition.missing_input}`);
    need(
      precondition.missing_input !== 'NONE',
      `${name} is not executable but names no missing input`,
    );
    continue;
  }
  need(
    precondition.state === 'SATISFIED_AT_THIS_GATE'
      ? precondition.missing_input === 'NONE'
      : precondition.missing_input !== 'NONE',
    `${name} pairs its precondition state with the wrong missing input`,
  );

  // The body of a scenario whose subject is the B10 lane. Without it, flipping
  // the state would produce a scenario that "executed" an empty role list, an
  // empty state trace and no injection - a typed row that verified nothing,
  // which is the shape this plan forbids elsewhere and would forbid here.
  //
  // Each check below is meaningful ONLY in the container, which is why it lives
  // behind this state rather than in the uniform body. The write attempt is the
  // one that attacks the derivation rather than restating it: the lane claims
  // an immutable mount, so a write into the lab root must be refused by the
  // kernel. It cannot strand anything, and not because it is careful - this
  // branch is reachable only when the derivation has already established that
  // the path is not writable, so the hazard is removed rather than handled.
  if (precondition.state === 'SATISFIED_ONLY_IN_THE_B10_CONTAINER') {
    const labAbsolute = path.join(ROOT, LAB_ROOT);
    need(
      executionEnvironment === B10_CONTAINER,
      `${name} executed outside the B10 container, which its precondition forbids`,
    );
    // The write is attempted only once the mount has been established
    // read-only, which is what makes it unable to strand a file rather than
    // merely unlikely to. A run that got here on a writable tree has already
    // failed the assertion above and never reaches the write at all.
    const immutableMount = pathIsWritable(labAbsolute) === false;
    need(
      immutableMount,
      `${name} ran against a WRITABLE lab root at ${labAbsolute}, so the immutable mount the `
        + 'B10 lane and this scenario both claim is not immutable',
    );
    if (immutableMount) {
      let refusal = 'THE WRITE SUCCEEDED';
      const probe = path.join(labAbsolute, '.bgow-immutability-probe');
      try {
        writeFileSync(probe, '');
      } catch (error) {
        refusal = error.code ?? 'REFUSED';
      }
      need(
        refusal !== 'THE WRITE SUCCEEDED',
        `${name} wrote into the lab root at ${probe}, so the mount is not read-only`,
      );
      console.log(`  write into the lab root refused: ${refusal}`);
    }
    const manifest = buildLabManifest(ROOT);
    const verification = verifyAgainstManifest(ROOT, manifest);
    need(
      verification.ok && manifest.entry_count > 0,
      `${name} found the lab tree not digest-intact in the container: `
        + JSON.stringify(verification.findings),
    );
    const committed = verifyCommittedInputDigests(ROOT, corpus.vectors);
    need(
      committed.ok,
      `${name} found committed inputs that do not match the digests published with them: `
        + JSON.stringify({ missing: committed.missing, corrupt: committed.corrupt }),
    );
    console.log(
      `  lab entries ${manifest.entry_count} digest-intact, committed inputs `
        + `${committed.checked_count} matching their published digests`,
    );
  }

  // Execute. Each scenario gets its own minter and its own simulators.
  const clock = createClock(scenario.clock.instant, scenario.clock.timezone);
  const minter = createSecurityMaterialMinter();
  const simulators = new Map();
  for (const role of scenario.roles) {
    simulators.set(
      role,
      ROLE_FACTORIES[role]({ registry, contracts, clock, minter }),
    );
  }

  const producedTrace = [];
  for (const step of scenario.expected_ordered_state_trace) {
    const simulator = simulators.get(step.role);
    if (!need(simulator !== undefined, `${name} traces role ${step.role} it does not exercise`)) {
      continue;
    }
    const entry = caseIndex.get(step.case_id);
    if (!need(entry !== undefined, `${name} names unknown case ${step.case_id}`)) continue;
    const outcome = simulator.submit({
      contractId: step.contract_id,
      bytes: entry.bundleCase.fixture_jcs,
      selector: entry.bundleCase.target_schema,
    });
    need(
      outcome.accepted,
      `${name} step ${step.case_id} was rejected at ${outcome.layer}`,
    );
    // Taken from the simulator's own recording, in submission order, so the
    // comparison below is ordered rather than a set comparison.
    const roleTrace = simulator.trace();
    producedTrace.push(roleTrace[roleTrace.length - 1]);
  }
  const expectedTrace = scenario.expected_ordered_state_trace.map(
    (step) => `${step.role}:${step.contract_id}:${step.machine_name}:${step.transition}`,
  );
  need(
    producedTrace.join('|') === expectedTrace.join('|'),
    `${name} produced a state trace that is not the pinned one:\n`
      + `    produced ${producedTrace.join('|')}\n    pinned   ${expectedTrace.join('|')}`,
  );
  console.log(`  ordered state trace entries    : ${expectedTrace.length} produced, matching`);

  // The injected failure is executed from committed bytes, not asserted.
  const injected = scenario.injected_failure;
  if (injected.kind === 'NONE') {
    need(
      injected.case_id === 'NONE' && injected.expected_rejection_layer === 'NONE',
      `${name} injects nothing yet names a case or a layer`,
    );
  } else if (injected.kind === 'ROUTE_ENABLEMENT_ATTEMPT') {
    // The contract this attempt targets must have no route at all, and no
    // simulator for it may be constructible.
    need(
      registry.resolve(CONTRACT_ROUTE, injected.contract_id) === undefined,
      `${name} attempts enablement against a contract that HAS a route`,
    );
    const entry = caseIndex.get(injected.case_id);
    if (need(entry !== undefined, `${name} names unknown enablement case ${injected.case_id}`)) {
      need(
        entry.contract.contract_id === injected.contract_id,
        `${name} names an enablement case belonging to another contract`,
      );
    }
    let refused = false;
    try {
      createSimulator({
        role: 'enablement-attempt',
        contractIds: [injected.contract_id],
        registry,
        contracts,
        clock,
      });
    } catch (error) {
      refused = error instanceof SimulatorError;
    }
    need(
      refused,
      `${name} built a simulator for the disabled contract ${injected.contract_id}`,
    );
    console.log(`  enablement target has no route and no simulator: ${refused}`);
  } else {
    const simulator = simulators.get(injected.target_role);
    const entry = caseIndex.get(injected.case_id);
    if (
      need(simulator !== undefined, `${name} injects into a role it does not exercise`)
      && need(entry !== undefined, `${name} names unknown injected case ${injected.case_id}`)
    ) {
      const outcome = simulator.submit({
        contractId: injected.contract_id,
        bytes: entry.bundleCase.fixture_jcs,
        selector: entry.bundleCase.target_schema,
      });
      need(
        outcome.accepted === false && outcome.layer === injected.expected_rejection_layer,
        `${name} injected ${injected.kind} and the simulator did not reject it at `
          + `${injected.expected_rejection_layer}`,
      );
      console.log(`  injected ${injected.kind} rejected at ${outcome.layer}`);
    }
  }
  need(
    injected.permitted_retry === 0 || injected.kind !== 'NONE',
    `${name} permits a retry with nothing injected`,
  );

  // Exactly one of the two stable codes is a real code for an executable
  // scenario: a run that both succeeded and failed is not representable.
  const outcome = scenario.expected_outcome;
  need(
    (outcome.stable_result_code === 'NONE') !== (outcome.stable_failure_code === 'NONE'),
    `${name} declares both or neither of a stable result and failure code`,
  );

  // Runtime security material: unseeded, unique, non-degenerate, unrecorded.
  //
  // Whether any is minted at all is an IFF over the declared roles, stated as
  // two implications so each fails with its own reason. The first half was
  // always here. The second is new and closes the other direction: a scenario
  // that declared no role could previously mint material through any other path
  // and every check below would still pass, because they all quantify over the
  // verdicts that exist.
  const verdicts = minter.verdicts();
  need(
    verdicts.length > 0 || scenario.roles.length === 0,
    `${name} exercises roles yet minted no runtime security material`,
  );
  need(
    verdicts.length === 0 || scenario.roles.length > 0,
    `${name} minted runtime security material while declaring no role to mint it`,
  );
  need(
    verdicts.every((verdict) => verdict.unique),
    `${name} repeated a runtime security value`,
  );
  need(
    verdicts.every((verdict) => verdict.entropy_shape === 'PASS'),
    `${name} minted runtime security material with a degenerate byte distribution`,
  );
  // AC#3 permits a verdict about the material and never the material itself, so
  // EVERY verdict must carry exactly the four verdict members.
  //
  // This was a set equality over the UNION of the keys of all verdicts, and
  // that shape was wrong in both directions. It masked a malformed verdict:
  // one carrying {kind, bits} beside another carrying {unique, entropy_shape}
  // unions to the required four and passed, though neither verdict is a
  // verdict. And it reported a scenario that minted NOTHING as one recording a
  // member beyond its verdict, because the union over an empty list is empty -
  // which is what the first executable scenario with no roles hit the moment it
  // ran in the container. Quantifying per verdict is strictly stronger on every
  // non-empty input and correct on the empty one; the empty case is governed by
  // the iff above rather than by a side effect of this check.
  const malformedVerdicts = verdicts.filter(
    (verdict) => Object.keys(verdict).sort().join(',') !== 'bits,entropy_shape,kind,unique',
  );
  need(
    malformedVerdicts.length === 0,
    `${name} records a runtime security material member beyond its verdict: `
      + malformedVerdicts.map((verdict) => Object.keys(verdict).sort().join('+')).join(', '),
  );
  console.log(
    `  runtime security material      : ${verdicts.length} minted`
      + `${verdicts.length === 0 ? ' - this scenario declares no role' : ', all unique'}`
      + ', none recorded',
  );
  executed += 1;
}

console.log(`\nscenario execution: ${executed} executed, ${notExecutable} not executable`);
need(executed > 0, 'no scenario was executed');
need(
  ['AC1', 'AC2', 'AC3', 'AC4'].every((criterion) => seenCriteria.has(criterion)),
  `no scenario exists for ${['AC1', 'AC2', 'AC3', 'AC4'].filter((c) => !seenCriteria.has(c)).join(',')}`,
);

// A simulator cannot exist for a DISABLED_GATE contract. This is the negative
// control for the construction-time refusal: it is not enough that no role
// names one, the kernel must refuse when asked directly.
const disabledContract = ledger.contracts.find(
  (row) => row.execution_disposition === 'DISABLED_GATE',
).contract_id;
let refusedDisabled = false;
try {
  createSimulator({
    role: 'negative-control',
    contractIds: [disabledContract],
    registry,
    contracts,
    clock: createClock('2026-01-01T00:00:00Z', 'Europe/Sofia'),
  });
} catch (error) {
  refusedDisabled = error instanceof SimulatorError;
}
console.log(`\nnegative control: a simulator for ${disabledContract} is refused: ${refusedDisabled}`);
need(refusedDisabled, `a simulator was built for the DISABLED_GATE contract ${disabledContract}`);

// Two simulators of the same role share nothing.
const first = createDeviceEvidenceSimulator({
  registry,
  contracts,
  clock: createClock('2026-01-01T00:00:00Z', 'Europe/Sofia'),
  minter: createSecurityMaterialMinter(),
});
const second = createDeviceEvidenceSimulator({
  registry,
  contracts,
  clock: createClock('2026-01-01T00:00:00Z', 'Europe/Sofia'),
  minter: createSecurityMaterialMinter(),
});
const stateCase = caseIndex.get('ctr-043-state-device-operation-01');
first.submit({
  contractId: 'CTR-043',
  bytes: stateCase.bundleCase.fixture_jcs,
  selector: stateCase.bundleCase.target_schema,
});
console.log(
  `isolation: first simulator trace ${first.trace().length}, second ${second.trace().length}`,
);
need(
  first.trace().length === 1 && second.trace().length === 0,
  'two simulators of the same role share state',
);

// Structural properties of the shipped file set.
const simulatorFiles = walk(SIMULATORS_DIR);
const oracleFiles = walk(ORACLE_DIR).filter((file) => file.endsWith('.mjs'));
// The subject of the scans below is the code that RUNS when a scenario runs -
// the simulators and the oracle. This file is the instrument, not the subject,
// and it necessarily contains every token it looks for; scanning itself would
// report its own token list forever. It is not exempted, though: its own
// imports are held to an exact allowlist further down, which is the property
// that would actually be violated if this script could reach a socket.
const executionPath = [...simulatorFiles.filter((file) => file.endsWith('.mjs')), ...oracleFiles];

const oracleReachingOut = oracleFiles.filter((file) => {
  const text = readText(file);
  return text.includes('/simulators/') || text.includes('/scenarios/');
});
console.log(`\nstructural checks`);
console.log(`  oracle files importing a simulator or scenario: ${oracleReachingOut.length}`);
need(
  oracleReachingOut.length === 0,
  `the oracle reaches a simulator or scenario: ${oracleReachingOut.join(',')}`,
);

const NETWORK_TOKENS = [
  'node:net',
  'node:http',
  'node:https',
  'node:dgram',
  'node:tls',
  'fetch(',
  'XMLHttpRequest',
  'WebSocket',
];
const egressing = executionPath.filter((file) => {
  const text = readText(file);
  return NETWORK_TOKENS.some((token) => text.includes(token));
});
console.log(`  simulator and oracle files able to egress    : ${egressing.length}`);
need(egressing.length === 0, `a simulator or oracle file can egress: ${egressing.join(',')}`);

// Only the simulator file set is constrained here. This runner is a run script
// and holds its own tallies; a simulator holding module-level mutable state is
// the thing that would leak between scenarios, and there is none.
const mutableSimulators = simulatorFiles
  .filter((file) => file.endsWith('.mjs'))
  .filter((file) =>
    readText(file)
      .split('\n')
      .some((line) => /^(let|var) /.test(line)),
  );
console.log(`  simulators with module-level mutable state   : ${mutableSimulators.length}`);
need(
  mutableSimulators.length === 0,
  `a simulator declares module-level mutable state: ${mutableSimulators.join(',')}`,
);

// The optional fixed seed is declarative. It appears in the schema and may
// appear in a manifest; it must reach no executable file on this path. This is
// the exact distinction the plan draws between a schema member and executable
// seeding.
const seedReaders = executionPath.filter((file) =>
  readText(file).includes('non_security_fixed_seed'),
);
const seedingSymbols = executionPath.filter((file) => {
  const text = readText(file);
  return text.includes('Math.random') || /\bseed\s*[=:(]/.test(text);
});
console.log(`  executable files reading the fixed seed      : ${seedReaders.length}`);
console.log(`  executable files with a seedable generator   : ${seedingSymbols.length}`);
need(
  seedReaders.length === 0,
  `an executable file reads the declarative fixed seed: ${seedReaders.join(',')}`,
);
need(
  seedingSymbols.length === 0,
  `an executable file carries a seedable generator: ${seedingSymbols.join(',')}`,
);

const randomnessSites = simulatorFiles.filter(
  (file) => file.endsWith('.mjs') && readText(file).includes('randomBytes'),
);
console.log(`  randomness call sites in the simulators      : ${randomnessSites.length}`);
need(
  randomnessSites.length === 1 && randomnessSites[0] === `${SIMULATORS_DIR}/runtime.mjs`,
  `randomness is called outside the kernel: ${randomnessSites.join(',')}`,
);

// This runner is the instrument, so instead of scanning it for tokens it
// necessarily contains, its own module specifiers are held to an exact
// allowlist. A network module could not be imported here without failing this.
const RUNNER_ALLOWED_BUILTINS = ['node:crypto', 'node:fs', 'node:path'];
// Anchored to whole import lines. A loose pattern matched the pattern itself
// on its own source line, which is the same self-reference the scans above
// avoid by taking the simulators and the oracle as their subject.
const runnerSpecifiers = readText(`${SCENARIOS_DIR}/run-scenarios.mjs`)
  .split('\n')
  .map((line) => /^(?:import .* from |\} from |import )'(.+)';$/.exec(line))
  .filter((match) => match !== null)
  .map((match) => match[1]);
const runnerBuiltins = runnerSpecifiers.filter((name) => !name.startsWith('.')).sort();
const unexpectedBuiltins = runnerBuiltins.filter(
  (name) => !RUNNER_ALLOWED_BUILTINS.includes(name),
);
console.log(`  runner builtin imports                       : ${[...new Set(runnerBuiltins)].join(',')}`);
need(
  unexpectedBuiltins.length === 0,
  `this runner imports a module outside its allowlist: ${unexpectedBuiltins.join(',')}`,
);

console.log('');
if (failures.length === 0) {
  console.log('SCENARIOS OK');
} else {
  for (const failure of failures) console.log(`SCENARIOS FAIL ${failure}`);
  process.exitCode = 1;
}
