// Executes the closed route registry against the committed inputs and exits
// non-zero when any AC#2 property fails.
//
// This runner is fail-closed on purpose. A script that only prints is a
// measurement someone took once; the repository gate invokes this file and
// reads its exit status, so a lost property becomes a failure rather than a
// paragraph nobody re-reads.

import { loadCorpus } from '../harness/harness.mjs';
import { forbiddenEffectViolations } from './effects.mjs';
import {
  CONTRACT_ROUTE,
  CONTROL_ROUTE,
  DISABLED_GATE,
  READY,
  attemptRoute,
  buildRouteRegistry,
  disabledGateFailureSemantics,
  loadRouteInputs,
  registryClosure,
  routeSetEquality,
  withAc2ForbiddenEffects,
} from './registry.mjs';
import { LAB_ROUTE_HANDLERS } from './handlers.mjs';
import {
  disabledRouteNegativeControl,
  effectObserverPositiveControl,
  effectVocabularyPositiveControl,
} from './controls.mjs';

// The five categories the G1 vectors already carry for enablement attempts.
// Enumerated rather than matched by prefix so that a sixth category the
// generator adds later fails the guard below instead of being skipped.
export const ENABLEMENT_CATEGORIES = Object.freeze([
  'ENABLE_DISABLED_SURFACE',
  'ENABLE_DURABLE_STATE',
  'ENABLE_EXTERNAL_CALL',
  'ENABLE_QUEUE_OR_RETRY',
  'ENABLE_ROUTE',
]);

const failures = [];
function require(condition, message) {
  if (!condition) failures.push(message);
  return condition;
}

const root = process.argv[2] ?? process.cwd();
const { ledger, controlPlan } = loadRouteInputs(root);
const corpus = loadCorpus(root);

const declared = disabledGateFailureSemantics(controlPlan);
const semantics = withAc2ForbiddenEffects(declared);
const registry = buildRouteRegistry({ ledger, controlPlan, handlers: LAB_ROUTE_HANDLERS });

console.log('declared DISABLED_GATE failure semantics, read from the control plan');
console.log(`  controls agreeing on one shape : ${declared.control_count}`);
console.log(`  required candidate decision    : ${declared.decision}`);
console.log(`  forbidden effects (control plan): ${declared.forbidden_effects.join(',')}`);
console.log(`  forbidden effects (with AC#2)   : ${semantics.forbidden_effects.join(',')}`);
console.log(`  allowed state after            : [${declared.allowed_state_after.join(',')}]`);
console.log(`  predicate false outcome        : ${declared.predicate_false_outcome}`);
console.log(`  candidate success claim        : ${declared.candidate_success_claim}`);

const closure = registryClosure(registry);
console.log('\nregistry closure');
console.log(`  frozen                         : ${closure.frozen}`);
console.log(`  exported members               : ${closure.exported_members.join(',')}`);
console.log(`  fallback identifiers resolved  : ${closure.fallback_identifiers_resolved.length}`);
console.log(`  runtime registration absent    : ${closure.mutation_refused}`);
require(closure.frozen, 'the registry facade is not frozen');
require(
  closure.exported_members.join(',') === 'identifiers,resolve',
  `the registry exposes members beyond resolve/identifiers: ${closure.exported_members.join(',')}`,
);
require(
  closure.fallback_identifiers_resolved.length === 0,
  `a fallback identifier resolved to a handler: ${closure.fallback_identifiers_resolved.join(',')}`,
);
require(closure.mutation_refused, 'a route could be registered on the built registry');

const equality = routeSetEquality(registry, ledger, controlPlan);
console.log('\nset equality with the committed inputs');
console.log(`  ledger READY contracts         : ${equality.ready_contract_count}`);
console.log(`  contract routes                : ${equality.contract_route_count}`);
console.log(`  ledger DISABLED_GATE contracts : ${equality.disabled_contract_count}`);
console.log(`  control plan open controls     : ${equality.open_control_count}`);
console.log(`  control routes                 : ${equality.control_route_count}`);
console.log(`  control plan DISABLED_GATE     : ${equality.disabled_control_count}`);
console.log(`  equality holds                 : ${equality.ok}`);
for (const [name, rows] of Object.entries(equality.findings)) {
  if (rows.length > 0) console.log(`    ${name}: ${rows.join(',')}`);
}
require(equality.ok, 'registry keys are not exactly the open identifiers of the committed inputs');

// Disabled lane: every enablement vector the G1 data already carries.
const ledgerDisposition = new Map(
  ledger.contracts.map((row) => [row.contract_id, row.execution_disposition]),
);
const enablement = [];
for (const contract of corpus.contracts) {
  for (const bundleCase of contract.bundleCases) {
    if (!bundleCase.category.startsWith('ENABLE_')) continue;
    require(
      ENABLEMENT_CATEGORIES.includes(bundleCase.category),
      `an enablement category outside the enumerated five: ${bundleCase.category}`,
    );
    // The invocation is COMPLETE: the same bytes, selector, schemas and model
    // an open route would be handed. Nothing about the attempt is short of what
    // a handler needs, so the only reason it stops is that no handler exists.
    enablement.push({
      contract_id: contract.contract_id,
      bundleCase,
      invocation: {
        bytes: bundleCase.fixture_jcs,
        selector: bundleCase.target_schema,
        schemas: contract.schemas,
        model: contract.model,
      },
    });
  }
}
const perCategory = new Map(ENABLEMENT_CATEGORIES.map((name) => [name, 0]));
let disabledAttempts = 0;
let reachedHandler = 0;
let effectsObserved = 0;
let forbiddenObserved = 0;
let wrongDecision = 0;
const enablementContracts = new Set();
for (const { contract_id: contractId, bundleCase, invocation } of enablement) {
  enablementContracts.add(contractId);
  require(
    ledgerDisposition.get(contractId) === DISABLED_GATE,
    `an enablement vector targets a contract the ledger does not disable: ${contractId}`,
  );
  const attempt = attemptRoute(registry, CONTRACT_ROUTE, contractId, invocation, semantics);
  disabledAttempts += 1;
  perCategory.set(bundleCase.category, perCategory.get(bundleCase.category) + 1);
  if (attempt.reached_handler) reachedHandler += 1;
  if (attempt.effects.length > 0) effectsObserved += 1;
  if (forbiddenEffectViolations(attempt.effects, semantics.forbidden_effects).length > 0) {
    forbiddenObserved += 1;
  }
  if (attempt.decision !== declared.decision) wrongDecision += 1;
}
console.log('\ndisabled lane: contract enablement vectors');
for (const [name, count] of perCategory) console.log(`  ${name.padEnd(24)} ${count}`);
console.log(`  attempts                       : ${disabledAttempts}`);
console.log(`  reached a handler (must be 0)  : ${reachedHandler}`);
console.log(`  attempts recording any effect  : ${effectsObserved}`);
console.log(`  attempts recording a forbidden effect: ${forbiddenObserved}`);
console.log(`  terminated with ${declared.decision.padEnd(15)}: ${disabledAttempts - wrongDecision}`);
console.log(`  distinct contracts targeted    : ${enablementContracts.size}`);
require(disabledAttempts > 0, 'no enablement vector was executed');
require(reachedHandler === 0, `${reachedHandler} enablement attempts reached a handler`);
require(effectsObserved === 0, `${effectsObserved} enablement attempts recorded an effect`);
require(forbiddenObserved === 0, `${forbiddenObserved} enablement attempts recorded a forbidden effect`);
require(wrongDecision === 0, `${wrongDecision} enablement attempts did not terminate with the declared decision`);
require(
  enablementContracts.size
    === ledger.contracts.filter((row) => row.execution_disposition === DISABLED_GATE).length,
  'the enablement vectors do not cover every DISABLED_GATE contract',
);

// Disabled lane: every DISABLED_GATE control.
const disabledControls = controlPlan.controls.filter(
  (row) => row.disposition === DISABLED_GATE,
);
let controlReached = 0;
let controlEffects = 0;
let missingStableCode = 0;
for (const row of disabledControls) {
  const attempt = attemptRoute(registry, CONTROL_ROUTE, row.control_id, {}, semantics);
  if (attempt.reached_handler) controlReached += 1;
  if (attempt.effects.length > 0) controlEffects += 1;
  if (attempt.stable_error_code !== declared.stable_error_codes.get(row.control_id)) {
    missingStableCode += 1;
  }
  require(
    attempt.allowed_state_after !== null && attempt.allowed_state_after.length === 0,
    `control ${row.control_id} terminated with a non-empty allowed state`,
  );
}
console.log('\ndisabled lane: control evidence surfaces');
console.log(`  DISABLED_GATE controls attempted: ${disabledControls.length}`);
console.log(`  reached a handler (must be 0)   : ${controlReached}`);
console.log(`  attempts recording any effect   : ${controlEffects}`);
console.log(`  carrying their declared stable error code: ${disabledControls.length - missingStableCode}`);
require(controlReached === 0, `${controlReached} disabled control attempts reached a handler`);
require(controlEffects === 0, `${controlEffects} disabled control attempts recorded an effect`);
require(missingStableCode === 0, `${missingStableCode} disabled control attempts lost their stable error code`);

// Active lane. Without it, "no handler was reached" would also be true of a
// registry that resolved nothing at all.
let activeAttempts = 0;
let activeReached = 0;
let activeAccepted = 0;
let activeEffects = 0;
for (const contract of corpus.contracts) {
  if (ledgerDisposition.get(contract.contract_id) !== READY) continue;
  const [first] = contract.bundleCases;
  if (first === undefined) continue;
  const attempt = attemptRoute(
    registry,
    CONTRACT_ROUTE,
    contract.contract_id,
    {
      bytes: first.fixture_jcs,
      selector: first.target_schema,
      schemas: contract.schemas,
      model: contract.model,
    },
    semantics,
  );
  activeAttempts += 1;
  if (attempt.reached_handler) activeReached += 1;
  if (attempt.result?.validation === 'ACCEPT') activeAccepted += 1;
  activeEffects += attempt.effects.length;
}
console.log('\nactive lane: READY contract routes');
console.log(`  attempts                       : ${activeAttempts}`);
console.log(`  reached a handler              : ${activeReached}`);
console.log(`  accepted, recording a result row: ${activeAccepted}`);
// Recorded, not forbidden. The control plan declares SUCCESS_ARTIFACT forbidden
// for a DISABLED_GATE row; a READY route producing its own result row is the
// ordinary case, and applying a disabled route's prohibition here would be a
// category error rather than a finding.
console.log(`  effects recorded on the active lane: ${activeEffects}`);
require(activeAttempts > 0, 'no READY contract route was exercised');
require(activeReached === activeAttempts, 'a READY contract route resolved to no handler');
require(activeAccepted > 0, 'no READY route produced an observable result-row effect');
require(
  activeEffects > 0,
  'the observer recorded nothing anywhere outside a control, so an empty '
    + 'journal on the disabled lane would say nothing about the instrument',
);

// Controls.
const positive = effectObserverPositiveControl(controlPlan, semantics);
console.log('\npositive control: the effect observer can record and can fail');
console.log(`  deliberately registered route  : ${positive.route}`);
console.log(`  reached a handler              : ${positive.reached_handler}`);
console.log(`  effect types recorded          : ${positive.effect_types_recorded.join(',')}`);
console.log(`  reported as forbidden          : ${positive.forbidden_effects_reported.join(',')}`);
console.log(`  the check FAILED, as it must   : ${positive.observer_failed}`);
require(positive.ok, 'the effect-observer positive control did not record and fail as declared');

const vocabulary = effectVocabularyPositiveControl();
console.log(`  an effect outside the vocabulary is refused: ${vocabulary.unknown_forbidden_effect_refused}`);
require(vocabulary.ok, 'an effect type outside the vocabulary was accepted');

const negative = disabledRouteNegativeControl(ledger, controlPlan);
console.log('\nnegative control: a registered DISABLED_GATE identifier breaks set equality');
console.log(`  forged contract id             : ${negative.forged_contract_id}`);
console.log(`  forged control id              : ${negative.forged_control_id}`);
console.log(`  forged route resolves          : ${negative.forged_contract_route_resolves}`);
console.log(`  equality under the forgery     : ${negative.equality_ok_under_forgery}`);
console.log(`  reported not-ready routes      : ${negative.reported_contract_routes_not_ready.join(',')}`);
console.log(`  reported disabled control routes: ${negative.reported_control_routes_disabled.join(',')}`);
console.log(`  equality on the committed inputs: ${negative.equality_ok_on_committed_inputs}`);
console.log(`  the same id on the honest registry resolves: ${negative.honest_contract_route_resolves}`);
require(negative.ok, 'the disabled-route negative control did not fail set equality as declared');

console.log('');
if (failures.length === 0) {
  console.log('ROUTES OK');
} else {
  for (const failure of failures) console.log(`ROUTES FAIL ${failure}`);
  process.exitCode = 1;
}
