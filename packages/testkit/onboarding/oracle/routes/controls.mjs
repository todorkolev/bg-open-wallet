// The two controls AC#2's evidence rests on.
//
// Both exist because of the same weakness, which the implementation plan states
// and this file does not try to talk around: when a DISABLED_GATE identifier
// has no handler entry, an assertion that no external call, egress, queue,
// retry, durable write or capability claim was observed passes unconditionally
// and proves nothing on its own, and a set-equality check over a registry built
// from the ledger is near-tautological.
//
// The positive control establishes that the observer can record an effect and
// can fail, so an empty journal on the disabled lane is a measurement rather
// than a definition. The negative control establishes that the set-equality
// check can fail, by forging the exact drift it exists to catch.
//
// Neither control needs a registration API in the shipped registry. Each builds
// its own registry from FORGED input rows through the same `buildRouteRegistry`
// the lab uses, which is why the shipped module can - and does - export no way
// to add a route at runtime.

import { EFFECT_TYPES, forbiddenEffectViolations } from './effects.mjs';
import {
  CONTRACT_ROUTE,
  CONTROL_ROUTE,
  DISABLED_GATE,
  READY,
  attemptRoute,
  buildRouteRegistry,
  routeSetEquality,
} from './registry.mjs';
import { LAB_ROUTE_HANDLERS, controlRouteHandler } from './handlers.mjs';

// Deliberately not any identifier the readiness ledger carries: this route is
// an instrument, and naming it after a real contract would make the control
// read as if the lab had enabled one.
export const POSITIVE_CONTROL_ROUTE = 'CTR-EFFECT-OBSERVER-POSITIVE-CONTROL';

function everyEffectHandler() {
  return function handleWithEveryEffect(invocation, journal) {
    for (const type of EFFECT_TYPES) {
      journal.record(type, `${POSITIVE_CONTROL_ROUTE} deliberate ${type}`);
    }
    return Object.freeze({ produced: EFFECT_TYPES.length });
  };
}

// Positive control: a deliberately registered route produces every effect in
// the vocabulary, the observer records each one, and the forbidden-effect check
// reports them and fails. Without this, "no forbidden effect was observed" on
// the disabled lane would be indistinguishable from an observer that records
// nothing at all.
export function effectObserverPositiveControl(controlPlan, semantics) {
  const forgedLedger = {
    contracts: [
      { contract_id: POSITIVE_CONTROL_ROUTE, execution_disposition: READY },
    ],
  };
  const registry = buildRouteRegistry({
    ledger: forgedLedger,
    controlPlan,
    handlers: { contract: everyEffectHandler, control: controlRouteHandler },
  });
  const attempt = attemptRoute(
    registry,
    CONTRACT_ROUTE,
    POSITIVE_CONTROL_ROUTE,
    {},
    semantics,
  );
  const recorded = attempt.effects.map((entry) => entry.type).sort();
  const violations = forbiddenEffectViolations(
    attempt.effects,
    semantics.forbidden_effects,
  )
    .map((entry) => entry.type)
    .sort();
  const expectedViolations = [...semantics.forbidden_effects].sort();
  return Object.freeze({
    route: POSITIVE_CONTROL_ROUTE,
    reached_handler: attempt.reached_handler,
    effect_types_recorded: Object.freeze(recorded),
    effect_types_expected: EFFECT_TYPES,
    forbidden_effects_reported: Object.freeze(violations),
    forbidden_effects_expected: Object.freeze(expectedViolations),
    // The whole point: the check FAILED here. A control that could not fail
    // would license nothing on the lane where it passes.
    observer_failed: violations.length > 0,
    ok:
      attempt.reached_handler === true
      && recorded.join(',') === [...EFFECT_TYPES].sort().join(',')
      && violations.join(',') === expectedViolations.join(','),
  });
}

// A second, narrower positive control on the instrument itself: an effect type
// outside the vocabulary is refused at the point of recording rather than
// stored under a name no forbidden set mentions.
export function effectVocabularyPositiveControl() {
  let refused = false;
  try {
    forbiddenEffectViolations([], ['NOT_AN_EFFECT_TYPE']);
  } catch {
    refused = true;
  }
  return Object.freeze({ unknown_forbidden_effect_refused: refused, ok: refused });
}

// Negative control: registering a DISABLED_GATE identifier makes the
// set-equality check fail. The forgery is in the INPUT - a ledger row that
// claims a disabled contract is READY - because that is the only way a key can
// enter the registry at all, and the check is run against the authoritative
// ledger, which is what makes the drift visible.
export function disabledRouteNegativeControl(ledger, controlPlan) {
  const disabled = ledger.contracts.filter(
    (row) => row.execution_disposition === DISABLED_GATE,
  );
  if (disabled.length === 0) {
    throw new Error('the readiness ledger declares no DISABLED_GATE contract to forge');
  }
  const forgedContractId = disabled[0].contract_id;
  const forgedLedger = {
    ...ledger,
    contracts: ledger.contracts.map((row) =>
      row.contract_id === forgedContractId
        ? { ...row, execution_disposition: READY }
        : row,
    ),
  };

  const disabledControls = controlPlan.controls.filter(
    (row) => row.disposition === DISABLED_GATE,
  );
  if (disabledControls.length === 0) {
    throw new Error('the control plan declares no DISABLED_GATE control to forge');
  }
  const forgedControlId = disabledControls[0].control_id;
  const forgedControlPlan = {
    ...controlPlan,
    controls: controlPlan.controls.map((row) =>
      row.control_id === forgedControlId ? { ...row, disposition: 'IMPLEMENT' } : row,
    ),
  };

  const forgedRegistry = buildRouteRegistry({
    ledger: forgedLedger,
    controlPlan: forgedControlPlan,
    handlers: LAB_ROUTE_HANDLERS,
  });
  const equality = routeSetEquality(forgedRegistry, ledger, controlPlan);
  const honestRegistry = buildRouteRegistry({
    ledger,
    controlPlan,
    handlers: LAB_ROUTE_HANDLERS,
  });
  const honestEquality = routeSetEquality(honestRegistry, ledger, controlPlan);
  return Object.freeze({
    forged_contract_id: forgedContractId,
    forged_control_id: forgedControlId,
    forged_contract_route_resolves:
      forgedRegistry.resolve(CONTRACT_ROUTE, forgedContractId) !== undefined,
    forged_control_route_resolves:
      forgedRegistry.resolve(CONTROL_ROUTE, forgedControlId) !== undefined,
    equality_ok_under_forgery: equality.ok,
    reported_contract_routes_not_ready: equality.findings.contract_routes_not_ready,
    reported_disabled_contract_routes_present:
      equality.findings.disabled_contract_routes_present,
    reported_control_routes_disabled: equality.findings.control_routes_disabled,
    reported_disabled_control_routes_present:
      equality.findings.disabled_control_routes_present,
    // The committed inputs must still pass; a check that failed on everything
    // would satisfy the clause above while proving nothing.
    equality_ok_on_committed_inputs: honestEquality.ok,
    honest_contract_route_resolves:
      honestRegistry.resolve(CONTRACT_ROUTE, forgedContractId) !== undefined,
    ok:
      equality.ok === false
      && honestEquality.ok === true
      && equality.findings.contract_routes_not_ready.includes(forgedContractId)
      && equality.findings.disabled_contract_routes_present.includes(forgedContractId)
      && equality.findings.control_routes_disabled.includes(forgedControlId)
      && equality.findings.disabled_control_routes_present.includes(forgedControlId)
      && honestRegistry.resolve(CONTRACT_ROUTE, forgedContractId) === undefined,
  });
}
