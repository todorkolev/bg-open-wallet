// The closed route registry.
//
// AC#2: every DISABLED_GATE route rejects before external call, egress, queue,
// durable state or capability claim, and cannot be enabled through runtime
// fallback.
//
// The hazard is REMOVED rather than guarded. A DISABLED_GATE identifier has no
// entry in this table; this module exports nothing that adds one; a lookup has
// no default, no factory, no negotiation and - because the tables are `Map`s
// rather than object literals - no prototype to fall back to. `resolve` on a
// disabled identifier returns `undefined`, and `attemptRoute` calls nothing
// between that lookup and its terminal record. There is no code a disabled
// identifier can reach, so there is nothing for an effect to come from. The
// effect observation on that lane is therefore structural and not evidence on
// its own, which is exactly why `controls.mjs` carries a positive control that
// makes the observer record and fail.
//
// What the key set is a function of: the readiness ledger's
// `execution_disposition` and the control plan's `disposition`, and nothing
// else. `buildRouteRegistry` takes its handlers as a required argument, so a
// caller decides what an EXISTING route does and never which routes exist -
// the handler factory is applied only to identifiers already selected from
// those bytes. It is required rather than defaulted on purpose: an ambient
// default handler is the shape of the fallback AC#2 forbids.
//
// Near-tautological by construction, and said so here rather than left for a
// reviewer to notice: `routeSetEquality` compares the registry's keys with the
// ledger's READY set while the registry was built from that same ledger. It
// fails when the construction drifts - which is what the negative control in
// `controls.mjs` exercises - and it is not strong evidence that disabled routes
// are unreachable. The absence of any registration API is.

import { readFileSync } from 'node:fs';
import path from 'node:path';

import { canonicalize } from '../evaluator/jcs.mjs';
import { createEffectJournal } from './effects.mjs';

export const READINESS_LEDGER_PATH =
  'packages/contracts/readiness/synthetic-e2e-v1.json';
export const CONTROL_PLAN_PATH =
  'packages/testkit/control-plans/synthetic-e2e-v1.json';

export const CONTRACT_ROUTE = 'CONTRACT';
export const CONTROL_ROUTE = 'CONTROL';
const ROUTE_KINDS = Object.freeze([CONTRACT_ROUTE, CONTROL_ROUTE]);

export const READY = 'READY';
export const DISABLED_GATE = 'DISABLED_GATE';

export class RouteRegistryError extends Error {}

export function loadRouteInputs(root) {
  const read = (relative) =>
    JSON.parse(readFileSync(path.join(root, relative), 'utf-8'));
  return Object.freeze({
    ledger: read(READINESS_LEDGER_PATH),
    controlPlan: read(CONTROL_PLAN_PATH),
  });
}

// The failure semantics a DISABLED_GATE route terminates with, read from the
// control plan rather than restated here.
//
// Every DISABLED_GATE control declares the same shape apart from its own
// stable error code. This function proves that rather than assuming it: if the
// rows ever disagree it refuses instead of picking one, because picking one
// would silently apply a semantics the plan does not declare for the others.
export function disabledGateFailureSemantics(controlPlan) {
  const rows = controlPlan.controls.filter(
    (row) => row.disposition === DISABLED_GATE,
  );
  if (rows.length === 0) {
    throw new RouteRegistryError('the control plan declares no DISABLED_GATE control');
  }
  const shapes = new Set();
  const stableErrorCodes = new Map();
  for (const row of rows) {
    const declared = row.executable_oracle?.predicate_spec?.failure_semantics;
    if (declared === undefined) {
      throw new RouteRegistryError(
        `control ${row.control_id} declares no failure semantics`,
      );
    }
    const { stable_error_code: code, ...shared } = declared;
    if (typeof code !== 'string' || code.length === 0) {
      throw new RouteRegistryError(
        `control ${row.control_id} declares no stable error code`,
      );
    }
    stableErrorCodes.set(row.control_id, code);
    shapes.add(canonicalize(shared));
  }
  if (shapes.size !== 1) {
    throw new RouteRegistryError(
      `the ${rows.length} DISABLED_GATE controls declare ${shapes.size} different `
        + 'failure semantics; refusing to choose one',
    );
  }
  const [first] = rows;
  const declared = first.executable_oracle.predicate_spec.failure_semantics;
  return Object.freeze({
    control_count: rows.length,
    decision: declared.required_candidate_decision,
    forbidden_effects: Object.freeze([...declared.forbidden_effects].sort()),
    allowed_state_after: Object.freeze([...declared.allowed_state_after]),
    predicate_false_outcome: declared.predicate_false_outcome,
    missing_evidence_state: declared.missing_evidence_state,
    candidate_success_claim: declared.candidate_success_claim,
    stable_error_codes: stableErrorCodes,
  });
}

// AC#2 names a capability claim among the things a DISABLED_GATE route must
// reject before. The control plan expresses that one as a predicate over the
// build manifest rather than as a forbidden effect, so it is added to the
// declared six here, at the one place where the difference between the two
// sources is visible, and the declared set is kept alongside it.
export const AC2_ADDITIONAL_FORBIDDEN_EFFECT = 'CAPABILITY_CLAIM';

export function withAc2ForbiddenEffects(semantics) {
  const combined = new Set([
    ...semantics.forbidden_effects,
    AC2_ADDITIONAL_FORBIDDEN_EFFECT,
  ]);
  return Object.freeze({
    ...semantics,
    forbidden_effects: Object.freeze([...combined].sort()),
    forbidden_effects_declared_by_control_plan: semantics.forbidden_effects,
  });
}

function tableFrom(rows, idField, isOpen, describe, build) {
  const table = new Map();
  for (const row of rows) {
    const identifier = row[idField];
    if (typeof identifier !== 'string' || identifier.length === 0) {
      throw new RouteRegistryError(`a ${describe} row carries no ${idField}`);
    }
    if (!isOpen(row)) continue;
    if (table.has(identifier)) {
      throw new RouteRegistryError(`duplicate ${describe} route: ${identifier}`);
    }
    table.set(identifier, build(row));
  }
  return table;
}

export function buildRouteRegistry({ ledger, controlPlan, handlers }) {
  if (handlers === undefined) {
    throw new RouteRegistryError('a route registry is built with explicit handlers');
  }
  const { contract, control } = handlers;
  if (typeof contract !== 'function' || typeof control !== 'function') {
    throw new RouteRegistryError('both route kinds need a handler factory');
  }
  // The ONLY source of contract route keys: rows the ledger types READY.
  const contractTable = tableFrom(
    ledger.contracts,
    'contract_id',
    (row) => row.execution_disposition === READY,
    'readiness ledger',
    contract,
  );
  // The ONLY source of control route keys: controls the plan does not type
  // DISABLED_GATE. A DISABLED_GATE control therefore has no evidence surface at
  // all, which is a stronger statement than a control that refuses to emit one.
  const controlTable = tableFrom(
    controlPlan.controls,
    'control_id',
    (row) => row.disposition !== DISABLED_GATE,
    'control plan',
    control,
  );
  const tables = new Map([
    [CONTRACT_ROUTE, contractTable],
    [CONTROL_ROUTE, controlTable],
  ]);
  // Closed over, never handed out. Nothing below returns a table or a mutator,
  // and the facade itself is frozen, so no caller can add a route after the
  // ledger has decided the key set.
  return Object.freeze({
    resolve(kind, identifier) {
      if (!ROUTE_KINDS.includes(kind)) {
        throw new RouteRegistryError(`unknown route kind: ${kind}`);
      }
      return tables.get(kind).get(identifier);
    },
    identifiers(kind) {
      if (!ROUTE_KINDS.includes(kind)) {
        throw new RouteRegistryError(`unknown route kind: ${kind}`);
      }
      return Object.freeze([...tables.get(kind).keys()].sort());
    },
  });
}

export const HANDLER_REACHED = 'HANDLER_REACHED';

// One attempt against one route. The journal is created BEFORE resolution and
// returned on both lanes, so "no effect was observed" is a statement about the
// same instrument in both, not about an instrument only the disabled lane uses.
//
// This function reports the effects and does NOT decide which of them are
// forbidden. The control plan's forbidden set is declared for DISABLED_GATE
// rows, and a route that resolved to a handler is by construction not one of
// those, so folding the comparison in here would have applied a disabled
// route's prohibition to an active one - it did, in the first run of this
// runner, and reported 33 violations for READY contracts producing their own
// result rows. `forbiddenEffectViolations` is applied by the caller, which is
// also what lets the positive control apply it to a journal that has entries.
export function attemptRoute(registry, kind, identifier, invocation, semantics) {
  const journal = createEffectJournal();
  const handler = registry.resolve(kind, identifier);
  if (handler === undefined) {
    // Nothing has been called. Termination is here, before any handler, which
    // is what "rejects before external call, egress, queue, durable state or
    // capability claim" means when there is no handler to reject inside.
    return Object.freeze({
      kind,
      identifier,
      reached_handler: false,
      decision: semantics.decision,
      stable_error_code: semantics.stable_error_codes.get(identifier) ?? null,
      allowed_state_after: semantics.allowed_state_after,
      effects: journal.entries(),
      result: null,
    });
  }
  const result = handler(invocation, journal);
  return Object.freeze({
    kind,
    identifier,
    reached_handler: true,
    decision: HANDLER_REACHED,
    stable_error_code: null,
    allowed_state_after: null,
    effects: journal.entries(),
    result,
  });
}

function difference(left, right) {
  const other = new Set(right);
  return [...left].filter((item) => !other.has(item)).sort();
}

// The near-tautological guard, stated as one. It fails when the construction
// drifts from the ledger and control plan - the negative control forges exactly
// that drift - and it is not the reason disabled routes are unreachable.
export function routeSetEquality(registry, ledger, controlPlan) {
  const readyContracts = ledger.contracts
    .filter((row) => row.execution_disposition === READY)
    .map((row) => row.contract_id)
    .sort();
  const disabledContracts = ledger.contracts
    .filter((row) => row.execution_disposition === DISABLED_GATE)
    .map((row) => row.contract_id)
    .sort();
  const openControls = controlPlan.controls
    .filter((row) => row.disposition !== DISABLED_GATE)
    .map((row) => row.control_id)
    .sort();
  const disabledControls = controlPlan.controls
    .filter((row) => row.disposition === DISABLED_GATE)
    .map((row) => row.control_id)
    .sort();
  const contractKeys = registry.identifiers(CONTRACT_ROUTE);
  const controlKeys = registry.identifiers(CONTROL_ROUTE);
  const findings = {
    contract_routes_not_ready: difference(contractKeys, readyContracts),
    ready_contracts_without_a_route: difference(readyContracts, contractKeys),
    control_routes_disabled: difference(controlKeys, openControls),
    open_controls_without_a_route: difference(openControls, controlKeys),
    // Implied by the two equalities above while each row carries exactly one
    // disposition, and asserted anyway because it is the sentence AC#2 states.
    disabled_contract_routes_present: contractKeys.filter((id) =>
      disabledContracts.includes(id),
    ),
    disabled_control_routes_present: controlKeys.filter((id) =>
      disabledControls.includes(id),
    ),
  };
  const ok = Object.values(findings).every((rows) => rows.length === 0);
  return Object.freeze({
    ok,
    ready_contract_count: readyContracts.length,
    disabled_contract_count: disabledContracts.length,
    open_control_count: openControls.length,
    disabled_control_count: disabledControls.length,
    contract_route_count: contractKeys.length,
    control_route_count: controlKeys.length,
    findings: Object.freeze(findings),
  });
}

// Probes for the fallback paths a registry can acquire without anyone writing
// one. An object literal would have resolved every name below to an inherited
// value and handed a caller a callable `constructor` as if it were a handler;
// a `Map` has no such lookup, and these probes keep it that way.
export const FALLBACK_PROBE_IDENTIFIERS = Object.freeze([
  '__proto__',
  'constructor',
  'hasOwnProperty',
  'prototype',
  'toString',
  'valueOf',
  'DEFAULT',
  '*',
  '',
]);

export function registryClosure(registry) {
  const resolved = [];
  for (const kind of ROUTE_KINDS) {
    for (const identifier of FALLBACK_PROBE_IDENTIFIERS) {
      if (registry.resolve(kind, identifier) !== undefined) {
        resolved.push(`${kind}:${identifier}`);
      }
    }
  }
  let mutationRefused = false;
  try {
    // Frozen in sloppy mode is a silent no-op, so the assertion is that the
    // property is still absent afterwards rather than that this threw.
    registry.register = () => undefined;
  } catch {
    mutationRefused = true;
  }
  return Object.freeze({
    frozen: Object.isFrozen(registry),
    exported_members: Object.freeze(Object.keys(registry).sort()),
    fallback_identifiers_resolved: Object.freeze(resolved),
    mutation_refused: mutationRefused || registry.register === undefined,
  });
}
