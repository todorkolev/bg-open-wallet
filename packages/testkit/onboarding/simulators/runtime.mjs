// The role-neutral simulator kernel.
//
// The canonical tree in docs/delivery/onboarding-implementation-plan.md fixes
// five directories beneath simulators/ - device-evidence, holder-auth,
// identity-proofing, authentic-source and pid-activation. Each of those holds
// its own role and nothing else; this file is the shared kernel beside them and
// adds no directory, because the tree constrains directories rather than files.
//
// Three properties this file establishes by construction rather than by check:
//
// * A simulator can serve no DISABLED_GATE route. It binds its contracts by
//   resolving them through the closed route registry, and a DISABLED_GATE
//   identifier has no entry there, so `createSimulator` THROWS instead of
//   returning a simulator with a dead route. The refusal is at construction, so
//   there is no moment at which a disabled role exists and then declines.
// * No state is shared across scenarios. Every mutable structure lives in the
//   closure of one `createSimulator` call. This module declares no mutable
//   binding at all, so a second scenario cannot observe a first one's records
//   however it is invoked.
// * Runtime security material is never recorded. The minter returns the bytes
//   to its caller and hands the journal only a verdict - kind, bit width,
//   uniqueness and a byte-distribution shape - so no seed and no value can be
//   recovered from the evidence. baseline/conformance-profile.md requires
//   unseeded, unrecorded OS CSPRNG for nonces, states, challenges and opaque
//   identifiers, and fixes 256-bit nonce/state/challenge and 128-bit opaque
//   identifiers; those widths are pinned below.
//
// What is guarded rather than removed, and why: network egress. JavaScript has
// no in-process capability boundary, so a module cannot be denied `fetch` from
// inside the same process. What IS removed is the reason to egress - a
// simulator is handed fixture bytes and schemas as arguments and never a URL,
// host, port or client - and `scenarios/run-scenarios.mjs` scans the shipped
// bytes of this file set for a network import or call and fails on one.

import { randomBytes } from 'node:crypto';

import { SchemaViolation, validateInstance } from '../oracle/evaluator/schema.mjs';
import { CONTRACT_ROUTE } from '../oracle/routes/registry.mjs';

export class SimulatorError extends Error {}

// baseline/conformance-profile.md, "Randomness and nonce": 256-bit
// nonce/state/challenge, 128-bit opaque IDs, 5-minute request/challenge expiry.
export const RUNTIME_MATERIAL_BITS = Object.freeze({
  CHALLENGE: 256,
  NONCE: 256,
  OAUTH_STATE: 256,
  OPAQUE_ID: 128,
});
export const REQUEST_EXPIRY_SECONDS = 300;

// The clock is injected. No simulator reads an ambient wall clock, so a
// scenario's timing is a property of its manifest rather than of the machine
// that ran it.
export function createClock(instant, timezone) {
  const fixed = Date.parse(instant);
  if (!Number.isFinite(fixed)) {
    throw new SimulatorError(`the scenario clock is not an instant: ${instant}`);
  }
  if (typeof timezone !== 'string' || timezone.length === 0) {
    throw new SimulatorError('the scenario clock declares no timezone');
  }
  return Object.freeze({
    instant,
    timezone,
    epochMilliseconds: fixed,
    expiresAt: fixed + REQUEST_EXPIRY_SECONDS * 1000,
  });
}

function byteDistributionIsDegenerate(bytes) {
  const distinct = new Set(bytes).size;
  // A 16- or 32-byte draw from a healthy CSPRNG essentially never repeats a
  // single value throughout, and never comes back all-zero. This is a shape
  // check, not a statistical test, and it is reported as a verdict only.
  return distinct <= 1;
}

// The ONLY randomness call site on this lab's execution path. It takes no seed
// and exposes no way to supply one: there is no seedable abstraction to find,
// because there is no parameter through which a seed could arrive.
export function createSecurityMaterialMinter() {
  const seen = new Set();
  const verdicts = [];
  return Object.freeze({
    mint(kind) {
      const bits = RUNTIME_MATERIAL_BITS[kind];
      if (bits === undefined) {
        throw new SimulatorError(`unknown runtime security material kind: ${kind}`);
      }
      const value = randomBytes(bits / 8);
      const hex = value.toString('hex');
      const unique = !seen.has(hex);
      seen.add(hex);
      // The verdict carries no value and no seed - only what AC#3 asks to be
      // evaluated. `value` is returned to the caller for in-run use and is
      // never written anywhere.
      verdicts.push(
        Object.freeze({
          kind,
          bits,
          unique,
          entropy_shape: byteDistributionIsDegenerate(value) ? 'DEGENERATE' : 'PASS',
        }),
      );
      return value;
    },
    verdicts() {
      return Object.freeze(verdicts.map((entry) => entry));
    },
  });
}

export function createSimulator({ role, contractIds, registry, contracts, clock }) {
  if (typeof role !== 'string' || role.length === 0) {
    throw new SimulatorError('a simulator is created for a named role');
  }
  const bound = new Map();
  for (const contractId of contractIds) {
    // The route registry is the authority. A DISABLED_GATE contract resolves to
    // nothing, so this throws and no simulator for it can come into existence.
    if (registry.resolve(CONTRACT_ROUTE, contractId) === undefined) {
      throw new SimulatorError(
        `role ${role} cannot bind ${contractId}: the closed route registry has no entry for it`,
      );
    }
    const contract = contracts.get(contractId);
    if (contract === undefined) {
      throw new SimulatorError(`role ${role} has no loaded model for ${contractId}`);
    }
    bound.set(contractId, contract);
  }
  if (bound.size === 0) {
    throw new SimulatorError(`role ${role} binds no contract`);
  }

  // Per-instance, in this closure. Two `createSimulator` calls share nothing.
  const trace = [];
  const handled = [];

  function declaredTransition(model, instance) {
    const machine = model.state_machines.find((row) => row.name === instance?.machine_name);
    if (machine === undefined) return false;
    return machine.transitions.some((row) => `${row.from}->${row.to}` === instance?.transition);
  }

  return Object.freeze({
    role,
    contract_ids: Object.freeze([...bound.keys()].sort()),
    clock,
    submit({ contractId, bytes, selector }) {
      const contract = bound.get(contractId);
      if (contract === undefined) {
        throw new SimulatorError(`role ${role} was not bound to ${contractId}`);
      }
      const schema = contract.schemas[selector];
      if (schema === undefined) {
        throw new SimulatorError(`${contractId} pins no ${selector} schema`);
      }
      const instance = JSON.parse(bytes);
      let outcome;
      try {
        // The state graph is consulted BEFORE the schema, which is the order
        // the contract's own reference uses. A pinned STATE schema constrains
        // `transition` to the declared set, so validating first would report
        // every undeclared transition at the SCHEMA layer and the state-graph
        // layer would never be reachable. A scenario injecting a
        // STATE_GRAPH_NEGATIVE case is what surfaced this: the reference says
        // STATE_GRAPH and this simulator said SCHEMA.
        if (selector === 'STATE' && !declaredTransition(contract.model, instance)) {
          outcome = {
            accepted: false,
            layer: 'STATE_GRAPH',
            code: 'CONTRACT_INVALID_TRANSITION',
          };
        } else {
          validateInstance(instance, schema);
          outcome = { accepted: true, layer: 'NONE', code: 'NONE' };
        }
      } catch (error) {
        if (!(error instanceof SchemaViolation)) throw error;
        outcome = { accepted: false, layer: 'SCHEMA', code: 'CONTRACT_SCHEMA_REJECTED' };
      }
      if (outcome.accepted && selector === 'STATE') {
        trace.push(`${role}:${contractId}:${instance.machine_name}:${instance.transition}`);
      }
      handled.push(Object.freeze({ contractId, selector, ...outcome }));
      return Object.freeze({ contractId, selector, ...outcome });
    },
    trace() {
      return Object.freeze(trace.map((entry) => entry));
    },
    handled() {
      return Object.freeze(handled.map((entry) => entry));
    },
  });
}
