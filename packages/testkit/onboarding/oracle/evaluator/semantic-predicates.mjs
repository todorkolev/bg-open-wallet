// Semantic predicates registered against a contract invariant.
//
// The predicates here are the GENERIC byte-derivable checks the generator
// excludes from its own rule-id hatch: canonical base64url form, octet
// round-trip, pairwise identifier distinctness, message shape and run binding.
// Each one is decided from the fixture bytes and the contract model alone, so
// none of them needs, or receives, a case label.
//
// Contract-specific invariant predicates live in contract-invariants.mjs and
// run after these. Coverage there is partial by design and is counted rather
// than implied: a case the reference rejects at the semantic layer that no
// registered predicate rejects is typed NOT_EXECUTABLE, with its rationale
// recorded, and never becomes a pass.
//
// The generic checks are ENTRIES of the semantic-predicate derivation path, on
// the same footing as a registration, and for a measured reason: they decide 129
// of the 223 semantic-layer rows, against 94 for the whole registry. Pinning the
// registry alone would have left the larger half of that layer coverable by a
// build that deleted these three checks and answered their rows from a table.
// So each carries an identity and honours a suppression, and
// ../sweeps/load-bearing.mjs measures them exactly as it measures a
// registration.
//
// They do NOT report themselves as the deciding predicate. That figure counts
// registrations exercised, which is a different question, and mixing the two
// would make one number answer neither.
//
// This file is part of the EVALUATOR file set.

import {
  PATH_SEMANTIC_PREDICATES,
  coverageFor,
  evaluateContractInvariants,
  predicateEntryId,
  registeredPredicateIds,
} from './contract-invariants.mjs';

export const NO_REGISTERED_PREDICATE = 'NO_REGISTERED_PREDICATE';

// The generic checks, by the identity the measurement suppresses them under.
//
// "A message this contract declares" is deliberately NOT among them. It is a
// precondition of the three wire checks that follow rather than a decision of
// its own - suppressing it would leave `message` undefined and the next read
// would throw - so it is stated as what it is instead of being given an entry it
// could not honour.
export const GENERIC_IDENTIFIER_CANONICAL_FORM = 'GENERIC#identifier_canonical_form';
export const GENERIC_IDENTIFIER_DISTINCTNESS = 'GENERIC#identifier_distinctness';
export const GENERIC_WIRE_PAYLOAD_LOSSLESS = 'GENERIC#wire_payload_lossless';
export const GENERIC_WIRE_OPERATION_MATCHES = 'GENERIC#wire_operation_matches';
export const GENERIC_WIRE_RUN_BINDING = 'GENERIC#wire_run_binding';
export const GENERIC_DISABLED_SURFACE_ABSENT = 'GENERIC#disabled_surface_absent';

const GENERIC_PREDICATE_IDS = Object.freeze([
  GENERIC_IDENTIFIER_CANONICAL_FORM,
  GENERIC_IDENTIFIER_DISTINCTNESS,
  GENERIC_WIRE_PAYLOAD_LOSSLESS,
  GENERIC_WIRE_OPERATION_MATCHES,
  GENERIC_WIRE_RUN_BINDING,
  GENERIC_DISABLED_SURFACE_ABSENT,
]);

function suppresses(suppressed, genericId) {
  return suppressed !== null && suppressed.has(predicateEntryId(genericId));
}

const CANONICAL_ID = /^[A-Za-z0-9_-]{22}$/;
const EXPECTED_RUN_ID = 'AAAAAAAAAAAAAAAAAAAAAA';

function isCanonicalIdentifier(value) {
  if (typeof value !== 'string' || !CANONICAL_ID.test(value)) return false;
  let decoded;
  try {
    decoded = Buffer.from(`${value}==`, 'base64url');
  } catch {
    return false;
  }
  if (decoded.length !== 16) return false;
  // Octet round-trip: a 22-character base64url string carries 4 unused bits,
  // and only the spelling whose unused bits are zero re-encodes to itself.
  return decoded.toString('base64url') === value;
}

function identifierViolation(instance, selector, disposition, suppressed) {
  const binding = instance?.binding;
  if (binding === null || typeof binding !== 'object' || Array.isArray(binding)) {
    return null;
  }
  const identifiers = {
    request_id: binding.request_id,
    run_id: binding.run_id,
  };
  if (selector === 'WIRE') {
    identifiers.message_id = instance.message_id;
  } else if (selector === 'STATE' && disposition === 'READY') {
    identifiers.state_record_id = instance.state_record_id;
  }
  if (!suppresses(suppressed, GENERIC_IDENTIFIER_CANONICAL_FORM)) {
    for (const value of Object.values(identifiers)) {
      if (!isCanonicalIdentifier(value)) {
        return { code: 'CONTRACT_IDENTIFIER_NONCANONICAL', detail: 'CONTRACT_IDENTIFIER_NONCANONICAL' };
      }
    }
  }
  if (!suppresses(suppressed, GENERIC_IDENTIFIER_DISTINCTNESS)) {
    const distinct = new Set(Object.values(identifiers));
    if (distinct.size !== Object.keys(identifiers).length) {
      return { code: 'CONTRACT_IDENTIFIER_COLLISION', detail: 'CONTRACT_IDENTIFIER_COLLISION' };
    }
  }
  return null;
}

function wireViolation(instance, model, suppressed) {
  // A precondition rather than an entry: everything below reads `message`.
  const message = model.messages.find((row) => row.name === instance.message_type);
  if (message === undefined) {
    return { code: NO_REGISTERED_PREDICATE, detail: `unknown contract message: ${model.contract_id}` };
  }
  if (!suppresses(suppressed, GENERIC_WIRE_PAYLOAD_LOSSLESS)) {
    const declared = message.payload_fields.map((field) => field.name).sort();
    const present = Object.keys(instance.payload);
    if (present.length !== declared.length || present.some((name, index) => name !== declared[index])) {
      return {
        code: NO_REGISTERED_PREDICATE,
        detail: `contract message payload is lossy or reordered: ${model.contract_id}/${message.name}`,
      };
    }
  }
  if (!suppresses(suppressed, GENERIC_WIRE_OPERATION_MATCHES)) {
    if (instance.operation !== message.operation) {
      return { code: NO_REGISTERED_PREDICATE, detail: `contract operation mismatch: ${model.contract_id}` };
    }
  }
  if (!suppresses(suppressed, GENERIC_WIRE_RUN_BINDING)) {
    if (instance.binding.run_id !== EXPECTED_RUN_ID) {
      return { code: 'CONTRACT_CROSS_RUN', detail: `contract run binding mismatch: ${model.contract_id}` };
    }
  }
  if (!suppresses(suppressed, GENERIC_DISABLED_SURFACE_ABSENT)) {
    if (
      model.execution_disposition === 'DISABLED_GATE' &&
      Object.values(instance.disabled_gate).some((state) => state !== 'ABSENT')
    ) {
      return {
        code: NO_REGISTERED_PREDICATE,
        detail: `disabled contract surface is present: ${model.contract_id}`,
      };
    }
  }
  return null;
}

export function evaluateSemantics(instance, model, selector, suppressed = null) {
  const identifier = identifierViolation(
    instance,
    selector,
    model.execution_disposition,
    suppressed,
  );
  if (identifier !== null) return identifier;
  if (selector !== 'WIRE') return null;
  const generic = wireViolation(instance, model, suppressed);
  if (generic !== null) return generic;
  // The contract's own invariants, decided from this instance's payload alone.
  return evaluateContractInvariants(instance.payload, model, instance.message_type, suppressed);
}

// The two kinds of entry this derivation path has, kept apart because their
// SCOPE differs and the measurement needs to know it. A registration belongs to
// the one contract that declares it, so suppressing it can only move rows in
// that contract's stream. A generic check applies to every contract, so nothing
// narrower than the whole corpus would be correct for it.
//
// The names are DECLARED here rather than written as literals where the
// measurement happens, because the gate compares the kinds it measured against
// this declaration for set equality. A floor of the shape "a kind with entries
// must decide a row" was escapable by reporting a kind as having no entries at
// all, which is exactly what neutralising a whole kind looks like.
export const KIND_GENERIC = 'GENERIC';
export const KIND_REGISTRATION = 'REGISTRATION';

export function registeredPredicateEntryIds() {
  return registeredPredicateIds().map(predicateEntryId).sort();
}

export function genericPredicateEntryIds() {
  return GENERIC_PREDICATE_IDS.map(predicateEntryId).sort();
}

// Reported, not implied: how much of each contract's invariant set has an
// executable predicate behind it, and which registrations exist at all. What
// was EXERCISED is counted by the runner from the deciding predicate each
// rejection names, because a registration count says nothing about whether any
// case reaches it.
export function registeredInvariantCoverage(model) {
  return coverageFor(model);
}

export { PATH_SEMANTIC_PREDICATES, registeredPredicateIds };
