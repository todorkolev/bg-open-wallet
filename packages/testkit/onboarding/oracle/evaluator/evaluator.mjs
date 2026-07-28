// The evaluator. It cannot tell which case it is looking at.
//
// A submission carries an opaque handle randomised per run, the fixture bytes,
// the selector naming which of the contract's pinned schemas applies, those
// schemas, the contract model with its invariants, and its position in an
// ordered submission sequence that the harness randomised. It carries no case
// identifier, no category, no rule id, no outcome field, no digest and no
// pointer to a pristine base fixture.
//
// That withdrawal is the safeguard against a key the evaluator could READ. Five
// reviewers each defeated a weaker formulation by finding one - the fixture
// digest, a committed category table, the classification triple, the case name
// stem and the ordinal position - and the corpus is generated deterministically
// from a per-case specification, so ANY stable identity of a case is a complete
// answer key. Enumerating the channels does not terminate; the capability is
// withdrawn instead.
//
// It is NOT a proof that a memorising build is unrepresentable, and this file
// claims no such thing. Two later reviewers built oracles that memorise without
// reading any identity at all - one keyed on the vector of local schema
// outcomes, one on a pristine base reconstructed from the stream itself - and
// both passed every sweep. What bounds that is Outcome 2a rather than any
// property of this file: each of the four DECLARED derivation paths below
// carries an identity per entry and a suppression channel, so the exact set of
// entries that decide at least one row is MEASURED by ablation in
// ../sweeps/load-bearing.mjs and pinned by the repository gate. A build that
// deletes or bypasses one of those paths has nowhere to apply a suppression, so
// its set for that path is empty and the pin fails whatever it answered. The
// residual is stated where it is measured, and it is real: a build that
// implements each path only as far as its pinned rows require and memorises the
// rest is not excluded here, and the schema validator is not one of the four
// paths at all - see the note on DERIVATION_PATHS below.
//
// The one enumerated exemption is the replay class. Its fixtures are
// byte-identical to accepted fixtures, so no evaluator can reach its verdict
// from bytes: 43 replay cases share their bytes with an accepted case, while
// 181 other accepted cases also sit in byte-identical duplicate groups, so a
// rule that rejected every resubmission would contradict 181 of 224. Those 43
// submissions therefore carry `resubmission`, and this file consults the
// accepted-message set rather than assuming the answer. `replayControl` in
// ../sweeps/load-bearing.mjs is the control that establishes it: it presents
// every one of those resubmissions with no original before it and requires this
// oracle to ACCEPT, beside the positive half that presents the original first
// and requires a rejection. An earlier version of this comment named a control
// that did not exist anywhere in this candidate.

import { SchemaViolation, selectIntendedBranch, validateInstance } from './schema.mjs';
import {
  PATH_SCHEMA_VIOLATION_CODES,
  UNCLASSIFIED_SCHEMA_VIOLATION,
  schemaViolationCode,
  violationCodeEntryIds,
} from './violation-codes.mjs';
import {
  KIND_GENERIC,
  KIND_REGISTRATION,
  NO_REGISTERED_PREDICATE,
  PATH_SEMANTIC_PREDICATES,
  evaluateSemantics,
  genericPredicateEntryIds,
  registeredPredicateEntryIds,
} from './semantic-predicates.mjs';

export const ACCEPT = 'ACCEPT';
export const REJECT = 'REJECT';
// Never a pass. A submission whose derived layer is semantic and whose
// governing invariant has no registered predicate is undecided, not accepted.
export const UNDECIDED = 'UNDECIDED';

// ---------------------------------------------------------------------------
// The derivation paths, named, and the entry identity each one is measured by.
//
// These four names are the paths this evaluator carries. Every consultation of
// one of them below computes the identity of the entry it is about to use and
// skips it when the caller has suppressed it. `suppressed` is null in every
// shipped run: the only caller that fills it is the ablation in
// ../sweeps/load-bearing.mjs, which suppresses one entry at a time and re-derives
// the corpus to find out whether that entry decides anything.
export const PATH_STATE_GRAPH_TRANSITIONS = 'STATE_GRAPH_TRANSITIONS';
export const PATH_ACCEPTED_MESSAGE_SET = 'ACCEPTED_MESSAGE_SET';

// The closed list. A path added to this evaluator and left out of this list
// would carry no measurement at all, so the measurement enumerates the paths
// from here and the repository gate pins the names.
//
// WHAT THIS LIST IS NOT. It is not every derivation this file performs. The
// schema validator in ./schema.mjs is a derivation and it is NOT here: it
// carries no per-entry identity and honours no suppression, so nothing in
// ../sweeps/load-bearing.mjs measures it. The consequence is exact and worth
// stating rather than leaving to be discovered - a build that answered each
// instance's violation DETAIL from a table and then mapped that detail through
// the code map below would reproduce all four measurements unchanged, because
// every one of them is taken downstream of the detail. The claim these four
// entries support is "a declared path that stopped deciding rows is visible",
// not "every derivation is load-bearing".
export const DERIVATION_PATHS = Object.freeze([
  PATH_SCHEMA_VIOLATION_CODES,
  PATH_STATE_GRAPH_TRANSITIONS,
  PATH_ACCEPTED_MESSAGE_SET,
  PATH_SEMANTIC_PREDICATES,
]);

// The kinds of entry each path is measured by, declared beside the paths
// themselves. A path with two kinds keeps a non-empty load-bearing set when one
// whole kind is neutralised, so the measurement is broken out per kind - and the
// per-kind check has to be a SET EQUALITY against this declaration rather than
// "a kind with entries decides a row", because the second form is satisfied by
// reporting a neutralised kind as having no entries at all.
export const DERIVATION_PATH_KINDS = Object.freeze({
  [PATH_SCHEMA_VIOLATION_CODES]: Object.freeze([PATH_SCHEMA_VIOLATION_CODES]),
  [PATH_STATE_GRAPH_TRANSITIONS]: Object.freeze([PATH_STATE_GRAPH_TRANSITIONS]),
  [PATH_ACCEPTED_MESSAGE_SET]: Object.freeze([PATH_ACCEPTED_MESSAGE_SET]),
  [PATH_SEMANTIC_PREDICATES]: Object.freeze([KIND_GENERIC, KIND_REGISTRATION]),
});

export function transitionEntryId(contractId, machineName, from, to) {
  return `${PATH_STATE_GRAPH_TRANSITIONS}|${contractId}|${machineName}|${from}->${to}`;
}

export function acceptedMessageEntryId(contractId, messageId) {
  return `${PATH_ACCEPTED_MESSAGE_SET}|${contractId}|${messageId}`;
}

// Every transition this contract's model declares, by the identity the walk
// below uses. Enumerated from the model rather than listed anywhere, so a
// machine or a transition added to the corpus enters the measurement with it.
export function stateGraphEntryIds(model) {
  const identifiers = [];
  for (const machine of model.state_machines ?? []) {
    for (const row of machine.transitions) {
      identifiers.push(transitionEntryId(model.contract_id, machine.name, row.from, row.to));
    }
  }
  return identifiers;
}

function decode(bytes) {
  return JSON.parse(bytes);
}

function stateGraphRejection(instance, model, suppressed) {
  const machine = model.state_machines.find(
    (row) => row.name === instance?.machine_name,
  );
  if (machine === undefined) return null;
  const declared = new Set();
  for (const row of machine.transitions) {
    if (
      suppressed !== null &&
      suppressed.has(transitionEntryId(model.contract_id, machine.name, row.from, row.to))
    ) {
      continue;
    }
    declared.add(`${row.from}->${row.to}`);
  }
  if (declared.has(instance?.transition)) return null;
  return {
    verdict: REJECT,
    layer: 'STATE_GRAPH',
    code: 'CONTRACT_INVALID_TRANSITION',
    detail: `unknown contract transition: ${model.contract_id}`,
  };
}

function schemaRejection(instance, schema, selector, suppressed) {
  try {
    validateInstance(instance, schema);
    return null;
  } catch (outer) {
    if (!(outer instanceof SchemaViolation)) throw outer;
    // The instance is invalid. Re-run against the branch its own immutable
    // discriminator selects so the diagnostic names the failing field instead
    // of collapsing to the outer oneOf.
    let detail = outer.message;
    try {
      const branch = selectIntendedBranch(schema, selector, instance);
      validateInstance(instance, branch);
    } catch (inner) {
      if (!(inner instanceof SchemaViolation)) throw inner;
      detail = inner.message;
    }
    return {
      verdict: REJECT,
      layer: 'SCHEMA',
      code: schemaViolationCode(detail, suppressed),
      detail,
    };
  }
}

// Per-run evaluation state. This is the state the ordered submission sequence
// exists for; it is not protocol state and no simulator can reach it.
export function createEvaluationState() {
  return { acceptedMessageIds: new Set() };
}

export function evaluateSubmission(submission, state, suppressed = null) {
  const { bytes, selector, schemas, model, resubmission } = submission;
  const instance = decode(bytes);

  if (selector === 'STATE' && model.execution_disposition === 'READY') {
    const rejection = stateGraphRejection(instance, model, suppressed);
    if (rejection !== null) return { handle: submission.handle, ...rejection };
  }

  const schemaFailure = schemaRejection(instance, schemas[selector], selector, suppressed);
  if (schemaFailure !== null) return { handle: submission.handle, ...schemaFailure };

  if (selector !== 'ADMISSION') {
    const semantic = evaluateSemantics(instance, model, selector, suppressed);
    if (semantic !== null) {
      if (semantic.code === NO_REGISTERED_PREDICATE) {
        return {
          handle: submission.handle,
          verdict: UNDECIDED,
          layer: 'SEMANTIC',
          code: NO_REGISTERED_PREDICATE,
          detail: semantic.detail,
        };
      }
      return {
        handle: submission.handle,
        verdict: REJECT,
        layer: 'SEMANTIC',
        code: semantic.code,
        detail: semantic.detail,
        // Which registered predicate decided this, when one did. Reported so
        // coverage can be counted as predicates exercised; it is not part of
        // the derived tuple the sweeps compare.
        predicate: semantic.predicate,
      };
    }
  }

  if (resubmission === true && selector === 'WIRE') {
    // Consulted, not assumed: a resubmission whose original was never accepted
    // falls through to acceptance, which is what makes this oracle able to fail.
    // `replayControl` in ../sweeps/load-bearing.mjs presents exactly that.
    if (state.acceptedMessageIds.has(instance.message_id)) {
      return {
        handle: submission.handle,
        verdict: REJECT,
        layer: 'STATEFUL',
        code: 'CONTRACT_REPLAY_DETECTED',
        detail: `contract replay detected: ${model.contract_id}`,
      };
    }
  }

  if (selector === 'WIRE' && typeof instance.message_id === 'string') {
    // One entry of the accepted-message set, identified so that it can be held
    // out. Suppressing it is exactly "this message was never accepted", which
    // is the input the replay oracle's negative half needs.
    if (
      suppressed === null ||
      !suppressed.has(acceptedMessageEntryId(model.contract_id, instance.message_id))
    ) {
      state.acceptedMessageIds.add(instance.message_id);
    }
  }
  return {
    handle: submission.handle,
    verdict: ACCEPT,
    layer: 'NONE',
    code: 'NONE',
    detail: 'NONE',
  };
}

export function evaluateStream(submissions, suppressed = null, state = createEvaluationState()) {
  return submissions.map((submission) => evaluateSubmission(submission, state, suppressed));
}

// Re-exported so that the measurement has ONE place to read the paths and their
// entries from: the evaluator whose paths they are.
export {
  KIND_GENERIC,
  KIND_REGISTRATION,
  NO_REGISTERED_PREDICATE,
  PATH_SCHEMA_VIOLATION_CODES,
  PATH_SEMANTIC_PREDICATES,
  UNCLASSIFIED_SCHEMA_VIOLATION,
  genericPredicateEntryIds,
  registeredPredicateEntryIds,
  violationCodeEntryIds,
};
