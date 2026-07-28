// The declared mapping from a violation the evaluator DERIVED to a stable code.
//
// Every key here is a diagnostic this lab produced by executing a schema
// against fixture bytes. Nothing is keyed by case identity: the same bytes
// always yield the same diagnostic and therefore the same code, and a case
// whose labels are permuted keeps both. Deriving a code from an evaluated
// violation through a declared mapping is derivation; the label sweep is what
// settles that mechanically rather than a reader's judgement.
//
// Reproducing the reference needs 86 distinct codes across the corpus, so the
// presence of code constants in this file is not evidence either way. What
// matters is the key: a derived diagnostic string, never a case name, category,
// rule id, ordinal or digest.
//
// The rules are an ORDERED list rather than two maps and two `startsWith`
// branches, for one reason: each rule carries an identity, so a single rule can
// be suppressed and the corpus re-derived. That is how this path's load-bearing
// set is measured in `../sweeps/load-bearing.mjs` - a rule whose suppression
// moves no row decides nothing, and a build that dropped this mapping and
// answered from a table moves nothing whatever is suppressed. The order is the
// behaviour and is preserved exactly as it was when the two maps were separate:
// the nine structural rules, then the two prefix rules, then the twelve exact
// rules.
//
// This file is part of the EVALUATOR file set.

const EXACT = 'EXACT';
const PREFIX = 'PREFIX';

export const UNCLASSIFIED_SCHEMA_VIOLATION = 'UNCLASSIFIED_SCHEMA_VIOLATION';

export const VIOLATION_CODE_RULES = Object.freeze(
  [
    // Violations that a contract's structural rule names, where the rule is
    // enforced by the schema itself and the contract wants its own code rather
    // than the generic one.
    [EXACT, 'schema const mismatch at $.payload.next_version', 'KEY_VERSION_STALE'],
    [EXACT, 'schema const mismatch at $.payload.source_profile_id', 'SOURCE_SCHEMA_MISMATCH'],
    [EXACT, 'schema enum mismatch at $.payload.assurance_claim', 'PROOFING_DOWNGRADED'],
    [EXACT, 'schema enum mismatch at $.payload.join_policy', 'OBS_JOIN_PROHIBITED'],
    [EXACT, 'schema maxLength mismatch at $.payload.derivation_reference', 'POA_PADDING_INVALID'],
    [EXACT, 'schema minLength mismatch at $.payload.challenge', 'SELFCARE_BINDING_FAILED'],
    [EXACT, 'schema minLength mismatch at $.payload.user_control_challenge', 'WUA_USER_CONTROL_FAILED'],
    [EXACT, 'schema uniqueItems mismatch at $.payload.control_ids', 'TESTKIT_CONTROL_COVERAGE_INCOMPLETE'],
    [EXACT, 'schema uniqueItems mismatch at $.payload.witness_domains', 'WITNESS_DOMAIN_DUPLICATE'],
    // The two families a whole class of diagnostics collapses into.
    [PREFIX, 'schema missing required properties at ', 'CONTRACT_MALFORMED'],
    [PREFIX, 'schema const mismatch at $.disabled_gate.', 'CONTRACT_DISABLED_SURFACE_PRESENT'],
    // Exact diagnostics with a contract-wide code.
    [EXACT, "schema additional properties at $.payload: ['stable_cross_context_id']", 'CONTRACT_PRIVACY_BOUNDARY'],
    [EXACT, "schema additional properties at $: ['outside_profile_admission']", 'CONTRACT_UNEXPECTED_CLAIM'],
    [EXACT, 'schema const mismatch at $.binding.canonical_contract_row_sha256', 'CONTRACT_STALE_CANONICAL_BINDING'],
    [EXACT, 'schema const mismatch at $.binding.profile_id', 'CONTRACT_CROSS_PROFILE'],
    [EXACT, 'schema const mismatch at $.current_state', 'CONTRACT_STATE_RELATION'],
    [EXACT, 'schema const mismatch at $.durable_state_created', 'CONTRACT_DISABLED_STATE_CREATED'],
    [EXACT, 'schema const mismatch at $.operation', 'CONTRACT_OPERATION_MISMATCH'],
    [EXACT, 'schema const mismatch at $.production_claim', 'CONTRACT_PRODUCTION_OVERCLAIM'],
    [EXACT, 'schema const mismatch at $.protocol_version', 'CONTRACT_PROTOCOL_DOWNGRADE'],
    [EXACT, 'schema const mismatch at $.retryable', 'CONTRACT_ERROR_POLICY_MISMATCH'],
    [EXACT, 'schema const mismatch at $.route_state', 'CONTRACT_ROUTE_UNAVAILABLE'],
    [EXACT, 'schema const mismatch at $.schema_version', 'CONTRACT_SCHEMA_VERSION_DRIFT'],
  ].map(([match, key, code]) => Object.freeze({ id: `${match}:${key}`, match, key, code })),
);

// This path's name and the identity of one of its entries. Both live here
// rather than in evaluator.mjs so that nothing in the evaluator file set has to
// import backwards: the import order is evaluator -> semantic-predicates ->
// contract-invariants, and violation-codes and contract-invariants each own the
// identity of the path they implement.
export const PATH_SCHEMA_VIOLATION_CODES = 'SCHEMA_VIOLATION_CODES';

export function violationCodeEntryId(ruleId) {
  return `${PATH_SCHEMA_VIOLATION_CODES}|${ruleId}`;
}

// Every rule's entry identity, in the order the classifier consults them.
export function violationCodeEntryIds() {
  return VIOLATION_CODE_RULES.map((rule) => violationCodeEntryId(rule.id));
}

// `suppressed` holds entry identities that this derivation must proceed
// without. It is null in every shipped run; the measurement in
// ../sweeps/load-bearing.mjs is the only caller that fills it, and a rule it
// suppresses falls through to the next matching rule or to the fail-closed
// default below.
export function schemaViolationCode(detail, suppressed = null) {
  for (const rule of VIOLATION_CODE_RULES) {
    if (suppressed !== null && suppressed.has(violationCodeEntryId(rule.id))) continue;
    const hit = rule.match === EXACT ? detail === rule.key : detail.startsWith(rule.key);
    if (hit) return rule.code;
  }
  // Fail closed and visibly. An unclassified violation is a gap in this
  // mapping, not an accepted case, and it must never read as a pass.
  return UNCLASSIFIED_SCHEMA_VIOLATION;
}
