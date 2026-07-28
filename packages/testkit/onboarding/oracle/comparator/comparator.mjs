// The comparator. This is the ONLY file set that sees the reference.
//
// It re-associates a derived result with its case through the opaque handle
// the harness minted, and judges the derived tuple against the published
// outcome.
//
// The structural rule is that no outcome member name - no expected_ and no
// observed_ - occurs anywhere in the evaluator file set, and that the four the
// reference publishes as its expected tuple are read here. That is asserted
// over the SHIPPED BYTES by G2EvaluatorBoundaryTests in
// scripts/build/test_g2_semantic_lab.py, which also refuses a case id, a rule
// id or a fixture digest anywhere in the evaluator file set.
//
// An earlier version of this comment claimed a regression asserted the
// separation when none existed, and claimed every observed_ name appears here
// when none does. Both are stated as they are now because a comment that
// describes a check nobody wrote is worse than no comment: it is the exact
// shape of evidence this gate exists to refuse.

import { UNDECIDED } from '../evaluator/evaluator.mjs';
import { NO_REGISTERED_PREDICATE } from '../evaluator/semantic-predicates.mjs';

export const MATCHED = 'EXECUTED';
export const MISMATCHED = 'MISMATCHED';
export const NOT_EXECUTABLE = 'NOT_EXECUTABLE';

export const NOT_EXECUTABLE_RATIONALE =
  'the reference rejects this case at the semantic layer and no registered '
  + 'contract-invariant predicate reaches it; recorded as undecided, never as a pass';

export function compare(results, reference) {
  const rows = [];
  for (const derived of results) {
    const entry = reference.get(derived.handle);
    if (entry === undefined) {
      throw new Error('derived result carries an unknown handle');
    }
    const published = entry.vectorCase;
    const expected = {
      validation: published.expected_validation,
      layer: published.expected_rejection_layer,
      code: published.expected_error_code,
      detail: published.expected_rejection_detail,
    };
    const derivedTuple = {
      validation: derived.verdict === UNDECIDED ? 'UNDECIDED' : derived.verdict,
      layer: derived.layer,
      code: derived.code,
      detail: derived.detail,
    };
    const execution = classify(expected, derivedTuple, derived);
    rows.push({
      case_id: published.case_id,
      contract_id: entry.contract_id,
      expected,
      derived: derivedTuple,
      execution,
      // Reporting only, and deliberately outside `derivedFingerprint`: the
      // sweeps compare verdicts, not which predicate produced one.
      ...(derived.predicate === undefined ? {} : { deciding_predicate: derived.predicate }),
      // A row that is not executable says which rule it is about and why no
      // verdict was reached. An unrecorded gap and a silent pass look the same
      // in a summary, which is the whole reason this field exists.
      ...(execution === NOT_EXECUTABLE
        ? {
            semantic_rule_id: published.semantic_rule_id ?? 'UNDECLARED',
            rationale: NOT_EXECUTABLE_RATIONALE,
          }
        : {}),
    });
  }
  rows.sort((left, right) => (left.case_id < right.case_id ? -1 : left.case_id > right.case_id ? 1 : 0));
  return rows;
}

function classify(expected, derived, raw) {
  const identical =
    expected.validation === derived.validation &&
    expected.layer === derived.layer &&
    expected.code === derived.code &&
    expected.detail === derived.detail;
  if (identical) return MATCHED;
  // A case the reference rejects at the semantic layer that no registered
  // predicate rejects is not executable here. It is recorded with its
  // rationale and is never counted as a pass.
  if (
    expected.layer === 'SEMANTIC' &&
    (derived.validation === 'ACCEPT' || raw.code === NO_REGISTERED_PREDICATE)
  ) {
    return NOT_EXECUTABLE;
  }
  return MISMATCHED;
}

export function summarize(rows) {
  const counts = { [MATCHED]: 0, [MISMATCHED]: 0, [NOT_EXECUTABLE]: 0 };
  for (const row of rows) counts[row.execution] += 1;
  return { total: rows.length, ...counts };
}

// The comparison key the sweeps move against: the DERIVED tuple only. A sweep
// that altered the reference would otherwise appear to move a verdict that had
// not moved at all.
export function derivedFingerprint(rows) {
  return rows.map((row) =>
    [row.case_id, row.derived.validation, row.derived.layer, row.derived.code, row.derived.detail].join(' '),
  );
}
