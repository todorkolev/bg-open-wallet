// Outcome 2a: each of the four derivation paths the evaluator DECLARES, measured
// entry by entry, so that a declared path which decides nothing cannot be
// present as decoration and one which was deleted cannot be absent quietly.
//
// THE SCOPE OF THAT CLAIM, narrowed because it was false as first written. This
// file used to say it measured every derivation path the evaluator carries. It
// does not: the schema validator is a derivation and it has no entry identity
// and no suppression channel, so no ablation here touches it. The consequence is
// concrete - a build that answered each instance's violation DETAIL from a table
// and kept the violation-code map live would reproduce all four measurements
// below unchanged, because every one of them is taken downstream of that detail.
// What the schema validator is exercised by instead is the pair of byte sweeps,
// and only as far as they reach. The violating sweep requires all 663 accepted
// cases to reject at the schema layer once a member no schema permits is
// injected, and the benign sweep requires none of the 3415 altered cases to move
// - so a build answering unknown bytes with a fixed verdict fails one of the two
// whichever verdict it picks. Both sweeps now carry per-run entropy in the bytes
// they produce, the violating one because its injected member name used to be a
// shipped literal that a reviewer matched in two lines. That is not a proof that
// the validator cannot be replaced: the same reviewer deleted it and passed the
// violating, benign, label and answers sweeps and the reshuffled-run check with
// ten mismatched rows left, and this candidate closes the recognisable literal
// rather than claiming the family is closed.
//
// WHY THIS AND NOT ANOTHER SWEEP. Six formulations of a byte sweep were
// defeated by six reviewers. The last two did not need a key the evaluator
// could read at all: one keyed on the vector of local schema outcomes - the
// quotient the benign sweep is DEFINED to preserve, so no entropy can move it -
// and one reconstructed each case's pristine base from the stream itself, since
// a contract's accepted fixtures are cases in the same array. Both deleted real
// derivation paths, answered those rows from published tuples, and passed every
// sweep and every gate. No sweep over fixture bytes closes that, because the
// invariance follows from what outcome-preservation means: the sweep has to
// leave each case's own defect untouched.
//
// What neither reviewer could evade was the one measurement that does not look
// at the corpus at all. It looks at the EVALUATOR: suppress one entry of one
// derivation path, re-derive the corpus, and see whether any row moves. An
// entry whose suppression moves a row is load-bearing for that row; a build
// that deleted or bypassed the path has nowhere to apply the suppression, so
// none of its entries moves anything, its set is empty and the pin fails -
// whatever it answered. This is measured, not reported: the evaluator emits no
// claim about which entry decided a row, and nothing here trusts one.
//
// THE RESIDUAL, STATED PLAINLY. This does not make a memorising build
// unrepresentable, and no gate in this candidate claims it does. A build that
// implements each path only as far as its pinned rows require, and memorises
// the rest, passes everything here. What is established is narrower and is
// worth saying exactly: removing a derivation path, or any entry of one that
// decides a row, is detectable.
//
// COST. One ablation is one re-derivation, and the scope of each is the
// smallest that can be correct: an entry of the schema-violation code map can
// change any row, so it is measured over the whole corpus; an entry of the
// other three paths belongs to one contract, and per-run evaluation state never
// crosses a stream, so it is measured over that contract's stream alone. The
// stream LAYOUT is built once and reused for every ablation, so a moved row is
// the ablation's doing and not a reshuffle's.

import {
  acceptedMessageEntryId,
  createEvaluationState,
  evaluateStream,
  KIND_GENERIC,
  KIND_REGISTRATION,
  PATH_ACCEPTED_MESSAGE_SET,
  PATH_SCHEMA_VIOLATION_CODES,
  PATH_SEMANTIC_PREDICATES,
  PATH_STATE_GRAPH_TRANSITIONS,
  genericPredicateEntryIds,
  registeredPredicateEntryIds,
  stateGraphEntryIds,
  violationCodeEntryIds,
} from '../evaluator/evaluator.mjs';
import { buildStreams } from '../harness/harness.mjs';

function fingerprint(results) {
  return results.map((row) => `${row.verdict} ${row.layer} ${row.code} ${row.detail}`);
}

function movedCount(before, after) {
  let moved = 0;
  for (let index = 0; index < before.length; index += 1) {
    if (before[index] !== after[index]) moved += 1;
  }
  return moved;
}

// The corpus split into one stream per contract, in a layout fixed for the
// whole measurement. `buildStreams` shuffles the streams and the cases within
// them; that randomisation is the subject of a different property and would
// only add noise here, so it is drawn once.
export function fixedLayout(corpus) {
  const { streams, reference } = buildStreams(corpus);
  return streams.map((stream) => ({
    contract_id: reference.get(stream[0].handle).contract_id,
    submissions: stream,
  }));
}

function runStream(stream, suppressed) {
  return evaluateStream(stream.submissions, suppressed, createEvaluationState());
}

function ablate(scope, baseline, suppressed) {
  let moved = 0;
  for (const stream of scope) {
    moved += movedCount(baseline.get(stream.contract_id), fingerprint(runStream(stream, suppressed)));
  }
  return moved;
}

// One path's report: every entry it declares, which of them decide at least one
// row, which decide none, and what deleting the whole path would cost. The
// last figure is the one a build that removed the path cannot fake: it is zero
// exactly when nothing in the corpus depends on the path at all.
//
// The split by KIND is not decoration and it was added because the measurement
// exposed the need. When the generic byte-derivable checks became entries of the
// semantic path, that path kept a non-empty load-bearing set even with the whole
// REGISTRY neutralised, so the per-path floor stopped catching a build that
// neutralised every registration - which is the exact weakness a previous
// candidate recorded as caught only by the Python gates.
//
// The floor that replaced it was "a kind with entries decides at least one row",
// and that form is escapable: a build that neutralised a whole kind reports it
// with NO entries, the disjunct is satisfied, and the floor says nothing. The
// kinds a path is measured by are therefore compared for SET EQUALITY against
// DERIVATION_PATH_KINDS in the evaluator, and every declared kind must carry
// entries and decide a row. Suppressing the whole kind and reporting nothing are
// now two different outcomes, and both fail.
function measurePath(name, entriesByScope, baseline) {
  const loadBearing = [];
  const inert = [];
  const everyEntry = new Set();
  const kinds = new Map();
  let scopeUnion = [];
  for (const { scope, entries, kind = name } of entriesByScope) {
    if (!kinds.has(kind)) kinds.set(kind, { entries: new Set(), load_bearing: new Set() });
    const bucket = kinds.get(kind);
    for (const entry of entries) {
      everyEntry.add(entry);
      bucket.entries.add(entry);
    }
    if (entries.length > 0) scopeUnion = scopeUnion.concat(scope);
    for (const entry of entries) {
      const moved = ablate(scope, baseline, new Set([entry]));
      (moved > 0 ? loadBearing : inert).push({ entry, rows_moved: moved });
      if (moved > 0) bucket.load_bearing.add(entry);
    }
  }
  const wholePathMoved =
    everyEntry.size === 0 ? 0 : ablate(dedupe(scopeUnion), baseline, everyEntry);
  return {
    path: name,
    entries_total: everyEntry.size,
    load_bearing: loadBearing.map((row) => row.entry).sort(),
    inert: inert.map((row) => row.entry).sort(),
    kinds: [...kinds]
      .map(([kind, bucket]) => ({
        kind,
        entries: bucket.entries.size,
        load_bearing: bucket.load_bearing.size,
      }))
      .sort((left, right) => (left.kind < right.kind ? -1 : 1)),
    rows_moved_by_the_most_load_bearing_entry: loadBearing.reduce(
      (most, row) => Math.max(most, row.rows_moved),
      0,
    ),
    rows_moved_when_the_whole_path_is_suppressed: wholePathMoved,
  };
}

function dedupe(streams) {
  const seen = new Set();
  const unique = [];
  for (const stream of streams) {
    if (seen.has(stream.contract_id)) continue;
    seen.add(stream.contract_id);
    unique.push(stream);
  }
  return unique;
}

// The entries of the accepted-message set are not declared anywhere: they are
// whatever an unablated run puts into it. So they are OBSERVED, by running the
// stream once with a state this function owns. A build that never accepts
// anything observes no entry at all, which is why run-sweeps.mjs asserts
// `entries_total > 0` per path before it asserts anything about the sets: an
// empty path would otherwise satisfy every set comparison trivially.
function observedAcceptedMessages(stream) {
  const state = createEvaluationState();
  evaluateStream(stream.submissions, null, state);
  return [...state.acceptedMessageIds]
    .map((messageId) => acceptedMessageEntryId(stream.contract_id, messageId))
    .sort();
}

export function measureDerivationPaths(corpus, layout) {
  const baseline = new Map(
    layout.map((stream) => [stream.contract_id, fingerprint(runStream(stream, null))]),
  );
  const modelByContract = new Map(
    corpus.contracts.map((contract) => [contract.contract_id, contract.model]),
  );
  const registrations = registeredPredicateEntryIds();

  return [
    // Global scope: a rule of this map can reclassify any schema rejection in
    // the corpus, so nothing narrower than the whole corpus would be correct.
    measurePath(
      PATH_SCHEMA_VIOLATION_CODES,
      [{ scope: layout, entries: violationCodeEntryIds() }],
      baseline,
    ),
    measurePath(
      PATH_STATE_GRAPH_TRANSITIONS,
      layout.map((stream) => ({
        scope: [stream],
        entries: stateGraphEntryIds(modelByContract.get(stream.contract_id)),
      })),
      baseline,
    ),
    measurePath(
      PATH_ACCEPTED_MESSAGE_SET,
      layout.map((stream) => ({ scope: [stream], entries: observedAcceptedMessages(stream) })),
      baseline,
    ),
    measurePath(
      PATH_SEMANTIC_PREDICATES,
      [
        // The generic byte-derivable checks apply to every contract, so their
        // scope is the whole corpus. They are entries of this path and not a
        // footnote to it: they decide 129 of the 223 semantic-layer rows against
        // 94 for the whole registry, so pinning the registry alone would have
        // left the larger half of that layer unmeasured.
        { kind: KIND_GENERIC, scope: layout, entries: genericPredicateEntryIds() },
        // A registration's identity begins with the contract that declares it,
        // so the entries of a contract's stream are exactly its own.
        ...layout.map((stream) => ({
          kind: KIND_REGISTRATION,
          scope: [stream],
          entries: registrations.filter((entry) =>
            entry.startsWith(`${PATH_SEMANTIC_PREDICATES}|${stream.contract_id}#`),
          ),
        })),
      ],
      baseline,
    ),
  ];
}

// The replay oracle's negative control, which until now was a comment naming a
// check nobody had written.
//
// The claim in evaluator.mjs is that the replay path CONSULTS the accepted
// message set rather than assuming that a resubmission is a replay. An oracle
// that assumed it would be indistinguishable on this corpus, because every
// resubmission in it does follow its original. So the control removes the
// original: each resubmission is presented alone, in a fresh evaluation state,
// and must be ACCEPTED. The positive half presents the same resubmission after
// its byte-identical original and requires the rejection - without it, an
// oracle that accepted everything would pass the negative half perfectly.
export function replayControl(layout) {
  let resubmissions = 0;
  let acceptedWithNoOriginal = 0;
  let rejectedAfterTheirOriginal = 0;
  let withoutAByteIdenticalOriginal = 0;
  for (const stream of layout) {
    for (const submission of stream.submissions) {
      if (submission.resubmission !== true) continue;
      resubmissions += 1;
      const original = stream.submissions.find(
        (candidate) => candidate.resubmission !== true && candidate.bytes === submission.bytes,
      );
      if (original === undefined) {
        withoutAByteIdenticalOriginal += 1;
        continue;
      }
      const [alone] = evaluateStream([submission], null, createEvaluationState());
      if (alone.verdict === 'ACCEPT') acceptedWithNoOriginal += 1;
      const [, after] = evaluateStream([original, submission], null, createEvaluationState());
      if (after.verdict === 'REJECT' && after.layer === 'STATEFUL') {
        rejectedAfterTheirOriginal += 1;
      }
    }
  }
  return {
    resubmissions,
    accepted_with_no_original: acceptedWithNoOriginal,
    rejected_after_their_original: rejectedAfterTheirOriginal,
    without_a_byte_identical_original: withoutAByteIdenticalOriginal,
  };
}

// ---------------------------------------------------------------------------
// BGOW-001.158. The canon-versus-artifact oracle for the pinned functional
// persona set and the wallet-unit capacity model.
//
// It is here, beside the ablations, because it is the same kind of instrument:
// it decides from what it reads rather than from anything the artifacts assert
// about themselves. It holds no figure of its own. Both canonical sources are
// parsed independently of each other and of the artifacts, the two figures they
// state in common must agree, and every target must match the source it names.
// A target that is merely copied therefore cannot pass: it is compared against
// a value this module read for itself.
//
// Every read is fail-closed. A required statement that is absent, repeated,
// wrapped differently or not a plain integer produces a finding and never a
// default, because a defaulted capacity figure would be indistinguishable from
// a correct one at the point it matters.
//
// These functions take text and parsed documents rather than paths, so they
// perform no input of their own and can be driven with a mutated copy in
// memory. That is what makes the mismatch refusals testable without writing
// anything anywhere.

export const CANONICAL_PROFILE_PATH = 'baseline/test-profiles/onboarding-synthetic-v1.yaml';
export const OPERATIONS_PROFILE_PATH = 'docs/delivery/operations.md';

const CAPACITY_TARGET_IDS = Object.freeze([
  'CONCURRENT_ACTIVE_SESSIONS',
  'FUNCTIONAL_PERSONAS',
  'PUBLIC_SERVICE_BURST',
  'WALLET_UNIT_CAPACITY',
]);

// Canonical prose writes a thousands separator as a space. Accepting it here is
// not leniency: the group is still required to be digits and separators only,
// and anything else is a finding.
function plainInteger(raw) {
  const digits = raw.replace(/ /g, '');
  return /^[0-9]+$/.test(digits) ? Number.parseInt(digits, 10) : null;
}

function readOne(text, pattern, label, findings) {
  const matches = [...text.matchAll(pattern)].map((match) => match[1]);
  if (matches.length !== 1) {
    findings.push(`${label}: expected exactly one canonical statement, read ${matches.length}`);
    return null;
  }
  const value = plainInteger(matches[0]);
  if (value === null || value < 1) {
    findings.push(`${label}: canonical statement is not a plain positive integer`);
    return null;
  }
  return value;
}

/**
 * Read the canonical figures from the machine profile and the operations
 * capacity profile separately, then require the two figures they both state to
 * agree. Returns `{ targets, findings }`; a non-empty `findings` means the
 * canon could not be read and no comparison downstream is meaningful.
 */
export function readCanonicalCapacityTargets(profileText, operationsText) {
  const findings = [];
  const profilePersonas = readOne(
    profileText, /^ {2}personas: ([0-9]+)$/gm, 'machine profile data.personas', findings,
  );
  const profileUnits = readOne(
    profileText, /^ {2}capacity_wallet_units: ([0-9]+)$/gm,
    'machine profile data.capacity_wallet_units', findings,
  );
  const operationsPersonas = readOne(
    operationsText, /^- ([0-9][0-9 ]*) deterministic synthetic personas /gm,
    'operations capacity profile functional personas', findings,
  );
  const operationsUnits = readOne(
    operationsText, /([0-9][0-9 ]*) Wallet\s+Units /g,
    'operations capacity profile Wallet Units', findings,
  );
  const operationsSessions = readOne(
    operationsText, /^- ([0-9][0-9 ]*) едновременни активни сесии;$/gm,
    'operations capacity profile concurrent active sessions', findings,
  );
  const operationsBurst = readOne(
    operationsText, /^- burst ([0-9][0-9 ]*) API requests\/s на public services;$/gm,
    'operations capacity profile public burst', findings,
  );
  if (profilePersonas !== null && operationsPersonas !== null && profilePersonas !== operationsPersonas) {
    findings.push(
      `the two canonical sources disagree on the functional persona count: `
      + `${profilePersonas} and ${operationsPersonas}`,
    );
  }
  if (profileUnits !== null && operationsUnits !== null && profileUnits !== operationsUnits) {
    findings.push(
      `the two canonical sources disagree on the Wallet Unit capacity: `
      + `${profileUnits} and ${operationsUnits}`,
    );
  }
  return {
    findings,
    targets: {
      CONCURRENT_ACTIVE_SESSIONS: {
        value: operationsSessions,
        path: OPERATIONS_PROFILE_PATH,
        kind: 'OPERATIONS_CAPACITY_PROFILE_ITEM',
      },
      FUNCTIONAL_PERSONAS: {
        value: profilePersonas,
        path: CANONICAL_PROFILE_PATH,
        kind: 'MACHINE_PROFILE_SCALAR',
      },
      PUBLIC_SERVICE_BURST: {
        value: operationsBurst,
        path: OPERATIONS_PROFILE_PATH,
        kind: 'OPERATIONS_CAPACITY_PROFILE_ITEM',
      },
      WALLET_UNIT_CAPACITY: {
        value: profileUnits,
        path: CANONICAL_PROFILE_PATH,
        kind: 'MACHINE_PROFILE_SCALAR',
      },
    },
  };
}

/**
 * Compare the committed persona set and capacity model against canonical
 * figures this module read for itself. Returns the list of findings; empty
 * means every artifact figure is the canonical one and every declared identity
 * between two figures holds.
 */
export function auditCapacityModel({ canonical, model, personas }) {
  const findings = [...canonical.findings];
  const declared = new Map();
  for (const target of model.targets) {
    if (declared.has(target.target_id)) {
      findings.push(`capacity model declares ${target.target_id} more than once`);
      continue;
    }
    declared.set(target.target_id, target);
  }
  const declaredIds = [...declared.keys()].sort();
  if (declaredIds.join(',') !== CAPACITY_TARGET_IDS.join(',')) {
    findings.push(`capacity model target set is ${declaredIds.join(',')}`);
  }
  for (const id of CAPACITY_TARGET_IDS) {
    const target = declared.get(id);
    const source = canonical.targets[id];
    if (target === undefined || source === undefined || source.value === null) continue;
    if (target.value !== source.value) {
      findings.push(
        `capacity model states ${id} as ${target.value} while ${source.path} states ${source.value}`,
      );
    }
    if (target.canonical_source.path !== source.path) {
      findings.push(`capacity model attributes ${id} to ${target.canonical_source.path}`);
    }
    if (target.canonical_source.source_kind !== source.kind) {
      findings.push(`capacity model types the ${id} source as ${target.canonical_source.source_kind}`);
    }
  }
  for (const relationship of model.relationships) {
    const left = declared.get(relationship.left_target_id);
    const right = declared.get(relationship.right_target_id);
    if (left === undefined || right === undefined) {
      findings.push(`relationship ${relationship.relationship_id} names an undeclared target`);
      continue;
    }
    const leftSide = relationship.left_multiplier * left.value;
    const rightSide = relationship.right_multiplier * right.value;
    if (leftSide !== rightSide) {
      findings.push(
        `relationship ${relationship.relationship_id} does not hold: ${leftSide} against ${rightSide}`,
      );
    }
  }
  if (model.claim_class !== 'ISOLATED_TEST_TARGET_NOT_A_SERVICE_LEVEL_OBJECTIVE') {
    findings.push('capacity model lost its isolated-test-target statement');
  }
  if (model.measurement_status !== 'NO_LOAD_DRIVE_EXECUTED_NO_ACHIEVED_LOAD_CLAIMED') {
    findings.push('capacity model lost its no-achieved-load statement');
  }

  const rows = personas.personas;
  const canonicalCount = canonical.targets.FUNCTIONAL_PERSONAS.value;
  if (canonicalCount !== null && rows.length !== canonicalCount) {
    findings.push(
      `the committed persona set holds ${rows.length} personas while `
      + `${CANONICAL_PROFILE_PATH} states ${canonicalCount}`,
    );
  }
  const handles = new Set(rows.map((row) => row.persona_id));
  const identifiers = new Set(rows.map((row) => row.synthetic_identifier));
  if (handles.size !== rows.length) findings.push('persona handles are not unique');
  if (identifiers.size !== rows.length) findings.push('persona synthetic identifiers are not unique');
  const notReserved = rows
    .filter((row) => !row.synthetic_identifier.startsWith('SYN-'))
    .map((row) => row.persona_id);
  if (notReserved.length > 0) {
    findings.push(`persona synthetic identifiers outside the reserved namespace: ${notReserved.join(',')}`);
  }
  const collided = [...identifiers].filter((identifier) => handles.has(identifier));
  if (collided.length > 0) {
    findings.push(`a synthetic identifier is also a fixture handle: ${collided.join(',')}`);
  }
  return findings;
}
