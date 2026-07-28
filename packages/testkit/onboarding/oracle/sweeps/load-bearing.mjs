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
