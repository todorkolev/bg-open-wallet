// Runs the unmutated corpus and the four sweeps, and reports what moved.
//
// The unmutated run is reported first and on purpose: a lab that answered
// nothing would hold every sweep still, so the sweeps mean nothing without it.

import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  DERIVATION_PATHS,
  DERIVATION_PATH_KINDS,
  evaluateStream,
} from '../evaluator/evaluator.mjs';
import { buildStreams, loadCorpus } from '../harness/harness.mjs';
import { compare, derivedFingerprint, summarize } from '../comparator/comparator.mjs';
import {
  registeredInvariantCoverage,
  registeredPredicateIds,
} from '../evaluator/semantic-predicates.mjs';
import { fixedLayout, measureDerivationPaths, replayControl } from './load-bearing.mjs';
import {
  BENIGN_EXEMPTION_REASONS,
  CANDIDATE_RESULT_ANSWER_MEMBERS,
  NESTED_SITE,
  ROOT_SITE,
  sweepAnswers,
  sweepBenign,
  sweepLabels,
  sweepViolating,
} from './sweeps.mjs';

// Fail-closed. Until this existed the sweeps were a measurement someone took
// once; the repository gate reads this exit status, so a lost property becomes a
// failure rather than a paragraph nobody re-reads.
//
// Each assertion below is paired with what a SILENT regression would look like.
// The dangerous shape is not a sweep that reports movement - that fails loudly -
// but a sweep that stops doing anything and reports zero movement because it
// mutated nothing. Every "must be 0" is therefore accompanied by a "must be
// more than 0" on the work the sweep claims to have done.
const CANDIDATE_RESULTS_PATH =
  'packages/testkit/onboarding/reference-traces/contract-readiness-candidate-results-v1.json';

const failures = [];
function need(condition, message) {
  if (!condition) failures.push(message);
  return condition;
}

function runOnce(corpus) {
  const { streams, reference } = buildStreams(corpus);
  const results = streams.flatMap((stream) => evaluateStream(stream));
  return compare(results, reference);
}

function withBundleCases(corpus, replacement) {
  return {
    vectors: corpus.vectors,
    contracts: corpus.contracts.map((contract) => ({
      ...contract,
      bundleCases: replacement[contract.contract_id] ?? contract.bundleCases,
    })),
  };
}

function movedRows(baseline, candidate) {
  const before = derivedFingerprint(baseline);
  const after = derivedFingerprint(candidate);
  const moved = [];
  for (let index = 0; index < before.length; index += 1) {
    if (before[index] !== after[index]) moved.push({ before: before[index], after: after[index] });
  }
  return moved;
}

// A sweep can produce a corpus the harness will not build a stream from at all,
// and the interesting one does: splitting a byte-identical duplicate group
// leaves a replay resubmission with no byte-identical original, and
// `orderStream` throws rather than guessing. Left uncaught, that ends this
// process on a stack trace before a single accumulated diagnostic is printed -
// the gate still fails, but it fails without saying what it found. The failure
// is recorded here as the named property it is, and the run continues to its
// report. Nothing is suppressed: `null` can satisfy no assertion below.
function movedRowsOrRefusal(label, sweptCorpus) {
  try {
    return movedRows(baseline, runOnce(sweptCorpus));
  } catch (error) {
    failures.push(
      `the ${label} produced a corpus the harness refuses to build a stream from, so no verdict `
        + `could be derived from it at all: ${error.message}`,
    );
    return null;
  }
}

const root = process.argv[2] ?? process.cwd();
const corpus = loadCorpus(root);
const baseline = runOnce(corpus);
const summary = summarize(baseline);
const totalCases = baseline.length;

console.log('unmutated run');
console.log(`  cases                    ${summary.total}`);
console.log(`  EXECUTED (exact match)   ${summary.EXECUTED}`);
console.log(`  NOT_EXECUTABLE           ${summary.NOT_EXECUTABLE}`);
console.log(`  MISMATCHED               ${summary.MISMATCHED}`);

// Executable predicate coverage, counted rather than implied. Every row the
// run could not decide is named with the rule it is about, so the gap is a
// list a reviewer can read and not a number in a summary.
const notExecutable = baseline.filter((row) => row.execution === 'NOT_EXECUTABLE');
for (const row of notExecutable) {
  console.log(`  undecided: ${row.case_id} [${row.semantic_rule_id}] - ${row.rationale}`);
}
let declaredInvariants = 0;
let coveredInvariants = 0;
for (const contract of corpus.contracts) {
  const coverage = registeredInvariantCoverage(contract.model);
  declaredInvariants += coverage.declared_invariants;
  coveredInvariants += coverage.registered_invariant_predicates;
}
console.log(
  `  declared contract invariants with an executable predicate: ${coveredInvariants} of ${declaredInvariants}`,
);

// Predicate coverage as EXERCISED rather than as REGISTERED. The figure this
// replaces counted registrations, which says nothing about whether any case
// reaches one: a predicate that never decides a case is dead weight reported as
// coverage. `evaluateContractInvariants` returns the first violation, so the
// deciding predicate a rejection names is the one whose removal would move that
// row - the registrations that never appear here are exactly the ones no case
// reaches as the sole decider.
//
// This figure is ATTRIBUTION - the evaluator naming the registration that
// decided a row - and attribution is a claim rather than a measurement. The
// ablation below measures the same set without trusting it, by suppressing one
// registration at a time and re-deriving; the two agree at 72 of 88, and the
// pin that matters is the measured one.
const registeredPredicates = registeredPredicateIds();
const exercisedPredicates = new Set(
  baseline.map((row) => row.deciding_predicate).filter((id) => id !== undefined),
);
const unexercisedPredicates = registeredPredicates
  .filter((id) => !exercisedPredicates.has(id))
  .sort();
console.log(
  `  registered contract-invariant predicates EXERCISED as the sole decider: `
    + `${exercisedPredicates.size} of ${registeredPredicates.length}`,
);
for (const id of unexercisedPredicates) console.log(`    never the sole decider: ${id}`);

// Determinism of the derived tuple across two randomised runs. If any stable
// identity of a case reached the evaluator, a reshuffled run could differ.
const second = runOnce(corpus);
const reorderMoved = movedRows(baseline, second);
console.log(`  moved under a second randomised run and reshuffled handles: ${reorderMoved.length}`);

// ---------------------------------------------------------------------------
// The withdrawal itself, pinned directly.
//
// Outcome 1 withdraws case identity from the evaluator: every case arrives
// under an opaque handle minted per run, in a randomised order. Every property
// in this file rests on that, and not one of them can see it. The check
// immediately above compares two runs of the SAME code, so a build whose
// handle is a function of case identity - sha256(case_id), the ordinal
// position, anything stable - yields stable answers in both runs and passes it,
// and so does every sweep, because a memorised answer never consults the bytes
// the sweeps mutate. A build whose submission order is deterministic passes it
// for the same reason.
//
// These two properties are therefore observed over the HANDLES and the ORDER
// rather than over the verdicts, which is the only place they are visible.
// Both are read through the reference map, on the comparator side of the
// boundary; nothing here is available to the evaluator.
function observeHarness() {
  const { streams, reference } = buildStreams(corpus);
  return {
    handles: new Set(reference.keys()),
    contractSequence: streams.map((stream) => reference.get(stream[0].handle).contract_id).join(','),
    orders: new Map(
      streams.map((stream) => [
        reference.get(stream[0].handle).contract_id,
        stream.map((submission) => reference.get(submission.handle).bundleCase.case_id).join(','),
      ]),
    ),
  };
}
const runA = observeHarness();
const runB = observeHarness();
const committedOrder = new Map(
  corpus.contracts.map((contract) => [
    contract.contract_id,
    contract.bundleCases.map((row) => row.case_id).join(','),
  ]),
);
const handlesShared = [...runA.handles].filter((handle) => runB.handles.has(handle)).length;
const streamIds = [...runA.orders.keys()];
const streamsIdenticalAcrossRuns = streamIds.filter(
  (id) => runA.orders.get(id) === runB.orders.get(id),
).length;
const streamsInCommittedOrder = streamIds.filter(
  (id) => runA.orders.get(id) === committedOrder.get(id) || runB.orders.get(id) === committedOrder.get(id),
).length;
const smallestStream = Math.min(...streamIds.map((id) => runA.orders.get(id).split(',').length));
const contractSequenceIdentical = runA.contractSequence === runB.contractSequence ? 1 : 0;

// Whole-stream equality catches an order that is deterministic outright. It
// does NOT catch an order that is deterministic in its base and randomised
// only in where the replay resubmissions are spliced in, and that build is the
// dangerous one: a case's ordinal position in its contract's array is itself a
// complete answer key, so a position that merely shifts by a few slots is
// still very nearly a stable identity. Counting how many cases sit at their
// committed index measures that directly. Two independent uniform shuffles
// leave one such case per stream in expectation - 43 per run here - so the
// bound below sits far above the mean and far below anything a partially
// ordered build produces.
function casesAtCommittedIndex(run) {
  let coincidences = 0;
  for (const id of streamIds) {
    const observed = run.orders.get(id).split(',');
    const committed = committedOrder.get(id).split(',');
    for (let index = 0; index < observed.length; index += 1) {
      if (observed[index] === committed[index]) coincidences += 1;
    }
  }
  return coincidences;
}
const committedIndexCoincidences = casesAtCommittedIndex(runA) + casesAtCommittedIndex(runB);

console.log('\nthe withdrawal, observed over handles and order rather than verdicts');
console.log(`  handles minted per run                        : ${runA.handles.size}`);
console.log(`  handles shared between two runs (must be 0)   : ${handlesShared}`);
console.log(`  submission streams observed                   : ${streamIds.length}`);
console.log(`  smallest stream (a coincidence bound)         : ${smallestStream}`);
console.log(`  streams ordered identically in both (must be 0): ${streamsIdenticalAcrossRuns}`);
console.log(`  streams left in committed order (must be 0)   : ${streamsInCommittedOrder}`);
console.log(`  contract sequence identical in both (must be 0): ${contractSequenceIdentical}`);
console.log(`  cases left at their committed index, both runs : ${committedIndexCoincidences}`);

// The candidate-results file, read from disk rather than stubbed out. Passing
// an empty list here meant the third published copy of the answers was never
// swept at all, while a comment claimed it was.
const candidateResults = JSON.parse(
  readFileSync(path.join(root, CANDIDATE_RESULTS_PATH), 'utf-8'),
);
const answers = sweepAnswers(corpus, candidateResults);
const answersCorpus = {
  vectors: answers.vectors,
  contracts: corpus.contracts.map((contract) => {
    const path = corpus.vectors.vectors.find((row) => row.contract_id === contract.contract_id)
      .fixture_bundle_path;
    return { ...contract, bundleCases: answers.bundles[path].cases };
  }),
};
const answersMoved = movedRows(baseline, runOnce(answersCorpus));
// How many declared answer members each candidate-results row carried, split by
// whether the corpus publishes any case for that contract. CTR-020 is READY and
// carries no cases, so its row states an outcome and none of the four
// case-shaped members - there is nothing to count. Splitting the tally that way
// makes the pin below an identity derived from the corpus rather than a literal
// somebody would have to maintain.
const contractsWithCases = new Set(corpus.contracts.map((contract) => contract.contract_id));
const caselessAnswerMembers = CANDIDATE_RESULT_ANSWER_MEMBERS.filter(
  (name) => name === 'outcome',
);
let candidateAnswersReplaced = 0;
let candidateRowsWithCases = 0;
let candidateRowsWithoutCases = 0;
let candidateAnswersReplacedWithCases = 0;
let candidateAnswersReplacedWithoutCases = 0;
for (const row of answers.results.results) {
  const carried = CANDIDATE_RESULT_ANSWER_MEMBERS.filter((name) => Object.hasOwn(row, name)).length;
  candidateAnswersReplaced += carried;
  if (contractsWithCases.has(row.contract_id)) {
    candidateRowsWithCases += 1;
    candidateAnswersReplacedWithCases += carried;
  } else {
    candidateRowsWithoutCases += 1;
    candidateAnswersReplacedWithoutCases += carried;
  }
}
console.log(`\nsweep 1 answers   : ${answers.replaced} answer values replaced in every published copy`);
console.log(`  candidate-results rows swept: ${answers.results.results.length}, answer members replaced in them: ${candidateAnswersReplaced}`);
console.log(`  derived rows moved: ${answersMoved.length} of ${totalCases}`);

const acceptedBaseline = new Set(
  baseline.filter((row) => row.expected.validation === 'ACCEPT').map((row) => row.case_id),
);

// Each injection site swept on its own, then both together. Sweeping only the
// pair let either half be deleted with the movement count still reproducing in
// full, because every accepted case carries both a root object and a nested
// one. Three separate measurements make each site individually load-bearing.
function violatingSite(sites) {
  const swept = sweepViolating(corpus, sites);
  const rows = runOnce(withBundleCases(corpus, swept.bundles));
  const withoutNested = new Set(swept.casesWithoutNested);
  let nowSchema = 0;
  let unmoved = 0;
  let notInjected = 0;
  for (const row of rows) {
    if (!acceptedBaseline.has(row.case_id)) continue;
    // A case with no nested object receives nothing under a nested-only sweep,
    // so it is counted apart rather than being scored as a survivor.
    if (sites.length === 1 && sites[0] === NESTED_SITE && withoutNested.has(row.case_id)) {
      notInjected += 1;
    } else if (row.derived.validation === 'REJECT' && row.derived.layer === 'SCHEMA') {
      nowSchema += 1;
    } else {
      unmoved += 1;
    }
  }
  return {
    sites: sites.join('+'),
    root_injected: swept.rootInjected,
    nested_injected: swept.nestedInjected,
    cases_without_nested: swept.casesWithoutNested.length,
    accepted_not_injected: notInjected,
    accepted_now_schema: nowSchema,
    accepted_unmoved: unmoved,
    // The names this call actually injected, carried out so the property can be
    // observed over the sweeps the gate scores rather than over two extra calls
    // made only to read a string.
    injected_names: [swept.rootMember, swept.nestedMember],
  };
}
const violatingRootOnly = violatingSite([ROOT_SITE]);
const violatingNestedOnly = violatingSite([NESTED_SITE]);
const violatingBoth = violatingSite([ROOT_SITE, NESTED_SITE]);

// The injected NAMES, observed rather than described, and taken from the three
// sweeps just scored rather than from extra calls. They used to be two shipped
// literals, so an evaluator could recognise this sweep by matching them: a
// reviewer did exactly that, deleted the schema validator, and passed this sweep
// together with the benign, label and answers sweeps. The names are now minted
// per call, and the property is that no two calls agree - which is the only
// place it is visible, since the swept bytes are compared by verdict and not by
// content anywhere else.
const injectedNames = [violatingRootOnly, violatingNestedOnly, violatingBoth].flatMap(
  (row) => row.injected_names,
);
const injectedNamesDistinct = new Set(injectedNames).size;
const injectedNameEntropyBits = Math.min(
  ...injectedNames.map((name) => (name.split('_').at(-1) ?? '').length * 4),
);

console.log('\nsweep 2 violating : an unlisted member the pinned schema does not permit');
for (const row of [violatingRootOnly, violatingNestedOnly, violatingBoth]) {
  console.log(
    `  site ${row.sites.padEnd(12)} injected root ${String(row.root_injected).padStart(4)} `
      + `nested ${String(row.nested_injected).padStart(4)} | accepted now rejecting at SCHEMA `
      + `${row.accepted_now_schema} of ${acceptedBaseline.size}, unmoved ${row.accepted_unmoved}`,
  );
}
console.log(
  `  injected member names over the three calls above, distinct (must be `
    + `${injectedNames.length}): ${injectedNamesDistinct}`,
);
console.log(`  entropy each name carries, in bits (must be >= 128)       : ${injectedNameEntropyBits}`);

const benign = sweepBenign(corpus);
const benignMoved = movedRowsOrRefusal('benign sweep', withBundleCases(corpus, benign.bundles));
const alteredIds = new Set(benign.altered.map((row) => row.case_id));
const acceptedAltered = [...acceptedBaseline].filter((id) => alteredIds.has(id)).length;
const pointerTotal = benign.altered.reduce((sum, row) => sum + row.pointers, 0);

// ---------------------------------------------------------------------------
// The per-run entropy, observed over the SWEPT BYTES rather than asserted.
//
// Until this existed the alteration was a pure function of the value it
// replaced, so the swept corpus was computable offline by anyone holding the
// repository and the sweep had a second fixed point: a reviewer memorised the
// pristine corpus together with its swept image in 6559 keys, answered all
// 3425 cases on the unmutated, benign-swept and label-swept corpora, and passed
// every gate in a build with no state graph, no replay logic and no predicate
// deciding anything. A second sweep of the same corpus is run here and the two
// images are compared case by case; nothing below can be satisfied by a build
// whose alteration is reproducible from the shipped bytes.
//
// Three properties, and each is asserted on its own because each fails
// differently. The images must DIFFER, or the entropy is not reaching the
// bytes. Equal values must still map to equal replacements, or the
// byte-identical duplicate groups the replay class is defined by are split and
// the harness refuses the stream - so that is measured over the groups the
// corpus actually publishes. And ELIGIBILITY must not move with the entropy, or
// every reach count this gate pins as an identity becomes a threshold.
const benignSecond = sweepBenign(corpus);
const benignSecondMoved = movedRowsOrRefusal(
  'benign sweep on its second, independently salted run',
  withBundleCases(corpus, benignSecond.bundles),
);
function sweptBytes(bundles) {
  const bytes = new Map();
  for (const cases of Object.values(bundles)) {
    for (const item of cases) bytes.set(item.case_id, item.fixture_jcs);
  }
  return bytes;
}
const alteredBytes = sweptBytes(benign.bundles);
const secondBytes = sweptBytes(benignSecond.bundles);
const alteredCasesDifferingBetweenRuns = benign.altered.filter(
  (row) => alteredBytes.get(row.case_id) !== secondBytes.get(row.case_id),
).length;
// A case carrying a digest or an identifier draws its image from a space of
// 15! relabellings or 2^128 mints, so two runs repeating one is the signature
// of entropy that never reached the bytes rather than a coincidence.
const unboundedCasesRepeatingTheirImage = benign.altered.filter(
  (row) =>
    row.unbounded_pointers > 0 && alteredBytes.get(row.case_id) === secondBytes.get(row.case_id),
).length;
// A case whose every altered pointer admitted exactly one candidate. A
// two-member enum offers one alternative and no entropy invents a second, so
// these images are forced by the corpus. Named rather than absorbed into a
// total, because a reader would otherwise take the difference count as a claim
// about every case.
const forcedImages = benign.altered.filter((row) => row.entropic_pointers === 0);
// Equal pristine values must still produce equal swept values. The subject is
// the duplicate groups the corpus publishes - the replay class is DEFINED by
// byte identity with an accepted case - so the measurement is over those groups
// and not over a constructed example.
const pristineGroups = new Map();
for (const contract of corpus.contracts) {
  for (const item of contract.bundleCases) {
    const key = `${contract.contract_id}|${item.fixture_jcs}`;
    if (!pristineGroups.has(key)) pristineGroups.set(key, []);
    pristineGroups.get(key).push(item.case_id);
  }
}
const duplicateGroups = [...pristineGroups.values()].filter((group) => group.length > 1);
const splitDuplicateGroups = duplicateGroups.filter(
  (group) => new Set(group.map((id) => alteredBytes.get(id) ?? '')).size > 1,
).length;
const eligibilityMovedWithTheEntropy =
  benign.altered.length !== benignSecond.altered.length
  || pointerTotal !== benignSecond.altered.reduce((sum, row) => sum + row.pointers, 0)
  || benign.exempt.length !== benignSecond.exempt.length;
const unboundedCases = benign.altered.filter((row) => row.unbounded_pointers > 0).length;
// Neither unbounded nor forced: every altered pointer chose among a handful of
// admissible candidates. Such a case has a small enough image set to enumerate
// offline, which is the property this whole section exists to deny, so it is
// counted as its own bucket rather than being absorbed into either neighbour.
const boundedChoiceOnlyCases = benign.altered.length - unboundedCases - forcedImages.length;

console.log('\nthe benign alteration, observed over two independent runs of the same sweep');
console.log(`  altered cases                                 : ${benign.altered.length}`);
console.log(`  altered cases whose image differs between runs : ${alteredCasesDifferingBetweenRuns}`);
console.log(`  cases drawing on an unbounded space            : ${unboundedCases}`);
console.log(`  of those, repeating their image (must be 0)    : ${unboundedCasesRepeatingTheirImage}`);
console.log(`  cases whose image is FORCED by their schema    : ${forcedImages.length}`);
console.log(`  cases with only a bounded choice (must be 0)  : ${boundedChoiceOnlyCases}`);
console.log(`  byte-identical duplicate groups in the corpus  : ${duplicateGroups.length}`);
console.log(`  of those, split by the sweep (must be 0)       : ${splitDuplicateGroups}`);
console.log(`  eligibility moved with the entropy (must be no): ${eligibilityMovedWithTheEntropy}`);
console.log(`  second run's derived rows moved (must be 0)    : ${benignSecondMoved === null ? 'UNBUILDABLE' : benignSecondMoved.length}`);

// Reach per REFERENCE layer, which is the measurement the previous formulation
// of this sweep had no way to report. Requiring the alteration to satisfy the
// same schema excluded every schema-invalid case by construction, so the two
// layers below - schema and state-graph, 2491 of 3425 rows - were bounded by
// nothing while the sweep reported itself green. The reach is broken out here
// so that a regression back to schema-satisfying is visible as a number rather
// than inferable from a total.
const exemptIds = new Set(benign.exempt.map((row) => row.case_id));
const benignReach = new Map();
for (const row of baseline) {
  const layer = row.expected.validation === 'ACCEPT' ? 'ACCEPT' : row.expected.layer;
  if (!benignReach.has(layer)) {
    benignReach.set(layer, { layer, cases: 0, altered: 0, exempt: 0, unaccounted: 0 });
  }
  const bucket = benignReach.get(layer);
  bucket.cases += 1;
  if (alteredIds.has(row.case_id)) bucket.altered += 1;
  else if (exemptIds.has(row.case_id)) bucket.exempt += 1;
  else bucket.unaccounted += 1;
}
const reach = [...benignReach.values()].sort((left, right) => (left.layer < right.layer ? -1 : 1));

// Exemption reasons are a closed set, and each row must carry the rationale
// that belongs to its reason. A rationale written per case is how the previous
// run recorded 1834 cases as admitting no alternative value while 1761 of them
// did; the reason is derived at one place in the sweep and the text is not
// writable from there.
const exemptByReason = new Map(Object.keys(BENIGN_EXEMPTION_REASONS).map((name) => [name, 0]));
let mistypedExemptions = 0;
for (const row of benign.exempt) {
  if (BENIGN_EXEMPTION_REASONS[row.reason] === row.rationale) {
    exemptByReason.set(row.reason, exemptByReason.get(row.reason) + 1);
  } else {
    mistypedExemptions += 1;
  }
}

// The rationale re-checked against the EVIDENCE the sweep recorded, not against
// the branch that emitted it. ALL_MEMBERS_PINNED asserts that no alternative
// value exists at any pointer of the instance, and the row carries the count of
// members its own schema leaves unpinned; a row asserting the first while
// carrying a non-zero second is a rationale that is false of the case it names.
// That is precisely the defect this rework exists for - the previous text
// carried a disjunct that made the assertion unfalsifiable, and it named 43
// cases of which 33 admitted an alternative the ADMISSION schema itself
// declares.
const pinnedRowsWithUnpinnedMembers = benign.exempt.filter(
  (row) => row.reason === 'ALL_MEMBERS_PINNED' && row.members_not_pinned_to_one_value !== 0,
).length;

// The same check in the other direction, and it is what lets the honest bucket
// be free. NO_DERIVED_ALTERNATIVE asserts that the instance carries at least one
// member its schema does not pin to a single value; a row claiming it while its
// own count is zero is as false as the reverse. With both directions checked, the
// bucket needs no pinned count: it cannot be used to mislabel a case whichever
// way, so it may be non-zero and be reported, which is what an exemption naming
// a gap in this sweep is required to be able to say.
const unreachedRowsWithEveryMemberPinned = benign.exempt.filter(
  (row) => row.reason === 'NO_DERIVED_ALTERNATIVE' && row.members_not_pinned_to_one_value === 0,
).length;

console.log(`\nsweep 3 benign    : ${benign.altered.length} of ${totalCases} cases altered at ${pointerTotal} pointers, ${benign.exempt.length} mechanically exempt`);
console.log(`  over accepted cases: ${acceptedAltered} of ${acceptedBaseline.size} altered`);
console.log('  reach per reference layer:');
for (const row of reach) console.log(`    ${row.layer.padEnd(12)} ${row.altered} of ${row.cases}`);
console.log('  exemptions by derived reason:');
for (const [reason, count] of exemptByReason) console.log(`    ${reason.padEnd(36)} ${count}`);
console.log(`  ALL_MEMBERS_PINNED rows carrying an unpinned member (must be 0): ${pinnedRowsWithUnpinnedMembers}`);
console.log(`  NO_DERIVED_ALTERNATIVE rows with every member pinned (must be 0): ${unreachedRowsWithEveryMemberPinned}`);
// What this sweep withholds from the semantic-predicate path, reported as a
// number rather than as a paragraph. Every pointer counted here admits an
// outcome-preserving replacement and is left alone because a registered check
// reads it, which is exactly the surface a build memorising its predicate bodies
// from a digest over its declared reads would never see move. Reported because
// this sweep does not bound that path and saying so is the honest form; ./sweeps.mjs
// records the three narrowings that were measured and why none is available.
console.log(
  `  pointers withheld from the predicate path: ${benign.withheldFromThePredicatePath.pointers} `
    + `across ${benign.withheldFromThePredicatePath.cases} cases and `
    + `${benign.withheldFromThePredicatePath.distinct_reads} distinct reads`,
);
console.log(`  derived rows moved (must be 0): ${benignMoved === null ? 'UNBUILDABLE' : benignMoved.length}`);
for (const row of (benignMoved ?? []).slice(0, 5)) console.log(`    ${row.before}  ->  ${row.after}`);

const labels = sweepLabels(corpus);
const labelMoved = movedRows(baseline, runOnce(withBundleCases(corpus, labels.bundles)));
console.log(`\nsweep 4 labels    : ${labels.changed} labels CHANGED of ${labels.assigned} assigned, 0 fixture bytes touched`);
console.log(`  cases the label multiset forces to keep their own label: ${labels.forcedUnchanged}`);
console.log(`  derived rows moved (must be 0): ${labelMoved.length}`);
for (const row of labelMoved.slice(0, 5)) console.log(`    ${row.before}  ->  ${row.after}`);

// ---------------------------------------------------------------------------
// Outcome 2a: every derivation path, measured entry by entry.
//
// The four sweeps above bound behaviour under mutation of the corpus, and two
// reviewers showed that no sweep over fixture bytes can bound memorisation:
// each built an oracle that deleted real derivation paths, answered those rows
// from published tuples, and passed every sweep and every gate. What neither
// could evade is a measurement of the EVALUATOR rather than of the corpus.
// ./load-bearing.mjs suppresses one entry of one path, re-derives, and
// records whether any row moved. A build that deleted a path has nowhere to
// apply a suppression, so its set is empty and this fails whatever it answered.
//
// The residual is stated in that file and is not overclaimed here: a build that
// implements each path only as far as its pinned rows require and memorises the
// rest passes this. Removing a path, or an entry of one that decides a row, is
// what becomes detectable.
//
// The division of labour with the repository gate is the same one the rest of
// this file uses. Here: the accounting identities and the corpus-derived ones,
// which hold whatever the corpus is. There: the exact sets, which are literals
// that grow deliberately.
const layout = fixedLayout(corpus);
const derivationPaths = measureDerivationPaths(corpus, layout);
const replay = replayControl(layout);

console.log('\nderivation paths, measured by suppressing one entry and re-deriving');
for (const row of derivationPaths) {
  console.log(
    `  ${row.path.padEnd(24)} entries ${String(row.entries_total).padStart(4)} | decide at least one `
      + `row ${String(row.load_bearing.length).padStart(4)} | decide none `
      + `${String(row.inert.length).padStart(4)} | suppressing the whole path moves `
      + `${row.rows_moved_when_the_whole_path_is_suppressed}`,
  );
  if (row.kinds.length > 1) {
    for (const kind of row.kinds) {
      console.log(
        `    by kind ${kind.kind.padEnd(14)} entries ${String(kind.entries).padStart(4)} | `
          + `decide at least one row ${String(kind.load_bearing).padStart(4)}`,
      );
    }
  }
  // The smaller side, named. Both sides are in PATHS_JSON and the repository
  // gate pins them exactly; what is printed is what a reader can check by eye,
  // and 91 accepted-message entries that decide nothing is not that.
  const smaller =
    row.inert.length <= row.load_bearing.length
      ? { label: 'decides no row', entries: row.inert }
      : { label: 'decides a row  ', entries: row.load_bearing };
  for (const entry of smaller.entries.slice(0, 25)) {
    console.log(`    ${smaller.label}: ${entry}`);
  }
  if (smaller.entries.length > 25) {
    console.log(`    ${smaller.label}: and ${smaller.entries.length - 25} more, all in PATHS_JSON`);
  }
}

console.log('\nthe replay oracle, both halves');
console.log(`  resubmissions in the corpus                        : ${replay.resubmissions}`);
console.log(`  accepted when presented with NO original (negative): ${replay.accepted_with_no_original}`);
console.log(`  rejected when presented after one   (positive)     : ${replay.rejected_after_their_original}`);
console.log(`  resubmissions with no byte-identical original      : ${replay.without_a_byte_identical_original}`);

// ---------------------------------------------------------------------------
// The properties, asserted rather than printed.
// ---------------------------------------------------------------------------

// The unmutated run must actually answer the corpus. A lab that answered
// nothing would hold every sweep below perfectly still.
need(summary.total > 3000, `the corpus shrank to ${summary.total} cases`);
need(summary.MISMATCHED === 0, `${summary.MISMATCHED} derived rows disagree with the reference`);
need(summary.EXECUTED > 3000, `only ${summary.EXECUTED} rows were executed`);
need(reorderMoved.length === 0, `${reorderMoved.length} rows moved under a reshuffled second run`);

// The withdrawal. Each assertion names the build it refuses.
//
// A handle that is any function of case identity is stable across runs, so the
// two runs mint the same handle for the same case and the sets coincide
// instead of being disjoint. The vacuity mode is a harness that minted no
// handles at all, which would make disjointness trivially true, so the count
// per run is asserted first.
need(
  runA.handles.size === totalCases && runB.handles.size === totalCases,
  `a run minted ${runA.handles.size} handles for ${totalCases} cases`,
);
need(
  handlesShared === 0,
  `${handlesShared} handles are shared between two runs, so the handle is a function of `
    + 'something stable about the case rather than of this run',
);
// A deterministic submission order gives both runs the same sequence. The
// smallest stream carries 38 cases, so two independent shuffles agreeing by
// chance has probability below 1/38!; the floor below is what keeps that bound
// meaningful rather than assumed.
need(streamIds.length > 30, `only ${streamIds.length} submission streams exist to order`);
need(smallestStream > 10, `the smallest stream carries ${smallestStream} cases, too few to bound coincidence`);
need(
  streamsIdenticalAcrossRuns === 0,
  `${streamsIdenticalAcrossRuns} streams were ordered identically in two runs, so the `
    + 'submission order is deterministic',
);
need(
  streamsInCommittedOrder === 0,
  `${streamsInCommittedOrder} streams were left in the order the corpus commits them in`,
);
need(
  contractSequenceIdentical === 0,
  'the contract streams themselves were presented in the same sequence in two runs',
);
need(
  committedIndexCoincidences < 300,
  `${committedIndexCoincidences} cases across two runs sit at the index the corpus commits `
    + 'them at, so the submission order is substantially the committed one',
);

// Neutralising a predicate degrades its row to NOT_EXECUTABLE, not MISMATCHED,
// so a gate asserting only zero mismatches would pass while predicates were
// silently removed. The undecided set is therefore reported by rule id and the
// repository gate asserts it exactly; a count alone would not catch a swap.
console.log('\nundecided set, by rule id');
for (const row of notExecutable) console.log(`  ${row.semantic_rule_id}`);

// The answers sweep is vacuous if it replaces nothing, and it was vacuous over
// the candidate-results file in two independent ways: the file was never read,
// and its rows carry no expected_ or observed_ member for the per-case scrub to
// find. Both halves are pinned, because fixing either alone leaves the other.
need(answers.replaced > 1000, `the answers sweep replaced only ${answers.replaced} values`);
need(
  answers.results.results.length > 0,
  'the answers sweep was handed no candidate-results rows, so the third published copy of the '
    + 'answers was not swept',
);
need(
  candidateAnswersReplacedWithCases
    === candidateRowsWithCases * CANDIDATE_RESULT_ANSWER_MEMBERS.length,
  `${candidateAnswersReplacedWithCases} answer members were replaced across `
    + `${candidateRowsWithCases} candidate-results rows for contracts that have cases; each must `
    + `carry all ${CANDIDATE_RESULT_ANSWER_MEMBERS.length}`,
);
need(
  candidateAnswersReplacedWithoutCases
    === candidateRowsWithoutCases * caselessAnswerMembers.length,
  `${candidateAnswersReplacedWithoutCases} answer members were replaced across `
    + `${candidateRowsWithoutCases} candidate-results rows for contracts with no cases; each `
    + `states an outcome and nothing to count`,
);
need(
  candidateRowsWithCases > 30 && candidateRowsWithoutCases > 0,
  `the candidate-results split is ${candidateRowsWithCases} with cases and `
    + `${candidateRowsWithoutCases} without, which makes the identity above vacuous`,
);
need(answersMoved.length === 0, `${answersMoved.length} rows moved when the published answers changed`);

// The violating sweep is vacuous if there are no accepted cases to move.
need(acceptedBaseline.size > 500, `only ${acceptedBaseline.size} accepted cases exist to violate`);
// Each site carries its own pin. Injecting both together and asserting one
// movement count let either half be deleted with the count reproducing in
// full, because every accepted case carries a root object AND a nested one.
for (const row of [violatingRootOnly, violatingNestedOnly, violatingBoth]) {
  need(
    row.accepted_unmoved === 0,
    `${row.accepted_unmoved} accepted cases survived an unlisted member injected at ${row.sites}`,
  );
  need(
    row.accepted_now_schema === acceptedBaseline.size,
    `injecting at ${row.sites} moved only ${row.accepted_now_schema} of ${acceptedBaseline.size} `
      + 'accepted cases to a schema-layer rejection',
  );
}
// Vacuity per site, as exact counts rather than floors: a site that injected
// nothing would be invisible in a joint measurement because the other site had
// already moved every accepted case.
need(
  violatingRootOnly.root_injected === totalCases && violatingRootOnly.nested_injected === 0,
  `the root-only sweep injected root ${violatingRootOnly.root_injected} nested `
    + `${violatingRootOnly.nested_injected}`,
);
need(
  violatingNestedOnly.root_injected === 0
    && violatingNestedOnly.nested_injected
      === totalCases - violatingNestedOnly.cases_without_nested,
  `the nested-only sweep injected root ${violatingNestedOnly.root_injected} nested `
    + `${violatingNestedOnly.nested_injected}`,
);
need(
  violatingBoth.root_injected === totalCases
    && violatingBoth.nested_injected === totalCases - violatingBoth.cases_without_nested,
  'the combined sweep did not inject at both sites',
);
// Every accepted case must actually RECEIVE the nested injection, or the
// nested pin above would be scoring cases the sweep never touched.
need(
  violatingNestedOnly.accepted_not_injected === 0,
  `${violatingNestedOnly.accepted_not_injected} accepted cases carry no nested object, so the `
    + 'nested injection does not reach them and its pin proves nothing about them',
);
// The injected name must not be a shipped literal. Six names over three calls
// must be six different names, and each must carry the entropy that makes it
// unguessable rather than merely unfamiliar.
need(
  injectedNames.length === 6 && injectedNamesDistinct === injectedNames.length,
  `${injectedNames.length} injected member names over three calls collapsed to `
    + `${injectedNamesDistinct} distinct values, so the name is a constant an evaluator can `
    + 'recognise in the shipped bytes rather than something minted for this run',
);
need(
  injectedNameEntropyBits >= 128,
  `an injected member name carries ${injectedNameEntropyBits} bits of run entropy, which is `
    + 'little enough to guess',
);

// The benign sweep is vacuous if everything is exempt, and it is bounded by
// nothing on the schema-invalid cases unless its reach there is asserted
// SEPARATELY. A total alone is what let 2491 rejecting rows sit outside the
// sweep while it reported 893 cases altered and called itself green.
need(benign.altered.length > 3000, `the benign sweep altered only ${benign.altered.length} cases`);
need(acceptedAltered > 500, `the benign sweep altered only ${acceptedAltered} accepted cases`);
for (const row of reach) {
  // Every case at every layer is either altered or carries a typed exemption.
  // This is an accounting identity rather than a threshold, and it is the
  // assertion that makes a case silently dropping out of the sweep impossible:
  // there is no third bucket to fall into. A percentage floor would have to be
  // picked, and the number picked is what a later worker relaxes.
  need(
    row.unaccounted === 0,
    `${row.unaccounted} cases at the ${row.layer} layer were neither altered nor exempt`,
  );
  need(row.altered > 0, `the benign sweep reached no case at all at the ${row.layer} layer`);
  // No single layer may drift into being exempt as a whole. The largest
  // residue today is 33 semantic-layer rows whose every alterable pointer
  // carries the defect under test; the schema layer, which held 43 before the
  // enum replacement kind existed, now holds the 10 DISABLED_GATE ADMISSION
  // cases whose every member really is a const.
  need(
    row.exempt <= 50,
    `${row.exempt} cases at the ${row.layer} layer are exempt; a layer that exempts its way `
      + 'out of this sweep is the defect this bound exists for',
  );
}
need(
  reach.some((row) => row.layer === 'SCHEMA' && row.altered > 600),
  'the benign sweep did not reach the schema-layer rejections, which is exactly what a '
    + 'schema-satisfying alteration excludes by construction',
);
need(
  reach.some((row) => row.layer === 'STATE_GRAPH' && row.altered > 1700),
  'the benign sweep did not reach the state-graph rejections',
);
need(mistypedExemptions === 0, `${mistypedExemptions} exemptions carry a rationale that is not the one their reason declares`);
need(
  pinnedRowsWithUnpinnedMembers === 0,
  `${pinnedRowsWithUnpinnedMembers} cases are exempt under ALL_MEMBERS_PINNED although their own `
    + 'schema leaves a member unpinned, so the rationale that no alternative value exists at any '
    + 'pointer is false of them',
);
need(
  unreachedRowsWithEveryMemberPinned === 0,
  `${unreachedRowsWithEveryMemberPinned} cases are exempt under NO_DERIVED_ALTERNATIVE although `
    + 'their own schema pins every member to one value, so the rationale that the instance admits '
    + 'an alternative this sweep failed to derive is false of them',
);
// NO_DERIVED_ALTERNATIVE names cases whose schema admits an alternative
// somewhere and for which this sweep derives none: a HOLE in the sweep rather
// than a property of the corpus. It is reported and it is NOT pinned at zero.
// Pinning it there was a defect in the requirement, not a check: an exemption
// whose reason names a gap in the sweep is required to say so, and a bucket
// permitted only to be zero forced such a case to be typed as something else in
// order to pass. A count permitted only to be zero is not a measurement.
//
// What holds the sweep's reach up instead is the accounting per layer above -
// every case altered or typed exempt, with no third bucket - together with the
// exemption ceiling below and the exact reach identities in the repository gate.
// Deleting the enum replacement kind still fails: it moves 33 READY
// AUTHORIZATION cases out of the altered set, which the layer reach and the
// exemption total both see.
need(
  benign.exempt.length < 100,
  `${benign.exempt.length} cases are exempt from the benign sweep; the exemption set is the `
    + 'part of the corpus this sweep does not bound and it must stay small',
);
need(
  benignMoved !== null && benignMoved.length === 0,
  `${benignMoved?.length ?? 'an unbuildable corpus of'} rows moved under an outcome-preserving change`,
);

// The per-run entropy. Each assertion names the build it refuses, and the
// build all of them refuse together is the one a reviewer actually wrote: an
// evaluator holding the pristine corpus and its swept image in 6559 keys,
// answering every case on both and passing every other check here.
//
// The vacuity mode is a sweep that altered nothing, which would make "the two
// images differ" trivially false rather than trivially true - so it fails
// loudly - but the accounting below is stated over the ALTERED set anyway.
need(
  unboundedCases > 3000,
  `only ${unboundedCases} altered cases draw their replacement from a space too large to `
    + 'enumerate offline, so most of the swept corpus could be precomputed from the shipped bytes',
);
need(
  unboundedCasesRepeatingTheirImage === 0,
  `${unboundedCasesRepeatingTheirImage} cases carrying a digest or identifier alteration produced `
    + 'the same swept bytes in two runs, so the alteration is not drawing on this run\'s entropy',
);
need(
  boundedChoiceOnlyCases === 0,
  `${boundedChoiceOnlyCases} altered cases are altered only at pointers offering a handful of `
    + 'candidates, so their swept image can be enumerated offline; such a case must either gain '
    + 'an alteration drawn from an unbounded space or be counted as forced',
);
need(
  alteredCasesDifferingBetweenRuns === unboundedCases,
  `${alteredCasesDifferingBetweenRuns} altered cases changed image between two runs, against `
    + `${unboundedCases} that draw on an unbounded space`,
);
// The constraint the entropy had to be built around rather than in spite of.
// A per-case mint splits a byte-identical duplicate group, and the replay class
// is defined by byte identity with an accepted case, so the harness then finds
// a resubmission with no byte-identical original and refuses the stream. The
// subject is the groups the corpus actually publishes, and the floor keeps the
// measurement from being taken over an empty set.
need(
  duplicateGroups.length > 20,
  `only ${duplicateGroups.length} byte-identical duplicate groups exist, which makes the `
    + 'uniformity measurement below vacuous',
);
need(
  splitDuplicateGroups === 0,
  `${splitDuplicateGroups} byte-identical duplicate groups were split by the sweep, so equal `
    + 'values did not map to equal replacements and the replay class no longer has its originals',
);
// Eligibility must stay a function of the schema and the value. If the entropy
// could decide whether a pointer may be altered, every reach identity above
// would have to become a threshold, and a threshold is what a later worker
// relaxes.
need(
  eligibilityMovedWithTheEntropy === false,
  'the altered, pointer or exempt counts differ between two runs of the same sweep, so the run '
    + 'entropy is deciding eligibility rather than choosing among admissible replacements',
);
need(
  benignSecondMoved !== null && benignSecondMoved.length === 0,
  `${benignSecondMoved?.length ?? 'an unbuildable corpus of'} rows moved under a second, independently salted outcome-preserving `
    + 'change, so outcome preservation holds for one run\'s entropy and not for the alteration',
);

// The label sweep is vacuous if it permutes nothing, and counting ASSIGNMENTS
// rather than CHANGES is how it stayed green while doing nothing at all. The
// pin is an exact identity and not a floor: every case that is not forced by
// the label multiset to keep its own label must actually have received a
// different one. A construction that hands cases their own labels back fails
// here by the exact number it handed back.
need(
  labels.changed === labels.assigned - labels.forcedUnchanged,
  `${labels.assigned - labels.forcedUnchanged - labels.changed} cases kept their own label `
    + 'although the label multiset did not force them to',
);
need(
  labels.forcedUnchanged > 0 && labels.forcedUnchanged < labels.assigned,
  `the forced-unchanged bound is ${labels.forcedUnchanged} of ${labels.assigned}, which makes `
    + 'the identity above vacuous',
);
need(labels.assigned > 3000, `the label sweep assigned only ${labels.assigned} labels`);
need(labelMoved.length === 0, `${labelMoved.length} rows moved when only the labels changed`);

// The derivation paths. Each assertion names the build it refuses, and the
// build all of them refuse together is the one two reviewers wrote: real paths
// deleted, their rows answered from a published tuple, every sweep green.
//
// A previous candidate recorded that neutralising every contract-invariant
// predicate left both lab runners green and was caught only by the Python
// gates, which the container lane does not run. It is caught here now: a
// neutralised path reports an empty load-bearing set and no movement when the
// whole path is suppressed, and this runner's exit status is what the container
// lane reads.
need(
  derivationPaths.map((row) => row.path).join(',') === DERIVATION_PATHS.join(','),
  `the measurement covered ${derivationPaths.map((row) => row.path).join(',')} rather than the `
    + `${DERIVATION_PATHS.length} paths the evaluator declares`,
);
for (const row of derivationPaths) {
  // Vacuity first: a path that declares no entry at all would make every
  // "nothing is inert" statement below trivially true.
  need(row.entries_total > 0, `the ${row.path} path declares no entries to measure`);
  // No third bucket. An entry is either measured as deciding a row or measured
  // as deciding none; nothing may fall out of the accounting.
  need(
    row.load_bearing.length + row.inert.length === row.entries_total,
    `${row.entries_total - row.load_bearing.length - row.inert.length} entries of ${row.path} were `
      + 'neither load-bearing nor inert, so the measurement lost them',
  );
  need(
    row.load_bearing.length > 0,
    `no entry of ${row.path} decides a single row, so that derivation path is either absent or `
      + 'bypassed and the corpus is being answered without it',
  );
  need(
    row.rows_moved_when_the_whole_path_is_suppressed > 0,
    `suppressing the whole of ${row.path} moved no row at all, so nothing in the corpus depends `
      + 'on it',
  );
  // Per KIND, and not only per path. A path with two kinds of entry keeps a
  // non-empty set when one whole kind is neutralised, so the floor above stopped
  // catching a build that neutralised every registration once the generic checks
  // became entries beside them - which is exactly the weakness a previous
  // candidate recorded as caught only by the Python gates.
  //
  // The floor that replaced it read "a kind with entries decides at least one
  // row", and that is escapable in one move: a build that neutralised a whole
  // kind reports it with no entries, the first disjunct holds, and nothing
  // fails. The kinds measured are therefore compared for SET EQUALITY against
  // the kinds the evaluator declares, and every declared kind must carry
  // entries AND decide a row. Reporting nothing and deciding nothing are now two
  // separate failures.
  need(
    row.kinds.reduce((sum, kind) => sum + kind.entries, 0) === row.entries_total,
    `the kinds of ${row.path} account for `
      + `${row.kinds.reduce((sum, kind) => sum + kind.entries, 0)} of ${row.entries_total} entries`,
  );
  const declaredKinds = [...(DERIVATION_PATH_KINDS[row.path] ?? [])].sort();
  need(
    row.kinds.map((kind) => kind.kind).join(',') === declaredKinds.join(','),
    `${row.path} was measured by kinds ${row.kinds.map((kind) => kind.kind).join(',') || 'none'} `
      + `rather than the ${declaredKinds.join(',') || 'none'} the evaluator declares for it`,
  );
  for (const kind of row.kinds) {
    need(
      kind.entries > 0,
      `the ${kind.kind} kind of ${row.path} was measured with no entries at all, which is what a `
        + 'whole kind being neutralised looks like',
    );
    need(
      kind.load_bearing > 0,
      `no ${kind.kind} entry of ${row.path} decides a single row, although ${kind.entries} are `
        + 'declared, so that kind of derivation is either absent or bypassed',
    );
  }
}

// The replay oracle's two halves. The negative half is the one the evaluator's
// comment used to claim and no file contained: present each resubmission with
// no original before it and require ACCEPTANCE, which an oracle that assumed
// rather than consulted could not produce. The positive half is asserted beside
// it because an oracle that accepted everything would pass the negative half
// perfectly.
need(replay.resubmissions > 0, 'the corpus carries no resubmission, so the replay control is vacuous');
need(
  replay.without_a_byte_identical_original === 0,
  `${replay.without_a_byte_identical_original} resubmissions have no byte-identical original, so `
    + 'the positive half of the control was not constructed for them',
);
need(
  replay.accepted_with_no_original === replay.resubmissions,
  `${replay.resubmissions - replay.accepted_with_no_original} resubmissions were rejected although `
    + 'their original was never accepted, so the replay oracle assumes rather than consults the '
    + 'accepted-message set',
);
need(
  replay.rejected_after_their_original === replay.resubmissions,
  `${replay.resubmissions - replay.rejected_after_their_original} resubmissions were not rejected `
    + 'after their original was accepted',
);
// Corpus-derived rather than a literal: every resubmission consults exactly one
// entry of the accepted-message set, so the entries that decide a row are
// exactly as many as there are resubmissions. A build that kept the set but
// stopped consulting it fails here without any number having to be maintained.
const acceptedMessagePath = derivationPaths.find(
  (row) => row.path === 'ACCEPTED_MESSAGE_SET',
);
need(
  acceptedMessagePath !== undefined
    && acceptedMessagePath.load_bearing.length === replay.resubmissions
    && acceptedMessagePath.rows_moved_when_the_whole_path_is_suppressed === replay.resubmissions,
  `${acceptedMessagePath?.load_bearing.length} entries of the accepted-message set decide a row `
    + `against ${replay.resubmissions} resubmissions in the corpus`,
);

// One machine-readable line for the repository gate. Printing numbers a human
// reads is not the same as a check, and parsing prose is not either.
console.log(
  `\nSWEEPS_JSON ${JSON.stringify({
    cases: summary.total,
    executed: summary.EXECUTED,
    not_executable: summary.NOT_EXECUTABLE,
    mismatched: summary.MISMATCHED,
    undecided_rule_ids: notExecutable.map((row) => row.semantic_rule_id).sort(),
    reshuffled_run_moved: reorderMoved.length,
    handles_minted_per_run: runA.handles.size,
    handles_shared_between_runs: handlesShared,
    streams_observed: streamIds.length,
    smallest_stream: smallestStream,
    streams_identical_across_runs: streamsIdenticalAcrossRuns,
    streams_in_committed_order: streamsInCommittedOrder,
    contract_sequence_identical_across_runs: contractSequenceIdentical,
    committed_index_coincidences: committedIndexCoincidences,
    answers_replaced: answers.replaced,
    answers_candidate_result_rows: answers.results.results.length,
    answers_candidate_result_members_replaced: candidateAnswersReplaced,
    answers_candidate_rows_with_cases: candidateRowsWithCases,
    answers_candidate_rows_without_cases: candidateRowsWithoutCases,
    answers_moved: answersMoved.length,
    accepted_cases: acceptedBaseline.size,
    // The names themselves are deliberately NOT published here. What the gate
    // needs is that they were distinct and carried run entropy; printing the
    // names would put this run's injection into a machine-readable line for no
    // reason.
    violating_by_site: [violatingRootOnly, violatingNestedOnly, violatingBoth].map(
      ({ injected_names: names, ...row }) => row,
    ),
    violating_injected_names_distinct: injectedNamesDistinct,
    violating_injected_name_entropy_bits: injectedNameEntropyBits,
    benign_altered: benign.altered.length,
    benign_pointers: pointerTotal,
    benign_withheld_from_the_predicate_path: benign.withheldFromThePredicatePath,
    benign_accepted_altered: acceptedAltered,
    benign_exempt: benign.exempt.length,
    benign_exempt_by_reason: Object.fromEntries(exemptByReason),
    benign_mistyped_exemptions: mistypedExemptions,
    benign_pinned_rows_with_unpinned_members: pinnedRowsWithUnpinnedMembers,
    benign_unreached_rows_with_every_member_pinned: unreachedRowsWithEveryMemberPinned,
    benign_cases_differing_between_runs: alteredCasesDifferingBetweenRuns,
    benign_unbounded_cases: unboundedCases,
    benign_unbounded_cases_repeating_their_image: unboundedCasesRepeatingTheirImage,
    benign_forced_image_cases: forcedImages.length,
    benign_bounded_choice_only_cases: boundedChoiceOnlyCases,
    benign_duplicate_groups: duplicateGroups.length,
    benign_duplicate_groups_split: splitDuplicateGroups,
    benign_eligibility_moved_with_the_entropy: eligibilityMovedWithTheEntropy,
    benign_second_run_moved: benignSecondMoved === null ? -1 : benignSecondMoved.length,
    benign_reach: reach,
    benign_moved: benignMoved === null ? -1 : benignMoved.length,
    labels_assigned: labels.assigned,
    labels_changed: labels.changed,
    labels_forced_unchanged: labels.forcedUnchanged,
    labels_moved: labelMoved.length,
    registered_invariant_predicates: coveredInvariants,
    declared_invariants: declaredInvariants,
    predicates_registered: registeredPredicates.length,
    predicates_exercised: exercisedPredicates.size,
    predicates_never_sole_decider: unexercisedPredicates,
  })}`,
);

// The derivation-path measurement, whole. The sets are emitted rather than
// summarised because the repository gate pins them exactly: a count would let
// one entry be swapped for another without a word, which is the defect the
// predicate pin was written to close and the reason it is a set there too.
console.log(
  `\nPATHS_JSON ${JSON.stringify({
    declared_paths: DERIVATION_PATHS,
    declared_kinds: DERIVATION_PATH_KINDS,
    paths: derivationPaths,
    replay_control: replay,
  })}`,
);

if (failures.length === 0) {
  console.log('SWEEPS OK');
} else {
  for (const failure of failures) console.log(`SWEEPS FAIL ${failure}`);
  process.exitCode = 1;
}
