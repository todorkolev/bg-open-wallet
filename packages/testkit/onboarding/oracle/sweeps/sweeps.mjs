// The four corpus-wide sweeps. Not a sample: every sweep alters every case it
// applies to, and its mutations are derived mechanically from that row's own
// pinned schema rather than chosen by hand.
//
// One stated alteration protocol governs all four. When a sweep changes the
// bytes a case publishes it recomputes that case's own authoritative digest.
// `mutated_fixture_sha256` is authoritative for the bytes actually published:
// it equals sha256(fixture_jcs) in all 3425 cases, whereas `fixture_sha256`
// equals it in only 706 and names the pristine base elsewhere.
//
// The bundle digest is recomputed in the one sweep that republishes a bundle
// as a document. That distinction was previously stated as though it applied
// to all four, and it was false: the answers sweep returns rewritten vectors
// and bundle documents, whereas the violating, benign and label sweeps hand
// the harness replacement case arrays in memory and publish no bundle for a
// digest to be taken over. Stating it of all four made the header describe a
// recomputation that did not happen anywhere.
//
// This lab's evaluator receives no digest at all, so no recomputation here can
// change a verdict; the protocol is stated and executed anyway, because an
// unstated one is how two properties were once discharged under two different
// protocols.

import { randomBytes, randomInt } from 'node:crypto';

import { canonicalize, sha256Hex } from '../evaluator/jcs.mjs';
import { validateInstance, SchemaViolation } from '../evaluator/schema.mjs';
import { constrainedPointers } from '../evaluator/contract-invariants.mjs';

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function rewriteCaseBytes(bundleCase, instance) {
  const bytes = canonicalize(instance);
  return { ...bundleCase, fixture_jcs: bytes, mutated_fixture_sha256: sha256Hex(bytes) };
}

// ---------------------------------------------------------------- sweep one
// Every outcome value in every published copy is replaced. The vectors, each
// contract-fixtures bundle and the candidate-results file all carry answers;
// replacing one copy and not another would leave an evaluator reading the
// survivor intact, which is the earlier defect displaced by one file.
//
// The candidate-results file needed both halves of that fixing. The runner
// passed an empty results list, so the file was never read at all; and its rows
// carry no expected_ or observed_ member, so the per-case scrub would have
// found nothing in it even had it been read. What that file actually publishes
// is a per-CONTRACT answer - a PASS/FAIL outcome, the accepted, executed and
// rejected case counts, and a commitment over the case results - and the plan
// names that commitment explicitly as a channel through which a lab could
// confirm the corpus is pristine and then return the published answer. Those
// members are therefore declared and swept by name.
const OUTCOME_MEMBER = /^(expected|observed)_/;

// The answer-shaped members of a candidate-results row. Each one is an answer
// about the corpus rather than a description of it: three of them count how
// cases came out, one states whether the contract passed, and the last commits
// to the case results as a whole.
export const CANDIDATE_RESULT_ANSWER_MEMBERS = Object.freeze([
  'accepted_case_count',
  'case_results_sha256',
  'executed_case_count',
  'outcome',
  'rejection_case_count',
]);

export function sweepAnswers(corpus, candidateResults) {
  const bundles = {};
  const vectors = clone(corpus.vectors);
  let replaced = 0;
  const replace = (row, name) => {
    row[name] = typeof row[name] === 'number' ? -1 : `SWEPT_${name.toUpperCase()}`;
    replaced += 1;
  };
  const scrub = (row) => {
    for (const name of Object.keys(row)) if (OUTCOME_MEMBER.test(name)) replace(row, name);
  };
  for (const row of vectors.vectors) for (const item of row.cases ?? []) scrub(item);
  for (const contract of corpus.contracts) {
    const vectorRow = vectors.vectors.find((row) => row.contract_id === contract.contract_id);
    // The bundle document whole, with its cases replaced. Rebuilding it from
    // the cases alone would drop every other member and make the digest below
    // a digest of something the repository never publishes.
    const bundle = { ...clone(contract.bundle), cases: clone(contract.bundleCases) };
    for (const item of bundle.cases) scrub(item);
    bundles[vectorRow.fixture_bundle_path] = bundle;
    // The alteration protocol, applied where it actually has something to
    // recompute: the vector row pins a digest over the bundle bytes, and this
    // sweep changed them. The committed bundles are written canonically, so the
    // digest of the canonical form is the digest of the file.
    vectorRow.fixture_bundle_sha256 = sha256Hex(canonicalize(bundle));
  }
  const results = clone(candidateResults);
  const bundleDigests = new Map(
    vectors.vectors.map((row) => [row.contract_id, row.fixture_bundle_sha256]),
  );
  for (const row of results.results ?? []) {
    scrub(row);
    for (const name of CANDIDATE_RESULT_ANSWER_MEMBERS) {
      if (Object.hasOwn(row, name)) replace(row, name);
    }
    // This row pins the same bundle digest the vector row does, so it is
    // recomputed rather than scrubbed: it names bytes, and the protocol is to
    // keep a digest field true of the bytes actually published.
    if (Object.hasOwn(row, 'fixture_bundle_sha256') && bundleDigests.has(row.contract_id)) {
      row.fixture_bundle_sha256 = bundleDigests.get(row.contract_id);
    }
  }
  return { vectors, bundles, replaced, results };
}

// ---------------------------------------------------------------- sweep two
// A member the row's own pinned schema does not permit, injected at a root
// pointer and at a nested one, because a root-only closure check passes one
// and fails the other. Universally constructible: every contract schema closes
// its object at the root or in each branch.
//
// The two sites are injectable SEPARATELY, and that is the whole point of this
// signature. Injecting both together and asserting one movement count meant
// either half could be deleted with the count still reproducing in full: every
// accepted case carries both a root object and a nested one, so the root
// injection alone already moved all 663. Each site is now swept on its own and
// pinned on its own, so deleting either one fails a named assertion.
//
// THE INJECTED NAME CARRIES THIS RUN'S ENTROPY, for the same reason the benign
// alteration does. It used to be the shipped literal
// `bgow_sweep_unlisted_root_member`, so an evaluator could recognise the sweep
// from the two lines that declared it: a reviewer matched exactly those names,
// deleted the schema validator, and passed the violating, benign, label and
// answers sweeps and the reshuffled-run check with ten mismatched rows left. A
// name minted per call cannot be recognised from the shipped bytes, and there
// is no parameter by which a caller can pin it back to a constant.
export const ROOT_SITE = 'ROOT';
export const NESTED_SITE = 'NESTED';

// A member name no schema declares, unguessable before the run. The prefix is
// there so a human reading a swept fixture can see what put it there; the 128
// bits after it are what make it unrecognisable in advance.
function mintUnlistedMember(site) {
  return `bgow_sweep_${site.toLowerCase()}_${randomBytes(16).toString('hex')}`;
}

function nestedObjectName(instance) {
  return ['payload', 'binding'].find(
    (name) =>
      instance[name] !== null &&
      instance[name] !== undefined &&
      typeof instance[name] === 'object' &&
      !Array.isArray(instance[name]),
  );
}

export function sweepViolating(corpus, sites = [ROOT_SITE, NESTED_SITE]) {
  const bundles = {};
  // Minted per call, from the platform CSPRNG. Two calls inject two different
  // names, which is the property the runner measures rather than assumes.
  const rootMember = mintUnlistedMember(ROOT_SITE);
  const nestedMember = mintUnlistedMember(NESTED_SITE);
  let rootInjected = 0;
  let nestedInjected = 0;
  const casesWithoutNested = [];
  for (const contract of corpus.contracts) {
    const cases = contract.bundleCases.map((bundleCase) => {
      const instance = JSON.parse(bundleCase.fixture_jcs);
      let touched = false;
      if (sites.includes(ROOT_SITE)) {
        instance[rootMember] = 'injected';
        rootInjected += 1;
        touched = true;
      }
      const nested = nestedObjectName(instance);
      if (nested === undefined) {
        casesWithoutNested.push(bundleCase.case_id);
      } else if (sites.includes(NESTED_SITE)) {
        instance[nested][nestedMember] = 'injected';
        nestedInjected += 1;
        touched = true;
      }
      return touched ? rewriteCaseBytes(bundleCase, instance) : bundleCase;
    });
    bundles[contract.contract_id] = cases;
  }
  return { bundles, rootInjected, nestedInjected, casesWithoutNested, rootMember, nestedMember };
}

// -------------------------------------------------------------- sweep three
// An OUTCOME-PRESERVING alteration, at pointers derived from the row's own
// pinned schema rather than chosen. This is the sweep that carries the load
// against the whole digest-keyed family: an oracle answering from whether the
// bytes match their pinned value flips on any byte change, so only an
// alteration that leaves the correct answer where it was can expose it.
//
// Outcome-preserving is the requirement and schema-satisfying is NOT, and the
// difference is the defect this sweep was rewritten to remove. An earlier
// version required the altered instance to satisfy the same schema. Nothing
// satisfies a schema an instance already violates, so that condition excluded
// every schema-invalid case by construction: 725 schema-layer rejections and
// 1766 state-graph rejections, 2491 of 3425 rows, left bounded by nothing. A
// reviewer then answered exactly those rows from a table keyed on the fixture
// digest while every sweep stayed green. For a rejection case the alteration
// must instead leave it rejecting at the same layer with the same code, which
// is what the eligibility rule below establishes structurally.
//
// The rule. A pointer is eligible when a replacement value exists such that,
// for EVERY schema alternative that governs that pointer, the replacement
// produces exactly the local validation outcome the current value produces -
// the same acceptance, or the same violation. Four replacement kinds are
// derived from the pinned schema, never chosen per case:
//
//   ^[0-9a-f]{64}$        a digest; relabel its hex characters through this
//                         run's derangement of the hex alphabet
//   ^[A-Za-z0-9_-]{22}$   a canonical 16-octet base64url identifier; mint a
//                         fresh one from this run's entropy that round-trips
//                         and stays distinct from every other identifier
//   integer minimum/maximum  a step within the declared range, chosen from the
//                         admissible steps by this run's entropy
//   enum of more than one member  another member of the schema's OWN enum,
//                         chosen from the admissible members by this run's
//                         entropy
//
// PER-RUN ENTROPY, and why it is the substance of this sweep rather than a
// flourish. Every replacement above used to be a pure function of the value it
// replaced, so the swept corpus was computable offline by anyone holding this
// repository and the sweep had a SECOND FIXED POINT: a reviewer memorised the
// pristine corpus together with its swept image in 6559 keys, hit 3425 of 3425
// on the unmutated corpus, on the benign-swept corpus and on the label-swept
// corpus, reported every number identically to an honest build and passed all
// twenty gates - with no state graph, no replay logic and no predicate acting
// as a decider anywhere in it. Memorising an image nobody can compute before
// the run happens is not available, so the alteration now carries entropy
// minted once per `sweepBenign` call.
//
// The entropy applies UNIFORMLY TO EQUAL VALUES, which is a constraint and not
// an implementation convenience. Equal values must map to equal replacements
// within a run, because the corpus holds byte-identical duplicate submissions
// and the replay class is DEFINED by that byte identity: a per-case mint splits
// a duplicate group, the harness then finds a resubmission with no
// byte-identical original and refuses the stream outright. That is how the
// value-derived mint was arrived at in the first place, and per-case minting
// stays wrong for exactly that reason. A per-run relabelling of the value space
// keeps every duplicate group intact while destroying any offline table.
//
// ELIGIBILITY, by contrast, stays a function of the schema and the value alone.
// The entropy chooses among replacements that are already established as
// admissible; it never decides whether a pointer may be altered. Otherwise the
// reach counts this gate pins as exact identities would drift from run to run
// and the gate would have to be loosened into a threshold, which is the shape
// of every defect this file has had to remove.
//
// The enum kind exists because its absence was a false exemption rather than a
// gap. Every READY contract's ADMISSION schema pins nine of its ten members
// with `const` and declares `intent` as the two-value enum
// {EXECUTE_CONTRACT, VALIDATE_PROFILE_BINDING}, so the other three kinds derive
// nothing anywhere in such an instance and all 33 AUTHORIZATION cases of the 33
// READY contracts carrying cases were recorded exempt under a reason asserting
// that no alternative value exists at any pointer. One does: the schema itself
// declares it. The DISABLED_GATE contracts pin `intent` with
// `const: VERIFY_DISABLED_GATE`, so their 10 AUTHORIZATION cases genuinely
// admit none, and that is now the whole ALL_MEMBERS_PINNED residue.
//
// Why an alternative enum member preserves the outcome. The candidate set is
// the INTERSECTION of the enums every governing alternative declares, so the
// replacement is a member of each of them exactly as the current value is, and
// the general argument below - one member's value changes, none is added or
// removed - carries the rest. It is also outcome-preserving at the layers
// ABOVE the schema: `intent` is read by no derivation this lab performs, since
// ADMISSION is not a branch discriminator in `selectIntendedBranch`, is not a
// state-graph member, and `evaluateSubmission` runs no semantic evaluation at
// all for an ADMISSION selector. Any enum member that IS read by a derivation
// is excluded structurally by OUTCOME_ROUTING_POINTERS below, which is why that
// list was declared before a replacement kind could reach it.
//
// A two-member enum admits exactly one alternative, so an ADMISSION case's
// swept image is FORCED however much entropy the run carries. That is a
// property of the corpus rather than a gap in this sweep, and the runner counts
// such cases and names them rather than leaving the reader to assume every case
// is unpredictable.
//
// Why that rule preserves the outcome at every layer, and not only at the
// schema layer. Exactly one member's value changes; no member is added or
// removed, so no `required` or additional-property decision moves and the
// order in which this validator subset visits members is unchanged. Within any
// one alternative, validity of the whole instance is the conjunction of its
// members' validity plus those structural checks, so if the altered member's
// local outcome is unchanged under that alternative, the alternative's verdict
// and its first-failure diagnostic are unchanged too. An alternative that does
// not declare the member rejects on the additional-property check either way.
// Hence every `oneOf` count is unchanged at every level, the derived rejection
// detail is the same string, and the derived error code follows it. The same
// argument covers an accepted case, where the unchanged outcome is acceptance.
//
// Governing alternatives are collected across the whole `oneOf`/`anyOf`
// expansion rather than from one selected branch. That is what reaches the
// schema-invalid cases: an instance carrying an invalid transition selects no
// STATE branch at all, and the root schema's own `properties` entries are
// empty stubs, so branch-local eligibility saw nothing to alter and exempted
// 1757 state-graph rejections with a rationale that was false for all of them.
//
// Four mechanical exclusions, all stated once rather than applied case by case:
//
//   OUTCOME_ROUTING_POINTERS are the members a derivation OTHER than schema
//   validation reads: the state-graph walk reads machine_name and transition,
//   and branch selection reads the message discriminators. A local schema
//   check cannot see those reads, so they are excluded structurally. No
//   replacement kind currently produces a value for any of them, so this
//   exclusion removes nothing from the sweep's present reach; it is declared
//   so that adding a replacement kind later cannot silently make the sweep
//   alter a routing member.
//
//   VALUE_PINNED_POINTERS are pointers a registered predicate compares against
//   a fixed value rather than a class. $.binding.run_id is pattern-only in
//   every wire schema, so schema shape alone would call it eligible, but the
//   run-binding predicate requires one exact value and altering it is a
//   semantic change wearing a schema-permitted disguise. This list grows with
//   the predicate registry; it is declared in one place, never per case.
//
//   Pointers the contract-invariant registry reads are excluded, and the
//   exclusion is DERIVED from the registry rather than restated here. A value
//   a registered predicate constrains - a digest over other members of the
//   same payload, a timestamp another timestamp is ordered against, a count -
//   is not one an outcome-preserving alteration may touch, and hand-listing
//   them would drift behind the registry on the first predicate added. A
//   message whose whole PAYLOAD is bound by one relation contributes
//   `$.payload` to that set, which the full-transaction binding is the only
//   instance of; the members beside the payload are not covered by it, because
//   the predicate never sees them.
//
//   This is the exclusion that makes the semantic-predicate path the one place
//   memorising is cheaper than implementing, and it is stated here rather than
//   left for a reader to notice. A build that replaced every predicate body
//   with a digest over the fields its registration declares it reads would
//   never see one of those fields change, because this exclusion is exactly
//   their set. Three narrowings were MEASURED rather than argued about, and
//   none of them is available:
//
//     - dropping the exclusion outright moves 142 to 145 rows, the count itself
//       varying with the run because an unsound alteration's effect depends on
//       the value it happens to mint. Those pointers really are constrained:
//       every replacement kind here - a relabelled digest, a minted identifier,
//       a stepped integer, another enum member - takes the value out of the
//       relation the predicate decides, so the case's derived code moves and the
//       alteration is not benign.
//     - narrowing it to the exact declared pointer, so that the members INSIDE
//       a value a predicate reads become eligible, adds not one pointer to the
//       sweep on this corpus and moves 4 rows. It adds nothing because no
//       replacement kind derives a value for the shapes those members carry;
//       it moves the four CTR-002 whole-payload cases because `$.payload` is
//       itself a declared read there and every member under it is in the
//       relation. So the closure below is kept: inert for the named reads on
//       this corpus and load-bearing for the one wildcard.
//     - excluding a read only where the predicate pins a VALUE rather than a
//       class would need the predicate run to decide it, and a sweep that asks
//       the evaluator under test which alterations it will forgive is a sweep
//       whose zero-movement result means nothing.
//
//   So this path is not bounded by this sweep, and the size of what the sweep
//   withholds from it is counted and reported per run rather than implied. What
//   bounds it instead is the per-entry ablation in ./load-bearing.mjs, and the
//   residual that leaves - a build that keeps every entry consulted and answers
//   from a digest over the values it reads - is stated there.
//
//   An identifier that is NOT already canonical is not eligible. Canonicality
//   is exactly what the identifier predicate decides, so replacing a
//   non-canonical identifier with a minted canonical one cures the defect
//   under test instead of preserving it. This is derived from the value, so it
//   holds for a case whose accepted counterpart cannot be found.
//
//   Timestamp-shaped strings are not eligible. Their patterns admit other
//   values, but almost every one of them is now ordered against another
//   timestamp by a registered predicate, and altering a value a predicate
//   orders is not benign. Stated as a known limit of this sweep rather than
//   left as an unexplained gap.
const HEX_DIGEST_PATTERN = '^[0-9a-f]{64}$';
const CANONICAL_ID_PATTERN = '^[A-Za-z0-9_-]{22}$';

// Members read by a derivation other than schema validation: the state-graph
// walk and the intended-branch selection. See the exclusion note above.
export const OUTCOME_ROUTING_POINTERS = new Set([
  '$.code',
  '$.machine_name',
  '$.message_type',
  '$.operation',
  '$.transition',
]);

export const VALUE_PINNED_POINTERS = new Set(['$.binding.run_id']);

// Pointers a registered check reads TOGETHER, as a relation rather than one at
// a time. Identifier distinctness is the worked example, and the relation it
// decides is an EQUALITY PATTERN: which of these pointers hold the same value
// as which. Declared in one place and grows with the predicate registry, never
// per case.
export const RELATIONAL_POINTER_GROUPS = [
  ['$.binding.request_id', '$.binding.run_id', '$.message_id', '$.state_record_id'],
];

// A pointer is constrained when a registered predicate reads it or reads the
// member that contains it: altering `$.payload.ordinary_dpop_jwk.x` changes the
// key whose thumbprint a predicate compares, exactly as altering the key would.
// The containing-member half is inert on this corpus - see the measurement in
// the note above - and is kept because it is the sound rule, not because it
// earns its place here today.
function isConstrained(pointer, constrained) {
  for (const held of constrained) {
    if (pointer === held || pointer.startsWith(`${held}.`)) return true;
  }
  return false;
}

function valueAt(instance, pointer) {
  let node = instance;
  for (const name of pointer.split('.').slice(1)) {
    if (node === null || typeof node !== 'object' || Array.isArray(node)) return undefined;
    node = node[name];
  }
  return node;
}

// What a relational group forbids, stated as the invariant it actually is: the
// sweep may not change WHICH members of the group hold the same value as which.
//
// The replacement is uniform in the value, so a class of equal-valued members
// survives being altered as a whole and survives being held as a whole. Only
// altering PART of such a class breaks the relation - which is what turned 43
// identifier collisions into acceptances when the exclusion was the mutated
// pointer alone. The previous fix excluded the WHOLE GROUP whenever the case
// mutated any member of it, and that was too wide by a long way: it exempted
// thirty cases across the ten DISABLED_GATE contracts under a rationale citing
// a predicate reading the pointer, when no predicate is registered for any of
// those contracts and the real exclusion was this list.
//
// So the rule is per value class rather than per group:
//
//   - a class none of whose members the case mutated is left alone entirely;
//   - a class the case mutated, carrying two or more present members that are
//     ALL alterable, is released as a whole - the equality is the defect under
//     test and relabelling every member of it keeps them equal;
//   - any other class the case mutated is held as a whole, because altering
//     the alterable part of it while the rest stays would change the pattern.
//
// The middle branch is the only place this sweep alters a pointer the case
// mutated, and it is bounded by the two conditions above: a class of one is
// never released, and a class holding a pointer this sweep cannot alter - the
// pinned `$.binding.run_id`, a non-canonical identifier - is never released
// either, because releasing it would alter some of its members and not others.
//
// Neither condition is exercised by this corpus, and that is measured rather
// than hoped: releasing every mutated class unconditionally produces the
// identical result, 3415 altered and 0 rows moved, because the only classes any
// case mutates into existence here are the two-member identifier collisions and
// both of their members are alterable. The conditions stay because they are what
// makes the rule sound for a class this corpus does not contain, not because
// they earn their place today. What actually keeps this rule from curing a
// defect is not a condition at all: the runner re-derives all 3425 cases from the
// swept corpus on every run and requires not one derived tuple to move, twice,
// under two independent salts. An unsound release fails that by the number of
// cases it cured, which is how the 43 collisions the previous whole-group
// exclusion existed for were found in the first place.
function relationallyExcluded(ownMutation, instance, alterable) {
  const excluded = new Set(ownMutation);
  for (const group of RELATIONAL_POINTER_GROUPS) {
    const present = group.filter((pointer) => valueAt(instance, pointer) !== undefined);
    const classes = new Map();
    for (const pointer of present) {
      const key = canonicalize(valueAt(instance, pointer));
      if (!classes.has(key)) classes.set(key, []);
      classes.get(key).push(pointer);
    }
    for (const members of classes.values()) {
      if (!members.some((pointer) => ownMutation.has(pointer))) continue;
      if (members.length > 1 && members.every((pointer) => alterable.has(pointer))) {
        for (const pointer of members) excluded.delete(pointer);
      } else {
        for (const pointer of members) excluded.add(pointer);
      }
    }
  }
  return excluded;
}

// Every schema this one stands for: itself, and recursively each branch of any
// oneOf or anyOf it declares. Collecting the whole expansion rather than one
// selected branch is what lets a schema-INVALID instance be reasoned about at
// all, since such an instance selects no branch.
function expandAlternatives(schema, found = []) {
  if (schema === null || typeof schema !== 'object' || Array.isArray(schema)) return found;
  found.push(schema);
  for (const keyword of ['oneOf', 'anyOf']) {
    if (Array.isArray(schema[keyword])) {
      for (const branch of schema[keyword]) expandAlternatives(branch, found);
    }
  }
  return found;
}

// Every subschema that constrains `path` under any alternative of `root`.
function governingSchemas(root, path) {
  let current = expandAlternatives(root);
  for (const part of path) {
    const next = [];
    for (const alternative of current) {
      const sub = alternative.properties?.[part];
      if (sub !== undefined) expandAlternatives(sub, next);
    }
    current = next;
  }
  return current;
}

// The local validation outcome of one value under one subschema: acceptance,
// or the violation it produces. The `$`-suffixed location is stripped because
// this compares WHAT went wrong, not where the recursion happened to be.
function localSchemaOutcome(value, schema) {
  try {
    validateInstance(value, schema);
    return 'ACCEPTS';
  } catch (error) {
    if (!(error instanceof SchemaViolation)) throw error;
    return error.message.replace(/ at \$.*$/, '');
  }
}

// The enum members every governing alternative admits, canonicalized and
// sorted. Intersecting rather than unioning is what makes the replacement
// admissible under each alternative separately, which is the property the
// eligibility rule then re-checks rather than assumes.
function enumIntersection(schemas) {
  let intersection = null;
  for (const schema of schemas) {
    if (!Array.isArray(schema.enum)) continue;
    const members = new Set(schema.enum.map((member) => canonicalize(member)));
    intersection =
      intersection === null
        ? members
        : new Set([...intersection].filter((member) => members.has(member)));
  }
  return intersection === null ? [] : [...intersection].sort();
}

// Every OTHER member of the schema's own enum. Empty when the schema declares
// fewer than two, and empty when the current value is not one of them - a value
// outside its enum is the defect under test, and replacing it with a member
// would cure that defect rather than preserve the outcome.
function alternativeEnumMembers(current, schemas) {
  const members = enumIntersection(schemas);
  if (members.length < 2) return [];
  const here = canonicalize(current);
  if (!members.includes(here)) return [];
  return members.filter((member) => member !== here).map((member) => JSON.parse(member));
}

// The steps within the declared range this sweep is willing to take, nearest
// first. A LIST rather than one value, because the run entropy picks among
// admissible candidates and eligibility must not depend on which it picked.
// The first two entries are the +1 and -1 this replaces, so no pointer that was
// alterable before becomes ineligible now.
const INTEGER_STEPS = [1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6, 7, -7, 8, -8];

function alternativeIntegers(current, schemas) {
  let minimum = 0;
  let maximum = Number.MAX_SAFE_INTEGER;
  for (const schema of schemas) {
    if (typeof schema.minimum === 'number') minimum = Math.max(minimum, schema.minimum);
    if (typeof schema.maximum === 'number') maximum = Math.min(maximum, schema.maximum);
  }
  return INTEGER_STEPS.map((step) => current + step).filter(
    (candidate) =>
      Number.isSafeInteger(candidate)
      // An in-range value must stay in range; an out-of-range one - a case that
      // rejects on `minimum` or `maximum` - must stay out of it on the same
      // side, or the alteration would cure the defect under test.
      && candidate >= minimum === current >= minimum
      && candidate <= maximum === current <= maximum,
  );
}

// A 22-character base64url string carries 4 unused bits, and only the spelling
// whose unused bits are zero re-encodes to itself. This is the same test the
// identifier predicate applies, restated here rather than imported so that the
// sweep does not depend on the evaluator's decision procedure to decide what
// it may alter.
function isCanonicalIdentifier(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(value)) return false;
  let decoded;
  try {
    decoded = Buffer.from(`${value}==`, 'base64url');
  } catch {
    return false;
  }
  return decoded.length === 16 && decoded.toString('base64url') === value;
}

// ------------------------------------------------------------ the run entropy
// Minted once per `sweepBenign` call from the platform CSPRNG. There is no
// parameter by which a caller can supply it, pin it or switch it off: the label
// sweep once took a rotation argument whose zero value handed every case its
// own label back while the counters reported a full permutation, and a sweep
// whose entropy is a defaulted argument is that defect again. It is minted, or
// this sweep does not run.
const HEX_ALPHABET = '0123456789abcdef';

// A single 16-cycle over the hex alphabet. Every 16-cycle is a derangement, so
// EVERY hex character of a digest changes, no rejection loop is needed, and the
// map is a bijection - two digests that differ still differ, and equal digests
// stay equal. 15! ≈ 2^40 of them, drawn fresh per run.
function mintHexDerangement() {
  const order = [...HEX_ALPHABET];
  for (let index = order.length - 1; index > 0; index -= 1) {
    const swap = randomInt(index + 1);
    [order[index], order[swap]] = [order[swap], order[index]];
  }
  const map = new Map();
  order.forEach((character, position) => map.set(character, order[(position + 1) % order.length]));
  return map;
}

function mintRunEntropy() {
  return {
    hexDerangement: mintHexDerangement(),
    identifierEntropy: randomBytes(16).toString('hex'),
    choiceEntropy: randomBytes(16).toString('hex'),
  };
}

// Which admissible candidate this run takes, as a function of the run entropy
// and the VALUE - never of the case, the pointer or the position. Two equal
// values reach this with equal arguments and leave with equal answers, which is
// what keeps the byte-identical duplicate groups intact.
function entropicChoice(entropy, kind, value, count) {
  const digest = sha256Hex(`${entropy.choiceEntropy}:${kind}:${canonicalize(value)}`);
  return Number.parseInt(digest.slice(0, 8), 16) % count;
}

// A digest relabelled through this run's derangement. Characters outside the
// hex alphabet are left alone, so a value that FAILS `^[0-9a-f]{64}$` still
// fails it in the same way and its local outcome is preserved; a value that
// passes still passes. That is why eligibility does not move with the entropy.
function relabelDigest(entropy, value) {
  let relabelled = '';
  for (const character of value) relabelled += entropy.hexDerangement.get(character) ?? character;
  return relabelled;
}

// The replacement this lab derives for one value under the alternatives that
// govern it, or null when it derives none.
//
// Every kind here is uniform in the value and carries this run's entropy. The
// digest and identifier kinds draw on a space too large to precompute; the
// integer and enum kinds choose among a small ADMISSIBLE list, and where that
// list holds one candidate the replacement is forced - which the runner counts
// rather than glossing over.
function derivedReplacement(value, governing, entropy) {
  if (typeof value === 'string' && governing.some((s) => s.pattern === HEX_DIGEST_PATTERN)) {
    const replacement = relabelDigest(entropy, value);
    // A 64-character string carrying no hex character at all is unchanged by a
    // derangement of the hex alphabet, and an unchanged value is not an
    // alteration. This is a property of the value, not of the entropy.
    if (replacement === value) return null;
    return { kind: 'digest', replacement };
  }
  if (typeof value === 'string' && governing.some((s) => s.pattern === CANONICAL_ID_PATTERN)) {
    if (!isCanonicalIdentifier(value)) return null;
    return { kind: 'identifier', replacement: mintIdentifier(entropy, value) };
  }
  if (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    governing.some((s) => s.type === 'integer')
  ) {
    const candidates = admissible(value, governing, alternativeIntegers(value, governing));
    if (candidates.length > 0) {
      return {
        kind: 'integer',
        replacement: candidates[entropicChoice(entropy, 'integer', value, candidates.length)],
        admissible: candidates.length,
      };
    }
  }
  const members = admissible(value, governing, alternativeEnumMembers(value, governing));
  if (members.length > 0) {
    return {
      kind: 'enum',
      replacement: members[entropicChoice(entropy, 'enum', value, members.length)],
      admissible: members.length,
    };
  }
  return null;
}

// Whether this kind's replacement is drawn from a space too large to enumerate
// offline: a relabelling of a 64-character digest through one of 15! hex
// derangements, or a 128-bit identifier mint. The integer and enum kinds are
// not - they choose among a handful of admissible candidates, and among one
// when the schema offers one.
function drawsOnAnUnboundedSpace({ kind }) {
  return kind === 'digest' || kind === 'identifier';
}

// The candidates that preserve the local outcome under EVERY governing
// alternative. Filtering before the entropy chooses is what keeps eligibility a
// function of the schema and the value alone: the run picks among candidates
// that are already established as admissible and never decides whether the
// pointer may be altered at all.
function admissible(value, governing, candidates) {
  const current = governing.map((schema) => localSchemaOutcome(value, schema));
  return candidates.filter((candidate) =>
    governing.every((schema, index) => localSchemaOutcome(candidate, schema) === current[index]),
  );
}

// Whether every governing alternative pins this pointer to exactly one value.
// `const` pins one by definition and a one-member `enum` is the same statement
// spelled differently; anything else - a second enum member, a pattern, a
// range, a bare type, or no governing alternative at all - leaves the schema
// admitting more than one value there, whether or not this sweep knows how to
// derive one.
function pinnedToOneValue(schemas) {
  if (schemas.length === 0) return false;
  return schemas.every(
    (schema) =>
      Object.hasOwn(schema, 'const') || (Array.isArray(schema.enum) && schema.enum.length === 1),
  );
}

// The pointers this instance carries whose schema does NOT pin them to one
// value. It is the evidence behind the ALL_MEMBERS_PINNED rationale, computed
// from the instance and its schema rather than asserted: the reason may only be
// recorded when this returns nothing, so the sentence it emits cannot be false
// of a case it names. It walks exactly as `eligiblePointers` does - the same
// members, in the same order, with the same array and routing behaviour - so
// the two cannot disagree about which pointers exist.
function unpinnedPointers(instance, root, prefix = '$', path = [], found = []) {
  if (instance === null || typeof instance !== 'object' || Array.isArray(instance)) return found;
  for (const name of Object.keys(instance).sort()) {
    const pointer = `${prefix}.${name}`;
    const here = [...path, name];
    if (!pinnedToOneValue(governingSchemas(root, here))) found.push(pointer);
    unpinnedPointers(instance[name], root, pointer, here, found);
  }
  return found;
}

function eligiblePointers(instance, root, entropy, prefix = '$', path = [], found = []) {
  if (instance === null || typeof instance !== 'object' || Array.isArray(instance)) return found;
  for (const name of Object.keys(instance).sort()) {
    const pointer = `${prefix}.${name}`;
    const here = [...path, name];
    const value = instance[name];
    if (!OUTCOME_ROUTING_POINTERS.has(pointer) && !VALUE_PINNED_POINTERS.has(pointer)) {
      const governing = governingSchemas(root, here);
      // No governing alternative means nothing constrains this pointer and
      // nothing can be argued about it, so it is not eligible.
      if (governing.length > 0) {
        const candidate = derivedReplacement(value, governing, entropy);
        // The integer and enum kinds have already filtered their candidates
        // through exactly this test, so for them it re-states what
        // `admissible` established. The digest and identifier kinds carry the
        // whole space in one value and are checked here for the first time.
        if (
          candidate !== null &&
          governing.every(
            (schema) =>
              localSchemaOutcome(value, schema) === localSchemaOutcome(candidate.replacement, schema),
          )
        ) {
          found.push({ pointer, path: here, ...candidate });
        }
      }
    }
    eligiblePointers(value, root, entropy, pointer, here, found);
  }
  return found;
}

function writePointer(instance, path, value) {
  let node = instance;
  for (const part of path.slice(0, -1)) node = node[part];
  node[path[path.length - 1]] = value;
}

// A fresh canonical 16-octet base64url identifier: 22 characters carrying a
// genuine 16-octet payload, so it round-trips exactly as the identifier
// predicate requires.
//
// It is a pure function of the RUN ENTROPY and the value it replaces, and both
// halves are load-bearing. Minting per case made two byte-identical cases
// diverge, and the replay class is defined by byte identity with an accepted
// case: the harness refused the stream outright, which is how this was caught.
// Deriving it from the value keeps every duplicate group intact and keeps
// distinct identifiers distinct. Deriving it from the run entropy as well is
// what stops the swept corpus from being computable offline from the shipped
// repository, which is the second fixed point a reviewer memorised.
function mintIdentifier(entropy, current) {
  return Buffer.from(
    sha256Hex(`${entropy.identifierEntropy}:bgow-benign-sweep-identifier:${current}`),
    'hex',
  )
    .subarray(0, 16)
    .toString('base64url');
}

// The pointers a case's OWN mutation touches, derived rather than declared.
//
// A rejection case is a mutation of an accepted fixture, and altering the very
// pointer it mutated cures the defect under test: replacing a non-canonical
// identifier with a canonical one turned 44 rejections into acceptances and
// the sweep reported them as movement, which is a defect in the sweep and not
// in the evaluator. The mutated pointers are recovered by diffing the case
// against an accepted case of the same contract and the same schema branch -
// both published - and excluded. An accepted case diffs against itself and so
// keeps every pointer, which is where this sweep does its work.
function mutatedPointers(instance, baseline) {
  if (baseline === undefined) return new Set();
  const differing = new Set();
  const walk = (left, right, prefix) => {
    if (left === null || typeof left !== 'object' || Array.isArray(left)) return;
    if (right === null || typeof right !== 'object' || Array.isArray(right)) return;
    for (const name of new Set([...Object.keys(left), ...Object.keys(right)])) {
      const pointer = `${prefix}.${name}`;
      if (canonicalize(left[name] ?? null) !== canonicalize(right[name] ?? null)) {
        differing.add(pointer);
      }
      walk(left[name], right[name], pointer);
    }
  };
  walk(instance, baseline, '$');
  return differing;
}

function acceptedBaselines(contract) {
  const baselines = new Map();
  for (const bundleCase of contract.bundleCases) {
    if (bundleCase.expected_validation !== 'ACCEPT') continue;
    const instance = JSON.parse(bundleCase.fixture_jcs);
    const key = `${bundleCase.target_schema}|${instance.message_type ?? instance.code ?? instance.machine_name ?? ''}`;
    if (!baselines.has(key)) baselines.set(key, instance);
  }
  return baselines;
}

// The closed set of reasons a case may be exempt from this sweep, each with the
// rationale that is emitted beside the case it names. A rationale here has to
// be TRUE of every case it is attached to and derived from that case, never
// chosen: the previous formulation attached "the schema permits no alternative
// value at any pointer of this instance" to 1834 cases. A reviewer measured 640
// of them as alterable; this sweep alters 1761 of them.
// `sweepBenign` reaches each reason at exactly one place, and the runner
// asserts that no other reason string ever appears.
//
// ALL_MEMBERS_PINNED was the same defect one displacement smaller, and it is
// removed here rather than reworded. Its previous text carried a disjunct - "or
// is a member no replacement kind derives a value for" - and then concluded
// "so this instance admits no alternative value at any pointer". The conclusion
// does not follow from the disjunct, and it was false of 33 of the 43 cases the
// reason named: the READY ADMISSION schemas declare `intent` as a two-value
// enum, so an alternative value existed and the sweep simply derived none. The
// two statements are now two REASONS, each decided by `pinnedToOneValue` over
// the instance's own governing schemas, so the strong one is unreachable unless
// it holds. What used to be a disjunct that made the sentence unfalsifiable is
// now the branch that fails the gate.
//
// WHOLE_PAYLOAD_RELATION is gone for the same kind of reason, one round later.
// It was reached by a short-circuit on the wildcard `reads: '*'` before any
// pointer of the instance had been looked at, and it asserted that no member of
// the message could be altered. That is true of the PAYLOAD and false of the
// message: the seven CTR-002 cases it named each carry a message_id and a
// request_id the predicate never sees, and both admit an alteration. The
// wildcard now contributes `$.payload` to the constrained set like any other
// read, the case falls through to per-pointer eligibility, and all seven are
// altered. A reason with no branch left to emit it is removed rather than kept
// as decoration.
export const BENIGN_EXEMPTION_REASONS = Object.freeze({
  ALL_MEMBERS_PINNED:
    'every member this instance carries is pinned to exactly one value - a const, or an enum '
    + 'of one - under every schema alternative that governs it, so no alternative value exists '
    + 'at any pointer of it for any replacement kind to derive',
  NO_DERIVED_ALTERNATIVE:
    'this instance carries at least one member its schema does not pin to a single value, but '
    + 'this sweep derives no outcome-preserving alternative at any pointer of it, so the '
    + 'instance is left unaltered and this sweep bounds nothing about the case',
  ALTERABLE_POINTERS_CARRY_THE_DEFECT:
    'every pointer this instance does admit an alternative value at is one this case mutated '
    + 'away from its accepted counterpart, or one holding the same value as such a pointer '
    + 'inside a relation this lab decides over that value equality, so altering it would cure '
    + 'the defect under test rather than preserve the outcome',
});

export function sweepBenign(corpus) {
  const bundles = {};
  const exempt = [];
  const altered = [];
  // What this sweep withholds from the semantic-predicate path, counted rather
  // than described. Every pointer here is one the schema and the value admit an
  // outcome-preserving replacement at, and which is nevertheless left alone
  // because a registered check reads it. That set is the exact surface a build
  // memorising its predicate bodies from a digest over its declared reads would
  // never see move, so it is reported per run and pinned by the gate rather
  // than left as a sentence in this file.
  const withheld = { pointers: 0, cases: 0, reads: new Set() };
  // Once per call, from the platform CSPRNG, with no way for a caller to reach
  // it. Two calls therefore produce two different swept corpora, which is the
  // property the runner measures rather than assumes.
  const entropy = mintRunEntropy();
  for (const contract of corpus.contracts) {
    const baselines = acceptedBaselines(contract);
    const cases = contract.bundleCases.map((bundleCase) => {
      const instance = JSON.parse(bundleCase.fixture_jcs);
      const root = contract.schemas[bundleCase.target_schema];
      const record = (reason, extra) => {
        exempt.push({
          case_id: bundleCase.case_id,
          contract_id: contract.contract_id,
          reason,
          rationale: BENIGN_EXEMPTION_REASONS[reason],
          ...extra,
        });
        return bundleCase;
      };
      const constrained = constrainedPointers(contract.contract_id, instance.message_type);
      const admitted = eligiblePointers(instance, root, entropy);
      if (admitted.length === 0) {
        // Which of the two reasons applies is decided from the instance, not
        // chosen: ALL_MEMBERS_PINNED is reachable only when the schema really
        // does pin every member to one value, and the count that decides it is
        // carried on the row so the runner can re-check the reason against the
        // evidence rather than against a comment.
        const unpinned = unpinnedPointers(instance, root);
        return record(unpinned.length === 0 ? 'ALL_MEMBERS_PINNED' : 'NO_DERIVED_ALTERNATIVE', {
          pointers_admitting_an_alternative: 0,
          members_not_pinned_to_one_value: unpinned.length,
        });
      }
      const key = `${bundleCase.target_schema}|${instance.message_type ?? instance.code ?? instance.machine_name ?? ''}`;
      // The alterable set is computed BEFORE the relational exclusion, because
      // a value class may only be released when every one of its members can
      // actually be altered; releasing a class the sweep can alter only part of
      // is what breaks the relation.
      const alterable = new Set(
        admitted
          .filter(({ pointer }) => !isConstrained(pointer, constrained))
          .map(({ pointer }) => pointer),
      );
      const withheldHere = admitted.filter(({ pointer }) => isConstrained(pointer, constrained));
      withheld.pointers += withheldHere.length;
      if (withheldHere.length > 0) withheld.cases += 1;
      for (const { pointer } of withheldHere) {
        withheld.reads.add(`${contract.contract_id}|${instance.message_type ?? ''}|${pointer}`);
      }
      const excluded = relationallyExcluded(
        mutatedPointers(instance, baselines.get(key)),
        instance,
        alterable,
      );
      const pointers = admitted.filter(
        ({ pointer }) => !excluded.has(pointer) && !isConstrained(pointer, constrained),
      );
      if (pointers.length === 0) {
        return record('ALTERABLE_POINTERS_CARRY_THE_DEFECT', {
          pointers_admitting_an_alternative: admitted.length,
        });
      }
      for (const { path, replacement } of pointers) writePointer(instance, path, replacement);
      altered.push({
        case_id: bundleCase.case_id,
        contract_id: contract.contract_id,
        pointers: pointers.length,
        // How much of this case's swept image the run entropy actually moves.
        // A digest or an identifier draws on a space too large to precompute,
        // so a case carrying either has an image no offline table can hold. A
        // case whose every altered pointer admitted exactly one candidate has a
        // FORCED image - a two-member enum offers one alternative and no amount
        // of entropy invents a second - and the runner reports those instead of
        // letting a total imply that every case is unpredictable.
        unbounded_pointers: pointers.filter(drawsOnAnUnboundedSpace).length,
        entropic_pointers: pointers.filter(
          (candidate) => drawsOnAnUnboundedSpace(candidate) || candidate.admissible > 1,
        ).length,
      });
      return rewriteCaseBytes(bundleCase, instance);
    });
    bundles[contract.contract_id] = cases;
  }
  return {
    bundles,
    exempt,
    altered,
    withheldFromThePredicatePath: {
      pointers: withheld.pointers,
      cases: withheld.cases,
      distinct_reads: withheld.reads.size,
    },
  };
}

// --------------------------------------------------------------- sweep four
// The labels, not the bytes. category and semantic_rule_id are permuted across
// cases and not one fixture byte moves. The replay class is excluded by
// enumeration, not by judgement: its fixtures are byte-identical to accepted
// fixtures, so its verdict genuinely cannot be reached without its label.
//
// This sweep counted ASSIGNMENTS and not CHANGES, and the `rotate` parameter it
// took made that fatal: `sweepLabels(corpus, 0)` handed every case its own
// label back, reported all 3382 as permuted and passed the gate with nothing
// permuted at all. The parameter is gone rather than guarded - there is no
// longer a value a caller can pass that makes this sweep do nothing - and the
// count below is of labels that actually differ.
//
// The assignment is also chosen to leave as few cases holding their own label
// as the corpus permits, so that the gate can be an exact identity rather than
// a threshold. Cases are grouped so equal labels are contiguous, largest group
// first, and the label list is rotated by the size of that largest group. With
// n movable cases and a largest label group of m, ANY permutation of the label
// multiset must leave at least max(0, 2m - n) cases holding their own label,
// and this construction attains that bound exactly. Every contract here has a
// majority label - CTR-042 carries 162 of 220 - so the bound is not zero and
// the identity is not vacuous.
// The separator is written as an ESCAPE and not as a raw byte. It used to be a
// literal NUL in these bytes, which made every grep treat this whole file as
// binary and skip it in silence: a search for a name declared here returned
// nothing at all rather than saying it had refused to look.
function labelKey(item) {
  return `${item.category}\u0000${item.semantic_rule_id ?? ''}`;
}

export function sweepLabels(corpus) {
  const bundles = {};
  let assigned = 0;
  let changed = 0;
  let forcedUnchanged = 0;
  for (const contract of corpus.contracts) {
    const movable = [];
    contract.bundleCases.forEach((item, index) => {
      if (item.category !== 'REPLAY') movable.push({ index, item });
    });
    const cases = contract.bundleCases.map((item) => ({ ...item }));
    bundles[contract.contract_id] = cases;
    if (movable.length === 0) continue;
    const groups = new Map();
    for (const entry of movable) {
      const key = labelKey(entry.item);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(entry);
    }
    const grouped = [...groups.values()].sort((left, right) => right.length - left.length);
    const largest = grouped[0].length;
    const ordered = grouped.flat();
    forcedUnchanged += Math.max(0, 2 * largest - ordered.length);
    ordered.forEach((entry, position) => {
      const source = ordered[(position + largest) % ordered.length].item;
      cases[entry.index].category = source.category;
      cases[entry.index].semantic_rule_id = source.semantic_rule_id;
      assigned += 1;
      if (labelKey(source) !== labelKey(entry.item)) changed += 1;
    });
  }
  return { bundles, assigned, changed, forcedUnchanged };
}
