// The effect observer.
//
// AC#2 requires that a DISABLED_GATE route reject BEFORE an external call,
// egress, queue, durable state or capability claim. An assertion that none of
// those was observed is worthless unless the instrument that observes them can
// record one and can fail, which is why this file is separate from the registry
// and why `controls.mjs` drives it against a route that deliberately produces
// every effect in the vocabulary.
//
// Two hazards are removed here rather than detected:
//
// * An effect recorded under a name outside the vocabulary would slip past a
//   forbidden-effect set that is expressed in that vocabulary. `record` refuses
//   an unknown type instead of storing it, so a mistyped effect is a thrown
//   error at the call site rather than a silent omission from the journal.
// * A journal a caller can edit proves nothing about what a handler did. The
//   entries array is closed over and never handed out; `entries()` returns a
//   frozen copy of frozen records, so a handler cannot erase its own effect
//   after producing it.

// The vocabulary is the union of two sources, and each member says which.
//
// The control plan's DISABLED_GATE rows declare six forbidden effects
// (DURABLE_WRITE, EGRESS, EXTERNAL_CALL, QUEUE, RETRY, SUCCESS_ARTIFACT);
// `registry.disabledGateFailureSemantics` reads them from the bytes rather than
// from this list. AC#2 additionally names a capability claim, which the control
// plan expresses as a predicate over the build manifest rather than as a
// forbidden effect, so CAPABILITY_CLAIM is carried here with its source
// recorded. Nothing in this file decides which of them are forbidden for a
// given route; that comes from the control plan.
export const EFFECT_TYPES = Object.freeze([
  'CAPABILITY_CLAIM',
  'DURABLE_WRITE',
  'EGRESS',
  'EXTERNAL_CALL',
  'QUEUE',
  'RETRY',
  'SUCCESS_ARTIFACT',
]);

export const EFFECT_TYPE_SOURCE = Object.freeze({
  CAPABILITY_CLAIM: 'ACC_AC2_NOT_DECLARED_AS_A_CONTROL_PLAN_FORBIDDEN_EFFECT',
  DURABLE_WRITE: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
  EGRESS: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
  EXTERNAL_CALL: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
  QUEUE: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
  RETRY: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
  SUCCESS_ARTIFACT: 'CONTROL_PLAN_DISABLED_GATE_FORBIDDEN_EFFECT',
});

export class UnknownEffectType extends Error {}

export function createEffectJournal() {
  const recorded = [];
  return Object.freeze({
    record(type, detail) {
      if (!EFFECT_TYPES.includes(type)) {
        throw new UnknownEffectType(`effect type outside the vocabulary: ${type}`);
      }
      recorded.push(Object.freeze({ type, detail: String(detail) }));
      return type;
    },
    entries() {
      return Object.freeze(recorded.map((entry) => entry));
    },
    count() {
      return recorded.length;
    },
  });
}

// Which of the effects a journal recorded are forbidden for this route. The
// forbidden set is supplied by the caller from the control plan bytes; this
// function is the comparison and nothing else.
export function forbiddenEffectViolations(effects, forbiddenEffects) {
  const forbidden = new Set(forbiddenEffects);
  for (const type of forbidden) {
    if (!EFFECT_TYPES.includes(type)) {
      throw new UnknownEffectType(
        `the forbidden set names an effect outside the vocabulary: ${type}`,
      );
    }
  }
  return Object.freeze(effects.filter((entry) => forbidden.has(entry.type)));
}
