// The handlers the lab actually has, kept out of `registry.mjs` so that the
// registry stays a pure function of the readiness ledger and control plan bytes
// with no import that could reach an evaluator, a simulator or a socket.
//
// These are deliberately the lab's own behaviour and not a stand-in for service
// admission logic. Every services and adapters root is an empty skeleton at
// this gate, so a harness that claimed to reach admission logic would be
// reaching code written by this same candidate; the plan does not carry that
// obligation forward and neither does this file.
//
// A READY contract route hands the submitted bytes to the semantic evaluator -
// the same evaluator the corpus run uses, receiving the same four things and no
// case identity - and records the one effect the lab genuinely produces: an
// accepted submission yields a result row, which is a SUCCESS_ARTIFACT in the
// control plan's vocabulary. That matters for AC#2 evidence quality: the
// observer is exercised on the active lane by ordinary operation, so the empty
// journals on the disabled lane are a contrast rather than an instrument that
// never fires anywhere outside a control.
//
// An open control route resolves to the control's declared execution bindings -
// the names the control plan requires a result to bind at implementation
// execution. A DISABLED_GATE control has no entry, so there is no surface
// through which evidence for it could be produced at all.

import { createEvaluationState, evaluateSubmission } from '../evaluator/evaluator.mjs';

export function contractRouteHandler(ledgerRow) {
  const contractId = ledgerRow.contract_id;
  return function handleContractSubmission(invocation, journal) {
    const { bytes, selector, schemas, model } = invocation;
    const state = invocation.state ?? createEvaluationState();
    const verdict = evaluateSubmission({ bytes, selector, schemas, model }, state);
    if (verdict.verdict === 'ACCEPT') {
      journal.record('SUCCESS_ARTIFACT', `${contractId} accepted submission result row`);
    }
    return Object.freeze({
      contract_id: contractId,
      validation: verdict.verdict,
      layer: verdict.layer,
      code: verdict.code,
    });
  };
}

export function controlRouteHandler(controlRow) {
  const controlId = controlRow.control_id;
  const bindings = Object.freeze(
    [
      ...(controlRow.executable_oracle?.binding_requirements
        ?.required_at_implementation_execution ?? []),
    ].sort(),
  );
  return function handleControlEvidenceSurface() {
    return Object.freeze({
      control_id: controlId,
      disposition: controlRow.disposition,
      required_at_implementation_execution: bindings,
    });
  };
}

export const LAB_ROUTE_HANDLERS = Object.freeze({
  contract: contractRouteHandler,
  control: controlRouteHandler,
});
