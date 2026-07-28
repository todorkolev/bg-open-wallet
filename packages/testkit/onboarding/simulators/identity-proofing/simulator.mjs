// Role: identity proofing.
//
// Bound to CTR-029 and CTR-004, the only role here that binds two contracts.
// Their fixture bundles live at packages/contracts/identity-proofing-provider/
// v1/ and packages/contracts/identity-proofing-result/v1/, and their models
// carry the `provider_session` and `proofing_transaction` state machines: the
// provider ceremony runs first and the proofing outcome follows it.
//
// The kernel refuses to build this simulator unless the closed route registry
// resolves BOTH, so the role cannot come into existence for a disabled
// contract.

import { createSimulator } from '../runtime.mjs';

export const ROLE = 'identity-proofing';
// Ordered as the ceremony runs: the provider session precedes its outcome.
export const CONTRACT_IDS = Object.freeze(['CTR-029', 'CTR-004']);

// The provider session identifier is opaque and per-run.
export const RUNTIME_MATERIAL_KINDS = Object.freeze(['OPAQUE_ID']);

export function createIdentityProofingSimulator({ registry, contracts, clock, minter }) {
  const simulator = createSimulator({
    role: ROLE,
    contractIds: CONTRACT_IDS,
    registry,
    contracts,
    clock,
  });
  for (const kind of RUNTIME_MATERIAL_KINDS) minter.mint(kind);
  return simulator;
}
