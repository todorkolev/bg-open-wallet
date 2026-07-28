// Role: authentic source.
//
// Bound to CTR-003. The contract's fixture bundle lives at
// packages/contracts/authentic-source/v1/, the same name as this directory, and
// its model declares the `source_lookup` state machine and the domain
// `authentic_source_decision`.
//
// The kernel refuses to build this simulator unless the closed route registry
// resolves CTR-003, so the role cannot come into existence for a disabled
// contract.

import { createSimulator } from '../runtime.mjs';

export const ROLE = 'authentic-source';
export const CONTRACT_IDS = Object.freeze(['CTR-003']);

// A lookup carries an opaque per-run correlation identifier and nothing that
// could identify a person; the personas this lab uses are synthetic committed
// bytes under a .test namespace.
export const RUNTIME_MATERIAL_KINDS = Object.freeze(['OPAQUE_ID']);

export function createAuthenticSourceSimulator({ registry, contracts, clock, minter }) {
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
