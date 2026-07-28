// Role: device evidence.
//
// Bound to CTR-043. The binding is derivable from the committed bytes rather
// than asserted here: the contract's fixture bundle lives at
// packages/contracts/device-evidence/v1/, the same name as this directory, and
// docs/architecture/interfaces.md describes CTR-043 as the secure-key, sign,
// user-authorization and device-evidence contract.
//
// The kernel refuses to build this simulator unless the closed route registry
// resolves CTR-043, so the role cannot come into existence for a disabled
// contract.

import { createSimulator } from '../runtime.mjs';

export const ROLE = 'device-evidence';
export const CONTRACT_IDS = Object.freeze(['CTR-043']);

// A device-evidence ceremony issues a fresh authorization challenge. It comes
// from the platform CSPRNG at the pinned width and is never recorded.
export const RUNTIME_MATERIAL_KINDS = Object.freeze(['CHALLENGE']);

export function createDeviceEvidenceSimulator({ registry, contracts, clock, minter }) {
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
