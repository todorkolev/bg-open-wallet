// Role: holder authentication and recovery.
//
// Bound to CTR-024. docs/architecture/interfaces.md describes CTR-024 as
// independent WebAuthn holder authentication, recovery-method lifecycle,
// single-unit inventory, lost-device hold and one-for-one successor initiation,
// and its contract model carries the `holder_authentication` state machine this
// role drives.
//
// The kernel refuses to build this simulator unless the closed route registry
// resolves CTR-024, so the role cannot come into existence for a disabled
// contract.

import { createSimulator } from '../runtime.mjs';

export const ROLE = 'holder-auth';
export const CONTRACT_IDS = Object.freeze(['CTR-024']);

// The one-time WebAuthn challenge CTR-024 requires, plus the opaque account
// identifier DEC-029 fixes at 128 bits. Both are unseeded and unrecorded.
export const RUNTIME_MATERIAL_KINDS = Object.freeze(['CHALLENGE', 'OPAQUE_ID']);

export function createHolderAuthSimulator({ registry, contracts, clock, minter }) {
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
