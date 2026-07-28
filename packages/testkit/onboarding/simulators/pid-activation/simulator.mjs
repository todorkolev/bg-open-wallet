// Role: PID activation.
//
// Bound to CTR-002. docs/architecture/capabilities.md places PID activation,
// validity, revocation and status chaining under CAP-009 and names CTR-002 as
// its contract; the model carries the `pid_authorization`, `pid_format_subflow`,
// `pid_pair_activation` and `poa_grant` state machines.
//
// The kernel refuses to build this simulator unless the closed route registry
// resolves CTR-002, so the role cannot come into existence for a disabled
// contract.

import { createSimulator } from '../runtime.mjs';

export const ROLE = 'pid-activation';
export const CONTRACT_IDS = Object.freeze(['CTR-002']);

// The OAuth state for the authorization request and callback, and the
// target-issuer nonce CTR-002 requires each fresh one-use key attestation to
// bind. Both are unseeded OS CSPRNG at the pinned 256-bit width and neither is
// recorded anywhere.
export const RUNTIME_MATERIAL_KINDS = Object.freeze(['OAUTH_STATE', 'NONCE']);

export function createPidActivationSimulator({ registry, contracts, clock, minter }) {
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
