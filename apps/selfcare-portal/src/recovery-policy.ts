import { HOLDER_LIFECYCLE_PROFILE } from "./profile.ts";

export const EXTERNAL_RECOVERY_FACTORS = Object.freeze(["SMS", "EMAIL", "STATIC_CODE", "LOST_UNIT"] as const);
export type ExternalRecoveryFactor = (typeof EXTERNAL_RECOVERY_FACTORS)[number];
export type ActivationKind = (typeof HOLDER_LIFECYCLE_PROFILE.activationKinds)[number];

export interface RecoveryRequest {
  readonly activationKind: ActivationKind;
  readonly factors: readonly ExternalRecoveryFactor[];
  readonly lostUnitOverlap: boolean;
  readonly lostUnitPrerequisite?: string;
}

export interface RecoveryDecision {
  readonly result: "AUTHORIZED";
  readonly activationKind: ActivationKind;
  readonly privateKeyRestore: "PROHIBITED";
}

function exactFactors(factors: readonly ExternalRecoveryFactor[]): void {
  if (!Array.isArray(factors) || factors.some((factor) => !EXTERNAL_RECOVERY_FACTORS.includes(factor))) {
    throw new Error("RECOVERY_FACTOR_REJECTED");
  }
  if (new Set(factors).size !== factors.length) throw new Error("RECOVERY_FACTOR_REJECTED");
}

export function authorizeRecovery(request: RecoveryRequest, hasValidIndependentWebAuthn: boolean): RecoveryDecision {
  if (!HOLDER_LIFECYCLE_PROFILE.activationKinds.includes(request.activationKind)) {
    throw new Error("RECOVERY_KIND_REJECTED");
  }
  exactFactors(request.factors);
  if (!hasValidIndependentWebAuthn) throw new Error("RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED");
  if (request.activationKind === "LOST_UNIT_REPLACEMENT") {
    if (request.lostUnitPrerequisite !== HOLDER_LIFECYCLE_PROFILE.lostUnitPrerequisite) {
      throw new Error("RECOVERY_TERMINAL_PREREQUISITE_REQUIRED");
    }
    if (request.lostUnitOverlap) throw new Error("RECOVERY_UNIT_OVERLAP_PROHIBITED");
  } else if (request.lostUnitOverlap || request.lostUnitPrerequisite !== undefined) {
    throw new Error("RECOVERY_LIFECYCLE_BINDING_REJECTED");
  }
  return Object.freeze({
    result: "AUTHORIZED",
    activationKind: request.activationKind,
    privateKeyRestore: "PROHIBITED",
  });
}
