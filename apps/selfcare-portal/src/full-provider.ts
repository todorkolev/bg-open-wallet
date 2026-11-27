import { WEBAUTHN_PROFILE } from "./profile.ts";

export const FULL_OVERLAY = "SYNTHETIC_FULL_V1";
const origin = WEBAUTHN_PROFILE.allowedOrigins[0];

export const FULL_OPERATIONS = [
  "enrollment/start", "enrollment/complete", "enrollment/cancel",
  "auth/start", "auth/complete", "units", "lifecycle/start", "lifecycle/complete",
  "activation/start", "activation/complete",
] as const;

export interface FullProvider {
  request(operation: (typeof FULL_OPERATIONS)[number], value: Record<string, unknown>, headers: {
    authorization?: string;
    csrf?: string;
  }): Promise<{ status: number; value: unknown }>;
}

export function fullProvider(overlay: string | undefined, endpoint: string | undefined): FullProvider | undefined {
  if (overlay !== FULL_OVERLAY) return undefined;
  if (!endpoint) throw new Error("Wallet Provider URL is required for SYNTHETIC_FULL_V1");
  const url = new URL(endpoint);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Invalid Wallet Provider URL");
  }

  return {
    async request(operation, value, { authorization, csrf }) {
      try {
        const headers = new Headers({ "content-type": "application/json", origin });
        if (authorization !== undefined) headers.set("authorization", authorization);
        if (csrf !== undefined) headers.set("x-csrf-token", csrf);
        const response = await fetch(new URL("/v1/selfcare/" + operation, url), {
          method: "POST",
          headers,
          body: JSON.stringify(value),
          redirect: "error",
          signal: AbortSignal.timeout(5_000),
        });
        if (response.status === 200 || response.status === 400) {
          return { status: response.status, value: await response.json() };
        }
      } catch {
        // A transport failure cannot establish whether the provider committed the operation.
      }
      return { status: 503, value: { error: "AUTHORITY_UNAVAILABLE" } };
    },
  };
}
