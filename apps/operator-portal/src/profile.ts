export const ROLES = ["MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR", "REGISTRAR"] as const;
export type Role = (typeof ROLES)[number];
export type Module = keyof typeof MODULES;
export type Locale = "bg" | "en";
export type Identity = {
  module: Module;
  subject: string;
  roles: readonly Role[];
  expiresAt: number;
  expiryReason: "MFA_EXPIRED" | "MFA_STALE" | "SESSION_EXPIRED";
  token: string;
};
export type ModuleConfig = {
  id: Module;
  origin: string;
  path: string;
  audience: string;
  scope: string;
  permission: string;
  cookie: string;
};

export const MODULES = {
  audit: { host: "audit", permission: "audit.read" },
  "rp-registrar": { host: "rp-registrar", permission: "rp.lifecycle" },
  "provider-registrar": { host: "provider-registrar", permission: "provider.lifecycle" },
  incident: { host: "incident-review", permission: "incident.review" },
  approval: { host: "approval", permission: "privileged.approval" },
} as const;

export const SESSION_TTL = 900;
export const MFA_MAX_AGE = 300;
export const MFA_ACR = "urn:bg-open-wallet:synthetic:phishing-resistant";

export function moduleConfig(id: Module): ModuleConfig {
  const module = MODULES[id];
  return {
    id, origin: `https://${module.host}.operator.bg-open-wallet.test`, path: `/modules/${id}`,
    audience: `app-operator-${id}`, scope: `operator:${id}`, permission: module.permission,
    cookie: `__Host-operator-${id}`,
  };
}

export class Refusal extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status = 403) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

export function object(input: unknown): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) throw new Refusal("INVALID_INPUT", 400);
  return input as Record<string, unknown>;
}

export function isRole(input: unknown): input is Role {
  return ROLES.some(role => role === input);
}

export function allowsModule(id: Module, roles: readonly Role[]): boolean {
  const has = (role: Role) => roles.includes(role);
  if (has("AUDITOR")) return id === "audit" && roles.length === 1;
  if (id === "audit" || has("MAKER") && has("CHECKER")) return false;
  if (has("KEY_CUSTODIAN")) return roles.length === 1 && id === "approval";
  if (id === "rp-registrar" || id === "provider-registrar") {
    return has("REGISTRAR") && (has("MAKER") || has("CHECKER"));
  }
  return roles.length === 1 && (has("MAKER") || has("CHECKER"));
}
