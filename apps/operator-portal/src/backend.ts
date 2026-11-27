import { httpsEndpoint, readJson } from "./oidc.ts";
import { Refusal, allowsModule, object, type Identity, type Module } from "./profile.ts";

export const AUDIT_EVENTS = ["ACCESS_CHECKED", "OPERATION_REQUESTED", "OPERATION_DECIDED", "OPERATION_EXECUTED"] as const;
export const AUDIT_OUTCOMES = ["ALLOWED", "REFUSED", "PENDING", "FAILED", "COMMITTED"] as const;
export const PROVIDER_CATEGORIES = [
  "WRP_REGISTRAR", "WALLET_PROVIDER", "PID_PROVIDER", "RP_ACCESS_CA", "DEMO_ISSUER", "QTSP", "QEAA",
] as const;
export const ACTIONS = {
  audit: [],
  "rp-registrar": ["REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP", "APPROVE_CHANGE"],
  "provider-registrar": ["REGISTER_PROVIDER", "PUBLISH_SNAPSHOT", "APPROVE_CHANGE"],
  incident: ["TRIAGE", "CONTAIN", "REQUEST_REVOCATION_NOTICE", "APPROVE_CHANGE"],
  approval: ["REQUEST_RELEASE", "REQUEST_CATALOGUE_CHANGE", "REQUEST_KEY_ACTION", "APPROVE_CHANGE"],
} as const;
export type Action = (typeof ACTIONS)[Module][number];
export type Filter = { event?: string; outcome?: string };
export type Row = Record<string, string | number>;
export type Table = { kind: string; fields: readonly string[]; rows: readonly Row[] };
export type Receipt = { state: "PENDING" | "FAILED" | "COMMITTED"; reference?: string; auditReference?: string; reason?: string; };
export type Command = {
  action: Action;
  reference: string;
  version: number;
  approval: string;
  category?: string;
  digest?: string;
  purpose?: string;
  expiresAt?: string;
};
type Validator = (input: unknown) => input is string | number;

const identifier = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{2,95}$/.test(value);
const digest = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const hopId = (value: unknown): value is string => typeof value === "string" && /^hop_[a-f0-9]{32}$/.test(value);
const version = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const time = (value: unknown): value is string => typeof value === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) && Number.isFinite(Date.parse(value));
const oneOf = (...options: string[]) => (value: unknown): value is string =>
  typeof value === "string" && options.includes(value);
const phase = oneOf("PENDING", "FAILED", "COMMITTED");
const purposes = ["INCIDENT_RESPONSE", "KEY_LIFECYCLE", "SYNTHETIC_RELEASE", "CATALOGUE_UPDATE"] as const;
export const PURPOSES = purposes;

const AUDIT = { hopId, occurredAt: time, event: oneOf(...AUDIT_EVENTS), outcome: oneOf(...AUDIT_OUTCOMES) };
const RP = { reference: identifier, version, status: oneOf("REGISTERED", "SUSPENDED", "CANCELLED"),
  admission: oneOf("ADMITTED", "RP_REVOKED", "PENDING") };
const PROVIDER = { reference: identifier, version, category: oneOf(...PROVIDER_CATEGORIES),
  status: oneOf("APPLICATION_PENDING", "REGISTERED", "SUSPENDED", "WITHDRAWN", "REFUSED"),
  transport: oneOf("NOT_ELIGIBLE", "NOT_SENT", "PENDING", "RECEIVED", "REJECTED", "UNKNOWN"),
  publication: oneOf("NOT_PUBLISHED", "PENDING", "PUBLISHED", "WITHDRAWN") };
const CATALOGUE = { reference: identifier, version, releaseDigest: digest, snapshotDigest: digest,
  provenance: oneOf("RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE", "SYNTHETIC_PROVIDER_PROJECTION"),
  trust: oneOf("SYNTHETIC_ALLOWLISTED", "EXPERIMENTAL", "WITHDRAWN"),
  qualification: oneOf("NOT_APPLICABLE_SYNTHETIC", "NOT_QUALIFIED") };
const INCIDENT = { reference: identifier, version, finding: oneOf("REPORTED", "CONFIRMED", "DISMISSED"),
  assessment: oneOf("UNDETERMINED", "AFFECTED", "NOT_AFFECTED"),
  decision: oneOf("DECISION_PENDING", "CONTAIN", "REVOKE", "NO_ACTION"),
  approval: phase, execution: phase,
  dispatch: oneOf("NOT_SENT", "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED"),
  deadline: time };
const CHANGE = { reference: identifier, version, action: oneOf(...Object.values(ACTIONS).flat()),
  purpose: oneOf(...purposes), changeDigest: digest, expiresAt: time, state: phase };

const VIEWS = {
  audit: { events: AUDIT },
  "rp-registrar": { relyingParties: RP, changes: CHANGE },
  "provider-registrar": { providers: PROVIDER, catalogue: CATALOGUE, changes: CHANGE },
  incident: { incidents: INCIDENT, changes: CHANGE },
  approval: { changes: CHANGE },
};

type View = Record<string, Record<string, Validator>>;

function table(kind: string, data: unknown, schema: Record<string, Validator>): Table {
  const fields = Object.keys(schema);
  if (!Array.isArray(data) || data.length > 200) throw new Error("INVALID_READ_MODEL");
  const rows = data.map(input => {
    const record = object(input);
    // The peer can add fields. Only positively validated, module-local fields leave this boundary.
    return Object.fromEntries(fields.map(field => {
      const value = record[field];
      if (!schema[field](value)) throw new Error("INVALID_READ_MODEL");
      return [field, value];
    }));
  });
  return { kind, fields, rows };
}

export function parseFilter(query: URLSearchParams, id: Module): Filter {
  const result: Filter = {};
  for (const [key, values] of [["event", AUDIT_EVENTS], ["outcome", AUDIT_OUTCOMES]] as const) {
    const value = query.get(key);
    if (value === null || value === "") continue;
    if (id !== "audit" || query.getAll(key).length !== 1 || !oneOf(...values)(value)) {
      throw new Refusal("INVALID_INPUT", 400);
    }
    result[key] = value;
  }
  if ([...query.keys()].some(key => !["lang", "event", "outcome"].includes(key))) throw new Refusal("INVALID_INPUT", 400);
  return result;
}

export function parseCommand(form: URLSearchParams, id: Module, roles: Identity["roles"]): Command {
  const action = form.get("action");
  if (!oneOf(...ACTIONS[id])(action)) throw new Refusal("ACTION_REFUSED");
  if (!roles.includes(action === "APPROVE_CHANGE" ? "CHECKER" : "MAKER")) throw new Refusal("ACTION_REFUSED");
  const reference = form.get("reference");
  const rawVersion = form.get("version");
  const approval = form.get("approval");
  const category = form.get("category");
  const snapshot = form.get("digest");
  const purpose = form.get("purpose");
  const expiresAt = form.get("expiresAt");
  const expected = ["csrf", "action", "reference", "version", "approval"];
  const command: Partial<Command> = {};

  if (action === "REGISTER_PROVIDER") {
    expected.push("category");
    if (!oneOf(...PROVIDER_CATEGORIES)(category)) throw new Refusal("INVALID_INPUT", 400);
    command.category = category;
  }
  if (id === "approval" && action !== "APPROVE_CHANGE" || action === "PUBLISH_SNAPSHOT") {
    expected.push("digest", "purpose", "expiresAt");
    if (!digest(snapshot) || !oneOf(...purposes)(purpose) || !time(expiresAt)) throw new Refusal("INVALID_INPUT", 400);
    Object.assign(command, { digest: snapshot, purpose, expiresAt });
  }

  if (form.size !== expected.length || expected.some(key => form.getAll(key).length !== 1) ||
      !identifier(reference) || rawVersion === null || !/^(0|[1-9]\d{0,15})$/.test(rawVersion) ||
      !version(Number(rawVersion)) || !approval || approval.length > 8_192 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(approval)) {
    throw new Refusal("INVALID_INPUT", 400);
  }
  return { action: action as Action, reference, version: Number(rawVersion), approval, ...command };
}

export const PEER_REFUSALS = [
  "APPROVAL_REQUIRED", "MISSING_APPROVAL", "INVALID_APPROVAL", "APPROVAL_ROLE_CONFLATION",
  "SAME_PRINCIPAL", "SAME_KEY", "APPROVAL_REPLAYED", "APPROVAL_EXPIRED", "STALE_VERSION",
  "IDEMPOTENCY_CONFLICT", "AUTHORITY_REQUIRED", "BREAK_GLASS_EXPIRED", "ROLE_CONFLICT",
  "PACKAGE_REJECTED", "RECEIVER_OUTCOME_UNKNOWN", "LOCAL_DISCOVERY_ONLY", "CATEGORY_NOT_ELIGIBLE",
  "CATALOGUE_SNAPSHOT_UNAVAILABLE", "CATALOGUE_SNAPSHOT_STALE", "CATALOGUE_SNAPSHOT_ROLLBACK",
  "MODULE_BINDING_REJECTED", "MFA_MISSING", "MFA_FAILED", "MFA_EXPIRED", "MFA_STALE", "MFA_BINDING_REJECTED",
  "RP_REVOKED", "BACKEND_UNAVAILABLE",
] as const;

export class ModuleBackend {
  readonly #endpoint: URL;
  readonly #module: Module;
  readonly #transport: typeof fetch;
  readonly #clock: () => number;

  constructor(id: Module, endpoint: string, transport = fetch, clock = () => Math.floor(Date.now() / 1000)) {
    this.#transport = transport;
    this.#clock = clock;
    this.#module = id;
    this.#endpoint = httpsEndpoint(endpoint);
    if (this.#endpoint.pathname !== "/") throw new Error("ORIGIN_REQUIRED");
  }

  async #request(path: string, identity: Identity, end: AbortSignal, init: RequestInit = {}) {
    const response = await this.#transport(new URL(path, this.#endpoint), {
      ...init, redirect: "error", cache: "no-store", signal: AbortSignal.any([end, AbortSignal.timeout(5_000)]),
      headers: { accept: "application/json", authorization: `Bearer ${identity.token}`, ...init.headers },
    });
    if (response.status >= 500) {
      await response.body?.cancel();
      throw new Error("BACKEND_UNAVAILABLE");
    }
    return { status: response.status, result: object(await readJson(response)) };
  }

  #authorize(identity: Identity, end: AbortSignal) {
    if (identity.module !== this.#module) throw new Refusal("MODULE_BINDING_REJECTED");
    if (!allowsModule(this.#module, identity.roles)) throw new Refusal("ROLE_REFUSED");
    if (identity.expiresAt <= this.#clock()) throw new Refusal(identity.expiryReason, 401);
    if (end.aborted) throw new Refusal("SESSION_REFUSED", 401);
  }

  async read(identity: Identity, filter: Filter, end: AbortSignal): Promise<Table[]> {
    this.#authorize(identity, end);
    try {
      const params = new URLSearchParams(filter).toString();
      const { status, result } = await this.#request(`/v1/operator/${this.#module}${params ? `?${params}` : ""}`, identity, end);
      if (status !== 200) throw new Refusal("READ_REFUSED");
      const views: View = VIEWS[this.#module];
      return Object.entries(views).map(([key, schema]) => table(key, result[key], key === "changes"
        ? { ...schema, action: oneOf(...ACTIONS[this.#module]) }
        : schema));
    } catch (error) {
      if (error instanceof Refusal && error.code === "READ_REFUSED") throw error;
      throw new Refusal("BACKEND_UNAVAILABLE", 503);
    }
  }

  async submit(identity: Identity, command: Command, end: AbortSignal): Promise<Receipt> {
    if (identity.roles.includes("AUDITOR")) throw new Refusal("AUDITOR_WRITE_DENIED");
    this.#authorize(identity, end);
    if (!oneOf(...ACTIONS[this.#module])(command.action) ||
        !identity.roles.includes(command.action === "APPROVE_CHANGE" ? "CHECKER" : "MAKER")) {
      throw new Refusal("ACTION_REFUSED");
    }
    try {
      const { status, result } = await this.#request(`/v1/operator/${this.#module}/changes`, identity, end, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(command),
      });
      const { reference, reason, auditReference } = result;
      const knownReason = oneOf(...PEER_REFUSALS)(reason) ? reason : undefined;

      if (command.action === "APPROVE_CHANGE" && status === 200 && result.state === "COMMITTED" && identifier(reference) &&
          hopId(auditReference) && (reason === undefined || reason === "LOCAL_DISCOVERY_ONLY")) {
        return { state: "COMMITTED", reference, auditReference, reason: knownReason };
      }
      if (status === 202 && result.state === "PENDING" && identifier(reference) &&
          (reason === undefined || knownReason !== undefined && knownReason !== "LOCAL_DISCOVERY_ONLY")) {
        return { state: "PENDING", reference, reason: knownReason };
      }
      if (status >= 400 && status < 500) {
        return { state: "FAILED", reason: knownReason ?? "ACTION_REFUSED" };
      }
      return { state: "PENDING", reason: "RECEIVER_OUTCOME_UNKNOWN" };
    } catch {
      return { state: "PENDING", reason: "BACKEND_UNAVAILABLE" };
    }
  }
}
