import { createHash, createPublicKey, randomBytes, verify, type JsonWebKey } from "node:crypto";
import { MFA_ACR, MFA_MAX_AGE, Refusal, allowsModule, isRole, object,
  type Identity, type Locale, type ModuleConfig } from "./profile.ts";

export const randomId = () => randomBytes(32).toString("base64url");
export type Clock = () => number;
export type Login = { state: string; nonce: string; verifier: string; locale: Locale };
type Claims = Record<string, unknown>;

const TIMEOUT = 5_000;
const MAX_RESPONSE = 512_000;

export async function readJson(response: Response): Promise<unknown> {
  const media = response.headers.get("content-type")?.split(";")[0];
  if (media !== "application/json" && !media?.endsWith("+json")) throw new Error("INVALID_PEER_MEDIA_TYPE");
  if (!response.body) throw new Error("EMPTY_PEER_RESPONSE");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE) throw new Error("PEER_RESPONSE_TOO_LARGE");
      chunks.push(value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally {
    await reader.cancel();
  }
}

export function httpsEndpoint(value: string): URL {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("HTTPS_ENDPOINT_REQUIRED");
  }
  return url;
}

function exactAudience(aud: unknown, expected: string): boolean {
  return aud === expected || Array.isArray(aud) && aud.length === 1 && aud[0] === expected;
}

function seconds(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) > 0;
}

export function moduleIdentity(claims: Claims, token: string, config: ModuleConfig, now: number): Identity {
  if (!exactAudience(claims.aud, config.audience) || claims.azp !== config.audience) {
    throw new Refusal("MODULE_BINDING_REJECTED");
  }
  const scopes = typeof claims.scope === "string" ? claims.scope.split(" ") : [];
  if (!scopes.includes(config.scope) || scopes.some(scope => scope.startsWith("operator:") && scope !== config.scope) ||
      claims.operator_permission !== config.permission) {
    throw new Refusal("MODULE_BINDING_REJECTED");
  }

  if (!Array.isArray(claims.operator_roles) || !claims.operator_roles.every(isRole) ||
      new Set(claims.operator_roles).size !== claims.operator_roles.length) throw new Refusal("ROLE_REFUSED");
  if (!allowsModule(config.id, claims.operator_roles)) throw new Refusal("ROLE_REFUSED");

  if (claims.operator_mfa === undefined) throw new Refusal("MFA_MISSING");
  let mfa: Claims;
  try { mfa = object(claims.operator_mfa); } catch { throw new Refusal("MFA_FAILED"); }
  if (mfa.audience !== config.audience || mfa.scope !== config.scope) throw new Refusal("MFA_BINDING_REJECTED");
  if (mfa.result !== "VERIFIED" || claims.acr !== MFA_ACR || !seconds(claims.auth_time) ||
      !seconds(mfa.verified_at) || mfa.verified_at !== claims.auth_time || mfa.verified_at > now ||
      !seconds(mfa.expires_at) || mfa.expires_at <= mfa.verified_at) {
    throw new Refusal("MFA_FAILED");
  }
  if (mfa.expires_at <= now) throw new Refusal("MFA_EXPIRED");
  const freshUntil = mfa.verified_at + MFA_MAX_AGE;
  if (freshUntil <= now) throw new Refusal("MFA_STALE");
  if (!seconds(claims.exp) || claims.exp <= now || typeof claims.sub !== "string" || !claims.sub) {
    throw new Refusal("SESSION_REFUSED", 401);
  }
  const expiresAt = Math.min(claims.exp, mfa.expires_at, freshUntil);
  const expiryReason = claims.exp === expiresAt ? "SESSION_EXPIRED" : mfa.expires_at === expiresAt ? "MFA_EXPIRED" : "MFA_STALE";
  return { module: config.id, subject: claims.sub, roles: claims.operator_roles, expiresAt, expiryReason, token };
}

export interface Oidc {
  authorization(login: Login): string;
  exchange(code: string, login: Login): Promise<{
    identity: Identity;
    replayId: string;
  }>;
}

export class Keycloak implements Oidc {
  readonly #issuer: string;
  readonly #base: string;
  readonly #callback: string;
  readonly #config: ModuleConfig;
  readonly #clock: Clock;
  readonly #transport: typeof fetch;

  constructor(issuer: string, config: ModuleConfig, clock: Clock, transport = fetch) {
    this.#config = config;
    this.#clock = clock;
    this.#transport = transport;
    this.#issuer = httpsEndpoint(issuer).href.replace(/\/$/, "");
    this.#base = `${this.#issuer}/protocol/openid-connect`;
    this.#callback = `${config.origin}${config.path}/callback`;
  }

  authorization(login: Login): string {
    const url = new URL(`${this.#base}/auth`);
    url.search = new URLSearchParams({
      client_id: this.#config.audience, redirect_uri: this.#callback, response_type: "code",
      scope: `openid ${this.#config.scope}`, state: login.state, nonce: login.nonce,
      code_challenge_method: "S256", code_challenge: createHash("sha256").update(login.verifier).digest("base64url"),
      prompt: "login", max_age: "0", acr_values: MFA_ACR, kc_locale: login.locale,
      claims: JSON.stringify({ id_token: { acr: { essential: true, values: [MFA_ACR] } } }),
    }).toString();
    return url.href;
  }

  async #request(path: string, init: RequestInit = {}): Promise<Claims> {
    try {
      const response = await this.#transport(`${this.#base}/${path}`, {
        ...init, redirect: "error", cache: "no-store", signal: AbortSignal.timeout(TIMEOUT),
      });
      if (!response.ok) {
        await response.body?.cancel();
        if (path === "token" && response.status === 400) throw new Refusal("LOGIN_REFUSED", 401);
        throw new Error("OIDC_ENDPOINT_UNAVAILABLE");
      }
      return object(await readJson(response));
    } catch (error) {
      if (error instanceof Refusal && error.code === "LOGIN_REFUSED") throw error;
      throw new Refusal("IAM_UNAVAILABLE", 503);
    }
  }

  #verify(token: unknown, keys: unknown[], kind: "Bearer" | "ID"): Claims {
    try {
      if (typeof token !== "string" || token.length > 24_000) throw new Error();
      const parts = token.split(".");
      if (parts.length !== 3 || parts.some(part => !/^[A-Za-z0-9_-]+$/.test(part))) throw new Error();
      const decode = (part: string) => object(JSON.parse(Buffer.from(part, "base64url").toString("utf8")));
      const header = decode(parts[0]);
      if ((header.alg !== "RS256" && header.alg !== "ES256") ||
          typeof header.kid !== "string" || !header.kid || header.crit !== undefined) throw new Error();
      const ec = header.alg === "ES256";
      const matching = keys.map(object).filter(key => key.kid === header.kid &&
        (ec ? key.kty === "EC" && key.crv === "P-256" : key.kty === "RSA") &&
        (key.use === undefined || key.use === "sig") &&
        (key.alg === undefined || key.alg === header.alg));
      if (matching.length !== 1) throw new Error();
      const key = createPublicKey({ key: matching[0] as JsonWebKey, format: "jwk" });
      const signature = Buffer.from(parts[2], "base64url");
      if (signature.toString("base64url") !== parts[2] || ec && signature.length !== 64) throw new Error();
      const input = Buffer.from(`${parts[0]}.${parts[1]}`);
      const valid = ec
        ? verify("sha256", input, { key, dsaEncoding: "ieee-p1363" }, signature)
        : verify("RSA-SHA256", input, key, signature);
      if (!valid) throw new Error();
      const claims = decode(parts[1]);
      const now = this.#clock();
      if (claims.iss !== this.#issuer || claims.typ !== kind || typeof claims.sub !== "string" || !claims.sub ||
          !seconds(claims.exp) || claims.exp <= now || !seconds(claims.iat) || claims.iat > now ||
          claims.nbf !== undefined && (!seconds(claims.nbf) || claims.nbf > now)) throw new Error();
      return claims;
    } catch {
      throw new Refusal("TOKEN_REFUSED", 401);
    }
  }

  async exchange(code: string, login: Login): ReturnType<Oidc["exchange"]> {
    const tokens = await this.#request("token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code", code, client_id: this.#config.audience,
        code_verifier: login.verifier, redirect_uri: this.#callback,
      }),
    });
    const { keys } = await this.#request("certs");
    if (!Array.isArray(keys)) throw new Refusal("IAM_UNAVAILABLE", 503);
    const id = this.#verify(tokens.id_token, keys, "ID");
    const access = this.#verify(tokens.access_token, keys, "Bearer");
    if (!exactAudience(id.aud, this.#config.audience) || id.azp !== this.#config.audience) {
      throw new Refusal("MODULE_BINDING_REJECTED");
    }
    if (id.nonce !== login.nonce || id.sub !== access.sub || typeof access.jti !== "string" ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(access.jti)) throw new Refusal("TOKEN_REFUSED", 401);
    const identity = moduleIdentity(access, tokens.access_token as string, this.#config, this.#clock());
    return { identity, replayId: access.jti };
  }
}
