import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { Keycloak } from "../src/oidc.ts";
import { moduleConfig } from "../src/profile.ts";
import { claims, EPOCH } from "./support.ts";

const issuer = "https://iam.bg-open-wallet.test/realms/bgow-synthetic-full-workforce";
const config = moduleConfig("audit");
const login = { state: "state", nonce: "nonce", verifier: "verifier", locale: "en" } as const;
const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const foreign = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const jwk = { ...key.publicKey.export({ format: "jwk" }), kid: "workforce-realm-signer.fixture", alg: "ES256", use: "sig" };
const access = { ...claims("audit", ["AUDITOR"]), iss: issuer };
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

function token(payload: object, algorithm = "ES256", privateKey = key.privateKey,
    dsaEncoding: "der" | "ieee-p1363" = "ieee-p1363") {
  const input = `${encode({ alg: algorithm, kid: jwk.kid })}.${encode(payload)}`;
  return `${input}.${sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding }).toString("base64url")}`;
}

function exchange(accessToken = token(access), keys = [jwk], idToken = token({ ...access, nonce: login.nonce, typ: "ID" })) {
  const transport: typeof fetch = async input => String(input).endsWith("/certs")
    ? Response.json({ keys })
    : Response.json({ access_token: accessToken, id_token: idToken });
  return new Keycloak(issuer, config, () => EPOCH, transport).exchange("code", login);
}

test("accepts FULL workforce ES256 ID and access tokens with P-256 JWKS", async () => {
  const { identity, replayId } = await exchange();
  assert.equal(identity.module, "audit");
  assert.deepEqual(identity.roles, ["AUDITOR"]);
  assert.equal(replayId, access.jti);
});

for (const [label, candidate] of [
  ["foreign signing key", token(access, "ES256", foreign.privateKey)],
  ["algorithm substitution", token(access, "RS256")],
  ["DER signature", token(access, "ES256", key.privateKey, "der")],
  ["foreign issuer", token({ ...access, iss: "https://foreign.test" })],
  ["expired token", token({ ...access, exp: EPOCH })],
  ["future not-before", token({ ...access, nbf: EPOCH + 1 })],
] as const) {
  test(`refuses ES256 token with ${label}`, async () => {
    await assert.rejects(exchange(candidate), { message: "TOKEN_REFUSED" });
  });
}

test("refuses wrong curve, algorithm and duplicate P-256 keys", async () => {
  for (const keys of [[{ ...jwk, crv: "P-384" }], [{ ...jwk, alg: "RS256" }], [jwk, jwk]]) {
    await assert.rejects(exchange(undefined, keys), { message: "TOKEN_REFUSED" });
  }
});

test("ES256 tokens remain bound to module audience, MFA and roles", async () => {
  await assert.rejects(exchange(token({ ...access, aud: ["app-operator-incident"] })),
    { message: "MODULE_BINDING_REJECTED" });
  await assert.rejects(exchange(undefined, undefined, token({
    ...access, typ: "ID", nonce: login.nonce, aud: "app-operator-incident",
  })), { message: "MODULE_BINDING_REJECTED" });
  await assert.rejects(exchange(token({ ...access, operator_mfa: undefined })), { message: "MFA_MISSING" });
  await assert.rejects(exchange(token({ ...access, operator_roles: ["MAKER"] })), { message: "ROLE_REFUSED" });
});
