import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { readFileSync, writeFileSync, chmodSync } from "node:fs";

const realmPath = new URL(".runtime/workforce-realm.json", import.meta.url);
const realm = JSON.parse(readFileSync(realmPath, "utf8"));
// The demo uses Keycloak's own ES256 key with the repository's MFA gate and claims mapper.
realm.components["org.keycloak.keys.KeyProvider"] = [{
  name: "demo workforce ES256",
  providerId: "ecdsa-generated",
  config: { ecdsaEllipticCurveKey: ["P-256"], priority: ["100"] },
}];

for (const client of realm.clients) {
  const module = client.clientId.slice("app-operator-".length);
  client.redirectUris = [new URL(`/auth/${module}/callback`, client.webOrigins[0]).href];
  client.protocolMappers.push({
    name: "demo operator access-token profile",
    protocol: "openid-connect",
    protocolMapper: "bgow-demo-portal-token-profile",
    config: { "access.token.claim": "true" },
  });
}

const credentials = [];
const approvalPins = {};
const registrars = {};
const users = [
  ["auditor", "AUDITOR"], ["maker", "MAKER"], ["checker", "CHECKER"],
  ["key-custodian", "KEY_CUSTODIAN"], ["registrar", "REGISTRAR", "MAKER"], ["registrar-checker", "REGISTRAR", "CHECKER"],
];
realm.users = users.map(([username, role, side]) => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x, y } = publicKey.export({ format: "jwk" });
  const credentialId = randomBytes(32);
  // CBOR encoding of the COSE P-256 ES256 public key for Keycloak's credential store.
  const cosePublicKey = Buffer.concat([
    Buffer.from("a5010203262001215820", "hex"), Buffer.from(x, "base64url"),
    Buffer.from("225820", "hex"), Buffer.from(y, "base64url"),
  ]);
  const password = randomBytes(32).toString("base64url");
  const id = randomUUID();
  const approval = generateKeyPairSync("ec", { namedCurve: "P-256" });
  if (side) registrars[side] = id;
  approvalPins[id] = approval.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  credentials.push({
    username, password, id, credentialId: credentialId.toString("base64url"),
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }),
    approvalPrivateKey: approval.privateKey.export({ format: "pem", type: "pkcs8" }),
  });
  return {
    id, username, firstName: "Synthetic", lastName: username, email: `${username}@bg-open-wallet.test`,
    emailVerified: true, enabled: true, realmRoles: [role],
    ...(side ? { attributes: { "bgow-registrar-side": [side] } } : {}),
    credentials: [
      { type: "password", value: password, temporary: false },
      {
        type: "webauthn", userLabel: "Synthetic smoke authenticator", createdDate: Date.now(), secretData: "{}",
        credentialData: JSON.stringify({
          aaguid: "00000000-0000-0000-0000-000000000000", credentialId: credentialId.toString("base64"),
          counter: 0, credentialPublicKey: cosePublicKey.toString("base64url"), attestationStatementFormat: "none",
          transports: ["internal"],
        }),
      },
    ],
  };
});
writeFileSync(new URL(".runtime/workforce-credentials.json", import.meta.url), JSON.stringify(credentials), { mode: 0o600 });
writeFileSync(new URL(".runtime/material/operator-approval-keys.json", import.meta.url), JSON.stringify({ keys: approvalPins, registrars }), { mode: 0o644 });
const realmMode = typeof process.getuid === "function" && process.getuid() === 1000 ? 0o600 : 0o640;
writeFileSync(realmPath, JSON.stringify(realm), { mode: realmMode });
chmodSync(realmPath, realmMode); // Readable only by owner (and container GID if different UID); removed after import.
