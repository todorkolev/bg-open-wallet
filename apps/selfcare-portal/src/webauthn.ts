import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type JsonWebKey,
  type KeyObject,
} from "node:crypto";

import { WEBAUTHN_PROFILE } from "./profile.ts";

export interface WebAuthnCredential {
  readonly algorithm: -7;
  readonly credentialId: string;
  readonly curve: string;
  readonly discoverable: boolean;
  readonly independent: boolean;
  readonly publicKeyJwk: JsonWebKey;
}

export interface WebAuthnAssertion {
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly credentialId: string;
  readonly signature: string;
}

export interface CredentialResolver {
  resolve(accountReference: string, credentialId: string): WebAuthnCredential | undefined;
}

function decode(value: string, refusal: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error(refusal);
  return Buffer.from(value, "base64url");
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], refusal: string): void {
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...keys].sort())) throw new Error(refusal);
}

function object(value: unknown, refusal: string): Record<string, unknown> {
  if (value === null || Array.isArray(value) || typeof value !== "object") throw new Error(refusal);
  return value as Record<string, unknown>;
}

export function verifyWebAuthnAssertion(
  assertionValue: WebAuthnAssertion,
  expectedChallenge: string,
  credential: WebAuthnCredential,
): void {
  const assertion = object(assertionValue, "WEBAUTHN_ASSERTION_SHAPE_REJECTED") as unknown as WebAuthnAssertion;
  exactKeys(assertion as unknown as Record<string, unknown>, [
    "authenticatorData", "clientDataJSON", "credentialId", "signature",
  ], "WEBAUTHN_ASSERTION_SHAPE_REJECTED");
  if (credential.algorithm !== -7 || credential.curve !== WEBAUTHN_PROFILE.curve ||
      credential.publicKeyJwk.kty !== "EC" || credential.publicKeyJwk.crv !== WEBAUTHN_PROFILE.curve) {
    throw new Error("WEBAUTHN_ES256_P256_REQUIRED");
  }
  if (!credential.discoverable) throw new Error("WEBAUTHN_DISCOVERABLE_REQUIRED");
  if (!credential.independent) throw new Error("WEBAUTHN_INDEPENDENCE_REQUIRED");
  if (assertion.credentialId !== credential.credentialId) throw new Error("WEBAUTHN_CREDENTIAL_REJECTED");

  const clientBytes = decode(assertion.clientDataJSON, "WEBAUTHN_CLIENT_DATA_REJECTED");
  let client: Record<string, unknown>;
  try {
    client = object(JSON.parse(clientBytes.toString("utf8")), "WEBAUTHN_CLIENT_DATA_REJECTED");
  } catch {
    throw new Error("WEBAUTHN_CLIENT_DATA_REJECTED");
  }
  exactKeys(client, ["challenge", "crossOrigin", "origin", "type"], "WEBAUTHN_CLIENT_DATA_REJECTED");
  if (client.type !== "webauthn.get") throw new Error("WEBAUTHN_TYPE_REJECTED");
  if (client.challenge !== expectedChallenge) throw new Error("WEBAUTHN_CHALLENGE_REJECTED");
  if (client.origin !== WEBAUTHN_PROFILE.allowedOrigins[0] || client.crossOrigin !== false) {
    throw new Error("WEBAUTHN_ORIGIN_REJECTED");
  }

  const authenticatorData = decode(assertion.authenticatorData, "WEBAUTHN_AUTHENTICATOR_DATA_REJECTED");
  if (authenticatorData.length !== 37) throw new Error("WEBAUTHN_AUTHENTICATOR_DATA_REJECTED");
  const expectedRpHash = createHash("sha256").update(WEBAUTHN_PROFILE.rpId).digest();
  if (!authenticatorData.subarray(0, 32).equals(expectedRpHash)) throw new Error("WEBAUTHN_RP_ID_REJECTED");
  const flags = authenticatorData[32];
  if ((flags & 0x01) === 0 || (flags & 0x04) === 0) throw new Error("WEBAUTHN_USER_VERIFICATION_REQUIRED");
  const signed = Buffer.concat([authenticatorData, createHash("sha256").update(clientBytes).digest()]);
  const signature = decode(assertion.signature, "WEBAUTHN_SIGNATURE_REJECTED");
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: credential.publicKeyJwk, format: "jwk" });
  } catch {
    throw new Error("WEBAUTHN_ES256_P256_REQUIRED");
  }
  if (!verify("sha256", signed, publicKey, signature)) throw new Error("WEBAUTHN_SIGNATURE_REJECTED");
}

export class VirtualAuthenticator {
  readonly credential: WebAuthnCredential;
  readonly #privateKey: KeyObject;

  constructor(
    credentialId = "synthetic-independent-passkey",
    keyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
  ) {
    this.#privateKey = keyPair.privateKey;
    this.credential = Object.freeze({
      algorithm: -7,
      credentialId,
      curve: "P-256",
      discoverable: true,
      independent: true,
      publicKeyJwk: keyPair.publicKey.export({ format: "jwk" }),
    });
  }

  assertion(challenge: string, options: Readonly<{
    origin?: string;
    rpId?: string;
    userVerified?: boolean;
  }> = {}): WebAuthnAssertion {
    const origin = options.origin ?? WEBAUTHN_PROFILE.allowedOrigins[0];
    const rpId = options.rpId ?? WEBAUTHN_PROFILE.rpId;
    const clientDataJSON = Buffer.from(JSON.stringify({
      type: "webauthn.get", challenge, origin, crossOrigin: false,
    }));
    const authenticatorData = Buffer.alloc(37);
    createHash("sha256").update(rpId).digest().copy(authenticatorData, 0);
    authenticatorData[32] = options.userVerified === false ? 0x01 : 0x05;
    authenticatorData.writeUInt32BE(1, 33);
    const signed = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]);
    return Object.freeze({
      authenticatorData: authenticatorData.toString("base64url"),
      clientDataJSON: clientDataJSON.toString("base64url"),
      credentialId: this.credential.credentialId,
      signature: sign("sha256", signed, this.#privateKey).toString("base64url"),
    });
  }

  static fromPrivateJwk(credentialId: string, privateJwk: JsonWebKey): VirtualAuthenticator {
    const privateKey = createPrivateKey({ key: privateJwk, format: "jwk" });
    return new VirtualAuthenticator(credentialId, { privateKey, publicKey: createPublicKey(privateKey) });
  }
}
