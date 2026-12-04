import assert from "node:assert/strict";
import { createHmac, createPrivateKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { canonicalize } from "../../packages/testkit/onboarding/oracle/evaluator/jcs.mjs";

const profileId = "onboarding-synthetic-v1";
const poaScope = "proof_of_age_replenishment";
const clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1";
const redirectUri = "https://wallet.bg-open-wallet.test/oauth2/android/callback";
const seconds = () => Math.floor(Date.now() / 1_000);
const opaque = (size = 16) => randomBytes(size).toString("base64url");
const ec = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = ({ publicKey }) => publicKey.export({ format: "jwk" });
const spki = ({ publicKey }) => publicKey.export({ format: "der", type: "spki" });
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");

function encodeRegistration(rpHash, credentialId, key) {
  const publicKey = jwk(key);
  const coseKey = Buffer.concat([
    Buffer.from("a5010203262001215820", "hex"), Buffer.from(publicKey.x, "base64url"),
    Buffer.from("225820", "hex"), Buffer.from(publicKey.y, "base64url"),
  ]);
  const authData = Buffer.concat([
    rpHash, Buffer.of(0x45), Buffer.alloc(4 + 16),
    Buffer.of(0, credentialId.length), credentialId, coseKey,
  ]);
  return Buffer.concat([
    Buffer.from("a363666d74646e6f6e656761747453746d74a068617574684461746158", "hex"),
    Buffer.of(authData.length), authData,
  ]);
}

function paddedBytes(inner) {
  const packet = randomBytes(65_536);
  packet.write("BGOWPAD1");
  packet.writeUInt32BE(inner.length, 8);
  inner.copy(packet, 12);
  return packet;
}

export async function issueLivePid({ runId, runtime, settings, url, call, form, post, json, status, internalRequest, compose, fixtureJws, sha256, waitForWalletStatus, beforeActivation }) {
  const pid = url("pid").origin;
  const path = (operation) => url("pid", `/openid4vci/${runId}/${operation}`);
  const oauth = (operation) => url("pid", `/oauth/${runId}/${operation}`);
  const thumbprint = (key) => sha256(canonicalize(jwk(key))).toString("base64url");
  const digest = (value) => sha256(value).toString("hex");
  const hostPrivateKey = (name) => createPrivateKey({
    key: runtime(`wallet-material/${name}.key`), format: "der", type: "pkcs8",
  });
  const adapter = hostPrivateKey("demo-device-evidence");
  const evidence = (value) => {
    const bytes = Buffer.from(canonicalize(value));
    return { device_evidence: b64(bytes), device_evidence_signature: b64(sign("sha256", bytes, adapter)) };
  };
  const wallet = (route, body, headers = {}) => internalRequest("svc-wp", route,
    Buffer.from(canonicalize(body)), { "content-type": "application/json", ...headers });
  const bootstrap = json(await wallet("/v1/bootstrap", {}));
  const selfcare = url("selfcare");
  const enrollPath = (operation) => new URL(`/api/selfcare/enrollment/${operation}`, selfcare);
  const enrollment = {
    attemptId: bootstrap.attempt_id, accountReference: bootstrap.account_handle, bindingSecret: bootstrap.binding_secret,
  };
  const { challenge, confirmation, csrfToken } = json(await post(enrollPath("start"), enrollment, { origin: selfcare.origin }));
  const passkey = ec();
  const credentialId = randomBytes(16);
  const rpHash = sha256(selfcare.hostname);
  const credential = b64(credentialId);
  const clientData = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: selfcare.origin, crossOrigin: false }));
  const confirmationData = clientData("webauthn.get", confirmation);
  const authData = Buffer.concat([rpHash, Buffer.of(0x05, 0, 0, 0, 1)]);
  const enrolled = json(await post(enrollPath("complete"), {
    accountReference: enrollment.accountReference, attemptId: enrollment.attemptId, challenge,
    credentialId: credential, clientDataJSON: b64(clientData("webauthn.create", challenge)),
    attestationObject: b64(encodeRegistration(rpHash, credentialId, passkey)),
    confirmationCredentialId: credential, confirmationClientDataJSON: b64(confirmationData),
    confirmationAuthenticatorData: b64(authData),
    confirmationSignature: b64(sign("sha256", Buffer.concat([authData, sha256(confirmationData)]), passkey.privateKey)),
  }, { origin: selfcare.origin, "X-CSRF-Token": csrfToken }));
  assert.equal(enrolled.state, "ENROLLED");

  const pop = ec();
  const unit = json(await wallet("/v1/bootstrap/activate", {
    attempt_id: bootstrap.attempt_id, binding_secret: bootstrap.binding_secret,
    ...evidence({
      assurance_claim: "NONE", lane: "SYNTHETIC_TEST", user_control: true,
      challenge: bootstrap.device_challenge, unit_handle: bootstrap.unit_handle,
      keys: [{ handle: "wallet-instance-pop", ...jwk(pop) }],
    }),
  }));
  assert.equal(unit.state, "OPERATIONAL");
  assert.equal(unit.unit_handle, bootstrap.unit_handle);
  assert.match(unit.session_token, /^[A-Za-z0-9_-]{43}$/);

  const issuanceProcess = opaque();
  async function attest(kind, holder) {
    const { c_nonce: nonce } = json(await call(path("nonce"), { method: "POST" }));
    const issuerNotice = {
      account_handle: unit.account_handle, unit_handle: unit.unit_handle, session_handle: unit.session_handle,
      issuance_kind: kind, issuer: pid, nonce, maximum_credential_valid_until: new Date(Date.now() + 30 * 86_400_000).toISOString(),
    };
    const timestamp = String(seconds());
    const mac = createHmac("sha256", Buffer.from(settings.BGOW_DEMO_ISSUER_CALLBACK_SECRET, "base64url"))
      .update(timestamp + "." + canonicalize(issuerNotice)).digest("base64url");
    json(await wallet("/internal/v1/issuer-nonces", issuerNotice, {
      "X-BGOW-Issuer-Timestamp": timestamp, "X-BGOW-Issuer-Signature": mac,
    }));
    const binding = {
      run_id: runId, unit_handle: unit.unit_handle, issuance_process_id: issuanceProcess, c_nonce: nonce,
    };
    const attestationInner = Buffer.from(canonicalize({
      c_nonce: nonce, credential_format: kind, issuance_process_id: issuanceProcess,
      profile_id: profileId, target_issuer: pid, ordered_target_public_keys: [jwk(holder)],
      ...evidence({
        ...binding, purpose: "bgow-ka-target-key-evidence-v1", issued_at: new Date().toISOString(),
        ordered_target_spki_sha256: digest(spki(holder)), key_storage: "iso_18045_high", user_authentication: "iso_18045_high",
      }),
    }));
    const attestationBody = paddedBytes(attestationInner);
    const authIssuedAt = seconds();
    const walletAttestationAuth = fixtureJws({ typ: "bgow-wallet-unit-authorization+jwt" }, {
      ath: b64(sha256(unit.session_token)),
      body_sha256: digest(attestationInner),
      exp: authIssuedAt + 60,
      htm: "POST",
      htu: `https://wallet-provider.bg-open-wallet.test/proof-of-age/v1/${runId}/wallet-attestations`,
      iat: authIssuedAt,
      jti: opaque(16),
    }, pop.privateKey);
    const response = status(await internalRequest("svc-wp", `/proof-of-age/v1/${runId}/wallet-attestations`, attestationBody, {
      host: "svc-wp:8080",
      "wallet-unit-authorization": walletAttestationAuth,
      "content-type": "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
      "content-encoding": "bgow-pad-v1",
      "accept-encoding": "bgow-pad-v1",
      "content-length": String(attestationBody.length),
      "cache-control": "no-store",
    }), 200);
    assert.equal(response.bytes.subarray(0, 8).toString(), "BGOWPAD1");
    const tokens = JSON.parse(response.bytes.subarray(12, 12 + response.bytes.readUInt32BE(8)));
    await waitForWalletStatus(tokens);
    return { nonce, ...tokens };
  }
  const mdoc = ec();
  const sd = ec();
  const ordinary = ec();
  const poa = ec();
  const mdocProof = await attest("PID_MDOC", mdoc);
  const wia = mdocProof.wia_compact_jwt;
  const popHeader = () => ({
    "OAuth-Client-Attestation": wia,
    "OAuth-Client-Attestation-PoP": fixtureJws({ typ: "oauth-client-attestation-pop+jwt" }, {
      aud: pid, iat: seconds(), iss: clientId, jti: opaque(),
    }, pop.privateKey),
  });
  const dpop = (endpoint, token) => fixtureJws({ typ: "dpop+jwt", jwk: jwk(ordinary) }, {
    htm: "POST", htu: endpoint.href, iat: seconds(), jti: opaque(),
    ...(token ? { ath: sha256(token).toString("base64url") } : {}),
  }, ordinary.privateKey);
  const poaDpop = (endpoint) => fixtureJws({
    typ: "application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt", jwk: jwk(poa),
  }, {
    aud: pid, client_id: clientId, htm: "POST", htu: endpoint.href, iat: seconds(), jti: opaque(),
    ordinary_transaction_dpop_jkt: thumbprint(ordinary), profile_id: profileId,
    proof_of_age_replenishment_dpop_jkt: thumbprint(poa), run_id: runId, scope: poaScope,
  }, poa.privateKey);
  const verifier = opaque(32);
  const state = opaque(32);
  const par = oauth("par");
  const parProof = poaDpop(par);
  const { request_uri: requestUri } = json(await form(par, {
    client_id: clientId, code_challenge: sha256(verifier).toString("base64url"), code_challenge_method: "S256",
    dpop_jkt: thumbprint(ordinary), proof_of_age_replenishment_dpop_jkt: thumbprint(poa),
    proof_of_age_replenishment_dpop_proof: parProof, redirect_uri: redirectUri, response_type: "code",
    scope: `pid_mdoc pid_sd_jwt_vc ${poaScope}`, state,
  }, popHeader()), 201);
  const consent = fixtureJws({ typ: "application/vnd.bg-open-wallet.poa-consent-decision.v1+jwt" }, {
    client_id: clientId, decision: "GRANTED", exp: seconds() + 60, iat: seconds(), ordinary_dpop_jkt: thumbprint(ordinary),
    par_proof_sha256: digest(parProof), poa_dpop_jkt: thumbprint(poa), profile_id: profileId,
    request_uri: requestUri, run_id: runId, scope: poaScope,
  }, hostPrivateKey("demo-pid-consent"));
  const authorization = oauth("authorize");
  authorization.search = new URLSearchParams({ client_id: clientId, proof_of_age_replenishment_consent: consent, request_uri: requestUri });
  const redirect = new URL(status(await call(authorization), 302).headers.location);
  assert.equal(redirect.origin + redirect.pathname, redirectUri);
  assert.equal(redirect.searchParams.get("state"), state);
  const token = oauth("token");
  const { access_token: accessToken } = json(await form(token, {
    client_id: clientId, code: redirect.searchParams.get("code"), code_verifier: verifier,
    grant_type: "authorization_code", proof_of_age_replenishment_dpop_proof: poaDpop(token), redirect_uri: redirectUri,
  }, { ...popHeader(), DPoP: dpop(token) }));

  async function issue(config, holder, attestation) {
    const endpoint = path("credential");
    const proof = fixtureJws({
      typ: "openid4vci-proof+jwt", jwk: jwk(holder), key_attestation: attestation.ka_compact_jwt,
    }, { aud: pid, iat: seconds(), nonce: attestation.nonce }, holder.privateKey);
    const result = json(await post(endpoint, { credential_configuration_id: config, proofs: { jwt: [proof] } }, {
      Accept: "application/json", Authorization: `DPoP ${accessToken}`, DPoP: dpop(endpoint, accessToken),
    }));
    assert.equal(result.credentials.length, 1);
    return result.credentials[0].credential;
  }
  assert.ok(Buffer.from(await issue("pid_mdoc_v1", mdoc, mdocProof), "base64url").length > 0);
  const sdJwt = await issue("pid_sd_jwt_vc_v1", sd, await attest("PID_SD_JWT_VC", sd));
  const [jwt, ...disclosures] = sdJwt.split("~");
  const claims = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url"));
  assert.deepEqual(claims.cnf.jwk, jwk(sd));
  const list = claims.status.status_list;
  assert.match(list.uri, new RegExp(`^https://status\\.bg-open-wallet\\.test/pid-sd-jwt/v1/${runId}/list-[1-9][0-9]*$`));
  assert.ok(Number.isInteger(list.idx) && list.idx >= 0 && list.idx < 16384);
  // The smoke runner is the local controller. Use the exact allocation to locate the
  // private issuance transaction, then perform pair activation through its normal HTTP endpoint.
  const issuanceId = compose("exec", "-T", "postgres", "psql", "-U", "demo_admin", "-d", "pid", "-At", "-c",
    `SELECT issuance_id FROM pid_status_index_allocation WHERE list_id='${list.uri}' AND status_index=${list.idx}`);
  assert.match(issuanceId, /^[A-Za-z0-9_-]{22}$/);
  const issuedCredential = { jwt, disclosures: disclosures.filter(Boolean), holder: sd.privateKey, issuanceId, list };
  await beforeActivation(issuedCredential);
  const route = "pid-pair-activation";
  const activation = json(await call(path(`${route}/${issuanceId}`)));
  const activationProof = {
    activation_kind: "INITIAL", activation_request_id: activation.activation_request_id,
    activation_challenge: activation.activation_challenge, domain: "BGOW_PID_PAIR_ACTIVATION_V1",
    issuance_transaction_id: issuanceId, ordered_pair_digest: activation.ordered_pair_digest,
    predecessor_pair_reference: "NONE_INITIAL", profile_id: profileId, run_id: runId,
  };
  const receipt = json(await post(path(route), {
    issuance_transaction_id: issuanceId, idempotency_key: opaque(),
    proofs: [mdoc, sd].map((key) => fixtureJws({
      typ: "application/vnd.bg-open-wallet.pid-pair-activation-proof.v1+jws", kid: thumbprint(key),
    }, activationProof, key.privateKey)),
  }));
  assert.match(receipt.receipt, /^[^.]+\.[^.]+\.[^.]+$/);
  const { binding } = json(await post(url("pid", "/demo/pid-activation-binding"), { receipt: receipt.receipt }));
  assert.match(binding, /^[^.]+\.[^.]+\.[^.]+$/);
  return { ...issuedCredential, receipt: receipt.receipt, binding };
}
