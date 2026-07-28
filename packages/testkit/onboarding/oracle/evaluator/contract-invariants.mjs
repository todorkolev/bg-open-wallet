// Contract-specific semantic predicates, registered against a contract
// invariant the model declares.
//
// This file is part of the EVALUATOR file set. Every predicate here decides
// from the fixture bytes it is handed and the contract model; none of them
// receives, or could use, a case identifier, category, rule id, ordinal,
// digest of the pristine base, or any outcome member.
//
// Three structural rules make the registry safe to grow, and each one removes
// a hazard rather than reporting it:
//
//   1. A registration names an invariant the contract model declares and a
//      message the model declares. `registryFor` resolves both against the
//      model and throws when either is absent, so a predicate registered
//      against an invariant no contract has cannot silently do nothing.
//
//   2. A registration declares the payload fields its predicate reads, and the
//      predicate is handed a view that throws on any other name. The
//      declaration cannot drift from the code, because code that reads an
//      undeclared field fails loudly on the first case that reaches it. This
//      matters beyond documentation: the benign sweep derives its exclusion
//      set from these declarations, so an undeclared read would make that
//      sweep alter a value a predicate constrains and report the evaluator as
//      unstable when the fault was in the declaration.
//
//   3. A predicate answers a question about ONE instance. It never compares
//      the instance against a reconstructed reference fixture, because a
//      reconstruction is a complete answer key wearing a derivation's clothes.
//      Everything below is an internal relation - a digest over other members
//      of the same payload, an ordering between two of its timestamps, a
//      distinctness requirement, a count, or a structural constant of the
//      protocol such as a registered JWS `typ`.
//
// Coverage is partial and is counted rather than implied: `coverageFor` reports
// how many of a contract's declared invariants carry an executable predicate.
// A semantic-layer rejection this registry does not reach stays NOT_EXECUTABLE
// in the comparator with its rationale recorded, and never becomes a pass.

import { createHash } from 'node:crypto';
import { canonicalize } from './jcs.mjs';

// ---------------------------------------------------------------- primitives

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function sha256Base64Url(bytes) {
  return createHash('sha256').update(bytes).digest('base64url');
}

function digestOfCanonical(value) {
  return sha256Hex(Buffer.from(canonicalize(value), 'utf-8'));
}

// Strict base64url: no padding, canonical spelling, round-trips exactly.
function base64UrlRaw(value) {
  if (typeof value !== 'string' || value === '' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    return null;
  }
  const raw = Buffer.from(value, 'base64url');
  return raw.toString('base64url') === value ? raw : null;
}

function jsonFromBase64Url(value) {
  const raw = base64UrlRaw(value);
  if (raw === null) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw.toString('utf-8'));
  } catch {
    return null;
  }
  // The embedded document must itself be canonical, or its digest binds bytes
  // nobody can reproduce.
  if (raw.toString('utf-8') !== canonicalize(parsed)) return null;
  return { raw, parsed };
}

function compactJws(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('.');
  if (parts.length !== 3) return null;
  const header = base64UrlRaw(parts[0]);
  const claims = base64UrlRaw(parts[1]);
  if (header === null || claims === null) return null;
  try {
    return {
      header: JSON.parse(header.toString('utf-8')),
      claims: JSON.parse(claims.toString('utf-8')),
    };
  } catch {
    return null;
  }
}

// A calendar-strict UTC instant. `2026-02-30T12:00:00Z` matches the wire
// pattern and is not a date, so the round-trip is the check rather than the
// regular expression.
export function epochSeconds(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) {
    return null;
  }
  const at = Date.parse(value);
  if (Number.isNaN(at)) return null;
  const round = new Date(at).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return round === value ? Math.floor(at / 1000) : null;
}

function strictlyBefore(left, right) {
  const start = epochSeconds(left);
  const end = epochSeconds(right);
  return start !== null && end !== null && start < end;
}

function durationSeconds(left, right) {
  const start = epochSeconds(left);
  const end = epochSeconds(right);
  if (start === null || end === null) return null;
  return end - start;
}

function exactDuration(left, right, seconds) {
  return durationSeconds(left, right) === seconds;
}

function withinDuration(left, right, maximumSeconds) {
  const duration = durationSeconds(left, right);
  return duration !== null && duration > 0 && duration <= maximumSeconds;
}

function allDistinct(values) {
  return new Set(values).size === values.length;
}

function sameJson(left, right) {
  try {
    return canonicalize(left) === canonicalize(right);
  } catch {
    return false;
  }
}

// RFC 7638 for the P-256 key shape the contracts use: the thumbprint is the
// base64url SHA-256 of the canonical key. The key must carry exactly the four
// required members, so a key with extra material cannot claim a thumbprint.
function p256Jkt(jwk) {
  if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  const names = Object.keys(jwk).sort();
  if (canonicalize(names) !== canonicalize(['crv', 'kty', 'x', 'y'])) return null;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  for (const coordinate of [jwk.x, jwk.y]) {
    const raw = base64UrlRaw(coordinate);
    if (raw === null || raw.length !== 32) return null;
  }
  return sha256Base64Url(Buffer.from(canonicalize(jwk), 'utf-8'));
}

// An x5c entry is a DER certificate: a SEQUENCE whose declared length covers
// the whole entry. The order-and-content rule this enforces is that every
// element of the chain is a certificate at all, which is what distinguishes a
// chain from an arbitrary pair of octet strings.
function isDerCertificate(value) {
  const raw = base64UrlRaw(typeof value === 'string' ? value.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : value);
  if (raw === null || raw.length < 4 || raw[0] !== 0x30) return false;
  if (raw[1] < 0x81) return raw.length === raw[1] + 2;
  const lengthOctets = raw[1] & 0x7f;
  if (lengthOctets < 1 || lengthOctets > 4 || raw.length < 2 + lengthOctets) return false;
  let declared = 0;
  for (let index = 0; index < lengthOctets; index += 1) {
    declared = declared * 256 + raw[2 + index];
  }
  return raw.length === 2 + lengthOctets + declared;
}

function isDerChain(value) {
  return Array.isArray(value) && value.length > 0 && value.every(isDerCertificate);
}

// A compact JWS whose header carries exactly the registered members, in
// particular no `kid`: the contracts bind the signer through the certificate
// chain and a key hint would introduce a second, unbound selector.
function headerIsExactly(header, names) {
  return header !== null && typeof header === 'object' && !Array.isArray(header)
    && canonicalize(Object.keys(header).sort()) === canonicalize([...names].sort());
}

function claimNamesAre(claims, names) {
  return claims !== null && typeof claims === 'object' && !Array.isArray(claims)
    && canonicalize(Object.keys(claims).sort()) === canonicalize([...names].sort());
}

function originOf(url) {
  if (typeof url !== 'string') return null;
  const match = /^(https:\/\/[^/]+)(\/.*)?$/.exec(url);
  return match === null ? null : match[1];
}

// ------------------------------------------------------- protocol constants
//
// Registered media types and domain separators. These are constants of the
// protocols the contracts implement, not answers: they do not distinguish one
// case from another, every case of a message sees the same one, and the label
// sweep cannot move a verdict that depends on them.
const WIA_TYP = 'oauth-client-attestation+jwt';
const KA_TYP = 'key-attestation+jwt';
const CREDENTIAL_PROOF_TYP = 'openid4vci-proof+jwt';
const DPOP_TYP = 'dpop+jwt';
const POA_PAR_DPOP_TYP =
  'application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt';
const PAD_MAGIC = 'BGOWPAD1';

const ACTIVATION_DOMAIN = 'BGOW_WALLET_UNIT_ACTIVATION_V1';
const RECOVERY_DOMAIN = 'BGOW_INDEPENDENT_RECOVERY_ENROLLMENT_V1';
const WIA_ONE_USE_DOMAIN = 'BGOW_WIA_ONE_PROCESS_USE_V1';
const KA_ONE_USE_DOMAIN = 'BGOW_KA_ONE_USE_V1';
const POA_KEY_SET_DOMAIN = 'BGOW_POA_TARGET_KEY_SET_V1';
const AUTHORIZATION_TRANSACTION_DOMAIN = 'BGOW_PID_AUTHORIZATION_TRANSACTION_V1';
const FULL_TRANSACTION_DOMAIN = 'BGOW_PID_FULL_TRANSACTION_V1';
const ORDERED_PAIR_DOMAIN = 'BGOW_PID_ORDERED_PAIR_V1';
const PAIR_LINEAGE_DOMAIN = 'BGOW_PID_PAIR_LINEAGE_V1';

// A status list's entry width is fixed by the profile of the credential the
// list is about. A table over five declared status types is a constant of the
// contract, and the label sweep shows it carries no case identity.
const STATUS_TYPE_BITS = new Map([
  ['WIA_CLIENT_STATUS', 1],
  ['KA_KEY_STORAGE_STATUS', 1],
  ['PROOF_OF_AGE_MDOC', 1],
  ['PID_MDOC', 2],
  ['PID_SD_JWT_VC', 2],
]);

// --------------------------------------------------- reusable rule fragments

function wiaHeaderIsRegistered(compact) {
  const jws = compactJws(compact);
  if (jws === null) return false;
  return headerIsExactly(jws.header, ['alg', 'typ', 'x5c'])
    && jws.header.alg === 'ES256'
    && jws.header.typ === WIA_TYP
    && isDerChain(jws.header.x5c);
}

function kaHeaderIsRegistered(compact) {
  const jws = compactJws(compact);
  if (jws === null) return false;
  return headerIsExactly(jws.header, ['alg', 'typ', 'x5c'])
    && jws.header.alg === 'ES256'
    && jws.header.typ === KA_TYP
    && isDerChain(jws.header.x5c);
}

function claimsOf(compact) {
  const jws = compactJws(compact);
  return jws === null ? null : jws.claims;
}

function asciiDigest(value) {
  return typeof value === 'string' ? sha256Hex(Buffer.from(value, 'ascii')) : null;
}

// ------------------------------------------------------------- registrations
//
// Each entry: the declared invariant it enforces, the message it applies to,
// the payload fields it reads, the code a violation carries, and the
// predicate, which returns true when the invariant holds.
//
// `reads: '*'` means the predicate is a relation over the whole payload -
// only the full-transaction binding needs it - and the benign sweep treats
// every pointer OF THAT PAYLOAD as constrained. It does not reach the members
// beside the payload, because the predicate does not see them.

const REGISTRY = {
  'CTR-001': [
    {
      invariant: 'ACCOUNT_UNIT_WEBAUTHN_AND_CHALLENGE_IDENTIFIERS_HAVE_AT_LEAST_128_BITS_ENTROPY',
      message: 'activate_unit',
      reads: ['user_control_challenge'],
      code: 'WUA_USER_CONTROL_FAILED',
      predicate: (p) => {
        const raw = base64UrlRaw(p.user_control_challenge);
        return raw !== null && raw.length === 32;
      },
    },
    {
      invariant: 'ACTIVATION_ISSUES_NO_WIA_OR_KA_AND_ACCEPTS_NO_ACTIVATION_TIME_WIA_OR_KA',
      message: 'activate_unit',
      reads: ['credential_flow_wia_count', 'credential_flow_ka_count'],
      code: 'WUA_ACTIVATION_ATTESTATION_PROHIBITED',
      predicate: (p) => p.credential_flow_wia_count === 0 && p.credential_flow_ka_count === 0,
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'activate_unit',
      reads: [
        'activation_attempt', 'idempotency_disposition', 'project_activation_phase',
        'arf_resulting_state', 'cancelled', 'abandoned',
      ],
      code: 'WUA_REPLAY',
      predicate: (p) => p.activation_attempt === 1
        && p.idempotency_disposition === 'FIRST_COMMIT'
        && p.project_activation_phase === 'COMMITTED'
        && p.arf_resulting_state === 'OPERATIONAL'
        && p.cancelled === false
        && p.abandoned === false,
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'activate_unit',
      reads: [
        'independent_recovery_enrollment', 'recovery_enrollment_receipt_digest',
        'account_handle', 'unit_handle', 'webauthn_credential_id',
      ],
      code: 'WUA_RECOVERY_ENROLLMENT_REQUIRED',
      predicate: (p) => p.independent_recovery_enrollment === 'CONFIRMED'
        && p.recovery_enrollment_receipt_digest === digestOfCanonical({
          account_handle: p.account_handle,
          domain: RECOVERY_DOMAIN,
          unit_handle: p.unit_handle,
          webauthn_credential_id: p.webauthn_credential_id,
        }),
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'activate_unit',
      reads: [
        'activation_binding_digest', 'account_handle', 'activation_request_id',
        'keystore_key_digest', 'unit_handle', 'user_control_challenge',
        'webauthn_credential_id',
      ],
      code: 'WUA_BINDING_FAILED',
      predicate: (p) => p.activation_binding_digest === digestOfCanonical({
        account_handle: p.account_handle,
        activation_request_id: p.activation_request_id,
        domain: ACTIVATION_DOMAIN,
        keystore_key_digest: p.keystore_key_digest,
        unit_handle: p.unit_handle,
        user_control_challenge: p.user_control_challenge,
        webauthn_credential_id: p.webauthn_credential_id,
      }),
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'reconcile_activation',
      reads: ['resolution'],
      code: 'WUA_AMBIGUOUS_RESULT',
      predicate: (p) => p.resolution !== 'AMBIGUOUS_NON_OPERATIONAL',
    },
    {
      invariant: 'WIA_AND_KA_ARE_LOW_S_ES256_COMPACT_JWS_WITH_VALID_P256_KEYS_VERIFIED_DER_LEAF_TO_ROOT_X5C_WITH_ROOT_OMITTED_NO_KID_EXACT_REGISTERED_TYP_AND_FIFTEEN_MINUTE_ONE_USE_LIFETIME',
      message: 'issue_process_wia',
      reads: ['wia_compact_jwt', 'wia_sha256'],
      code: 'WUA_WIA_WIRE_INVALID',
      predicate: (p) => wiaHeaderIsRegistered(p.wia_compact_jwt)
        && p.wia_sha256 === asciiDigest(p.wia_compact_jwt),
    },
    {
      invariant: 'WIA_AND_KA_ARE_LOW_S_ES256_COMPACT_JWS_WITH_VALID_P256_KEYS_VERIFIED_DER_LEAF_TO_ROOT_X5C_WITH_ROOT_OMITTED_NO_KID_EXACT_REGISTERED_TYP_AND_FIFTEEN_MINUTE_ONE_USE_LIFETIME',
      message: 'issue_process_wia',
      reads: ['wia_compact_jwt', 'issued_at', 'expires_at'],
      code: 'WUA_ATTESTATION_EXPIRED',
      predicate: (p) => {
        const claims = claimsOf(p.wia_compact_jwt);
        return claims !== null
          && exactDuration(p.issued_at, p.expires_at, 900)
          && claims.exp === epochSeconds(p.expires_at);
      },
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'issue_process_wia',
      reads: ['replay_cache_key_digest', 'issuance_process_id', 'run_id', 'wia_sha256'],
      code: 'WUA_ATTESTATION_REPLAY',
      predicate: (p) => p.replay_cache_key_digest === digestOfCanonical({
        domain: WIA_ONE_USE_DOMAIN,
        issuance_process_id: p.issuance_process_id,
        run_id: p.run_id,
        wia_sha256: p.wia_sha256,
      }),
    },
    ...['issue_pid_nonce_bound_ka', 'issue_poa_nonce_bound_ka'].flatMap((message) => [
      {
        invariant: 'WIA_AND_KA_ARE_LOW_S_ES256_COMPACT_JWS_WITH_VALID_P256_KEYS_VERIFIED_DER_LEAF_TO_ROOT_X5C_WITH_ROOT_OMITTED_NO_KID_EXACT_REGISTERED_TYP_AND_FIFTEEN_MINUTE_ONE_USE_LIFETIME',
        message,
        reads: ['ka_compact_jwt', 'ka_sha256'],
        code: 'WUA_KA_WIRE_INVALID',
        predicate: (p) => kaHeaderIsRegistered(p.ka_compact_jwt)
          && p.ka_sha256 === asciiDigest(p.ka_compact_jwt),
      },
      {
        invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
        message,
        reads: ['ka_compact_jwt', 'c_nonce'],
        code: 'WUA_NONCE_BINDING_MISMATCH',
        predicate: (p) => {
          const claims = claimsOf(p.ka_compact_jwt);
          return claims !== null && claims.nonce === p.c_nonce;
        },
      },
      {
        invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
        message,
        reads: ['ka_compact_jwt', 'expected_target_keys', 'expected_target_key_jkts', 'target_key_ordinals'],
        code: 'WUA_KEY_BINDING_MISMATCH',
        predicate: (p) => {
          const claims = claimsOf(p.ka_compact_jwt);
          if (claims === null || !Array.isArray(p.expected_target_keys)) return false;
          const jkts = p.expected_target_keys.map(p256Jkt);
          return jkts.every((value) => value !== null)
            && sameJson(claims.attested_keys, p.expected_target_keys)
            && sameJson(p.expected_target_key_jkts, jkts)
            && sameJson(p.target_key_ordinals, p.expected_target_keys.map((_, index) => index));
        },
      },
      {
        invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
        message,
        reads: ['replay_cache_key_digest', 'issuance_process_id', 'run_id', 'ka_sha256'],
        code: 'WUA_ATTESTATION_REPLAY',
        predicate: (p) => p.replay_cache_key_digest === digestOfCanonical({
          domain: KA_ONE_USE_DOMAIN,
          issuance_process_id: p.issuance_process_id,
          ka_sha256: p.ka_sha256,
          run_id: p.run_id,
        }),
      },
    ]),
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'issue_pid_nonce_bound_ka',
      reads: ['ordered_target_key_set_sha256', 'expected_target_keys'],
      code: 'WUA_KEY_BINDING_MISMATCH',
      predicate: (p) => p.ordered_target_key_set_sha256 === digestOfCanonical(p.expected_target_keys),
    },
    {
      invariant: 'KA_NONCE_TARGET_KEY_SET_AND_PROCESS_WIA_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE_AND_REUSE_OR_CANCELLED_ABANDONED_ACTIVATION_NEVER_BECOMES_OPERATIONAL',
      message: 'issue_poa_nonce_bound_ka',
      reads: [
        'ordered_target_key_set_jcs', 'ordered_target_key_set_sha256', 'expected_target_keys',
      ],
      code: 'WUA_KEY_BINDING_MISMATCH',
      predicate: (p) => {
        const aggregate = jsonFromBase64Url(p.ordered_target_key_set_jcs);
        if (aggregate === null || !Array.isArray(p.expected_target_keys)) return false;
        const keys = p.expected_target_keys.map((key, ordinal) => ({
          credential_ordinal: ordinal,
          rfc7638_jkt: p256Jkt(key),
        }));
        return keys.every((entry) => entry.rfc7638_jkt !== null)
          && sameJson(aggregate.parsed, { domain: POA_KEY_SET_DOMAIN, keys })
          && p.ordered_target_key_set_sha256 === sha256Hex(aggregate.raw);
      },
    },
  ],

  'CTR-002': [
    ...['verify_android_callback_association', 'verify_ios_callback_association'].flatMap(
      (message) => [
        {
          invariant: 'ANDROID_AND_IOS_CALLBACK_ASSOCIATION_BYTES_APPLICATION_ID_RUN_STATE_AND_EXACT_REDIRECT_ARE_OS_VERIFIED_BEFORE_AUTHORIZATION',
          message,
          reads: ['association_document_bytes', 'association_document_sha256', 'run_id', 'run_hex'],
          code: 'PID_CALLBACK_BINDING_MISMATCH',
          predicate: (p) => {
            const document = jsonFromBase64Url(p.association_document_bytes);
            const run = base64UrlRaw(p.run_id);
            return document !== null
              && run !== null && run.length === 16
              && p.run_hex === run.toString('hex')
              && p.association_document_sha256 === sha256Hex(document.raw);
          },
        },
        {
          invariant: 'ANDROID_AND_IOS_CALLBACK_ASSOCIATION_BYTES_APPLICATION_ID_RUN_STATE_AND_EXACT_REDIRECT_ARE_OS_VERIFIED_BEFORE_AUTHORIZATION',
          message,
          reads: ['link_open_application_id', 'application_id'],
          code: 'PID_CALLBACK_BINDING_MISMATCH',
          predicate: (p) => p.link_open_application_id === p.application_id,
        },
        {
          invariant: 'ANDROID_AND_IOS_CALLBACK_ASSOCIATION_BYTES_APPLICATION_ID_RUN_STATE_AND_EXACT_REDIRECT_ARE_OS_VERIFIED_BEFORE_AUTHORIZATION',
          message,
          reads: ['callback_uri', 'association_uri'],
          code: 'PID_CALLBACK_BINDING_MISMATCH',
          // The redirect is exact: same origin as the association document the
          // platform fetched, and the platform's own registered callback path.
          predicate: (p) => {
            const origin = originOf(p.association_uri);
            const platform = message === 'verify_android_callback_association' ? 'android' : 'ios';
            return origin !== null && p.callback_uri === `${origin}/oauth2/${platform}/callback`;
          },
        },
      ],
    ),
    ...['pid_authorization_par', 'pid_token_exchange'].map((message) => ({
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message,
      reads: ['ordinary_dpop_jwk', 'poa_dpop_jwk', 'ordinary_dpop_jkt', 'poa_dpop_jkt'],
      code: 'PID_DPOP_JKT_MISMATCH',
      predicate: (p) => {
        const ordinary = p256Jkt(p.ordinary_dpop_jwk);
        const poa = p256Jkt(p.poa_dpop_jwk);
        return ordinary !== null && poa !== null && ordinary !== poa
          && p.ordinary_dpop_jkt === ordinary && p.poa_dpop_jkt === poa;
      },
    })),
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_authorization_par',
      reads: ['poa_par_dpop_proof', 'poa_dpop_jwk', 'par_endpoint', 'run_id', 'accepted_proof_digest'],
      code: 'PID_DPOP_PROOF_INVALID',
      predicate: (p) => {
        const jws = compactJws(p.poa_par_dpop_proof);
        if (jws === null) return false;
        return headerIsExactly(jws.header, ['alg', 'jwk', 'typ'])
          && jws.header.alg === 'ES256'
          && jws.header.typ === POA_PAR_DPOP_TYP
          && sameJson(jws.header.jwk, p.poa_dpop_jwk)
          && jws.claims.htu === p.par_endpoint
          && jws.claims.run_id === p.run_id
          && p.accepted_proof_digest === asciiDigest(p.poa_par_dpop_proof);
      },
    },
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_authorization_par',
      reads: ['poa_par_dpop_proof'],
      code: 'PID_DPOP_PROOF_INVALID',
      // The proof is scoped to the profile this run executes; the model, not
      // the payload, is where that profile is declared.
      predicate: (p, model) => {
        const claims = claimsOf(p.poa_par_dpop_proof);
        return claims !== null && claims.profile_id === model.profile_id;
      },
    },
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_authorization_par',
      reads: [
        'authorization_transaction_binding_digest', 'accepted_proof_digest',
        'authorization_request_id', 'callback_association_digest', 'callback_uri',
        'client_id', 'oauth_state', 'ordinary_dpop_jkt', 'poa_dpop_jkt', 'run_id',
        'wia_digest',
      ],
      code: 'PID_AUTHORIZATION_BINDING_MISMATCH',
      predicate: (p) => p.authorization_transaction_binding_digest === digestOfCanonical({
        domain: AUTHORIZATION_TRANSACTION_DOMAIN,
        accepted_proof_digest: p.accepted_proof_digest,
        authorization_request_id: p.authorization_request_id,
        callback_association_digest: p.callback_association_digest,
        callback_uri: p.callback_uri,
        client_id: p.client_id,
        oauth_state: p.oauth_state,
        ordinary_dpop_jkt: p.ordinary_dpop_jkt,
        poa_dpop_jkt: p.poa_dpop_jkt,
        run_id: p.run_id,
        wia_digest: p.wia_digest,
      }),
    },
    ...['pid_authorization_par', 'pid_token_exchange'].map((message) => ({
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message,
      reads: ['wia_compact_jwt', 'wia_digest'],
      code: 'PID_WIA_BINDING_MISMATCH',
      predicate: (p) => wiaHeaderIsRegistered(p.wia_compact_jwt)
        && p.wia_digest === asciiDigest(p.wia_compact_jwt),
    })),
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_authorization_callback',
      reads: ['authorization_code_maximum_use_count'],
      code: 'PID_CALLBACK_REPLAY',
      predicate: (p) => p.authorization_code_maximum_use_count === 1,
    },
    {
      invariant: 'ANDROID_AND_IOS_CALLBACK_ASSOCIATION_BYTES_APPLICATION_ID_RUN_STATE_AND_EXACT_REDIRECT_ARE_OS_VERIFIED_BEFORE_AUTHORIZATION',
      message: 'pid_authorization_callback',
      reads: ['oauth_state', 'expected_oauth_state'],
      code: 'PID_CALLBACK_BINDING_MISMATCH',
      predicate: (p) => p.oauth_state === p.expected_oauth_state,
    },
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_token_exchange',
      reads: ['access_token_cnf_jkt', 'refresh_family_jkt', 'ordinary_dpop_jkt', 'poa_dpop_jkt'],
      code: 'PID_DPOP_JKT_MISMATCH',
      predicate: (p) => p.access_token_cnf_jkt === p.ordinary_dpop_jkt
        && p.refresh_family_jkt === p.poa_dpop_jkt,
    },
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_token_exchange',
      reads: [
        'authorization_code', 'authorization_code_digest', 'pkce_verifier',
        'pkce_challenge', 'pkce_verifier_digest',
      ],
      code: 'PID_TOKEN_BINDING_MISMATCH',
      predicate: (p) => {
        const verifier = base64UrlRaw(p.pkce_verifier);
        return verifier !== null && verifier.length === 32
          && p.pkce_challenge === sha256Base64Url(Buffer.from(p.pkce_verifier, 'ascii'))
          && p.pkce_verifier_digest === asciiDigest(p.pkce_verifier)
          && p.authorization_code_digest === asciiDigest(p.authorization_code);
      },
    },
    {
      invariant: 'PAR_CALLBACK_CODE_AND_TOKEN_BIND_DISTINCT_ORDINARY_AND_POA_DPOP_KEYS_EXACT_ENDPOINTS_STATE_PKCE_WIA_AND_ACCEPTED_PROOF_DIGEST',
      message: 'pid_token_exchange',
      reads: ['ordinary_dpop_proof', 'ordinary_dpop_jwk', 'token_endpoint'],
      code: 'PID_DPOP_PROOF_INVALID',
      // A token-endpoint DPoP proof carries no `ath`: there is no access token
      // to bind yet, and a proof that carries one was minted for another call.
      predicate: (p) => {
        const jws = compactJws(p.ordinary_dpop_proof);
        if (jws === null) return false;
        return headerIsExactly(jws.header, ['alg', 'jwk', 'typ'])
          && jws.header.typ === DPOP_TYP
          && sameJson(jws.header.jwk, p.ordinary_dpop_jwk)
          && jws.claims.htu === p.token_endpoint
          && jws.claims.ath === undefined;
      },
    },
    ...['pid_mdoc_nonce_response', 'pid_sd_jwt_vc_nonce_response'].map((message) => ({
      invariant: 'EACH_ORDERED_PID_FORMAT_USES_FRESH_NONCE_KA_TARGET_KEY_AND_EXACT_ONE_JWT_PROOF_UNDER_THE_SAME_VALID_ONE_PROCESS_WIA',
      message,
      reads: ['request_body_octets', 'issued_at', 'expires_at', 'maximum_use_count'],
      code: 'PID_INVALID_NONCE',
      predicate: (p) => p.request_body_octets === 0
        && p.maximum_use_count === 1
        && exactDuration(p.issued_at, p.expires_at, 300),
    })),
    ...['pid_mdoc_credential_exchange', 'pid_sd_jwt_vc_credential_exchange'].flatMap(
      (message) => [
        {
          invariant: 'CREDENTIAL_DPOP_ATH_ENDPOINT_JKT_ACCESS_TOKEN_AND_PROOF_JWK_KA_NONCE_AUDIENCE_SIGNATURE_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE',
          message,
          reads: ['ka_compact_jwt', 'ka_sha256', 'c_nonce', 'target_public_jwk'],
          code: 'PID_KA_BINDING_MISMATCH',
          predicate: (p) => {
            const jws = compactJws(p.ka_compact_jwt);
            if (jws === null) return false;
            return headerIsExactly(jws.header, ['alg', 'typ', 'x5c'])
              && jws.header.typ === KA_TYP
              && isDerChain(jws.header.x5c)
              && jws.claims.nonce === p.c_nonce
              && sameJson(jws.claims.attested_keys, [p.target_public_jwk])
              && p.ka_sha256 === asciiDigest(p.ka_compact_jwt);
          },
        },
        {
          invariant: 'CREDENTIAL_DPOP_ATH_ENDPOINT_JKT_ACCESS_TOKEN_AND_PROOF_JWK_KA_NONCE_AUDIENCE_SIGNATURE_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE',
          message,
          reads: ['credential_proof_jwt', 'target_public_jwk', 'ka_compact_jwt', 'c_nonce', 'credential_endpoint'],
          code: 'PID_CREDENTIAL_PROOF_INVALID',
          predicate: (p) => {
            const jws = compactJws(p.credential_proof_jwt);
            if (jws === null) return false;
            return sameJson(jws.header, {
              alg: 'ES256',
              jwk: p.target_public_jwk,
              key_attestation: p.ka_compact_jwt,
              typ: CREDENTIAL_PROOF_TYP,
            })
              && jws.claims.nonce === p.c_nonce
              && jws.claims.aud === originOf(p.credential_endpoint);
          },
        },
        {
          invariant: 'CREDENTIAL_DPOP_ATH_ENDPOINT_JKT_ACCESS_TOKEN_AND_PROOF_JWK_KA_NONCE_AUDIENCE_SIGNATURE_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE',
          message,
          reads: ['credential_dpop_proof', 'access_token'],
          code: 'PID_DPOP_ATH_INVALID',
          predicate: (p) => {
            const claims = claimsOf(p.credential_dpop_proof);
            return claims !== null
              && claims.ath === sha256Base64Url(Buffer.from(p.access_token, 'ascii'));
          },
        },
        {
          invariant: 'CREDENTIAL_DPOP_ATH_ENDPOINT_JKT_ACCESS_TOKEN_AND_PROOF_JWK_KA_NONCE_AUDIENCE_SIGNATURE_BINDINGS_ARE_DERIVED_FROM_RAW_WIRE',
          message,
          reads: ['credential_dpop_proof', 'credential_endpoint', 'ordinary_dpop_jkt'],
          code: 'PID_DPOP_PROOF_INVALID',
          predicate: (p) => {
            const jws = compactJws(p.credential_dpop_proof);
            if (jws === null) return false;
            return headerIsExactly(jws.header, ['alg', 'jwk', 'typ'])
              && jws.header.typ === DPOP_TYP
              && p256Jkt(jws.header.jwk) === p.ordinary_dpop_jkt
              && jws.claims.htu === p.credential_endpoint;
          },
        },
        {
          invariant: 'EACH_ORDERED_PID_FORMAT_USES_FRESH_NONCE_KA_TARGET_KEY_AND_EXACT_ONE_JWT_PROOF_UNDER_THE_SAME_VALID_ONE_PROCESS_WIA',
          message,
          reads: ['credential_response_jcs', 'credential_response_sha256', 'credential_count'],
          code: 'PID_BINDING_MISMATCH',
          predicate: (p) => {
            const response = jsonFromBase64Url(p.credential_response_jcs);
            return response !== null
              && p.credential_response_sha256 === sha256Hex(response.raw)
              && Array.isArray(response.parsed.credentials)
              && response.parsed.credentials.length === p.credential_count;
          },
        },
      ],
    ),
    {
      invariant: 'EACH_ORDERED_PID_FORMAT_USES_FRESH_NONCE_KA_TARGET_KEY_AND_EXACT_ONE_JWT_PROOF_UNDER_THE_SAME_VALID_ONE_PROCESS_WIA',
      message: 'pid_mdoc_credential_exchange',
      reads: [
        'mdoc_document_signer_replacement_count', 'mdoc_crl_this_update', 'mdoc_crl_next_update',
      ],
      code: 'PID_BINDING_MISMATCH',
      predicate: (p) => p.mdoc_document_signer_replacement_count === 0
        && withinDuration(p.mdoc_crl_this_update, p.mdoc_crl_next_update, 86_400),
    },
    {
      invariant: 'REPLAY_MIXED_REUSED_CROSS_RUN_PARTIAL_DIVERGENT_OR_EXPIRED_STATE_NEVER_ACTIVATES_OR_RETURNS_SUCCESS',
      message: 'complete_pid_credential_sequence',
      reads: ['transaction_commit_count'],
      code: 'PID_STATE_REPLAY',
      predicate: (p) => p.transaction_commit_count === 1,
    },
    {
      invariant: 'EACH_ORDERED_PID_FORMAT_USES_FRESH_NONCE_KA_TARGET_KEY_AND_EXACT_ONE_JWT_PROOF_UNDER_THE_SAME_VALID_ONE_PROCESS_WIA',
      message: 'complete_pid_credential_sequence',
      reads: [
        'first_key_digest', 'second_key_digest', 'first_nonce_digest', 'second_nonce_digest',
        'first_ka_digest', 'second_ka_digest', 'first_proof_digest', 'second_proof_digest',
      ],
      code: 'PID_BINDING_MISMATCH',
      predicate: (p) => allDistinct([p.first_key_digest, p.second_key_digest])
        && allDistinct([p.first_nonce_digest, p.second_nonce_digest])
        && allDistinct([p.first_ka_digest, p.second_ka_digest])
        && allDistinct([p.first_proof_digest, p.second_proof_digest]),
    },
    {
      invariant: 'REPLAY_MIXED_REUSED_CROSS_RUN_PARTIAL_DIVERGENT_OR_EXPIRED_STATE_NEVER_ACTIVATES_OR_RETURNS_SUCCESS',
      message: 'complete_pid_credential_sequence',
      reads: '*',
      code: 'PID_STATE_BINDING_MISMATCH',
      predicate: (p) => {
        const joined = {};
        for (const name of Object.keys(p)) {
          if (name !== 'full_transaction_digest') joined[name] = p[name];
        }
        return p.full_transaction_digest === digestOfCanonical({
          domain: FULL_TRANSACTION_DOMAIN,
          ...joined,
        });
      },
    },
    {
      invariant: 'ONE_AUTHENTICATED_INVALID_NONCE_RESTART_IS_SCOPED_TO_THE_AFFECTED_FORMAT_WITH_FRESH_MATERIAL_AND_COMPLETE_PARTIAL_COMPENSATION',
      message: 'pid_invalid_nonce_restart',
      reads: ['restart_attempt'],
      code: 'PID_RESTART_EXHAUSTED',
      predicate: (p) => p.restart_attempt === 1,
    },
    {
      invariant: 'ONE_AUTHENTICATED_INVALID_NONCE_RESTART_IS_SCOPED_TO_THE_AFFECTED_FORMAT_WITH_FRESH_MATERIAL_AND_COMPLETE_PARTIAL_COMPENSATION',
      message: 'pid_invalid_nonce_restart',
      reads: [
        'new_nonce_digest', 'old_nonce_digest', 'new_ka_digest', 'old_ka_digest',
        'new_proof_digest', 'old_proof_digest', 'replacement_target_key_digest',
        'target_key_digest',
      ],
      code: 'PID_RESTART_BINDING_MISMATCH',
      // Fresh material where the restart replaces it, and an unchanged target
      // key where it does not: a restart is scoped, not a new transaction.
      predicate: (p) => allDistinct([p.new_nonce_digest, p.old_nonce_digest])
        && allDistinct([p.new_ka_digest, p.old_ka_digest])
        && allDistinct([p.new_proof_digest, p.old_proof_digest])
        && p.replacement_target_key_digest === p.target_key_digest,
    },
    {
      invariant: 'ONE_AUTHENTICATED_INVALID_NONCE_RESTART_IS_SCOPED_TO_THE_AFFECTED_FORMAT_WITH_FRESH_MATERIAL_AND_COMPLETE_PARTIAL_COMPENSATION',
      message: 'pid_partial_compensation',
      reads: [
        'revocation_committed', 'deletion_committed', 'revocation_receipt_digest',
        'deletion_receipt_digest', 'usable_after_compensation',
      ],
      code: 'PID_COMPENSATION_INCOMPLETE',
      predicate: (p) => p.revocation_committed === true
        && p.deletion_committed === true
        && p.usable_after_compensation === false
        && allDistinct([p.revocation_receipt_digest, p.deletion_receipt_digest]),
    },
    {
      invariant: 'TWO_KEY_ACTIVATION_AND_RECEIPT_BIND_EXACT_PENDING_PAIR_PROFILE_RUN_CHALLENGE_KIND_PREDECESSOR_STATUS_AND_LINEAGE_FOR_TWENTY_FOUR_HOURS',
      message: 'activate_pid_pair',
      reads: [
        'pid_mdoc_digest', 'pid_sd_jwt_vc_digest', 'pid_mdoc_target_jkt',
        'pid_sd_jwt_vc_target_jkt', 'pid_mdoc_target_jwk', 'pid_sd_jwt_vc_target_jwk',
        'ordered_pair_jcs', 'ordered_pair_digest',
      ],
      code: 'PID_PAIR_PARTIAL',
      predicate: (p) => {
        if (!allDistinct([p.pid_mdoc_digest, p.pid_sd_jwt_vc_digest])) return false;
        if (!allDistinct([p.pid_mdoc_target_jkt, p.pid_sd_jwt_vc_target_jkt])) return false;
        if (p256Jkt(p.pid_mdoc_target_jwk) !== p.pid_mdoc_target_jkt) return false;
        if (p256Jkt(p.pid_sd_jwt_vc_target_jwk) !== p.pid_sd_jwt_vc_target_jkt) return false;
        const pair = jsonFromBase64Url(p.ordered_pair_jcs);
        if (pair === null) return false;
        return sameJson(pair.parsed, {
          domain: ORDERED_PAIR_DOMAIN,
          credentials: [
            {
              credential_configuration: 'PID_MDOC',
              credential_digest: p.pid_mdoc_digest,
              wallet_key_thumbprint: p.pid_mdoc_target_jkt,
            },
            {
              credential_configuration: 'PID_SD_JWT_VC',
              credential_digest: p.pid_sd_jwt_vc_digest,
              wallet_key_thumbprint: p.pid_sd_jwt_vc_target_jkt,
            },
          ],
        }) && p.ordered_pair_digest === sha256Hex(pair.raw);
      },
    },
    {
      invariant: 'TWO_KEY_ACTIVATION_AND_RECEIPT_BIND_EXACT_PENDING_PAIR_PROFILE_RUN_CHALLENGE_KIND_PREDECESSOR_STATUS_AND_LINEAGE_FOR_TWENTY_FOUR_HOURS',
      message: 'activate_pid_pair',
      reads: ['gate_lift_count'],
      code: 'PID_PAIR_AMBIGUOUS',
      predicate: (p) => p.gate_lift_count === 1,
    },
    {
      invariant: 'TWO_KEY_ACTIVATION_AND_RECEIPT_BIND_EXACT_PENDING_PAIR_PROFILE_RUN_CHALLENGE_KIND_PREDECESSOR_STATUS_AND_LINEAGE_FOR_TWENTY_FOUR_HOURS',
      message: 'activate_pid_pair',
      reads: ['pair_lineage_digest', 'ordered_pair_digest', 'predecessor_pair_reference'],
      code: 'PID_PAIR_RECEIPT_INVALID',
      predicate: (p) => p.pair_lineage_digest === digestOfCanonical({
        domain: PAIR_LINEAGE_DOMAIN,
        ordered_pair_digest: p.ordered_pair_digest,
        predecessor_pair_reference: p.predecessor_pair_reference,
      }),
    },
    {
      invariant: 'TWO_KEY_ACTIVATION_AND_RECEIPT_BIND_EXACT_PENDING_PAIR_PROFILE_RUN_CHALLENGE_KIND_PREDECESSOR_STATUS_AND_LINEAGE_FOR_TWENTY_FOUR_HOURS',
      message: 'activate_pid_pair',
      reads: ['activated_at', 'receipt_checked_at', 'receipt_expires_at'],
      code: 'PID_PAIR_RECEIPT_EXPIRED',
      predicate: (p) => strictlyBefore(p.receipt_checked_at, p.receipt_expires_at)
        && exactDuration(p.activated_at, p.receipt_expires_at, 86_400),
    },
    {
      invariant: 'POA_GRANT_IS_ONE_TIME_FIVE_MINUTES_DEDICATED_KEY_BOUND_AND_EXCLUDES_SOURCE_PERSON_ACCOUNT_AND_PID_DATA',
      message: 'issue_poa_grant',
      reads: ['issued_at', 'expires_at', 'stream_count'],
      code: 'POA_GRANT_CONFLICT',
      predicate: (p) => exactDuration(p.issued_at, p.expires_at, 300) && p.stream_count === 1,
    },
    {
      invariant: 'POA_GRANT_IS_ONE_TIME_FIVE_MINUTES_DEDICATED_KEY_BOUND_AND_EXCLUDES_SOURCE_PERSON_ACCOUNT_AND_PID_DATA',
      message: 'issue_poa_grant',
      reads: ['observed_use_count', 'one_time_state'],
      code: 'POA_GRANT_REPLAY',
      predicate: (p) => p.observed_use_count === 0 && p.one_time_state === 'COMMITTED_UNCONSUMED',
    },
    {
      invariant: 'POA_GRANT_IS_ONE_TIME_FIVE_MINUTES_DEDICATED_KEY_BOUND_AND_EXCLUDES_SOURCE_PERSON_ACCOUNT_AND_PID_DATA',
      message: 'issue_poa_grant',
      reads: ['grant_padded_request', 'grant_padded_request_sha256', 'data_frame_payload_bytes'],
      code: 'POA_GRANT_CONFLICT',
      // A constant-length padded frame: the magic, the declared inner length,
      // the exact frame size, and an inner document that names no
      // server-derived reference. Length is what keeps the frame from leaking
      // the request's size, so it is part of the invariant rather than
      // hygiene.
      predicate: (p) => {
        const raw = base64UrlRaw(p.grant_padded_request);
        if (raw === null || raw.length !== p.data_frame_payload_bytes) return false;
        if (raw.subarray(0, 8).toString('ascii') !== PAD_MAGIC) return false;
        if (p.grant_padded_request_sha256 !== sha256Hex(raw)) return false;
        const innerLength = raw.readUInt32BE(8);
        if (innerLength > raw.length - 12) return false;
        let inner;
        try {
          inner = JSON.parse(raw.subarray(12, 12 + innerLength).toString('utf-8'));
        } catch {
          return false;
        }
        return inner !== null && typeof inner === 'object'
          && !Object.prototype.hasOwnProperty.call(inner, 'derivation_reference');
      },
    },
  ],

  'CTR-005': [
    {
      invariant: 'PROJECTION_IS_EXACT_SIGNED_ENVELOPE_WITH_SEQUENCE_AND_PREVIOUS_DIGEST',
      message: 'rp_signed_projection',
      reads: ['issued_at', 'expires_at'],
      code: 'RP_PROJECTION_STALE',
      predicate: (p) => strictlyBefore(p.issued_at, p.expires_at),
    },
  ],

  'CTR-006': [
    {
      invariant: 'CRL_IS_VERSION_2_WITH_STRICT_SEQUENCE_AND_TIME',
      message: 'publish_rp_access_crl',
      reads: ['this_update', 'next_update'],
      code: 'RP_CERT_STALE',
      predicate: (p) => strictlyBefore(p.this_update, p.next_update),
    },
  ],

  'CTR-008': [
    {
      invariant: 'PROXIMITY_USES_EXACT_TRANSCRIPT_FOUR_KEY_ROLES_READER_AUTH_DEVICE_SIGNATURE_AND_SINGLE_ROUND',
      message: 'proximity_request',
      reads: [
        'device_engagement_key_digest', 'device_signature_key_digest',
        'reader_auth_key_digest', 'reader_ephemeral_key_digest',
      ],
      code: 'PRESENTATION_BINDING_MISMATCH',
      predicate: (p) => allDistinct([
        p.device_engagement_key_digest,
        p.device_signature_key_digest,
        p.reader_auth_key_digest,
        p.reader_ephemeral_key_digest,
      ]),
    },
  ],

  'CTR-009': [
    {
      invariant: 'PROJECTION_SEQUENCE_EXPIRY_PREVIOUS_DIGEST_ROOT_SET_AND_KEY_HISTORY_ARE_SIGNED_TOGETHER',
      message: 'trust_key_history',
      reads: ['valid_from', 'valid_until'],
      code: 'TRUST_KEY_HISTORY_INVALID',
      predicate: (p) => strictlyBefore(p.valid_from, p.valid_until),
    },
  ],

  'CTR-010': [
    {
      invariant: 'STATUS_ENCODING_IS_EXACT_ONE_OR_TWO_BITS_PER_PROFILE',
      message: 'publish_status_list',
      reads: ['status_type', 'bits_per_entry'],
      code: 'STATUS_BIT_WIDTH_INVALID',
      predicate: (p) => STATUS_TYPE_BITS.get(p.status_type) === p.bits_per_entry,
    },
    {
      invariant: 'STATUS_LIST_HAS_EXACT_16384_TOTAL_POSITIONS_4096_FIXED_DECOYS_12288_ALLOCATABLE_POSITIONS_AND_9216_ROLLOVER_THRESHOLD',
      message: 'publish_status_list',
      reads: ['entry_count', 'fixed_decoy_count', 'allocatable_count', 'rollover_threshold'],
      code: 'STATUS_BIT_WIDTH_INVALID',
      predicate: (p) => p.entry_count === 16_384
        && p.fixed_decoy_count === 4_096
        && p.allocatable_count === 12_288
        && p.rollover_threshold === 9_216
        && p.fixed_decoy_count + p.allocatable_count === p.entry_count,
    },
  ],

  'CTR-011': [
    {
      invariant: 'REQUEST_INPUT_AND_RESULT_ARE_AUTHENTICATED_TRANSIENT_MAX_15_MINUTES_NO_BACKUP_NO_URL_FETCH',
      message: 'validation_request',
      reads: ['requested_at', 'expires_at'],
      code: 'VALIDATION_EXPIRED',
      predicate: (p) => withinDuration(p.requested_at, p.expires_at, 900),
    },
  ],

  'CTR-013': [
    {
      invariant: 'PREPARE_COMMIT_AND_FINALIZATION_BIND_EXACT_RELEASE_REQUEST_RUN_AND_DIGESTS',
      message: 'accept_log_commitment',
      reads: ['log_commitment_digest', 'release_manifest_digest'],
      code: 'TLOG_COMMITMENT_BINDING_MISMATCH',
      predicate: (p) => allDistinct([p.log_commitment_digest, p.release_manifest_digest]),
    },
  ],

  'CTR-015': [
    {
      invariant: 'PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_AND_NO_BACKUP',
      message: 'unit_notice_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'NOTICE_EXPIRED',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-016': [
    {
      invariant: 'PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP',
      message: 'support_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'SUPPORT_HANDOFF_FINAL',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-017': [
    {
      invariant: 'PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP',
      message: 'dpa_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'DPA_HANDOFF_FINAL',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-018': [
    {
      invariant: 'ARTIFACT_ID_MEDIA_TYPE_VERSIONS_DIGESTS_AND_BASELINE_ARE_EXACT',
      message: 'compatibility_result',
      reads: ['candidate_digest', 'baseline_digest', 'classification'],
      code: 'CONTRACT_COMPATIBILITY_FAILED',
      // Identical bytes are not a breaking change, whatever the result claims.
      predicate: (p) => p.candidate_digest !== p.baseline_digest || p.classification !== 'BREAKING',
    },
  ],

  'CTR-019': [
    {
      invariant: 'POLICY_MODELS_COVER_PURPOSE_BASIS_PROCESSOR_IDENTIFIER_TELEMETRY_RETENTION_RIGHTS_PROVENANCE_AND_LIFECYCLE',
      message: 'policy_migration',
      reads: ['source_policy_digest', 'target_policy_digest'],
      code: 'POLICY_LOSSY_MIGRATION',
      predicate: (p) => allDistinct([p.source_policy_digest, p.target_policy_digest]),
    },
  ],

  'CTR-021': [
    {
      invariant: 'CLOSURE_RETAINED_UNTIL_LATER_OF_TEARDOWN_PLUS_31_DAYS_AND_LAST_REFERENCE_EXPIRY',
      message: 'garbage_collection',
      reads: ['current_head_reference_count', 'rollback_reference_count'],
      code: 'RELEASE_EARLY_GC',
      predicate: (p) => p.current_head_reference_count === 0 && p.rollback_reference_count === 0,
    },
  ],

  'CTR-022': [
    {
      invariant: 'PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS_NO_BACKUP',
      message: 'incident_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'INCIDENT_HANDOFF_FINAL',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-023': [
    {
      invariant: 'PAYLOAD_MAX_24_HOURS_METADATA_MAX_30_DAYS',
      message: 'rp_erasure_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'ERASURE_HANDOFF_FINAL',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-027': [
    {
      invariant: 'REQUEST_SESSION_TTL_IS_5_MINUTES_RAW_AND_RESULT_ABSOLUTE_TTL_MAX_15_MINUTES',
      message: 'raw_response_intake',
      reads: ['received_at', 'absolute_delete_at'],
      code: 'VERIFIER_EXPIRY',
      predicate: (p) => withinDuration(p.received_at, p.absolute_delete_at, 900),
    },
  ],

  'CTR-028': [
    {
      invariant: 'STATUS_NUMERIC_TTL_900_IS_REFRESH_SCHEDULING_WHILE_JWT_EXP_MINUS_IAT_IS_2678400_AND_HARD_AGE_MAX_31_DAYS',
      message: 'signed_status_artifact',
      reads: ['iat', 'exp'],
      code: 'VERIFIER_TRUST_STALE',
      predicate: (p) => strictlyBefore(p.iat, p.exp),
    },
  ],

  'CTR-029': [
    {
      invariant: 'PROVIDER_PURPOSE_AUDIENCE_STATE_PROFILE_TIMES_TRANSACTION_REFERENCES_AND_ASSURANCE_ARE_EXACT',
      message: 'provider_session',
      reads: ['created_at', 'expires_at'],
      code: 'PROVIDER_EXPIRED',
      predicate: (p) => strictlyBefore(p.created_at, p.expires_at),
    },
  ],

  'CTR-034': [
    {
      invariant: 'TIMELINE_IMMUTABLY_BINDS_ACTOR_SCOPE_DEADLINE_SEQUENCE_AND_PREVIOUS_DIGEST',
      message: 'incident_finding',
      reads: ['found_at', 'deadline_at'],
      code: 'INCIDENT_DEADLINE_BREACH',
      predicate: (p) => strictlyBefore(p.found_at, p.deadline_at),
    },
  ],

  'CTR-035': [
    {
      invariant: 'RBAC_ABAC_PAM_FOUR_EYES_BREAK_GLASS_AND_REVIEW_BINDINGS_ARE_EXACT',
      message: 'four_eyes_approval',
      reads: ['maker_id', 'checker_id'],
      code: 'IAM_MAKER_CHECKER_SAME',
      predicate: (p) => allDistinct([p.maker_id, p.checker_id]),
    },
  ],

  'CTR-038': [
    {
      invariant: 'EVIDENCE_IS_CONTENT_ADDRESSED_AND_NEVER_OVERWRITTEN',
      message: 'evidence_supersession',
      reads: ['new_evidence_digest', 'old_evidence_digest'],
      code: 'EVIDENCE_OVERWRITE_PROHIBITED',
      predicate: (p) => allDistinct([p.new_evidence_digest, p.old_evidence_digest]),
    },
  ],

  'CTR-042': [
    {
      invariant: 'RETAINED_ITEMS_REQUIRE_REASON_SCOPE_AND_EXPIRY',
      message: 'rights_intake_handoff',
      reads: ['payload_expires_at', 'metadata_expires_at'],
      code: 'RIGHTS_SCOPE_REJECTED',
      predicate: (p) => strictlyBefore(p.payload_expires_at, p.metadata_expires_at),
    },
  ],

  'CTR-043': [
    {
      invariant: 'DEVICE_LANE_IS_SELECTED_EXACTLY_ONCE_BY_SIGNED_RELEASE_MANIFEST_NEVER_CALLER_INPUT',
      message: 'device_capability_evidence',
      reads: ['manifest_selected_lane', 'assurance', 'lane_selection_authority'],
      code: 'DEVICE_CALLER_SELECTED_LANE',
      // The synthetic lane carries no device assurance to claim.
      predicate: (p) => p.lane_selection_authority === 'SIGNED_RELEASE_MANIFEST_ONLY'
        && (p.manifest_selected_lane !== 'SYNTHETIC_ADAPTER' || p.assurance === 'NONE'),
    },
  ],

  'CTR-044': [
    {
      invariant: 'COMPACT_JWS_IS_SIGNED_BY_TARGET_KEY_AND_RAW_CSR_SPKI_LEAF_CHAIN_REVOCATION_BIND_EXACTLY',
      message: 'certificate_status',
      reads: ['this_update', 'next_update'],
      code: 'SIGNING_CA_STATUS_STALE',
      // `strictlyBefore` parses both instants on a real calendar, so a wire
      // value such as 2026-02-30T12:00:00Z fails here rather than ordering
      // against a date that does not exist.
      predicate: (p) => strictlyBefore(p.this_update, p.next_update),
    },
  ],
};

// ------------------------------------------------------------------ resolver

const resolved = new Map();

function restrictedPayload(payload, reads) {
  if (reads === '*') return payload;
  const declared = new Set(reads);
  return new Proxy(payload, {
    get(target, name) {
      if (typeof name === 'symbol') return target[name];
      if (!declared.has(name)) {
        throw new Error(`predicate read an undeclared payload field: ${String(name)}`);
      }
      return target[name];
    },
  });
}

export function registryFor(model) {
  const cached = resolved.get(model.contract_id);
  if (cached !== undefined) return cached;
  const entries = REGISTRY[model.contract_id] ?? [];
  const invariants = new Set(model.invariants);
  const messages = new Set(model.messages.map((row) => row.name));
  for (const entry of entries) {
    if (!invariants.has(entry.invariant)) {
      throw new Error(
        `predicate registered against an invariant ${model.contract_id} does not declare: ${entry.invariant}`,
      );
    }
    if (!messages.has(entry.message)) {
      throw new Error(
        `predicate registered against a message ${model.contract_id} does not declare: ${entry.message}`,
      );
    }
    if (entry.reads !== '*' && (!Array.isArray(entry.reads) || entry.reads.length === 0)) {
      throw new Error(`predicate declares no payload reads: ${model.contract_id}/${entry.message}`);
    }
  }
  const byMessage = new Map();
  entries.forEach((entry, index) => {
    if (!byMessage.has(entry.message)) byMessage.set(entry.message, []);
    byMessage.get(entry.message).push({
      ...entry,
      predicate_id: predicateId(model.contract_id, entry, index),
    });
  });
  resolved.set(model.contract_id, byMessage);
  return byMessage;
}

// This path's name and the identity of one of its entries. They live here
// because this file owns predicate identity, and importing them from
// evaluator.mjs would close a cycle.
export const PATH_SEMANTIC_PREDICATES = 'SEMANTIC_PREDICATES';

export function predicateEntryId(predicate_id) {
  return `${PATH_SEMANTIC_PREDICATES}|${predicate_id}`;
}

// Runs every predicate registered for this contract and message against the
// payload. Returns the first violation, or null when every registered
// invariant holds. Absence of a violation is not a claim that the message is
// fully covered - `coverageFor` is where that gap is reported.
//
// `suppressed` holds entry identities this derivation must proceed without. It
// is null in every shipped run; ../sweeps/load-bearing.mjs suppresses one
// registration at a time to find out which of them decides a row.
export function evaluateContractInvariants(payload, model, messageName, suppressed = null) {
  const entries = registryFor(model).get(messageName);
  if (entries === undefined) return null;
  for (const entry of entries) {
    if (suppressed !== null && suppressed.has(predicateEntryId(entry.predicate_id))) continue;
    if (!entry.predicate(restrictedPayload(payload, entry.reads), model)) {
      // The DECIDING registration is named, so coverage can be reported as
      // predicates actually exercised rather than predicates registered. It is
      // derived from the registry and the model this evaluator was handed; it
      // carries nothing about which case is under test. Because this loop
      // returns the first violation, a predicate that never appears here is one
      // no case reaches it as the sole decider - which is the gap worth
      // reporting, and the one a registration count hides.
      return { code: entry.code, detail: entry.code, predicate: entry.predicate_id };
    }
  }
  return null;
}

// Every registration, by the identity `evaluateContractInvariants` reports.
export function registeredPredicateIds() {
  const identifiers = [];
  for (const [contractId, entries] of Object.entries(REGISTRY)) {
    entries.forEach((entry, index) => identifiers.push(predicateId(contractId, entry, index)));
  }
  return identifiers.sort();
}

// One registration's identity. The ordinal is part of it because a contract
// registers several predicates against the same invariant and message - CTR-001
// registers two against KA_NONCE... alone - so invariant and message together
// do not identify a registration.
function predicateId(contractId, entry, index) {
  return `${contractId}#${entry.message}#${index}#${entry.code}`;
}

// Reported, not implied: how much of each contract's declared invariant set
// has an executable predicate behind it.
export function coverageFor(model) {
  const entries = REGISTRY[model.contract_id] ?? [];
  const covered = new Set(entries.map((entry) => entry.invariant));
  return {
    contract_id: model.contract_id,
    declared_invariants: model.invariants.length,
    registered_invariant_predicates: covered.size,
    registered_predicates: entries.length,
    covered_invariants: [...covered].sort(),
    uncovered_invariants: model.invariants.filter((name) => !covered.has(name)).sort(),
  };
}

// The pointers a registered predicate constrains beyond the schema class it
// sits in. The benign sweep excludes these mechanically rather than by hand:
// a value a predicate reads is not one an outcome-preserving alteration may
// touch, and deriving the exclusion here keeps it in step with the registry
// instead of drifting behind it.
//
// A whole-payload relation returns `$.payload` and nothing else, which is what
// it actually constrains. It used to return a `'*'` sentinel that the sweep
// read as "exempt this case outright", and that was wrong about the instance:
// the payload is bound as one relation, but the message also carries a
// message_id, a request_id and a binding the predicate never sees. Seven CTR-002
// cases were recorded exempt under a rationale asserting that no member of them
// could be altered, while two identifiers outside the payload admitted an
// alteration each. The set below says what is constrained; the sweep decides
// what remains.
export function constrainedPointers(contractId, messageName) {
  const entries = (REGISTRY[contractId] ?? []).filter((entry) => entry.message === messageName);
  const pointers = new Set();
  for (const entry of entries) {
    if (entry.reads === '*') {
      pointers.add('$.payload');
      continue;
    }
    for (const name of entry.reads) pointers.add(`$.payload.${name}`);
  }
  return pointers;
}
