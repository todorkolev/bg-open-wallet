CREATE TABLE pid_dpop_replay (
    key_thumbprint text NOT NULL,
    jti text NOT NULL,
    retain_until timestamptz NOT NULL,
    PRIMARY KEY (key_thumbprint, jti)
);

CREATE TABLE pid_issuance_saga (
    issuance_id text PRIMARY KEY,
    profile_id text NOT NULL,
    run_id text NOT NULL,
    state text NOT NULL,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    canonical_request_digest text NOT NULL,
    encrypted_saga bytea NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE pid_wia_admission (
    wia_digest text PRIMARY KEY,
    issuance_id text NOT NULL UNIQUE REFERENCES pid_issuance_saga(issuance_id),
    admitted_at timestamptz NOT NULL
);

CREATE TABLE pid_issuer_nonce (
    nonce text PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    used boolean NOT NULL DEFAULT false
);

CREATE TABLE pid_used_issuance_artifact (
    artifact_digest text PRIMARY KEY,
    issuance_id text NOT NULL REFERENCES pid_issuance_saga(issuance_id),
    committed_at timestamptz NOT NULL
);

CREATE TABLE pid_status_index_allocation (
    run_id text NOT NULL,
    status_index integer NOT NULL CHECK (status_index >= 0 AND status_index < 12288),
    issuance_id text NOT NULL REFERENCES pid_issuance_saga(issuance_id),
    configuration text NOT NULL,
    assigned_at timestamptz NOT NULL,
    PRIMARY KEY (run_id, status_index)
);

CREATE TABLE pid_pair_status_outbox (
    commit_reference text PRIMARY KEY,
    issuance_id text NOT NULL REFERENCES pid_issuance_saga(issuance_id),
    predecessor_reference text,
    mdoc_target_status smallint NOT NULL,
    sd_jwt_target_status smallint NOT NULL,
    committed_at timestamptz NOT NULL,
    CHECK (mdoc_target_status = sd_jwt_target_status)
);

CREATE TABLE pid_activation_receipt (
    idempotency_key text PRIMARY KEY,
    canonical_request_digest text NOT NULL,
    issuance_id text NOT NULL REFERENCES pid_issuance_saga(issuance_id),
    exact_compact_jws text NOT NULL,
    activated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
