CREATE TABLE wp_bootstrap (
    attempt_id text PRIMARY KEY,
    binding_digest text NOT NULL,
    activation_request_digest text,
    account_handle text NOT NULL UNIQUE,
    unit_handle text NOT NULL UNIQUE,
    webauthn_challenge text NOT NULL,
    device_challenge text NOT NULL,
    issued_at text NOT NULL,
    expires_at text NOT NULL,
    disposition text NOT NULL
);

CREATE TABLE wp_unit (
    account_handle text NOT NULL,
    unit_handle text PRIMARY KEY,
    state text NOT NULL,
    credential_id text NOT NULL UNIQUE,
    webauthn_x text NOT NULL,
    webauthn_y text NOT NULL,
    sign_count bigint NOT NULL,
    device_keys text NOT NULL,
    session_handle text NOT NULL UNIQUE,
    session_token_hash text NOT NULL UNIQUE,
    activated_at text NOT NULL,
    session_expires_at text NOT NULL
);

CREATE TABLE wp_issuer_nonce (
    receipt_id text PRIMARY KEY,
    account_handle text NOT NULL,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle),
    session_handle text NOT NULL,
    issuance_kind text NOT NULL,
    issuer text NOT NULL,
    nonce_value text NOT NULL,
    issued_at text NOT NULL,
    expires_at text NOT NULL,
    max_credential_valid_until text NOT NULL,
    consumed boolean NOT NULL,
    UNIQUE (issuer, nonce_value)
);

CREATE TABLE wp_status_index (
    kind text NOT NULL,
    index_value integer NOT NULL CHECK (index_value >= 0 AND index_value < 12288),
    PRIMARY KEY (kind, index_value)
);

CREATE TABLE wp_issuance_process (
    process_id text PRIMARY KEY,
    account_handle text NOT NULL,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle),
    session_handle text NOT NULL,
    issuer text NOT NULL,
    kind text NOT NULL,
    wia_jwt text NOT NULL,
    wia_digest text NOT NULL,
    wia_issued_at text NOT NULL,
    wia_expires_at text NOT NULL,
    wia_status_uri text NOT NULL,
    wia_status_index integer NOT NULL,
    wia_status_expires_at text NOT NULL,
    used_target_keys text NOT NULL,
    completed_kinds text NOT NULL
);

CREATE TABLE wp_issuance_leg (
    process_id text NOT NULL,
    issuance_kind text NOT NULL,
    request_digest text NOT NULL UNIQUE,
    state text NOT NULL,
    ka_jwt text,
    ka_digest text,
    ka_issued_at text,
    ka_expires_at text,
    ka_status_uri text,
    ka_status_index integer,
    ka_status_expires_at text,
    target_keys text,
    invalidated boolean NOT NULL,
    PRIMARY KEY (process_id, issuance_kind)
);

CREATE TABLE wp_target_key (
    public_jwk text PRIMARY KEY,
    process_id text NOT NULL,
    issuance_kind text NOT NULL
);

CREATE TABLE wp_cleanup (
    command_digest text PRIMARY KEY,
    run_id text NOT NULL,
    issuance_id text NOT NULL,
    wia_digest text NOT NULL,
    ka_digest text NOT NULL,
    compact_receipt text NOT NULL
);

CREATE TABLE wp_lifecycle_state (
    singleton_id smallint PRIMARY KEY CHECK (singleton_id = 1),
    payload bytea
);

INSERT INTO wp_lifecycle_state(singleton_id, payload) VALUES (1, NULL);

CREATE TABLE wp_lifecycle_outbox (
    command_id text NOT NULL,
    row_kind text NOT NULL,
    subject text NOT NULL,
    status text NOT NULL,
    committed_at text NOT NULL,
    next_attempt_at text NOT NULL,
    attempt_count integer NOT NULL CHECK (attempt_count >= 0),
    PRIMARY KEY (command_id, row_kind, subject)
);
