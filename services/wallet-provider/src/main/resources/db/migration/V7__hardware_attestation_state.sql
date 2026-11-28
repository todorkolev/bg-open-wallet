CREATE TABLE wallet_app_attest_credentials (
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle) ON DELETE CASCADE,
    key_id text NOT NULL,
    public_key_spki_der bytea NOT NULL,
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    environment text NOT NULL CHECK (environment IN ('PRODUCTION', 'DEVELOPMENT')),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (unit_handle, key_id)
);

CREATE TABLE wallet_app_attest_challenges (
    challenge_id text PRIMARY KEY,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle) ON DELETE CASCADE,
    challenge text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX wallet_app_attest_challenges_unit_expiry
    ON wallet_app_attest_challenges(unit_handle, expires_at);

CREATE TABLE wp_unit_session_challenge (
    challenge_id text PRIMARY KEY,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle) ON DELETE CASCADE,
    challenge text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX wp_unit_session_challenge_expiry ON wp_unit_session_challenge(expires_at);
