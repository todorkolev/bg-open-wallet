CREATE TABLE wp_unit_session_challenge (
    challenge_id text PRIMARY KEY,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle) ON DELETE CASCADE,
    challenge text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX wp_unit_session_challenge_expiry ON wp_unit_session_challenge(expires_at);
