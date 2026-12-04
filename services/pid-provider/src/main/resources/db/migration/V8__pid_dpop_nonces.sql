CREATE TABLE pid_dpop_nonce (
    nonce text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

CREATE INDEX pid_dpop_nonce_expires_at_idx ON pid_dpop_nonce (expires_at);
