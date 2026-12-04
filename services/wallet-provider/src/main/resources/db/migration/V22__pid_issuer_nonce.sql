CREATE TABLE wp_pid_issuer_nonce (
    nonce_digest text PRIMARY KEY,
    issued_at text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false
);

CREATE INDEX wp_pid_issuer_nonce_expiry ON wp_pid_issuer_nonce(expires_at);
