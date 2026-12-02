CREATE TABLE wp_signed_issuer_nonce (
    replay_id text PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL
);

CREATE INDEX wp_signed_issuer_nonce_expiry_idx ON wp_signed_issuer_nonce(expires_at);
