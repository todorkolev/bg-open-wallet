CREATE TABLE wp_poa_issuer_nonce (
    nonce_digest text PRIMARY KEY CHECK (nonce_digest ~ '^[0-9a-f]{64}$'),
    issued_at text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false
);

CREATE INDEX wp_poa_issuer_nonce_expiry ON wp_poa_issuer_nonce(expires_at);
