ALTER TABLE pid_issuance_saga
    ADD COLUMN request_uri_digest text,
    ADD COLUMN authorization_code_digest text;

CREATE UNIQUE INDEX pid_request_uri_digest_idx
    ON pid_issuance_saga (request_uri_digest) WHERE request_uri_digest IS NOT NULL;
CREATE UNIQUE INDEX pid_authorization_code_digest_idx
    ON pid_issuance_saga (authorization_code_digest) WHERE authorization_code_digest IS NOT NULL;

CREATE INDEX pid_issuer_nonce_expiry_idx ON pid_issuer_nonce (expires_at, nonce);
CREATE INDEX pid_issuer_nonce_outstanding_idx ON pid_issuer_nonce (expires_at) WHERE NOT used;
