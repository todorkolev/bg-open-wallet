CREATE TABLE wp_attestation_request_proof (
    session_hash text NOT NULL,
    jti text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (session_hash, jti)
);

CREATE INDEX wp_attestation_request_proof_expiry ON wp_attestation_request_proof(expires_at);
