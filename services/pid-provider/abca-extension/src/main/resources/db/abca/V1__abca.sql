CREATE TABLE bgow_abca_challenge (
    realm_id text NOT NULL,
    client_id text NOT NULL,
    digest text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id, client_id, digest)
);

CREATE INDEX bgow_abca_challenge_expiry ON bgow_abca_challenge (expires_at);

CREATE TABLE bgow_abca_client_status (
    realm_id text NOT NULL,
    client_id text NOT NULL,
    reference text NOT NULL,
    status_uri text NOT NULL,
    status_index bigint NOT NULL CHECK (status_index >= 0),
    status_expires_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id, client_id, reference)
);

CREATE INDEX bgow_abca_client_status_expiry ON bgow_abca_client_status (expires_at);
