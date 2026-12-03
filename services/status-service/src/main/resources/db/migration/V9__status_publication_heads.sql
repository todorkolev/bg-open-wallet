CREATE TABLE accepted_upstream_status_head (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    list_uri text NOT NULL,
    iat bigint NOT NULL,
    digest text NOT NULL,
    PRIMARY KEY (profile_id, run_id, list_uri)
);

CREATE TABLE wallet_status_publication_head (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    list_uri text NOT NULL,
    iat bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    packed_digest text,
    digest text NOT NULL REFERENCES published_status_object(compact_jws_sha256),
    PRIMARY KEY (profile_id, run_id, list_uri)
);

ALTER TABLE poa_lifecycle_reservation ADD COLUMN post_commit_observed_at timestamptz;


-- Preserve the published second across an upgrade from the V7 object-only writer.
-- A legacy head has no packed-content fingerprint and waits for a new second before renewal.
WITH segments AS (
    SELECT compact_jws_sha256 AS digest, split_part(encode(exact_compact_jws, 'escape'), '.', 2) AS payload
    FROM published_status_object
), claims AS (
    SELECT digest,
           convert_from(decode(translate(payload, '-_', '+/') || repeat('=', (4 - length(payload) % 4) % 4), 'base64'), 'UTF8')::jsonb AS jwt
    FROM segments
    WHERE payload ~ '^[A-Za-z0-9_-]+$'
)
INSERT INTO wallet_status_publication_head(profile_id,run_id,list_uri,iat,expires_at,digest)
SELECT DISTINCT ON (jwt->>'profile_id', jwt->>'run_id', jwt->>'sub')
    jwt->>'profile_id', jwt->>'run_id', jwt->>'sub', (jwt->>'iat')::bigint,
    to_timestamp((jwt->>'exp')::bigint), digest
FROM claims
WHERE jwt->>'sub' ~ '^https://[^/]+/(wia|ka)/v1/'
  AND jwt ?& ARRAY['profile_id', 'run_id', 'iat', 'exp', 'status_list']
ORDER BY jwt->>'profile_id', jwt->>'run_id', jwt->>'sub', (jwt->>'iat')::bigint DESC, digest;
