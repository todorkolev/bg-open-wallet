-- Seed the durable PoA publication head from previously stored PoA list JWTs.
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
WHERE jwt->>'sub' ~ '^https://[^/]+/poa/v1/'
  AND jwt ?& ARRAY['profile_id', 'run_id', 'iat', 'exp', 'status_list']
ORDER BY jwt->>'profile_id', jwt->>'run_id', jwt->>'sub', (jwt->>'iat')::bigint DESC, digest
ON CONFLICT (profile_id,run_id,list_uri) DO NOTHING;

CREATE TABLE status_upstream_trust_head (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    sequence integer NOT NULL CHECK (sequence >= 0),
    digest text NOT NULL,
    PRIMARY KEY (profile_id, run_id)
);
