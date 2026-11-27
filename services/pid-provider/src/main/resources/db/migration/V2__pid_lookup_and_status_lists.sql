ALTER TABLE pid_issuance_saga
    ADD COLUMN access_token_digest text,
    ADD COLUMN poa_access_token_digest text,
    ADD COLUMN poa_current_refresh_digest text,
    ADD COLUMN poa_previous_refresh_digest text;

WITH decoded AS (
    SELECT issuance_id, convert_from(encrypted_saga, 'UTF8')::jsonb AS saga
    FROM pid_issuance_saga
)
UPDATE pid_issuance_saga AS target
SET access_token_digest = encode(sha256(convert_to(decoded.saga ->> 'accessToken', 'UTF8')), 'hex'),
    poa_access_token_digest = decoded.saga ->> 'poaAccessTokenSha256',
    poa_current_refresh_digest = decoded.saga ->> 'poaCurrentRefreshTokenSha256',
    poa_previous_refresh_digest = decoded.saga ->> 'poaPreviousRefreshTokenSha256'
FROM decoded
WHERE target.issuance_id = decoded.issuance_id;

CREATE INDEX pid_access_token_digest_idx ON pid_issuance_saga (access_token_digest) WHERE access_token_digest IS NOT NULL;
CREATE INDEX pid_poa_access_token_digest_idx ON pid_issuance_saga (poa_access_token_digest) WHERE poa_access_token_digest IS NOT NULL;
CREATE INDEX pid_poa_current_refresh_digest_idx ON pid_issuance_saga (poa_current_refresh_digest) WHERE poa_current_refresh_digest IS NOT NULL;
CREATE INDEX pid_poa_previous_refresh_digest_idx ON pid_issuance_saga (poa_previous_refresh_digest) WHERE poa_previous_refresh_digest IS NOT NULL;

ALTER TABLE pid_status_index_allocation
    ADD COLUMN list_number integer NOT NULL DEFAULT 1 CHECK (list_number > 0),
    ADD COLUMN list_id text;

UPDATE pid_status_index_allocation
SET list_id = 'https://status.bg-open-wallet.test/' ||
    CASE configuration WHEN 'MDOC' THEN 'pid-mdoc' WHEN 'SD_JWT' THEN 'pid-sd-jwt' END ||
    '/v1/' || run_id || '/list-1';

ALTER TABLE pid_status_index_allocation
    ALTER COLUMN list_id SET NOT NULL,
    ALTER COLUMN list_number DROP DEFAULT,
    DROP CONSTRAINT pid_status_index_allocation_pkey,
    ADD PRIMARY KEY (run_id, list_id, status_index);

CREATE INDEX pid_status_list_slots_idx ON pid_status_index_allocation (run_id, configuration, list_number, status_index);

CREATE TABLE pid_attestation_status_head (
    run_id text NOT NULL,
    role text NOT NULL,
    list_uri text NOT NULL,
    issued_at timestamptz NOT NULL,
    digest text NOT NULL,
    valid_until timestamptz NOT NULL,
    PRIMARY KEY (run_id, role, list_uri)
);
