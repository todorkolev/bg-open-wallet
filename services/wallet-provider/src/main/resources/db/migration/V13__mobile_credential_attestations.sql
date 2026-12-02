CREATE TABLE wp_mobile_wia_status (
    wia_digest text PRIMARY KEY CHECK (wia_digest ~ '^[0-9a-f]{64}$'),
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle) ON DELETE CASCADE,
    wia_status_uri text NOT NULL,
    wia_status_index integer NOT NULL,
    wia_status_expires_at text NOT NULL
);

CREATE TABLE wp_mobile_holder_key_history (
    fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$')
);

-- Previously enrolled mobile holder key handles already contain the JWK digest.
INSERT INTO wp_mobile_holder_key_history (fingerprint)
SELECT DISTINCT substring(split_part(key, ',', 1) FROM 26)
FROM wp_unit, LATERAL unnest(string_to_array(device_keys, ';')) AS key
WHERE split_part(key, ',', 1) ~ '^mobile-credential-target-[0-9a-f]{64}$';

-- Give legacy active keys a full attestation lifetime from upgrade before pruning them.
UPDATE wp_unit SET device_keys = (
    SELECT string_agg(
        CASE WHEN split_part(key, ',', 1) ~ '^mobile-credential-target-[0-9a-f]{64}$'
        THEN key || ',' || (floor(extract(epoch FROM statement_timestamp()))::bigint + 900)::text
        ELSE key END,
        ';' ORDER BY ordinal)
    FROM unnest(string_to_array(device_keys, ';')) WITH ORDINALITY AS keys(key, ordinal)
) WHERE device_keys LIKE '%mobile-credential-target-%';
