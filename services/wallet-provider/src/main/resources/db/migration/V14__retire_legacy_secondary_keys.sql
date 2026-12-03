-- A legacy activation secondary key could receive a mobile KA without a reuse record.
-- Keep the named PoP key, or the sole legacy device key when no named PoP exists.
WITH legacy_keys AS (
    SELECT unit_handle, parts[1] AS handle, parts[2] AS x, parts[3] AS y,
        parts[1] NOT LIKE 'wallet-instance-pop-%'
            AND parts[1] NOT LIKE 'mobile-credential-target-%' AS fallback_pop_candidate
    FROM wp_unit
    CROSS JOIN LATERAL unnest(string_to_array(device_keys, ';')) AS key
    CROSS JOIN LATERAL string_to_array(key, ',') AS parts
    WHERE parts[1] !~ '^(wallet-instance-pop|mobile-credential-target)-[0-9a-f]{64}$'
), classified_keys AS (
    SELECT handle, x, y, fallback_pop_candidate,
        count(*) FILTER (WHERE fallback_pop_candidate) OVER unit_keys AS fallback_pop_count,
        max(x || ',' || y) FILTER (WHERE handle = 'wallet-instance-pop') OVER unit_keys AS pop_coordinates
    FROM legacy_keys
    WINDOW unit_keys AS (PARTITION BY unit_handle)
)
INSERT INTO wp_mobile_holder_key_history (fingerprint)
SELECT encode(sha256(convert_to(format('{"crv":"P-256","kty":"EC","x":%s,"y":%s}',
    to_json(x), to_json(y)), 'UTF8')), 'hex')
FROM classified_keys
WHERE handle <> 'wallet-instance-pop' AND (x || ',' || y) IS DISTINCT FROM pop_coordinates
    AND (pop_coordinates IS NOT NULL OR fallback_pop_count <> 1 OR NOT fallback_pop_candidate)
ON CONFLICT DO NOTHING;
