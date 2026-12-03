-- Reserve legacy key fingerprints for holder reuse checks without removing keys used for unit PoP.
WITH legacy_keys AS (
    SELECT unit_handle, parts[1] AS handle, parts[2] AS x, parts[3] AS y
    FROM wp_unit
    CROSS JOIN LATERAL unnest(string_to_array(device_keys, ';')) AS key
    CROSS JOIN LATERAL string_to_array(key, ',') AS parts
    WHERE parts[1] !~ '^(wallet-instance-pop|mobile-credential-target)-[0-9a-f]{64}$'
)
INSERT INTO wp_mobile_holder_key_history (fingerprint)
SELECT encode(sha256(convert_to(format('{"crv":"P-256","kty":"EC","x":%s,"y":%s}',
    to_json(legacy.x), to_json(legacy.y)), 'UTF8')), 'hex')
FROM legacy_keys AS legacy
WHERE legacy.handle <> 'wallet-instance-pop'
    AND NOT EXISTS (
        SELECT 1 FROM legacy_keys AS pop
        WHERE pop.unit_handle = legacy.unit_handle AND pop.handle = 'wallet-instance-pop'
            AND (pop.x, pop.y) = (legacy.x, legacy.y)
    )
ON CONFLICT DO NOTHING;
