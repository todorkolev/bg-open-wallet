-- Legacy activation keys under any handle other than wallet-instance-pop could receive a mobile KA without a reuse record.
-- Reserve those fingerprints for holder-key reuse checks, including keys still enrolled for fallback PoP.
INSERT INTO wp_mobile_holder_key_history (fingerprint)
SELECT encode(sha256(convert_to(format('{"crv":"P-256","kty":"EC","x":%s,"y":%s}',
    to_json(parts[2]), to_json(parts[3])), 'UTF8')), 'hex')
FROM wp_unit
CROSS JOIN LATERAL unnest(string_to_array(device_keys, ';')) AS key
CROSS JOIN LATERAL string_to_array(key, ',') AS parts
WHERE parts[1] <> 'wallet-instance-pop'
    AND parts[1] !~ '^(wallet-instance-pop|mobile-credential-target)-[0-9a-f]{64}$'
ON CONFLICT DO NOTHING;
