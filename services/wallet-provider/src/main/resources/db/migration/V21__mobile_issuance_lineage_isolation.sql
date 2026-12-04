-- Isolate pre-V20 mobile issuance target keys from post-upgrade per-issuance replacement lineage.
ALTER TABLE wp_unit
    ALTER COLUMN mobile_issuance_epoch SET DEFAULT 1;

WITH legacy AS (
    SELECT ctid, -row_number() OVER (ORDER BY mobile_unit, mobile_session, process_id, public_jwk) AS legacy_epoch
    FROM wp_target_key
    WHERE issuance_kind = 'MOBILE_KA' AND mobile_issuance_epoch = 0
)
UPDATE wp_target_key k
SET mobile_issuance_epoch = legacy.legacy_epoch
FROM legacy
WHERE k.ctid = legacy.ctid;

UPDATE wp_unit u
SET mobile_issuance_epoch = GREATEST(
    1,
    COALESCE((SELECT COUNT(*) FROM wp_mobile_wia_status m WHERE m.unit_handle = u.unit_handle), 0) + 1
)
WHERE u.mobile_issuance_epoch <= 0;
