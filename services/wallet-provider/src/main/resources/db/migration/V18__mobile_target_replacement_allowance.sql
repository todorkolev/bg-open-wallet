-- Existing keys lack a recorded enrollment binding and have no replacement allowance.
-- Drain the 15-minute V16 recovery window before upgrade. Legacy rows with no
-- exact padded response continue to refuse recovery after upgrade.
ALTER TABLE wp_target_key
    ADD COLUMN mobile_unit text,
    ADD COLUMN mobile_session text,
    ADD COLUMN mobile_issuer text,
    ADD COLUMN mobile_nonce_lane text,
    ADD COLUMN mobile_key_storage text,
    ADD COLUMN mobile_user_authentication text,
    ADD COLUMN replacement_used boolean NOT NULL DEFAULT true;
