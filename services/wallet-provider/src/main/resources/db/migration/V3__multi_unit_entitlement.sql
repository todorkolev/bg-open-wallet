ALTER TABLE wp_bootstrap DROP CONSTRAINT wp_bootstrap_account_handle_key;
ALTER TABLE wp_bootstrap ADD COLUMN additional_unit boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX wp_bootstrap_initial_account ON wp_bootstrap(account_handle) WHERE NOT additional_unit;
ALTER TABLE wp_unit DROP CONSTRAINT wp_unit_credential_id_key;
CREATE INDEX wp_unit_account ON wp_unit(account_handle);
CREATE INDEX wp_unit_recovery_credential ON wp_unit(credential_id);
