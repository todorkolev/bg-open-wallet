ALTER TABLE wp_recovery_enrollment
    ALTER COLUMN origin DROP DEFAULT,
    ALTER COLUMN origin DROP NOT NULL;

UPDATE wp_recovery_enrollment
SET origin = NULL
WHERE origin = 'https://selfcare.bg-open-wallet.test';
