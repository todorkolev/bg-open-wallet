ALTER TABLE wp_recovery_enrollment
    ADD COLUMN origin text NOT NULL DEFAULT 'https://selfcare.bg-open-wallet.test';
