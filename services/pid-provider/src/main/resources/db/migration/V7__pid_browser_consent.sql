ALTER TABLE pid_issuance_saga ADD COLUMN browser_consent_challenge_digest text;
CREATE UNIQUE INDEX pid_browser_consent_challenge
    ON pid_issuance_saga(browser_consent_challenge_digest)
    WHERE browser_consent_challenge_digest IS NOT NULL;
