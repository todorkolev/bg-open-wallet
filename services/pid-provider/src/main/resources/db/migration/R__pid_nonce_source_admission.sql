ALTER TABLE pid_issuer_nonce ADD COLUMN IF NOT EXISTS source_ip text;
CREATE INDEX IF NOT EXISTS pid_issuer_nonce_outstanding_source_idx
    ON pid_issuer_nonce (source_ip, expires_at) WHERE NOT used AND source_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS pid_dpop_replay_retain_until_idx ON pid_dpop_replay (retain_until);
