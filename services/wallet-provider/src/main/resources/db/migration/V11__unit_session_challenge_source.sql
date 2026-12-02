ALTER TABLE wp_unit_session_challenge
    ADD COLUMN source_prefix text NOT NULL DEFAULT '';

CREATE INDEX wp_unit_session_challenge_unit_source
    ON wp_unit_session_challenge(unit_handle, source_prefix);
