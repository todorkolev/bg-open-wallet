CREATE TABLE wp_w2w_fixture (
    run_id text PRIMARY KEY,
    fixture_digest text NOT NULL
);

CREATE TABLE wp_w2w_reader_key (
    public_key_digest text PRIMARY KEY,
    run_id text NOT NULL REFERENCES wp_w2w_fixture(run_id)
);

CREATE TABLE wp_w2w_provision_attempt (
    run_id text NOT NULL,
    unit_handle text NOT NULL REFERENCES wp_unit(unit_handle),
    attempted_at timestamptz NOT NULL
);

CREATE INDEX wp_w2w_provision_unit_window ON wp_w2w_provision_attempt(run_id, unit_handle, attempted_at);
