CREATE TABLE status_run_publication (
    profile_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    early_shutdown_at TIMESTAMPTZ,
    PRIMARY KEY (profile_id, run_id)
);
