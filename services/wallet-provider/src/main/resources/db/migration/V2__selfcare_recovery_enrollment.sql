CREATE TABLE wp_recovery_enrollment (
    attempt_id text PRIMARY KEY REFERENCES wp_bootstrap(attempt_id),
    credential_id text NOT NULL UNIQUE,
    public_x text NOT NULL,
    public_y text NOT NULL,
    sign_count bigint NOT NULL CHECK (sign_count >= 0),
    UNIQUE (public_x, public_y)
);
