CREATE TABLE wp_rights_intake_inbox (
    receipt_id text PRIMARY KEY CHECK (receipt_id ~ '^[A-Za-z0-9_-]{43}$'),
    controller text NOT NULL CHECK (controller IN ('wallet-provider', 'pid-issuer', 'egov-service')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);

CREATE INDEX wp_rights_intake_controller_expiry ON wp_rights_intake_inbox (controller, expires_at);
