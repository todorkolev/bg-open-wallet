ALTER TABLE poa_lifecycle_reservation
    ADD COLUMN committed_receipt text,
    ADD COLUMN committed_at timestamptz;

CREATE TABLE poa_wallet_retirement (
    association_id text PRIMARY KEY REFERENCES poa_association(association_id) ON DELETE CASCADE,
    run_id text NOT NULL,
    binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
    padded_response bytea NOT NULL,
    committed_at timestamptz NOT NULL
);
