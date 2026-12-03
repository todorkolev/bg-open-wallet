CREATE TABLE poa_wallet_retirement_binding (
    association_id text PRIMARY KEY REFERENCES poa_association(association_id) ON DELETE CASCADE,
    run_id text NOT NULL,
    generation_id bigint NOT NULL CHECK (generation_id > 0),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
    family_dpop_jkt text NOT NULL,
    state text NOT NULL CHECK (state IN ('PENDING', 'COMMITTED')),
    created_at timestamptz NOT NULL,
    committed_at timestamptz,
    CHECK ((state = 'COMMITTED') = (committed_at IS NOT NULL))
);

CREATE UNIQUE INDEX poa_wallet_retirement_binding_family_gen_uidx
    ON poa_wallet_retirement_binding(run_id, family_dpop_jkt, generation_id);
