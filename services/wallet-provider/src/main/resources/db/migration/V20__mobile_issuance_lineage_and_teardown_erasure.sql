-- Per-PID-issuance mobile replacement-KA lineage and durable teardown erasure latch.
ALTER TABLE wp_unit
    ADD COLUMN mobile_issuance_epoch bigint NOT NULL DEFAULT 0;

ALTER TABLE wp_target_key
    ADD COLUMN mobile_issuance_epoch bigint NOT NULL DEFAULT 0;

CREATE TABLE wp_teardown_erasure (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    erased_at timestamptz NOT NULL DEFAULT now()
);
