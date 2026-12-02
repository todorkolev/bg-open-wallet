-- Transient UNVERIFIABLE upstream reads defer the association durably instead of
-- leaving it at the head of the due window, so stuck associations can never starve
-- confirmed-invalid cascades and never spin the cascade loop.
ALTER TABLE poa_association ADD COLUMN next_check_at timestamptz;
CREATE INDEX poa_association_next_check_idx ON poa_association(next_check_at) WHERE cascaded_at IS NULL;
