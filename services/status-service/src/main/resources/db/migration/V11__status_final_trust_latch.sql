-- An existing checkpoint may already refer to the final projection.
-- Leave its finalization state unknown until the signed archive is reverified.
ALTER TABLE status_upstream_trust_head ADD COLUMN finalized boolean;
