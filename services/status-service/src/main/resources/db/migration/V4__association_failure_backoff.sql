-- Consecutive transient UNVERIFIABLE reads drive a bounded exponential retry backoff, and the due
-- window is ordered by when an association was next expected to be checked, so associations stuck
-- on a hanging status list sort behind healthy ones instead of occupying every sweep.
ALTER TABLE poa_association ADD COLUMN upstream_failure_count integer NOT NULL DEFAULT 0
    CHECK (upstream_failure_count >= 0);
CREATE INDEX poa_association_due_order_idx
    ON poa_association (COALESCE(next_check_at, last_upstream_check_at), association_id) WHERE cascaded_at IS NULL;
