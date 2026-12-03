CREATE TABLE published_status_object (
    compact_jws_sha256 text PRIMARY KEY CHECK (compact_jws_sha256 ~ '^[0-9a-f]{64}$'),
    exact_compact_jws bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Deterministically backfill pre-V6 committed PoA associations so retries and public retirement
-- see the historical receipt and commit timestamp without re-signing at retry wall-clock time.
UPDATE poa_lifecycle_reservation r
SET committed_receipt = r.retirement_receipt,
    committed_at = date_trunc('second', a.created_at)
FROM poa_association a
WHERE a.association_id = r.association_id
  AND a.run_id = r.run_id
  AND r.committed_receipt IS NULL
  AND r.retirement_receipt IS NOT NULL;
