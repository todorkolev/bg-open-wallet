CREATE TABLE poa_lifecycle_reservation (
    association_id text PRIMARY KEY,
    run_id text NOT NULL,
    valid_until timestamptz NOT NULL,
    reference_json bytea NOT NULL,
    preparation_sha256 text,
    retirement_receipt text
);

CREATE INDEX poa_status_reference_lookup ON poa_status_reference(list_uri, status_index);
