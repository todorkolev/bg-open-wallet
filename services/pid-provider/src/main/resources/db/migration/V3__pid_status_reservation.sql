CREATE TABLE pid_status_list_layout (
    list_id text PRIMARY KEY,
    run_id text NOT NULL,
    configuration text NOT NULL CHECK (configuration IN ('MDOC','SD_JWT')),
    decoys bytea NOT NULL CHECK (octet_length(decoys) = 16384)
);

ALTER TABLE pid_status_index_allocation
    DROP CONSTRAINT pid_status_index_allocation_status_index_check,
    ADD CHECK (status_index >= 0 AND status_index < 16384),
    ADD COLUMN credential_committed boolean NOT NULL DEFAULT true;

CREATE INDEX pid_status_issuance_format_idx
    ON pid_status_index_allocation (run_id, issuance_id, configuration);

CREATE UNIQUE INDEX pid_status_pending_reservation_idx
    ON pid_status_index_allocation (run_id, issuance_id, configuration)
    WHERE NOT credential_committed;

CREATE VIEW pid_status_publication_input AS
SELECT layout.list_id, layout.configuration, layout.decoys, ARRAY(
    SELECT allocation.status_index FROM pid_status_index_allocation allocation
    WHERE allocation.run_id=layout.run_id AND allocation.list_id=layout.list_id
) AS assigned
FROM pid_status_list_layout layout;
