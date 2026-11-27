-- Reconstruct missing layouts for all pre-V3 allocations, including sealed lists.
-- Previously persisted decoys remain immutable. For legacy lists without decoys,
-- rank the free slots by a stable hash of the URI and index.
INSERT INTO pid_status_list_layout (list_id, run_id, configuration, decoys)
SELECT legacy.list_id, legacy.run_id, legacy.configuration, layout.decoys
FROM (
    SELECT DISTINCT allocation.list_id, allocation.run_id, allocation.configuration
    FROM pid_status_index_allocation allocation
    WHERE NOT EXISTS (SELECT 1 FROM pid_status_list_layout layout WHERE layout.list_id = allocation.list_id)
) legacy
CROSS JOIN LATERAL (
    WITH ranked_decoys AS (
        SELECT slot.status_index, row_number() OVER (
            ORDER BY sha256(convert_to(legacy.list_id || ':' || slot.status_index, 'UTF8')), slot.status_index
        ) AS rank
        FROM generate_series(0, 16383) AS slot(status_index)
        WHERE NOT EXISTS (
            SELECT 1 FROM pid_status_index_allocation allocation
            WHERE allocation.run_id = legacy.run_id AND allocation.list_id = legacy.list_id
              AND allocation.status_index = slot.status_index
        )
    )
    SELECT decode(string_agg(CASE WHEN decoy.rank <= 2048 THEN '01'
                                 WHEN decoy.rank <= 4096 THEN '02'
                                 ELSE '00' END, '' ORDER BY slot.status_index), 'hex') AS decoys
    FROM generate_series(0, 16383) AS slot(status_index)
    LEFT JOIN ranked_decoys decoy ON decoy.status_index = slot.status_index AND decoy.rank <= 4096
) layout;

-- Sparse assignment bitmap. The PID identity purge deletes the separate join
-- to issuance IDs. Publication keeps these anonymous slots through finalization.
CREATE TABLE pid_status_publication_slot (
    list_id text NOT NULL REFERENCES pid_status_list_layout(list_id) ON DELETE CASCADE,
    status_index integer NOT NULL CHECK (status_index BETWEEN 0 AND 16383),
    status_value integer NOT NULL CHECK (status_value BETWEEN 0 AND 2),
    PRIMARY KEY (list_id, status_index)
);

INSERT INTO pid_status_publication_slot (list_id, status_index, status_value)
SELECT allocation.list_id, allocation.status_index,
       CASE COALESCE(convert_from(saga.encrypted_saga, 'UTF8')::jsonb ->> 'pairStatus',
                     CASE WHEN saga.state = 'REVOKED' THEN 'INVALID' ELSE 'VALID' END)
           WHEN 'VALID' THEN 0
           WHEN 'INVALID' THEN 1
           WHEN 'SUSPENDED' THEN 2
       END
FROM pid_status_index_allocation allocation
JOIN pid_issuance_saga saga ON saga.issuance_id = allocation.issuance_id;

-- Preserve the existing view and its grants. Both arrays share the same order.
-- An orphaned layout from a pre-upgrade identity purge has no recoverable assignments.
CREATE OR REPLACE VIEW pid_status_publication_input AS
SELECT layout.list_id, layout.configuration, layout.decoys, slots.assigned, slots.assigned_status
FROM pid_status_list_layout layout
CROSS JOIN LATERAL (
    SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
           array_agg(slot.status_value ORDER BY slot.status_index) AS assigned_status
    FROM pid_status_publication_slot slot
    WHERE slot.list_id = layout.list_id
    GROUP BY slot.list_id
) slots;
