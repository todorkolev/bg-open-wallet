ALTER TABLE wp_status_index ADD COLUMN list_uri text;

UPDATE wp_status_index AS reservation
SET list_uri = process.wia_status_uri
FROM wp_issuance_process AS process
WHERE reservation.kind = 'WIA' AND reservation.index_value = process.wia_status_index;

UPDATE wp_status_index AS reservation
SET list_uri = leg.ka_status_uri
FROM wp_issuance_leg AS leg
WHERE reservation.kind = 'KA' AND reservation.index_value = leg.ka_status_index
    AND leg.state = 'COMMITTED';

-- Reservations without an issued reference do not belong to a published list.
DELETE FROM wp_status_index WHERE list_uri IS NULL;

ALTER TABLE wp_status_index
    ALTER COLUMN list_uri SET NOT NULL,
    DROP CONSTRAINT wp_status_index_pkey,
    DROP CONSTRAINT wp_status_index_index_value_check,
    ADD PRIMARY KEY (kind, list_uri, index_value),
    ADD CHECK (index_value >= 0 AND index_value < 16384);
