ALTER TABLE wp_issuance_leg
    ADD COLUMN padded_response bytea,
    ADD CONSTRAINT wp_issuance_leg_padded_response_size
        CHECK (padded_response IS NULL OR octet_length(padded_response) = 65536);
