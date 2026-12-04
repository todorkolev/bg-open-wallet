-- Store the frozen per-index layout alongside each prepared final status list for HTTP discovery.
ALTER TABLE final_status_publication
    ADD COLUMN layout_json bytea;
