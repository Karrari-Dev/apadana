ALTER TABLE remote_nodes
    ADD COLUMN desired_revision bigint NOT NULL DEFAULT 1 CHECK (desired_revision > 0),
    ADD COLUMN applied_revision bigint NOT NULL DEFAULT 0 CHECK (applied_revision >= 0),
    ADD COLUMN sync_error text CHECK (sync_error IS NULL OR char_length(sync_error) <= 160);

ALTER TABLE remote_assignments
    ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0);
