ALTER TABLE remote_nodes
    ADD COLUMN probe_fail_streak integer NOT NULL DEFAULT 0,
    ADD COLUMN probe_success_streak integer NOT NULL DEFAULT 0,
    ADD COLUMN probe_allowed boolean NOT NULL DEFAULT true;
