ALTER TABLE remote_live_sessions
    ADD COLUMN resource_id uuid;

CREATE INDEX remote_live_sessions_resource ON remote_live_sessions(resource_id) WHERE resource_id IS NOT NULL;
