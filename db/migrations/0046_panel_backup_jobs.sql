CREATE TABLE panel_backup_jobs (
    id uuid PRIMARY KEY,
    owner_id bigint NOT NULL REFERENCES identity_admins(id),
    job_type text COLLATE "C" NOT NULL CHECK (job_type IN ('create', 'restore')),
    status text COLLATE "C" NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    backup_id text COLLATE "C" CHECK (backup_id IS NULL OR char_length(backup_id) BETWEEN 1 AND 80),
    error_message text COLLATE "C" CHECK (error_message IS NULL OR char_length(error_message) <= 400),
    result jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz
);
CREATE INDEX panel_backup_jobs_open ON panel_backup_jobs (created_at) WHERE completed_at IS NULL;
GRANT SELECT, INSERT, UPDATE, DELETE ON panel_backup_jobs TO apadana;
