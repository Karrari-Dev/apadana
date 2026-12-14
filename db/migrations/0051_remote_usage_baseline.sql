CREATE TABLE remote_usage_baselines (
    user_id uuid NOT NULL,
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    upload_bytes bigint NOT NULL CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL CHECK (download_bytes >= 0),
    PRIMARY KEY (user_id, node_id)
);

DO $$
DECLARE
    cname text;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid = 'node_commands'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%kind%';
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE node_commands DROP CONSTRAINT %I', cname);
    END IF;
END $$;

ALTER TABLE node_commands ADD CONSTRAINT node_commands_kind_check
    CHECK (kind IN ('disconnect', 'account', 'drop', 'restart', 'listen', 'psk', 'rekey'));
