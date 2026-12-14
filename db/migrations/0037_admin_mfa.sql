CREATE TABLE admin_mfa (
    admin_id bigint PRIMARY KEY REFERENCES identity_admins (id) ON DELETE CASCADE,
    pending_secret text NOT NULL DEFAULT '' CHECK (char_length(pending_secret) <= 128),
    secret text NOT NULL DEFAULT '' CHECK (char_length(secret) <= 128),
    last_step bigint NOT NULL DEFAULT 0,
    backup_hashes text NOT NULL DEFAULT '' CHECK (char_length(backup_hashes) <= 4000),
    enabled boolean NOT NULL DEFAULT false
);
