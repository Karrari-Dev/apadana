ALTER TABLE user_accounts
    ADD COLUMN reseller_hold boolean NOT NULL DEFAULT false;

CREATE TABLE resellers (
    id bigint PRIMARY KEY REFERENCES identity_admins(id),
    max_users bigint CHECK (max_users IS NULL OR max_users BETWEEN 0 AND 1000000),
    traffic_pool_bytes bigint CHECK (traffic_pool_bytes IS NULL OR traffic_pool_bytes >= 0),
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    cap_allocation boolean NOT NULL DEFAULT false,
    allocated_bytes bigint NOT NULL DEFAULT 0 CHECK (allocated_bytes >= 0),
    expires_at timestamptz,
    speed_limit_kbps bigint CHECK (speed_limit_kbps IS NULL OR speed_limit_kbps >= 0),
    allowed_protocols text[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_protocols) <= 4),
    allowed_node_ids bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_node_ids) <= 50),
    note text CHECK (note IS NULL OR char_length(note) <= 500),
    panel_domain text NOT NULL DEFAULT '' CHECK (char_length(panel_domain) <= 253),
    panel_path text NOT NULL DEFAULT '' CHECK (char_length(panel_path) <= 64),
    panel_port integer CHECK (panel_port IS NULL OR panel_port BETWEEN 1 AND 65535),
    sub_domain text NOT NULL DEFAULT '' CHECK (char_length(sub_domain) <= 253),
    sub_path text NOT NULL DEFAULT '' CHECK (char_length(sub_path) <= 64),
    sub_port integer CHECK (sub_port IS NULL OR sub_port BETWEEN 1 AND 65535),
    panel_certificate text CHECK (panel_certificate IS NULL OR (char_length(panel_certificate) <= 20000 AND position('PRIVATE KEY' in panel_certificate) = 0)),
    sub_certificate text CHECK (sub_certificate IS NULL OR (char_length(sub_certificate) <= 20000 AND position('PRIVATE KEY' in sub_certificate) = 0)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (panel_port IS NULL OR sub_port IS NULL OR panel_port <> sub_port)
);

CREATE TABLE reseller_jobs (
    id uuid PRIMARY KEY,
    reseller_id bigint NOT NULL,
    username text NOT NULL,
    status text NOT NULL CHECK (status IN ('completed', 'failed')),
    target_count bigint NOT NULL CHECK (target_count >= 0),
    processed_count bigint NOT NULL CHECK (processed_count >= 0),
    failed_count bigint NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    error_message text CHECK (error_message IS NULL OR char_length(error_message) <= 160),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'apadana') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON resellers, reseller_jobs TO apadana;
    END IF;
END $$;
