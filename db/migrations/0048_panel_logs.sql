CREATE TABLE audit_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_user_id bigint,
    action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 96),
    target_type text NOT NULL CHECK (char_length(target_type) BETWEEN 1 AND 64),
    target_id text CHECK (target_id IS NULL OR char_length(target_id) BETWEEN 1 AND 96),
    ip_address text CHECK (ip_address IS NULL OR char_length(ip_address) <= 64),
    user_agent text CHECK (user_agent IS NULL OR char_length(user_agent) <= 512),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX audit_logs_actor_created ON audit_logs (actor_user_id, created_at DESC, id DESC);
CREATE INDEX audit_logs_action_created ON audit_logs (action, created_at DESC, id DESC);
CREATE INDEX audit_logs_target ON audit_logs (target_type, target_id);

CREATE TABLE panel_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    severity text NOT NULL CHECK (severity IN ('error', 'warn', 'info')),
    source text NOT NULL CHECK (source IN ('panel', 'agent', 'collector', 'sync', 'openvpn', 'wireguard', 'anyconnect', 'l2tp')),
    logger_name text CHECK (logger_name IS NULL OR char_length(logger_name) <= 128),
    message text NOT NULL CHECK (char_length(message) BETWEEN 1 AND 4000),
    context jsonb NOT NULL DEFAULT '{}'::jsonb,
    fingerprint text CHECK (fingerprint IS NULL OR char_length(fingerprint) = 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX panel_events_created ON panel_events (created_at DESC, id DESC);
CREATE INDEX panel_events_severity_created ON panel_events (severity, created_at DESC);
CREATE INDEX panel_events_fingerprint ON panel_events (fingerprint, created_at DESC);

CREATE TABLE panel_runtime_state (
    state_key text PRIMARY KEY CHECK (char_length(state_key) BETWEEN 1 AND 64),
    state_value text NOT NULL CHECK (char_length(state_value) <= 4000)
);

ALTER TABLE panel_settings
    ADD COLUMN telegram_backup_last_run_at timestamptz;
