CREATE TABLE api_keys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (id BETWEEN 1 AND 9007199254740991),
    owner_user_id bigint NOT NULL REFERENCES identity_admins(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    prefix text NOT NULL CHECK (char_length(prefix) = 16),
    key_digest text NOT NULL CHECK (key_digest ~ '^[0-9a-f]{64}$'),
    scopes text[] NOT NULL CHECK (
        cardinality(scopes) BETWEEN 1 AND 32
        AND scopes <@ ARRAY[
            'logs.read',
            'nodes.read',
            'nodes.write',
            'resellers.manage',
            'settings.read',
            'settings.write',
            'stats.read',
            'users.read',
            'users.write'
        ]::text[]
    ),
    rate_limit_per_minute integer NOT NULL DEFAULT 120 CHECK (rate_limit_per_minute BETWEEN 1 AND 10000),
    expires_at timestamptz,
    last_used_at timestamptz,
    rotated_from_id bigint,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX api_keys_digest ON api_keys (key_digest);
CREATE INDEX api_keys_owner_open ON api_keys (owner_user_id, id DESC) WHERE revoked_at IS NULL;

ALTER TABLE api_keys
    ADD CONSTRAINT api_keys_rotated_from
    FOREIGN KEY (rotated_from_id) REFERENCES api_keys(id) ON DELETE SET NULL;
