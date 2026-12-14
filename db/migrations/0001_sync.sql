CREATE TABLE sync_resources (
    node_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    command_id uuid NOT NULL,
    operation text NOT NULL CHECK (operation IN ('ensure','remove')),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    payload json NOT NULL CHECK (json_typeof(payload) = 'object'),
    PRIMARY KEY (node_id, resource_id)
);

CREATE TABLE sync_commands (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    operation text NOT NULL CHECK (operation IN ('ensure','remove')),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    payload json NOT NULL CHECK (json_typeof(payload) = 'object'),
    priority smallint NOT NULL CHECK (priority IN (0,10)),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','leased','applied','superseded','dead')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_until timestamptz,
    completed_lease_token uuid,
    finished_at timestamptz,
    error_code text,
    UNIQUE (node_id, resource_id, generation, revision),
    FOREIGN KEY (node_id, resource_id) REFERENCES sync_resources (node_id, resource_id),
    CHECK ((state = 'leased') = (lease_token IS NOT NULL AND lease_until IS NOT NULL))
);

CREATE INDEX sync_ready ON sync_commands (node_id, priority, created_at) WHERE state = 'queued';
CREATE INDEX sync_expired_lease ON sync_commands (node_id, lease_until) WHERE state = 'leased';
