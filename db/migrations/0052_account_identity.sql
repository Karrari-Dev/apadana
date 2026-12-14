ALTER TABLE remote_usage
    ADD COLUMN owner_id uuid;

UPDATE remote_usage r
SET owner_id = u.resource_id
FROM user_accounts u
WHERE r.owner_id IS NULL AND NOT u.deleted AND u.username = r.username;

CREATE INDEX remote_usage_owner ON remote_usage(owner_id) WHERE owner_id IS NOT NULL;

CREATE TABLE user_create_tombstones (
    operation_id uuid PRIMARY KEY,
    resource_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE user_bulk_jobs
    ADD COLUMN inflight_operation uuid;

CREATE TABLE session_seats (
    node_id bigint NOT NULL,
    protocol text NOT NULL CHECK (protocol IN ('openvpn', 'wireguard', 'anyconnect', 'l2tp_ipsec')),
    instance_id text NOT NULL CHECK (char_length(instance_id) BETWEEN 1 AND 64 AND position(':' IN instance_id) = 0),
    resource_id uuid NOT NULL,
    username text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (node_id, protocol, instance_id)
);

CREATE INDEX session_seats_resource ON session_seats(resource_id);

CREATE TABLE usage_reset_fences (
    operation_id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
