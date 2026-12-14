CREATE TABLE remote_client_configs (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    username text NOT NULL,
    protocol text NOT NULL CHECK (protocol IN ('openvpn', 'wireguard', 'anyconnect', 'l2tp')),
    filename text NOT NULL,
    content text NOT NULL,
    secret text NOT NULL DEFAULT '',
    extra text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (node_id, username, protocol, filename),
    CHECK (length(username) BETWEEN 1 AND 96),
    CHECK (length(filename) BETWEEN 1 AND 80),
    CHECK (length(content) BETWEEN 1 AND 65536),
    CHECK (length(secret) <= 128),
    CHECK (length(extra) <= 256)
);

CREATE TABLE remote_sessions (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    username text NOT NULL,
    sessions integer NOT NULL CHECK (sessions >= 0 AND sessions <= 64),
    PRIMARY KEY (node_id, username),
    CHECK (length(username) BETWEEN 1 AND 96)
);
