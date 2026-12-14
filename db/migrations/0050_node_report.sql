ALTER TABLE remote_nodes
    ADD COLUMN report jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE remote_live_sessions (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    protocol text NOT NULL CHECK (protocol IN ('openvpn', 'wireguard', 'anyconnect', 'l2tp_ipsec')),
    session_id text NOT NULL CHECK (char_length(session_id) BETWEEN 1 AND 128 AND position(':' IN session_id) = 0),
    username text NOT NULL CHECK (char_length(username) BETWEEN 1 AND 96),
    client_ip text NOT NULL DEFAULT '' CHECK (char_length(client_ip) <= 64),
    connected_at timestamptz NOT NULL,
    rx_bytes bigint NOT NULL DEFAULT 0 CHECK (rx_bytes >= 0),
    tx_bytes bigint NOT NULL DEFAULT 0 CHECK (tx_bytes >= 0),
    PRIMARY KEY (node_id, protocol, session_id)
);

CREATE INDEX remote_live_sessions_user ON remote_live_sessions(username);

CREATE TABLE node_commands (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('disconnect', 'account', 'drop', 'restart', 'listen', 'psk')),
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acked_at timestamptz
);

CREATE INDEX node_commands_open ON node_commands(node_id, id) WHERE acked_at IS NULL;
