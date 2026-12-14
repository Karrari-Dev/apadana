CREATE TABLE remote_nodes (
    id bigint PRIMARY KEY REFERENCES user_locations(id) CHECK (id > 1 AND id <= 9007199254740991),
    address text NOT NULL CHECK (char_length(address) BETWEEN 1 AND 255),
    ssh_port integer NOT NULL CHECK (ssh_port BETWEEN 1 AND 65535),
    region text NOT NULL CHECK (char_length(region) BETWEEN 1 AND 64),
    status text NOT NULL CHECK (status IN ('provisioning','active','offline','failed')),
    protocols text[] NOT NULL CHECK (
        cardinality(protocols) BETWEEN 1 AND 4
        AND protocols <@ ARRAY['openvpn','wireguard','anyconnect','l2tp']::text[]
    ),
    openvpn_port integer CHECK (openvpn_port IS NULL OR openvpn_port BETWEEN 1 AND 65535),
    openvpn_transport text NOT NULL DEFAULT 'udp' CHECK (openvpn_transport IN ('udp','tcp')),
    wireguard_port integer CHECK (wireguard_port IS NULL OR wireguard_port BETWEEN 1 AND 65535),
    anyconnect_port integer CHECK (anyconnect_port IS NULL OR anyconnect_port BETWEEN 1 AND 65535),
    anyconnect_port_udp integer CHECK (anyconnect_port_udp IS NULL OR anyconnect_port_udp BETWEEN 1 AND 65535),
    agent_version text NOT NULL DEFAULT '',
    panel_url text NOT NULL DEFAULT '',
    last_heartbeat_at timestamptz,
    credential_hash bytea CHECK (credential_hash IS NULL OR octet_length(credential_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE node_enrollments (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE TABLE node_jobs (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    node_id bigint REFERENCES remote_nodes(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('provision','decommission','reconnect','update_agent')),
    status text NOT NULL CHECK (status IN ('running','success','failed','cancelled')),
    log text NOT NULL DEFAULT '' CHECK (char_length(log) <= 16000),
    error text CHECK (error IS NULL OR char_length(error) <= 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE remote_assignments (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES user_accounts(id) ON DELETE CASCADE,
    username text NOT NULL,
    PRIMARY KEY (node_id, user_id)
);

CREATE TABLE remote_usage (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    username text NOT NULL,
    upload_bytes bigint NOT NULL CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL CHECK (download_bytes >= 0),
    PRIMARY KEY (node_id, username)
);
