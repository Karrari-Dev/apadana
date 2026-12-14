CREATE TABLE accounting_lifetimes (
    lifetime text COLLATE "C" PRIMARY KEY CHECK (octet_length(lifetime) BETWEEN 1 AND 256),
    node_id uuid NOT NULL CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL CHECK (user_id <> '00000000-0000-0000-0000-000000000000'),
    protocol text NOT NULL CHECK (protocol IN ('openvpn','wireguard','ocserv','l2tp')),
    baseline_sequence bigint NOT NULL CHECK (baseline_sequence > 0),
    baseline_upload_bytes bigint NOT NULL CHECK (baseline_upload_bytes >= 0),
    baseline_download_bytes bigint NOT NULL CHECK (baseline_download_bytes >= 0),
    baseline_terminal boolean NOT NULL,
    sequence bigint NOT NULL CHECK (sequence >= baseline_sequence),
    upload_bytes bigint NOT NULL CHECK (upload_bytes >= baseline_upload_bytes),
    download_bytes bigint NOT NULL CHECK (download_bytes >= baseline_download_bytes),
    terminal boolean NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (NOT baseline_terminal OR terminal)
);

CREATE INDEX accounting_lifetimes_owner ON accounting_lifetimes (node_id, user_id, protocol);

CREATE TABLE accounting_user_totals (
    user_id uuid PRIMARY KEY CHECK (user_id <> '00000000-0000-0000-0000-000000000000'),
    upload_bytes bigint NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL DEFAULT 0 CHECK (download_bytes >= 0)
);

CREATE TABLE accounting_protocol_totals (
    user_id uuid NOT NULL REFERENCES accounting_user_totals (user_id),
    protocol text COLLATE "C" NOT NULL CHECK (protocol IN ('openvpn','wireguard','ocserv','l2tp')),
    upload_bytes bigint NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL DEFAULT 0 CHECK (download_bytes >= 0),
    PRIMARY KEY (user_id, protocol)
);
