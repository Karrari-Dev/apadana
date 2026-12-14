CREATE TABLE protocol_secrets (
    secret_id uuid NOT NULL CHECK (secret_id <> '00000000-0000-0000-0000-000000000000'),
    version bigint NOT NULL CHECK (version > 0),
    node_id uuid NOT NULL CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    resource_id uuid NOT NULL CHECK (resource_id <> '00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation > 0),
    credential_revision bigint NOT NULL CHECK (credential_revision > 0),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('wireguard.psk.v1','wireguard.client-private.v1')),
    format smallint NOT NULL CHECK (format = 1),
    key_id uuid NOT NULL CHECK (key_id <> '00000000-0000-0000-0000-000000000000'),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 48),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (secret_id, version),
    UNIQUE (key_id, nonce)
);
