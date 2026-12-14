ALTER TABLE openvpn_authorities
    ADD CONSTRAINT openvpn_authorities_node_authority UNIQUE (node_id, authority_id);

CREATE TABLE openvpn_servers (
    node_id uuid PRIMARY KEY REFERENCES openvpn_authorities(node_id),
    authority_id uuid NOT NULL,
    server_id uuid NOT NULL UNIQUE CHECK (server_id <> '00000000-0000-0000-0000-000000000000' AND server_id <> node_id AND server_id <> authority_id),
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    version bigint NOT NULL CHECK (version > 0),
    key_id uuid NOT NULL CHECK (key_id <> '00000000-0000-0000-0000-000000000000'),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 16400),
    FOREIGN KEY (node_id, authority_id) REFERENCES openvpn_authorities (node_id, authority_id)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'apadana') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON openvpn_servers TO apadana;
    END IF;
END $$;
