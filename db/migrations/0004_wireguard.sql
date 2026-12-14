CREATE TABLE wireguard_interfaces (
    node_id uuid NOT NULL CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    id uuid NOT NULL CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    pool cidr NOT NULL CHECK (family(pool)=4 AND masklen(pool) BETWEEN 16 AND 30),
    server_address inet NOT NULL CHECK (family(server_address)=4 AND masklen(server_address)=32),
    public_key bytea NOT NULL CHECK (octet_length(public_key)=32 AND public_key <> decode(repeat('00',32),'hex')),
    endpoint text COLLATE "C" NOT NULL CHECK (length(endpoint) BETWEEN 3 AND 320),
    dns inet[] NOT NULL CHECK (cardinality(dns) <= 8 AND array_position(dns,NULL) IS NULL),
    PRIMARY KEY (node_id,id),
    CHECK (server_address << pool AND host(server_address) <> host(network(pool)) AND host(server_address) <> host(broadcast(pool)))
);

CREATE TABLE wireguard_placements (
    node_id uuid NOT NULL CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    resource_id uuid NOT NULL CHECK (resource_id <> '00000000-0000-0000-0000-000000000000'),
    interface_id uuid NOT NULL CHECK (interface_id <> '00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation=1),
    revision bigint NOT NULL CHECK (revision > 0),
    credential_revision bigint NOT NULL CHECK (credential_revision=1),
    public_key bytea NOT NULL CHECK (octet_length(public_key)=32 AND public_key <> decode(repeat('00',32),'hex')),
    address_ipv4 inet NOT NULL CHECK (family(address_ipv4)=4 AND masklen(address_ipv4)=32),
    psk_secret_id uuid NOT NULL CHECK (psk_secret_id <> '00000000-0000-0000-0000-000000000000'),
    psk_version bigint NOT NULL CHECK (psk_version > 0),
    private_secret_id uuid NOT NULL CHECK (private_secret_id <> '00000000-0000-0000-0000-000000000000'),
    private_version bigint NOT NULL CHECK (private_version > 0),
    state text COLLATE "C" NOT NULL CHECK (state IN ('pending','active','removing','retired')),
    provision_command_id uuid NOT NULL UNIQUE CHECK (provision_command_id <> '00000000-0000-0000-0000-000000000000'),
    command_id uuid NOT NULL UNIQUE CHECK (command_id <> '00000000-0000-0000-0000-000000000000'),
    PRIMARY KEY (node_id,resource_id),
    FOREIGN KEY (node_id,interface_id) REFERENCES wireguard_interfaces(node_id,id),
    FOREIGN KEY (psk_secret_id,psk_version) REFERENCES protocol_secrets(secret_id,version),
    FOREIGN KEY (private_secret_id,private_version) REFERENCES protocol_secrets(secret_id,version),
    FOREIGN KEY (provision_command_id) REFERENCES sync_commands(id),
    FOREIGN KEY (command_id) REFERENCES sync_commands(id),
    CHECK (psk_secret_id <> private_secret_id),
    CHECK ((state IN ('pending','active') AND revision=1 AND command_id=provision_command_id)
        OR (state IN ('removing','retired') AND revision>1 AND command_id<>provision_command_id))
);

CREATE UNIQUE INDEX wireguard_live_address ON wireguard_placements(node_id,interface_id,address_ipv4)
    WHERE state IN ('pending','active','removing');
CREATE UNIQUE INDEX wireguard_live_public_key ON wireguard_placements(node_id,public_key)
    WHERE state IN ('pending','active','removing');
