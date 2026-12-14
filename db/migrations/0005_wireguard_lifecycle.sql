ALTER TABLE wireguard_placements
    DROP CONSTRAINT wireguard_placements_generation_check,
    DROP CONSTRAINT wireguard_placements_credential_revision_check,
    DROP CONSTRAINT wireguard_placements_state_check,
    DROP CONSTRAINT wireguard_placements_check1,
    ADD CONSTRAINT wireguard_lifecycle_generation CHECK (generation > 0),
    ADD CONSTRAINT wireguard_lifecycle_credential CHECK (credential_revision > 0),
    ADD CONSTRAINT wireguard_lifecycle_state CHECK (state IN ('pending','active','disabling','disabled','removing','retired')),
    ADD CONSTRAINT wireguard_lifecycle_command CHECK (
      (state IN ('pending','active') AND revision=1
       AND ((generation=1 AND command_id=provision_command_id) OR (generation>1 AND command_id<>provision_command_id)))
      OR (state IN ('disabling','disabled','removing','retired') AND revision>1 AND command_id<>provision_command_id)
    );

DROP INDEX wireguard_live_address;
DROP INDEX wireguard_live_public_key;
CREATE UNIQUE INDEX wireguard_live_address ON wireguard_placements(node_id,interface_id,address_ipv4) WHERE state <> 'retired';
CREATE UNIQUE INDEX wireguard_live_public_key ON wireguard_placements(node_id,public_key) WHERE state <> 'retired';

CREATE TABLE wireguard_operations (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    node_id uuid NOT NULL CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    resource_id uuid NOT NULL CHECK (resource_id <> '00000000-0000-0000-0000-000000000000'),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('provision','suspend','resume','remove')),
    input_digest bytea NOT NULL CHECK (octet_length(input_digest)=32 AND input_digest<>decode(repeat('00',32),'hex')),
    input_json json NOT NULL CHECK (json_typeof(input_json)='object' AND octet_length(input_json::text)<=8192),
    command_proof_id uuid NOT NULL CHECK (command_proof_id <> '00000000-0000-0000-0000-000000000000'),
    FOREIGN KEY (node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id),
    FOREIGN KEY (command_proof_id) REFERENCES sync_commands(id)
);
CREATE INDEX wireguard_operations_proof ON wireguard_operations(node_id,resource_id,command_proof_id);
