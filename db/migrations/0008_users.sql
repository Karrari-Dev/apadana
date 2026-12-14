CREATE TABLE user_locations (
    id bigint PRIMARY KEY CHECK (id BETWEEN 1 AND 9007199254740991),
    node_id uuid NOT NULL UNIQUE CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 16384),
    is_main boolean NOT NULL CHECK ((id = 1) = is_main)
);

CREATE TABLE user_accounts (
    id bigint GENERATED ALWAYS AS IDENTITY (MINVALUE 1 MAXVALUE 9007199254740991) PRIMARY KEY CHECK (id BETWEEN 1 AND 9007199254740991),
    resource_id uuid NOT NULL UNIQUE CHECK (resource_id <> '00000000-0000-0000-0000-000000000000'),
    username text COLLATE "C" NOT NULL CHECK (username ~ '^[A-Za-z0-9_-]{3,96}$'),
    owner_id bigint NOT NULL REFERENCES identity_admins(id),
    note text CHECK (char_length(note) <= 4000),
    tags text[] NOT NULL CHECK (cardinality(tags) <= 32 AND (array_ndims(tags) IS NULL OR array_ndims(tags)=1) AND array_position(tags,NULL) IS NULL AND octet_length(array_to_string(tags,''))<=16384),
    policy jsonb NOT NULL CHECK (jsonb_typeof(policy)='object' AND octet_length(policy::text)<=16384),
    active boolean NOT NULL,
    deleted boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    create_input bytea NOT NULL CHECK (octet_length(create_input) BETWEEN 1 AND 16384),
    create_digest bytea NOT NULL CHECK (octet_length(create_digest)=32),
    CHECK (NOT deleted OR NOT active)
);
CREATE UNIQUE INDEX user_accounts_username_fold ON user_accounts ((lower(username COLLATE "C")));

CREATE TABLE user_assignments (
    resource_id uuid NOT NULL REFERENCES user_accounts(resource_id),
    node_id uuid NOT NULL REFERENCES user_locations(node_id),
    desired boolean NOT NULL,
    PRIMARY KEY(resource_id,node_id)
);
CREATE INDEX user_assignments_desired_node ON user_assignments(node_id,resource_id) WHERE desired;

CREATE TABLE user_operations (
    operation_id uuid PRIMARY KEY CHECK (operation_id <> '00000000-0000-0000-0000-000000000000'),
    user_id bigint NOT NULL REFERENCES user_accounts(id),
    expected_revision bigint NOT NULL CHECK (expected_revision > 0),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('change','delete')),
    request_json bytea NOT NULL CHECK (octet_length(request_json) BETWEEN 1 AND 16384),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest)=32)
);
