ALTER TABLE resellers ADD COLUMN expiry_alerted boolean NOT NULL DEFAULT false;

CREATE TABLE l2tp_psk_rotations (
    id text PRIMARY KEY CHECK (char_length(id) = 32),
    sequence integer NOT NULL CHECK (sequence > 0),
    status text NOT NULL CHECK (status IN ('pending', 'applied', 'partial', 'superseded')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE l2tp_psk_targets (
    rotation_id text NOT NULL REFERENCES l2tp_psk_rotations(id) ON DELETE CASCADE,
    node_id bigint NOT NULL,
    name text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'applied', 'failed', 'superseded', 'skipped')),
    last_error text NOT NULL DEFAULT '',
    tries integer NOT NULL DEFAULT 0 CHECK (tries >= 0),
    next_at timestamptz,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    PRIMARY KEY (rotation_id, node_id)
);
