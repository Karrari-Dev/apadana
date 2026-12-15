CREATE TABLE main_openvpn_released_seats (
    instance_id text NOT NULL CHECK (char_length(instance_id) BETWEEN 1 AND 64 AND position(':' IN instance_id) = 0),
    resource_id uuid NOT NULL,
    released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (instance_id, resource_id)
);

CREATE INDEX main_openvpn_released_seats_at ON main_openvpn_released_seats(released_at);
