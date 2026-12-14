CREATE TABLE user_closure_alerts (
    user_id bigint PRIMARY KEY REFERENCES user_accounts(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('data', 'time', 'both')),
    alerted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DELETE FROM node_commands a
USING node_commands b
WHERE a.kind = 'psk'
  AND b.kind = 'psk'
  AND a.node_id = b.node_id
  AND a.acked_at IS NULL
  AND b.acked_at IS NULL
  AND a.id < b.id;

CREATE UNIQUE INDEX node_commands_one_open_psk
    ON node_commands (node_id)
    WHERE kind = 'psk' AND acked_at IS NULL;
