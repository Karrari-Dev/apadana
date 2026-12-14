CREATE TABLE wireguard_user_converge (
    user_id bigint PRIMARY KEY REFERENCES user_accounts(id) ON DELETE CASCADE,
    baseline jsonb NOT NULL,
    since timestamptz NOT NULL DEFAULT clock_timestamp()
);
