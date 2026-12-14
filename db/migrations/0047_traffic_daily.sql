CREATE TABLE accounting_traffic_days (
    user_id uuid NOT NULL CHECK (user_id <> '00000000-0000-0000-0000-000000000000'),
    bucket_date date NOT NULL,
    rx_bytes bigint NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes bigint NOT NULL CHECK (tx_bytes >= 0),
    PRIMARY KEY (user_id, bucket_date)
);
