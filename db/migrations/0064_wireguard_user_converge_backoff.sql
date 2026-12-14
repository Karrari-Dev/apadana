ALTER TABLE wireguard_user_converge
    ADD COLUMN attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    ADD COLUMN next_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN last_error text CHECK (last_error IS NULL OR length(last_error) <= 512);
CREATE INDEX wireguard_user_converge_next_at ON wireguard_user_converge (next_at);
