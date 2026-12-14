ALTER TABLE ocserv_accounts
    ADD COLUMN issued_at bigint NOT NULL CHECK (issued_at > 0 AND issued_at <= 253402300799);
