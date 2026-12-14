CREATE TABLE accounting_history_days (
    user_id uuid NOT NULL REFERENCES user_accounts(resource_id) ON DELETE CASCADE,
    bucket_date date NOT NULL,
    rx_bytes bigint NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes bigint NOT NULL CHECK (tx_bytes >= 0),
    PRIMARY KEY (user_id, bucket_date)
);

CREATE INDEX accounting_history_days_range ON accounting_history_days(bucket_date);

CREATE TABLE accounting_history_erased_days (
    bucket_date date PRIMARY KEY,
    rx_bytes bigint NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes bigint NOT NULL CHECK (tx_bytes >= 0)
);

LOCK TABLE user_accounts IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE accounting_traffic_days IN SHARE ROW EXCLUSIVE MODE;

INSERT INTO accounting_history_days(user_id,bucket_date,rx_bytes,tx_bytes)
SELECT d.user_id,d.bucket_date,d.rx_bytes,d.tx_bytes
FROM accounting_traffic_days d JOIN user_accounts u ON u.resource_id=d.user_id;

INSERT INTO accounting_history_erased_days(bucket_date,rx_bytes,tx_bytes)
SELECT d.bucket_date,SUM(d.rx_bytes)::bigint,SUM(d.tx_bytes)::bigint
FROM accounting_traffic_days d
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id=d.user_id)
GROUP BY d.bucket_date;

DELETE FROM accounting_traffic_days d
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id=d.user_id);

CREATE FUNCTION accounting_history_capture() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    received bigint := NEW.rx_bytes;
    sent bigint := NEW.tx_bytes;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        received := GREATEST(NEW.rx_bytes - OLD.rx_bytes, 0);
        sent := GREATEST(NEW.tx_bytes - OLD.tx_bytes, 0);
    END IF;
    IF received > 0 OR sent > 0 THEN
        INSERT INTO accounting_history_days(user_id,bucket_date,rx_bytes,tx_bytes)
        SELECT u.resource_id,NEW.bucket_date,received,sent
        FROM user_accounts u WHERE u.resource_id=NEW.user_id
        ON CONFLICT (user_id,bucket_date) DO UPDATE SET
            rx_bytes=accounting_history_days.rx_bytes+EXCLUDED.rx_bytes,
            tx_bytes=accounting_history_days.tx_bytes+EXCLUDED.tx_bytes;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER accounting_history_capture
    AFTER INSERT OR UPDATE ON accounting_traffic_days
    FOR EACH ROW EXECUTE FUNCTION accounting_history_capture();

CREATE FUNCTION accounting_history_erase_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO accounting_history_erased_days(bucket_date,rx_bytes,tx_bytes)
    SELECT bucket_date,rx_bytes,tx_bytes
    FROM accounting_history_days WHERE user_id=OLD.resource_id
    ORDER BY bucket_date FOR UPDATE
    ON CONFLICT (bucket_date) DO UPDATE SET
        rx_bytes=accounting_history_erased_days.rx_bytes+EXCLUDED.rx_bytes,
        tx_bytes=accounting_history_erased_days.tx_bytes+EXCLUDED.tx_bytes;

    DELETE FROM accounting_history_days WHERE user_id=OLD.resource_id;
    DELETE FROM accounting_traffic_days WHERE user_id=OLD.resource_id;
    RETURN OLD;
END $$;

CREATE TRIGGER accounting_history_erase_user
    BEFORE DELETE ON user_accounts
    FOR EACH ROW EXECUTE FUNCTION accounting_history_erase_user();

ALTER TABLE user_accounts ENABLE ALWAYS TRIGGER accounting_history_erase_user;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='apadana') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON accounting_history_days, accounting_history_erased_days TO apadana;
    END IF;
END $$;
