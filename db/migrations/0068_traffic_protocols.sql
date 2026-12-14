ALTER TABLE remote_usage ADD COLUMN protocol_epoch text COLLATE "C" NOT NULL DEFAULT ''
    CHECK (protocol_epoch = '' OR protocol_epoch ~ '^[0-9a-f]{32}$');

CREATE TABLE remote_usage_protocols (
    node_id bigint NOT NULL REFERENCES remote_nodes(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES user_accounts(resource_id) ON DELETE CASCADE,
    epoch text COLLATE "C" NOT NULL CHECK (epoch ~ '^[0-9a-f]{32}$'),
    protocol text COLLATE "C" NOT NULL CHECK (protocol IN ('openvpn','wireguard','ocserv','l2tp')),
    upload_bytes bigint NOT NULL CHECK (upload_bytes >= 0),
    download_bytes bigint NOT NULL CHECK (download_bytes >= 0),
    base_upload_bytes bigint NOT NULL DEFAULT 0 CHECK (base_upload_bytes BETWEEN 0 AND upload_bytes),
    base_download_bytes bigint NOT NULL DEFAULT 0 CHECK (base_download_bytes BETWEEN 0 AND download_bytes),
    PRIMARY KEY (node_id,user_id,epoch,protocol)
);

CREATE INDEX remote_usage_protocols_user ON remote_usage_protocols(user_id);

CREATE TABLE accounting_protocol_periods (
    period_id uuid NOT NULL REFERENCES accounting_billing_periods(period_id) ON DELETE CASCADE,
    protocol text COLLATE "C" NOT NULL CHECK (protocol IN ('openvpn','wireguard','ocserv','l2tp')),
    cutoff_upload_bytes bigint NOT NULL DEFAULT 0 CHECK (cutoff_upload_bytes >= 0),
    cutoff_download_bytes bigint NOT NULL DEFAULT 0 CHECK (cutoff_download_bytes >= 0),
    late_upload_bytes bigint NOT NULL DEFAULT 0 CHECK (late_upload_bytes >= 0),
    late_download_bytes bigint NOT NULL DEFAULT 0 CHECK (late_download_bytes >= 0),
    PRIMARY KEY (period_id,protocol)
);

INSERT INTO accounting_protocol_periods (period_id,protocol,cutoff_upload_bytes,cutoff_download_bytes)
SELECT bp.period_id,p.protocol,p.upload_bytes,p.download_bytes FROM accounting_billing_periods bp
JOIN accounting_protocol_totals p ON p.user_id=bp.user_id WHERE bp.closed_at IS NULL;

CREATE FUNCTION accounting_protocol_periods_remove() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM accounting_protocol_periods WHERE period_id=OLD.period_id;
    RETURN OLD;
END $$;

CREATE TRIGGER accounting_protocol_periods_remove
    BEFORE DELETE ON accounting_billing_periods
    FOR EACH ROW EXECUTE FUNCTION accounting_protocol_periods_remove();

ALTER TABLE accounting_billing_periods ENABLE ALWAYS TRIGGER accounting_protocol_periods_remove;

CREATE FUNCTION remote_usage_protocols_remove_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM remote_usage_protocols WHERE user_id=OLD.resource_id;
    RETURN OLD;
END $$;

CREATE TRIGGER remote_usage_protocols_remove_user
    BEFORE DELETE ON user_accounts
    FOR EACH ROW EXECUTE FUNCTION remote_usage_protocols_remove_user();

ALTER TABLE user_accounts ENABLE ALWAYS TRIGGER remote_usage_protocols_remove_user;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='apadana') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON remote_usage_protocols, accounting_protocol_periods TO apadana;
    END IF;
END $$;
