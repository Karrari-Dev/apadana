CREATE TABLE accounting_billing_periods (
    period_id uuid PRIMARY KEY CHECK (period_id <> '00000000-0000-0000-0000-000000000000'),
    user_id uuid NOT NULL REFERENCES accounting_user_totals (user_id),
    cutoff_upload_bytes bigint NOT NULL CHECK (cutoff_upload_bytes >= 0),
    cutoff_download_bytes bigint NOT NULL CHECK (cutoff_download_bytes >= 0),
    late_upload_bytes bigint NOT NULL DEFAULT 0 CHECK (late_upload_bytes >= 0),
    late_download_bytes bigint NOT NULL DEFAULT 0 CHECK (late_download_bytes >= 0),
    opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    closed_at timestamptz,
    CHECK (closed_at IS NULL OR closed_at >= opened_at)
);

CREATE UNIQUE INDEX accounting_billing_one_open ON accounting_billing_periods (user_id) WHERE closed_at IS NULL;

CREATE FUNCTION accounting_billing_period_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing period cannot be deleted';
    END IF;
    IF NEW.period_id <> OLD.period_id OR NEW.user_id <> OLD.user_id
       OR NEW.cutoff_upload_bytes <> OLD.cutoff_upload_bytes OR NEW.cutoff_download_bytes <> OLD.cutoff_download_bytes
       OR NEW.opened_at <> OLD.opened_at OR NEW.late_upload_bytes < OLD.late_upload_bytes
       OR NEW.late_download_bytes < OLD.late_download_bytes
       OR OLD.closed_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing period is immutable';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER accounting_billing_period_guard
    BEFORE UPDATE OR DELETE ON accounting_billing_periods
    FOR EACH ROW EXECUTE FUNCTION accounting_billing_period_guard();

CREATE TABLE accounting_billing_fences (
    period_id uuid NOT NULL REFERENCES accounting_billing_periods (period_id),
    lifetime text COLLATE "C" NOT NULL REFERENCES accounting_lifetimes (lifetime),
    fence_sequence bigint NOT NULL CHECK (fence_sequence > 0),
    fence_upload_bytes bigint NOT NULL CHECK (fence_upload_bytes >= 0),
    fence_download_bytes bigint NOT NULL CHECK (fence_download_bytes >= 0),
    PRIMARY KEY (period_id, lifetime)
);

CREATE FUNCTION accounting_billing_fence_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'billing fence is immutable';
END $$;

CREATE TRIGGER accounting_billing_fence_guard
    BEFORE UPDATE OR DELETE ON accounting_billing_fences
    FOR EACH ROW EXECUTE FUNCTION accounting_billing_fence_guard();
