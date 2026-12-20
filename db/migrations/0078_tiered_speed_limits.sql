CREATE TABLE IF NOT EXISTS speed_tier_presets (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL CHECK (mode IN ('gb', 'percent')),
    reset_window TEXT NOT NULL CHECK (reset_window IN ('12h', '24h', '7d', '30d', 'total')),
    tiers_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE user_accounts
    ADD COLUMN IF NOT EXISTS tiered_speed_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS speed_tier_preset_id BIGINT NULL REFERENCES speed_tier_presets(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS tiered_speed_mode TEXT NOT NULL DEFAULT 'gb' CHECK (tiered_speed_mode IN ('gb', 'percent')),
    ADD COLUMN IF NOT EXISTS tiered_speed_window TEXT NOT NULL DEFAULT '24h' CHECK (tiered_speed_window IN ('12h', '24h', '7d', '30d', 'total')),
    ADD COLUMN IF NOT EXISTS tiered_speed_tiers JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS tiered_speed_window_start TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS tiered_speed_window_baseline_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS tiered_speed_applied_kbps BIGINT NULL CHECK (tiered_speed_applied_kbps IS NULL OR tiered_speed_applied_kbps > 0);

CREATE INDEX IF NOT EXISTS idx_user_accounts_speed_tier_preset_id
    ON user_accounts(speed_tier_preset_id)
    WHERE speed_tier_preset_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_user_accounts_tiered_speed_enabled
    ON user_accounts(id)
    WHERE tiered_speed_enabled AND NOT deleted;
