ALTER TABLE resellers
    ADD COLUMN IF NOT EXISTS allow_tiered_speed BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS tiered_speed_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS tiered_speed_preset_id BIGINT NULL REFERENCES speed_tier_presets(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS tiered_speed_mode TEXT NOT NULL DEFAULT 'gb' CHECK (tiered_speed_mode IN ('gb', 'percent')),
    ADD COLUMN IF NOT EXISTS tiered_speed_window TEXT NOT NULL DEFAULT '24h' CHECK (tiered_speed_window IN ('12h', '24h', '7d', '30d', 'total')),
    ADD COLUMN IF NOT EXISTS tiered_speed_tiers JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE user_accounts
    ADD COLUMN IF NOT EXISTS reseller_tiered_window_start TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS reseller_tiered_window_baseline_bytes BIGINT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_resellers_tiered_speed_preset_id
    ON resellers(tiered_speed_preset_id)
    WHERE tiered_speed_preset_id IS NOT NULL;
