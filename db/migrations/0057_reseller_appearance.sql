ALTER TABLE resellers
    ADD COLUMN panel_theme_json text NOT NULL DEFAULT '' CHECK (char_length(panel_theme_json) <= 4000),
    ADD COLUMN sub_inherit boolean NOT NULL DEFAULT true,
    ADD COLUMN sub_theme_json text NOT NULL DEFAULT '' CHECK (char_length(sub_theme_json) <= 4000),
    ADD COLUMN sub_name text NOT NULL DEFAULT '' CHECK (char_length(sub_name) <= 64),
    ADD COLUMN sub_welcome text NOT NULL DEFAULT '' CHECK (char_length(sub_welcome) <= 280),
    ADD COLUMN sub_support text NOT NULL DEFAULT '' CHECK (char_length(sub_support) <= 120),
    ADD COLUMN sub_channel text NOT NULL DEFAULT '' CHECK (char_length(sub_channel) <= 200),
    ADD COLUMN sub_logo bytea,
    ADD COLUMN sub_logo_rev bigint NOT NULL DEFAULT 0;
