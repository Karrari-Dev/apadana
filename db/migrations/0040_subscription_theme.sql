ALTER TABLE panel_settings
    ADD COLUMN sub_theme_json text NOT NULL DEFAULT '' CHECK (char_length(sub_theme_json) <= 4000);
