ALTER TABLE panel_settings
    ADD COLUMN theme_json text NOT NULL DEFAULT '' CHECK (char_length(theme_json) <= 4000);
