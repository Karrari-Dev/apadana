ALTER TABLE panel_settings
    ADD COLUMN telegram_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN telegram_chat_id text NOT NULL DEFAULT '' CHECK (char_length(telegram_chat_id) <= 64),
    ADD COLUMN telegram_bot_token text NOT NULL DEFAULT '' CHECK (char_length(telegram_bot_token) <= 256),
    ADD COLUMN telegram_notify_node_offline boolean NOT NULL DEFAULT true,
    ADD COLUMN telegram_notify_user_expired boolean NOT NULL DEFAULT true,
    ADD COLUMN telegram_notify_login boolean NOT NULL DEFAULT true,
    ADD COLUMN telegram_notify_system boolean NOT NULL DEFAULT true,
    ADD COLUMN telegram_backup_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN telegram_backup_interval_minutes integer NOT NULL DEFAULT 60 CHECK (telegram_backup_interval_minutes IN (30, 60, 120, 360, 720, 1440));
