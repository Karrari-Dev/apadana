CREATE TABLE panel_settings (
    id smallint PRIMARY KEY CHECK (id = 1),
    default_locale text NOT NULL DEFAULT 'en' CHECK (default_locale IN ('fa', 'en')),
    display_calendar text NOT NULL DEFAULT 'jalali' CHECK (display_calendar IN ('jalali', 'gregorian')),
    display_timezone text NOT NULL DEFAULT 'asia_tehran' CHECK (display_timezone IN ('asia_tehran', 'utc')),
    server_address text NOT NULL DEFAULT '' CHECK (char_length(server_address) <= 255),
    ui_port integer NOT NULL DEFAULT 8443 CHECK (ui_port BETWEEN 1024 AND 65535 AND ui_port <> 443),
    path_prefix text NOT NULL DEFAULT '' CHECK (char_length(path_prefix) <= 32),
    subscription_ui_port integer NOT NULL DEFAULT 8443 CHECK (subscription_ui_port BETWEEN 1024 AND 65535 AND subscription_ui_port <> 443),
    subscription_path_prefix text NOT NULL DEFAULT 'sub' CHECK (subscription_path_prefix ~ '^[a-z][a-z0-9_-]{2,31}$'),
    subscription_server_address text NOT NULL DEFAULT '' CHECK (char_length(subscription_server_address) <= 255),
    sub_name text NOT NULL DEFAULT '' CHECK (char_length(sub_name) <= 64),
    sub_welcome text NOT NULL DEFAULT '' CHECK (char_length(sub_welcome) <= 280),
    sub_support text NOT NULL DEFAULT '' CHECK (char_length(sub_support) <= 128),
    sub_channel text NOT NULL DEFAULT '' CHECK (char_length(sub_channel) <= 160),
    sub_apps text NOT NULL DEFAULT '{}' CHECK (char_length(sub_apps) <= 8000),
    sub_inherit boolean NOT NULL DEFAULT true,
    sub_logo bytea,
    sub_logo_rev text NOT NULL DEFAULT '' CHECK (char_length(sub_logo_rev) <= 64)
);

INSERT INTO panel_settings (id) VALUES (1);
