ALTER TABLE panel_settings
    ADD COLUMN openvpn_config_name text NOT NULL DEFAULT '' CHECK (char_length(openvpn_config_name) <= 64),
    ADD COLUMN wireguard_config_name text NOT NULL DEFAULT '' CHECK (char_length(wireguard_config_name) <= 64);
