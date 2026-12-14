CREATE TABLE subscription_presence (
    resource_id uuid NOT NULL REFERENCES user_accounts(resource_id) ON DELETE CASCADE,
    node_id bigint NOT NULL,
    protocol text NOT NULL CHECK (protocol IN ('openvpn','wireguard','anyconnect','l2tp_ipsec')),
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (resource_id,node_id,protocol)
);
