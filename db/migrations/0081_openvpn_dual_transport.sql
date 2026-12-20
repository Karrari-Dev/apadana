ALTER TABLE remote_nodes
    ADD COLUMN IF NOT EXISTS openvpn_tcp_port integer;

ALTER TABLE remote_nodes
    DROP CONSTRAINT IF EXISTS remote_nodes_openvpn_tcp_port_check;

ALTER TABLE remote_nodes
    ADD CONSTRAINT remote_nodes_openvpn_tcp_port_check
    CHECK (openvpn_tcp_port IS NULL OR openvpn_tcp_port BETWEEN 1 AND 65535);

ALTER TABLE remote_nodes
    DROP CONSTRAINT IF EXISTS remote_nodes_openvpn_transport_check;

ALTER TABLE remote_nodes
    ADD CONSTRAINT remote_nodes_openvpn_transport_check
    CHECK (openvpn_transport IN ('udp','tcp','both'));

UPDATE user_accounts
SET policy = jsonb_set(policy, '{connection_mode}', '"strict"'::jsonb, false)
WHERE policy->>'connection_mode' = 'soft';
