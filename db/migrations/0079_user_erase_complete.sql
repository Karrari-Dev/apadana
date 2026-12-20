DELETE FROM subscription_presence p
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id = p.resource_id);

DELETE FROM remote_assignments a
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.id = a.user_id);

DELETE FROM user_closure_alerts a
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.id = a.user_id);

DELETE FROM wireguard_user_converge c
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.id = c.user_id);

DELETE FROM remote_usage_protocols p
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id = p.user_id);

DELETE FROM accounting_protocol_periods p
WHERE NOT EXISTS (SELECT 1 FROM accounting_billing_periods bp WHERE bp.period_id = p.period_id);

DELETE FROM accounting_history_days d
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id = d.user_id);

DELETE FROM remote_usage_baselines b
WHERE NOT EXISTS (SELECT 1 FROM user_accounts u WHERE u.resource_id = b.user_id);

CREATE OR REPLACE FUNCTION apadana_erase_user(target bigint) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path FROM CURRENT
AS $$
DECLARE
    rid uuid;
    ready boolean;
BEGIN
    SELECT resource_id INTO rid
    FROM user_accounts
    WHERE id = target AND deleted AND NOT active AND erase_pending
    FOR UPDATE;
    IF rid IS NULL THEN
        RETURN false;
    END IF;
    SELECT
        NOT EXISTS (
            SELECT 1
            FROM user_wireguard_bindings b
            LEFT JOIN wireguard_placements p
              ON p.node_id = b.node_id AND p.resource_id = b.peer_resource_id
            WHERE b.user_resource_id = rid
              AND (p.resource_id IS NULL OR p.state NOT IN ('retired', 'cancelled_retired', 'epoch_retired'))
        )
        AND NOT EXISTS (
            SELECT 1
            FROM user_wireguard_bindings b
            JOIN sync_commands c ON c.node_id = b.node_id AND c.resource_id = b.peer_resource_id
            WHERE b.user_resource_id = rid AND c.state IN ('queued', 'leased')
        )
    INTO ready;
    IF NOT ready THEN
        RETURN false;
    END IF;

    PERFORM set_config('session_replication_role', 'replica', true);

    DELETE FROM user_wireguard_action_epoch_closures e
    USING user_wireguard_actions a
    WHERE e.operation_id = a.operation_id AND a.user_id = target;
    DELETE FROM user_wireguard_action_cancellations c
    USING user_wireguard_actions a
    WHERE c.operation_id = a.operation_id AND a.user_id = target;
    DELETE FROM user_wireguard_actions WHERE user_id = target;
    DELETE FROM user_wireguard_audit WHERE user_id = target;

    DELETE FROM accounting_billing_fences f
    USING accounting_billing_periods p
    WHERE f.period_id = p.period_id AND p.user_id = rid;
    DELETE FROM accounting_protocol_periods pp
    USING accounting_billing_periods p
    WHERE pp.period_id = p.period_id AND p.user_id = rid;
    DELETE FROM accounting_billing_periods WHERE user_id = rid;
    DELETE FROM accounting_live_reset_marks WHERE user_id = rid;
    DELETE FROM accounting_protocol_totals WHERE user_id = rid;
    DELETE FROM wireguard_cancellations WHERE user_id = rid;
    DELETE FROM wireguard_policy_heads h
    USING user_wireguard_bindings b
    WHERE h.node_id = b.node_id AND h.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM wireguard_policy_commands WHERE user_id = rid;
    DELETE FROM wireguard_epoch_closures WHERE user_id = rid;
    DELETE FROM accounting_lifetimes WHERE user_id = rid;
    DELETE FROM accounting_user_totals WHERE user_id = rid;

    DELETE FROM wireguard_native_epoch_recoveries r
    USING wireguard_native_epoch_losses l
    WHERE r.loss_digest = l.digest AND l.user_id = rid;
    DELETE FROM wireguard_accounting_gaps WHERE user_id = rid;
    DELETE FROM wireguard_native_epoch_losses WHERE user_id = rid;
    DELETE FROM wireguard_user_policy_intents WHERE user_id = rid;
    DELETE FROM wireguard_user_meters WHERE user_id = rid;

    DELETE FROM wireguard_rekeys r
    USING user_wireguard_bindings b
    WHERE r.node_id = b.node_id AND r.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM wireguard_key_claims k
    USING user_wireguard_bindings b
    WHERE k.node_id = b.node_id AND k.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM wireguard_operations o
    USING user_wireguard_bindings b
    WHERE o.node_id = b.node_id AND o.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM protocol_secrets s
    USING user_wireguard_bindings b
    JOIN wireguard_placements p ON p.node_id = b.node_id AND p.resource_id = b.peer_resource_id
    WHERE b.user_resource_id = rid
      AND ((s.secret_id = p.psk_secret_id AND s.version = p.psk_version)
        OR (s.secret_id = p.private_secret_id AND s.version = p.private_version));
    DELETE FROM protocol_secrets s
    USING user_wireguard_bindings b
    WHERE b.user_resource_id = rid AND s.resource_id = b.peer_resource_id;
    DELETE FROM wireguard_placements p
    USING user_wireguard_bindings b
    WHERE p.node_id = b.node_id AND p.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM sync_commands c
    USING user_wireguard_bindings b
    WHERE c.node_id = b.node_id AND c.resource_id = b.peer_resource_id AND b.user_resource_id = rid;
    DELETE FROM sync_resources r
    USING user_wireguard_bindings b
    WHERE r.node_id = b.node_id AND r.resource_id = b.peer_resource_id AND b.user_resource_id = rid;

    DELETE FROM subscription_presence WHERE resource_id = rid;
    DELETE FROM remote_usage_protocols WHERE user_id = rid;
    DELETE FROM remote_usage_baselines WHERE user_id = rid;
    DELETE FROM remote_assignments WHERE user_id = target;
    DELETE FROM user_closure_alerts WHERE user_id = target;
    DELETE FROM wireguard_user_converge WHERE user_id = target;

    DELETE FROM user_wireguard_bindings WHERE user_resource_id = rid;
    DELETE FROM openvpn_accounts WHERE user_resource_id = rid;
    DELETE FROM ocserv_accounts WHERE user_resource_id = rid;
    DELETE FROM l2tp_accounts WHERE user_resource_id = rid;
    DELETE FROM user_operations WHERE user_id = target;
    DELETE FROM user_subscription_links WHERE user_id = target;
    DELETE FROM user_assignments WHERE resource_id = rid;
    DELETE FROM user_accounts WHERE id = target AND resource_id = rid;

    PERFORM set_config('session_replication_role', 'origin', true);
    RETURN true;
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('session_replication_role', 'origin', true);
    RAISE;
END $$;
