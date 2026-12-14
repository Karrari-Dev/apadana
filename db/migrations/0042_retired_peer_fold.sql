ALTER TABLE accounting_protocol_totals
    ADD COLUMN folded_upload_bytes bigint NOT NULL DEFAULT 0 CHECK (folded_upload_bytes >= 0),
    ADD COLUMN folded_download_bytes bigint NOT NULL DEFAULT 0 CHECK (folded_download_bytes >= 0);

CREATE FUNCTION apadana_drop_retired_peers(account uuid, node uuid) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path FROM CURRENT
AS $$
DECLARE
    peer record;
    up bigint;
    down bigint;
BEGIN
    FOR peer IN
        SELECT b.peer_resource_id
        FROM user_wireguard_bindings b
        JOIN wireguard_placements p ON p.node_id = b.node_id AND p.resource_id = b.peer_resource_id
        JOIN sync_commands c ON c.id = p.command_id
        WHERE b.user_resource_id = account AND b.node_id = node AND NOT b.is_current
          AND p.state IN ('retired', 'cancelled_retired', 'epoch_retired')
          AND c.state = 'applied' AND c.operation = 'remove'
          AND NOT EXISTS (
              SELECT 1 FROM sync_commands q
              WHERE q.node_id = b.node_id AND q.resource_id = b.peer_resource_id AND q.state IN ('queued', 'leased')
          )
        ORDER BY b.peer_resource_id
        FOR UPDATE OF b, p
    LOOP
        SELECT COALESCE(SUM(l.upload_bytes - l.baseline_upload_bytes), 0),
               COALESCE(SUM(l.download_bytes - l.baseline_download_bytes), 0)
          INTO up, down
          FROM accounting_lifetimes l
          JOIN sync_commands c ON c.id::text = l.lifetime
         WHERE c.node_id = node AND c.resource_id = peer.peer_resource_id AND l.protocol = 'wireguard'
           AND l.upload_bytes >= l.baseline_upload_bytes AND l.download_bytes >= l.baseline_download_bytes;
        IF up > 0 OR down > 0 THEN
            UPDATE accounting_protocol_totals
               SET folded_upload_bytes = folded_upload_bytes + up,
                   folded_download_bytes = folded_download_bytes + down
             WHERE user_id = account AND protocol = 'wireguard';
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'wireguard usage total is missing';
            END IF;
        END IF;
        PERFORM set_config('session_replication_role', 'replica', true);
        DELETE FROM wireguard_policy_heads WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_policy_commands WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_native_epoch_recoveries r
         USING wireguard_native_epoch_losses l
         WHERE r.loss_digest = l.digest AND l.node_id = node AND l.resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_epoch_closures WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_accounting_gaps g
         USING wireguard_native_epoch_losses l
         WHERE g.loss_digest = l.digest AND l.node_id = node AND l.resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_native_epoch_losses WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_cancellations WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_rekeys WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_key_claims WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_operations WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM user_wireguard_bindings WHERE user_resource_id = account AND node_id = node AND peer_resource_id = peer.peer_resource_id;
        DELETE FROM wireguard_placements WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM protocol_secrets WHERE node_id = node AND resource_id = peer.peer_resource_id;
        DELETE FROM accounting_lifetimes l
         USING sync_commands c
         WHERE c.id::text = l.lifetime AND c.node_id = node AND c.resource_id = peer.peer_resource_id AND l.protocol = 'wireguard';
        PERFORM set_config('session_replication_role', 'origin', true);
    END LOOP;
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('session_replication_role', 'origin', true);
    RAISE;
END $$;

CREATE FUNCTION apadana_drop_replaced_keys(node uuid, resource uuid, current_generation bigint) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path FROM CURRENT
AS $$
DECLARE
    account uuid;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM wireguard_placements p
        WHERE p.node_id = node AND p.resource_id = resource AND p.generation = current_generation
          AND p.state IN ('pending', 'active')
          AND EXISTS (
              SELECT 1 FROM sync_commands c
              WHERE c.node_id = node AND c.resource_id = resource AND c.operation = 'remove' AND c.state = 'applied' AND c.generation < current_generation
          )
    ) THEN
        RETURN;
    END IF;
    SELECT b.user_resource_id INTO account
      FROM user_wireguard_bindings b
     WHERE b.node_id = node AND b.peer_resource_id = resource AND b.is_current;
    IF account IS NULL THEN
        RETURN;
    END IF;
    DELETE FROM protocol_secrets s
     USING wireguard_placements p
     WHERE p.node_id = node AND p.resource_id = resource
       AND s.node_id = p.node_id AND s.resource_id = p.resource_id
       AND ((s.secret_id = p.psk_secret_id AND s.version < p.psk_version)
         OR (s.secret_id = p.private_secret_id AND s.version < p.private_version));
    RETURN;
END $$;

CREATE FUNCTION apadana_replaced_key_cleanup() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path FROM CURRENT
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.phase = 'ensuring' AND NEW.phase = 'active' THEN
        PERFORM apadana_drop_replaced_keys(NEW.node_id, NEW.resource_id, NEW.new_generation);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER apadana_replaced_key_cleanup
    AFTER UPDATE ON wireguard_rekeys
    FOR EACH ROW EXECUTE FUNCTION apadana_replaced_key_cleanup();

CREATE OR REPLACE FUNCTION enforce_user_wireguard_binding_history() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE placement_state text; previous record; current_count integer;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer history is immutable'; END IF;
 IF TG_OP='UPDATE' THEN
  IF NEW.user_resource_id IS DISTINCT FROM OLD.user_resource_id OR NEW.node_id IS DISTINCT FROM OLD.node_id OR NEW.peer_resource_id IS DISTINCT FROM OLD.peer_resource_id OR NOT OLD.is_current OR NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid user peer history transition'; END IF;
  SELECT state INTO placement_state FROM wireguard_placements WHERE node_id=OLD.node_id AND resource_id=OLD.peer_resource_id FOR UPDATE;
  IF placement_state IS NULL OR placement_state NOT IN('retired','cancelled_retired','epoch_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer retirement proof required'; END IF;
 ELSE
  IF NOT NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='new user peer must be current'; END IF;
  SELECT count(*) INTO current_count FROM user_wireguard_bindings WHERE user_resource_id=NEW.user_resource_id AND node_id=NEW.node_id AND is_current;
  IF current_count >= 8 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer profile cap exceeded'; END IF;
  FOR previous IN SELECT b.is_current,p.state FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=NEW.user_resource_id AND b.node_id=NEW.node_id ORDER BY b.peer_resource_id FOR UPDATE OF b,p LOOP
   IF previous.is_current THEN
    IF previous.state NOT IN('pending','active') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='previous user peer must be retired'; END IF;
   ELSIF previous.state NOT IN('retired','cancelled_retired','epoch_retired') THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='previous user peer must be retired';
   END IF;
  END LOOP;
  PERFORM apadana_drop_retired_peers(NEW.user_resource_id, NEW.node_id);
 END IF;
 RETURN NEW;
END $$;
