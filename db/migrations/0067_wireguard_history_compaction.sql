CREATE OR REPLACE FUNCTION wireguard_policy_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' AND current_setting('apadana.compact_history', true)='on' THEN RETURN OLD; END IF;
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy command is immutable';
END $$;

CREATE OR REPLACE FUNCTION wireguard_policy_command_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' AND current_setting('apadana.compact_history', true)='on' THEN RETURN OLD; END IF;
 IF EXISTS(SELECT 1 FROM wireguard_policy_commands WHERE command_id=OLD.id) AND (TG_OP='DELETE' OR NEW.id<>OLD.id OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id OR NEW.generation<>OLD.generation OR NEW.revision<>OLD.revision OR NEW.operation<>OLD.operation OR NEW.digest<>OLD.digest OR NEW.payload::text IS DISTINCT FROM OLD.payload::text) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard managed command is immutable';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;RETURN NEW;
END $$;

CREATE INDEX sync_commands_finished ON sync_commands (finished_at) WHERE state IN ('applied','superseded','dead');

CREATE FUNCTION compact_wireguard_history(keep interval, batch integer) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE doomed uuid[]; removed bigint;
BEGIN
 IF keep IS NULL OR keep < interval '0' OR batch IS NULL OR batch < 1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid compaction bounds'; END IF;
 SELECT coalesce(array_agg(id), '{}') INTO doomed FROM (
  SELECT s.id FROM sync_commands s
  WHERE s.state IN ('applied','superseded','dead') AND s.finished_at IS NOT NULL AND s.finished_at < clock_timestamp() - keep
   AND s.lease_token IS NULL
   AND EXISTS(SELECT 1 FROM sync_commands n WHERE n.node_id=s.node_id AND n.resource_id=s.resource_id AND n.state='applied' AND (n.generation, n.revision) > (s.generation, s.revision))
   AND NOT EXISTS(SELECT 1 FROM sync_resources r WHERE r.command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.command_id=s.id OR p.provision_command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_policy_heads h WHERE h.command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_cancellations x WHERE x.ensure_id=s.id OR x.operation_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_rekeys k WHERE k.operation_id=s.id OR k.ensure_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_losses l WHERE l.command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_recoveries v WHERE v.command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_epoch_closures e WHERE e.command_id=s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_operations o WHERE o.command_proof_id=s.id AND o.id<>s.id)
   AND NOT EXISTS(SELECT 1 FROM wireguard_operations o JOIN wireguard_rekeys k ON k.operation_id=o.id WHERE o.id=s.id)
  ORDER BY s.finished_at
  LIMIT batch
  FOR UPDATE OF s SKIP LOCKED
 ) c;
 IF cardinality(doomed) = 0 THEN RETURN 0; END IF;
 PERFORM set_config('apadana.compact_history', 'on', true);
 DELETE FROM wireguard_policy_commands WHERE command_id = ANY(doomed);
 DELETE FROM wireguard_operations WHERE id = ANY(doomed);
 DELETE FROM sync_commands WHERE id = ANY(doomed);
 GET DIAGNOSTICS removed = ROW_COUNT;
 PERFORM set_config('apadana.compact_history', 'off', true);
 RETURN removed;
EXCEPTION WHEN OTHERS THEN
 PERFORM set_config('apadana.compact_history', 'off', true);
 RAISE;
END $$;
