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
  IF current_count >= 10 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer profile cap exceeded'; END IF;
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
