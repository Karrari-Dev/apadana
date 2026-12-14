CREATE TABLE user_wireguard_action_cancellations (
 operation_id uuid NOT NULL REFERENCES user_wireguard_actions(operation_id),
 cancellation_id uuid NOT NULL UNIQUE REFERENCES wireguard_cancellations(operation_id),
 PRIMARY KEY(operation_id,cancellation_id)
);

CREATE FUNCTION enforce_user_wireguard_action_cancellations() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE linked boolean; witness_count integer;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user cancellation history is immutable';
 END IF;
 PERFORM 1 FROM user_wireguard_actions WHERE operation_id=NEW.operation_id FOR UPDATE;
 SELECT EXISTS(
  SELECT 1 FROM user_wireguard_actions a
  JOIN user_accounts u ON u.id=a.user_id
  JOIN wireguard_cancellations w ON w.operation_id=NEW.cancellation_id AND w.user_id=u.resource_id
  JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.node_id=w.node_id AND b.peer_resource_id=w.resource_id
  JOIN LATERAL unnest(a.parent_ids,a.parent_digests) p(id,digest) ON p.id=w.ensure_id AND p.digest=w.ensure_digest
  WHERE a.operation_id=NEW.operation_id AND a.kind IN('change','delete')
 ) INTO linked;
 IF NOT linked THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user cancellation proof binding mismatch';
 END IF;
 SELECT count(*) INTO witness_count FROM user_wireguard_action_cancellations WHERE operation_id=NEW.operation_id;
 IF witness_count>=50 THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user cancellation proof inventory exceeds budget';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER user_wireguard_action_cancellations_immutable
 BEFORE INSERT OR UPDATE OR DELETE ON user_wireguard_action_cancellations
 FOR EACH ROW EXECUTE FUNCTION enforce_user_wireguard_action_cancellations();
