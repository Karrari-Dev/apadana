CREATE TABLE user_wireguard_actions (
 operation_id uuid PRIMARY KEY CHECK(operation_id<>'00000000-0000-0000-0000-000000000000'),
 actor_id bigint NOT NULL REFERENCES identity_admins(id),
 user_id bigint NOT NULL REFERENCES user_accounts(id),
 kind text COLLATE "C" NOT NULL CHECK(kind IN('change','delete','rekey')),
 expected_revision bigint NOT NULL CHECK(expected_revision>0),
 control_json bytea NOT NULL CHECK(octet_length(control_json) BETWEEN 1 AND 8192),
 control_digest bytea NOT NULL CHECK(octet_length(control_digest)=32),
 parent_ids uuid[] NOT NULL CHECK(array_position(parent_ids,NULL) IS NULL AND (array_ndims(parent_ids) IS NULL OR array_ndims(parent_ids)=1)),
 parent_digests bytea[] NOT NULL CHECK(cardinality(parent_digests)=cardinality(parent_ids) AND array_position(parent_digests,NULL) IS NULL AND (array_ndims(parent_digests) IS NULL OR array_ndims(parent_digests)=1)),
 future_ids uuid[] NOT NULL CHECK(array_position(future_ids,NULL) IS NULL AND (array_ndims(future_ids) IS NULL OR array_ndims(future_ids)=1)),
 future_digests bytea[] NOT NULL CHECK(cardinality(future_ids)=cardinality(future_digests) AND array_position(future_digests,NULL) IS NULL AND (array_ndims(future_digests) IS NULL OR array_ndims(future_digests)=1)),
 future_parents uuid[] NOT NULL CHECK(cardinality(future_ids)=cardinality(future_parents) AND array_position(future_parents,NULL) IS NULL AND (array_ndims(future_parents) IS NULL OR array_ndims(future_parents)=1)),
 CHECK(cardinality(parent_ids)+cardinality(future_ids)<=50),
 CONSTRAINT user_wireguard_action_kind_proofs CHECK (
  (kind='rekey' AND cardinality(parent_ids)=1 AND cardinality(future_ids)=1 AND future_parents[1]=parent_ids[1] AND future_ids[1]<>parent_ids[1])
  OR (kind IN('change','delete') AND cardinality(future_ids)=0))
);
CREATE FUNCTION enforce_user_wireguard_actions() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE proof_count integer; control jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action history is immutable'; END IF;
 BEGIN control:=convert_from(NEW.control_json,'UTF8')::jsonb;
 EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid user action control'; END;
 IF jsonb_typeof(control) IS DISTINCT FROM 'object' OR (control->>'operation_id') IS DISTINCT FROM NEW.operation_id::text OR (control->>'user_id') IS DISTINCT FROM NEW.user_id::text OR (control->>'kind') IS DISTINCT FROM NEW.kind OR (control->>'expected_revision') IS DISTINCT FROM NEW.expected_revision::text THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action control binding mismatch'; END IF;
 IF NEW.kind IN('change','delete') AND NOT EXISTS(SELECT 1 FROM user_operations WHERE operation_id=NEW.operation_id AND user_id=NEW.user_id AND kind=NEW.kind AND expected_revision=NEW.expected_revision) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action domain operation is missing'; END IF;
 SELECT count(*) INTO proof_count FROM unnest(NEW.parent_ids,NEW.parent_digests) p(id,digest) JOIN sync_commands c ON c.id=p.id AND c.digest=p.digest JOIN user_accounts u ON u.id=NEW.user_id JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.node_id=c.node_id AND b.peer_resource_id=c.resource_id WHERE octet_length(p.digest)=32;
 IF proof_count<>cardinality(NEW.parent_ids) OR cardinality(NEW.parent_ids)<>(SELECT count(DISTINCT id) FROM unnest(NEW.parent_ids) p(id)) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action parent command proof mismatch'; END IF;
 SELECT count(*) INTO proof_count FROM unnest(NEW.future_ids,NEW.future_digests,NEW.future_parents) p(id,digest,parent) JOIN wireguard_rekeys r ON r.ensure_id=p.id AND r.ensure_digest=p.digest AND r.operation_id=p.parent JOIN user_accounts u ON u.id=NEW.user_id JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.node_id=r.node_id AND b.peer_resource_id=r.resource_id WHERE p.parent=ANY(NEW.parent_ids) AND octet_length(p.digest)=32;
 IF proof_count<>cardinality(NEW.future_ids) OR cardinality(NEW.future_ids)<>(SELECT count(DISTINCT id) FROM unnest(NEW.future_ids) p(id)) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action future reservation mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(NEW.future_ids) p(id) WHERE p.id=ANY(NEW.parent_ids)) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user action proof classes overlap'; END IF;
 IF NEW.kind='rekey' THEN
  BEGIN
   IF NOT EXISTS(SELECT 1 FROM user_locations l JOIN wireguard_rekeys r ON r.node_id=l.node_id JOIN sync_commands c ON c.id=r.operation_id WHERE l.id::numeric=(control->>'node_id')::numeric AND r.operation_id=NEW.parent_ids[1] AND r.ensure_id=NEW.future_ids[1] AND c.node_id=r.node_id AND c.resource_id=r.resource_id AND c.operation='remove' AND c.generation::numeric=(control->>'expected_generation')::numeric AND c.revision::numeric=(control->>'expected_peer_revision')::numeric+1 AND r.old_generation=c.generation AND r.old_revision=c.revision AND r.new_generation::numeric=(control->>'expected_generation')::numeric+1 AND r.new_credential_revision=r.old_credential_revision+1) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user rekey control proof mismatch'; END IF;
  EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user rekey control proof mismatch'; END;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER user_wireguard_actions_immutable BEFORE INSERT OR UPDATE OR DELETE ON user_wireguard_actions FOR EACH ROW EXECUTE FUNCTION enforce_user_wireguard_actions();
