CREATE TABLE wireguard_epoch_closures (
 operation_id uuid PRIMARY KEY CHECK(operation_id<>'00000000-0000-0000-0000-000000000000'),
 loss_digest bytea NOT NULL REFERENCES wireguard_native_epoch_losses(digest),
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 user_id uuid NOT NULL REFERENCES user_accounts(resource_id),
 generation bigint NOT NULL CHECK(generation>0),
 revision bigint NOT NULL CHECK(revision>0),
 command_id uuid NOT NULL REFERENCES sync_commands(id),
 command_digest bytea NOT NULL CHECK(octet_length(command_digest)=32),
 retire boolean NOT NULL,
 parent_operation_id uuid REFERENCES wireguard_epoch_closures(operation_id),
 input_json bytea NOT NULL CHECK(octet_length(input_json) BETWEEN 1 AND 2048),
 input_digest bytea NOT NULL CHECK(octet_length(input_digest)=32 AND input_digest=sha256(convert_to('apadana.wireguard.epoch-close.v1','UTF8')||decode('00','hex')||input_json)),
 UNIQUE(node_id,resource_id,generation,retire),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id)
);
ALTER TABLE wireguard_native_epoch_recoveries ADD COLUMN close_operation_id uuid REFERENCES wireguard_epoch_closures(operation_id);
ALTER TABLE wireguard_placements DROP CONSTRAINT wireguard_cancel_state,
 ADD CONSTRAINT wireguard_epoch_state CHECK(state IN('pending','active','disabling','disabled','removing','retired','rekey_removing','cancelled_disabled','cancelled_retired','epoch_disabled','epoch_retired'));
ALTER TABLE wireguard_placements DROP CONSTRAINT wireguard_policy_command,
 ADD CONSTRAINT wireguard_epoch_command CHECK(
 (state IN('pending','active') AND ((revision=1 AND ((generation=1 AND command_id=provision_command_id) OR (generation>1 AND command_id<>provision_command_id))) OR (revision>1 AND command_id<>provision_command_id)))
 OR (state IN('disabling','disabled','removing','retired','rekey_removing') AND revision>1 AND command_id<>provision_command_id)
 OR (state IN('cancelled_disabled','cancelled_retired') AND generation=1 AND revision=1 AND credential_revision=1 AND command_id=provision_command_id)
 OR state IN('epoch_disabled','epoch_retired'));
DROP INDEX wireguard_live_address;
DROP INDEX wireguard_live_public_key;
CREATE UNIQUE INDEX wireguard_live_address ON wireguard_placements(node_id,interface_id,address_ipv4) WHERE state NOT IN('retired','cancelled_retired','epoch_retired');
CREATE UNIQUE INDEX wireguard_live_public_key ON wireguard_placements(node_id,public_key) WHERE state NOT IN('retired','cancelled_retired','epoch_retired');
CREATE FUNCTION wireguard_epoch_closure_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE l wireguard_native_epoch_losses; p wireguard_placements; c sync_commands; body jsonb; prior wireguard_epoch_closures;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch closure is immutable'; END IF;
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.operation_id::text));
 IF EXISTS(SELECT 1 FROM sync_commands WHERE id=NEW.operation_id) OR EXISTS(SELECT 1 FROM wireguard_operations WHERE id=NEW.operation_id) OR EXISTS(SELECT 1 FROM wireguard_cancellations WHERE operation_id=NEW.operation_id) OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE ensure_id=NEW.operation_id OR operation_id=NEW.operation_id) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard closure identity conflict'; END IF;
 body:=convert_from(NEW.input_json,'UTF8')::jsonb;
 SELECT * INTO l FROM wireguard_native_epoch_losses WHERE digest=NEW.loss_digest;
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id FOR UPDATE;
 SELECT * INTO c FROM sync_commands WHERE id=NEW.command_id;
 IF l.digest IS NULL OR p.resource_id IS NULL OR c.id IS NULL OR l.node_id<>NEW.node_id OR l.resource_id<>NEW.resource_id OR l.user_id<>NEW.user_id OR l.generation<>NEW.generation
 OR p.generation<>NEW.generation OR p.revision<>NEW.revision OR p.command_id<>NEW.command_id OR c.digest<>NEW.command_digest
 OR c.node_id<>NEW.node_id OR c.resource_id<>NEW.resource_id OR c.generation<>NEW.generation OR c.revision<>NEW.revision
 OR (body->>'parent_operation_id') IS DISTINCT FROM NEW.parent_operation_id::text
 OR (body->>'operation_id') IS DISTINCT FROM NEW.operation_id::text OR (body->>'node_id') IS DISTINCT FROM NEW.node_id::text OR (body->>'resource_id') IS DISTINCT FROM NEW.resource_id::text
 OR (body->>'expected_generation') IS DISTINCT FROM NEW.generation::text OR (body->>'expected_revision') IS DISTINCT FROM NEW.revision::text OR (body->>'retire') IS DISTINCT FROM NEW.retire::text OR (body->>'loss_digest') IS DISTINCT FROM encode(NEW.loss_digest,'hex')
 OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND phase<>'active')
 OR NOT EXISTS(SELECT 1 FROM user_accounts u WHERE u.resource_id=NEW.user_id AND (u.deleted OR NOT u.active OR NOT COALESCE((u.policy->>'wireguard_enabled')::boolean,false) OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=NEW.node_id AND a.desired)))
 OR NEW.retire AND NOT EXISTS(SELECT 1 FROM user_accounts u WHERE u.resource_id=NEW.user_id AND (u.deleted OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=NEW.node_id AND a.desired)))
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch closure lacks exact negative desired/loss proof'; END IF;
 IF NEW.parent_operation_id IS NOT NULL THEN
  SELECT * INTO prior FROM wireguard_epoch_closures WHERE operation_id=NEW.parent_operation_id;
  IF NOT NEW.retire OR prior.operation_id IS NULL OR prior.retire OR prior.loss_digest<>NEW.loss_digest OR prior.node_id<>NEW.node_id OR prior.resource_id<>NEW.resource_id OR prior.generation<>NEW.generation OR prior.command_id<>NEW.command_id OR p.state<>'epoch_disabled' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard closure parent mismatch'; END IF;
 ELSIF p.state IN('epoch_disabled','epoch_retired','retired','cancelled_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard closure predecessor mismatch';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_epoch_closure_immutable BEFORE INSERT OR UPDATE OR DELETE ON wireguard_epoch_closures FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_closure_insert_guard();
CREATE FUNCTION wireguard_epoch_closure_commit_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=NEW.node_id AND p.resource_id=NEW.resource_id AND p.generation=NEW.generation AND p.revision=NEW.revision AND p.command_id=NEW.command_id AND p.state=CASE WHEN NEW.retire THEN 'epoch_retired' ELSE 'epoch_disabled' END) OR NOT EXISTS(SELECT 1 FROM user_accounts u WHERE u.resource_id=NEW.user_id AND (u.deleted OR NOT u.active OR NOT COALESCE((u.policy->>'wireguard_enabled')::boolean,false) OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=NEW.node_id AND a.desired)) AND (NOT NEW.retire OR u.deleted OR NOT EXISTS(SELECT 1 FROM user_assignments a WHERE a.resource_id=u.resource_id AND a.node_id=NEW.node_id AND a.desired))) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard closure must commit atomically'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_epoch_closure_commit_guard AFTER INSERT ON wireguard_epoch_closures DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_closure_commit_guard();
CREATE FUNCTION wireguard_epoch_placement_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.state='epoch_retired' AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch retirement is terminal'; END IF;
 IF NEW.state IN('epoch_disabled','epoch_retired') THEN
  IF TG_OP<>'UPDATE' OR (to_jsonb(NEW)-'state') IS DISTINCT FROM (to_jsonb(OLD)-'state') OR NOT EXISTS(SELECT 1 FROM wireguard_epoch_closures x WHERE x.node_id=NEW.node_id AND x.resource_id=NEW.resource_id AND x.generation=NEW.generation AND x.revision=NEW.revision AND x.command_id=NEW.command_id AND x.retire=(NEW.state='epoch_retired')) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch state lacks closure'; END IF;
 ELSIF TG_OP='UPDATE' AND OLD.state='epoch_disabled' THEN
  IF NEW.state<>'pending' OR NEW.generation<>OLD.generation+1 OR NEW.revision<>1 OR NEW.public_key<>OLD.public_key OR NEW.address_ipv4<>OLD.address_ipv4 OR NEW.interface_id<>OLD.interface_id OR NEW.credential_revision<>OLD.credential_revision OR NEW.provision_command_id<>OLD.provision_command_id OR NEW.psk_secret_id<>OLD.psk_secret_id OR NEW.private_secret_id<>OLD.private_secret_id OR NEW.psk_version<>OLD.psk_version+1 OR NEW.private_version<>OLD.private_version+1 OR NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_recoveries r JOIN wireguard_epoch_closures x ON x.operation_id=r.close_operation_id WHERE r.command_id=NEW.command_id AND r.node_id=NEW.node_id AND r.resource_id=NEW.resource_id AND NOT x.retire AND x.generation=OLD.generation AND x.command_id=OLD.command_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch resume changed identity or lacks close proof'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_epoch_placement_guard BEFORE INSERT OR UPDATE ON wireguard_placements FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_placement_guard();
CREATE FUNCTION wireguard_epoch_release_claims() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.state='epoch_retired' THEN DELETE FROM wireguard_key_claims WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id; END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER wireguard_epoch_release_claims AFTER UPDATE ON wireguard_placements FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_release_claims();
CREATE FUNCTION wireguard_epoch_close_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.id::text));
 IF EXISTS(SELECT 1 FROM wireguard_epoch_closures WHERE operation_id=NEW.id) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard closure is not a native command'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_epoch_close_command_identity BEFORE INSERT ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_close_identity_guard();
CREATE TRIGGER wireguard_epoch_close_operation_identity BEFORE INSERT ON wireguard_operations FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_close_identity_guard();
CREATE FUNCTION wireguard_epoch_close_rekey_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE candidate uuid;
BEGIN
 FOR candidate IN SELECT id FROM (VALUES(NEW.ensure_id),(NEW.operation_id)) v(id) ORDER BY id LOOP
  PERFORM pg_advisory_xact_lock(1095784263,hashtext(candidate::text));
  IF EXISTS(SELECT 1 FROM wireguard_epoch_closures WHERE operation_id=candidate) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard closure cannot be reserved'; END IF;
 END LOOP;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_epoch_close_rekey_identity BEFORE INSERT ON wireguard_rekeys FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_close_rekey_identity_guard();
CREATE TABLE user_wireguard_action_epoch_closures (
 operation_id uuid NOT NULL REFERENCES user_wireguard_actions(operation_id),
 closure_id uuid NOT NULL UNIQUE REFERENCES wireguard_epoch_closures(operation_id),
 PRIMARY KEY(operation_id,closure_id)
);
CREATE FUNCTION user_wireguard_epoch_closure_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user epoch closure history is immutable'; END IF;
 IF NOT EXISTS(SELECT 1 FROM user_wireguard_actions a JOIN user_accounts u ON u.id=a.user_id JOIN wireguard_epoch_closures c ON c.operation_id=NEW.closure_id AND c.user_id=u.resource_id JOIN LATERAL unnest(a.parent_ids,a.parent_digests) p(id,digest) ON p.id=c.command_id AND p.digest=c.command_digest WHERE a.operation_id=NEW.operation_id AND a.kind IN('change','delete')) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user epoch closure audit mismatch'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER user_wireguard_epoch_closure_guard BEFORE INSERT OR UPDATE OR DELETE ON user_wireguard_action_epoch_closures FOR EACH ROW EXECUTE FUNCTION user_wireguard_epoch_closure_guard();

CREATE OR REPLACE FUNCTION wireguard_key_claim_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM wireguard_key_claims WHERE node_id=NEW.node_id AND public_key=NEW.public_key AND resource_id=NEW.resource_id) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=NEW.node_id AND p.resource_id=NEW.resource_id AND p.state NOT IN('retired','cancelled_retired','epoch_retired') AND (p.public_key=NEW.public_key OR EXISTS(SELECT 1 FROM wireguard_rekeys r WHERE r.node_id=p.node_id AND r.resource_id=p.resource_id AND r.new_public_key=NEW.public_key AND r.phase='removing'))) THEN RAISE EXCEPTION 'wireguard key claim lacks live owner' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION enforce_user_wireguard_binding_history() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE placement_state text; previous record;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer history is immutable'; END IF;
 IF TG_OP='UPDATE' THEN
  IF NEW.user_resource_id IS DISTINCT FROM OLD.user_resource_id OR NEW.node_id IS DISTINCT FROM OLD.node_id OR NEW.peer_resource_id IS DISTINCT FROM OLD.peer_resource_id OR NOT OLD.is_current OR NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid user peer history transition'; END IF;
  SELECT state INTO placement_state FROM wireguard_placements WHERE node_id=OLD.node_id AND resource_id=OLD.peer_resource_id FOR UPDATE;
  IF placement_state IS NULL OR placement_state NOT IN('retired','cancelled_retired','epoch_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer retirement proof required'; END IF;
 ELSE
  IF NOT NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='new user peer must be current'; END IF;
  FOR previous IN SELECT b.is_current,p.state FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=NEW.user_resource_id AND b.node_id=NEW.node_id ORDER BY b.peer_resource_id FOR UPDATE OF b,p LOOP
   IF previous.is_current OR previous.state NOT IN('retired','cancelled_retired','epoch_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='previous user peer must be retired'; END IF;
  END LOOP;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION wireguard_epoch_recovery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE l wireguard_native_epoch_losses; c sync_commands; original sync_commands; p wireguard_placements; op wireguard_operations; cl wireguard_epoch_closures;
BEGIN
 SELECT * INTO l FROM wireguard_native_epoch_losses WHERE digest=NEW.loss_digest;
 SELECT * INTO c FROM sync_commands WHERE id=NEW.command_id;
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 SELECT * INTO original FROM sync_commands WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND generation=NEW.old_generation AND revision=1 AND operation='ensure';
 SELECT * INTO op FROM wireguard_operations WHERE id=NEW.command_id;
 SELECT * INTO cl FROM wireguard_epoch_closures WHERE operation_id=NEW.close_operation_id;
 IF l.digest IS NULL OR c.id IS NULL OR p.resource_id IS NULL OR op.id IS NULL
 OR (NEW.close_operation_id IS NULL AND l.outcome<>'recoverable') OR (NEW.close_operation_id IS NOT NULL AND (cl.operation_id IS NULL OR cl.retire OR cl.loss_digest<>NEW.loss_digest OR cl.node_id<>NEW.node_id OR cl.resource_id<>NEW.resource_id OR cl.generation<>NEW.old_generation OR cl.revision<>NEW.old_revision)) OR NEW.node_id<>l.node_id OR NEW.resource_id<>l.resource_id OR NEW.old_generation<>l.generation
 OR c.node_id<>NEW.node_id OR c.resource_id<>NEW.resource_id OR c.generation<>NEW.new_generation OR c.revision<>1 OR c.operation<>'ensure'
 OR p.generation<>NEW.new_generation OR p.command_id<>NEW.command_id OR p.state NOT IN('pending','active')
 OR original.id IS NULL OR op.kind<>'recover_epoch' OR op.command_proof_id<>NEW.command_id
 OR c.payload::jsonb->'public_key' IS DISTINCT FROM original.payload::jsonb->'public_key'
 OR c.payload::jsonb->'address_ipv4' IS DISTINCT FROM original.payload::jsonb->'address_ipv4'
 OR c.payload::jsonb->'interface_id' IS DISTINCT FROM original.payload::jsonb->'interface_id'
 OR c.payload::jsonb->'credential_revision' IS DISTINCT FROM original.payload::jsonb->'credential_revision'
 OR c.payload::jsonb->'preshared_key_ref'->'id' IS DISTINCT FROM original.payload::jsonb->'preshared_key_ref'->'id'
 OR (c.payload::jsonb->'preshared_key_ref'->>'version')::bigint IS DISTINCT FROM (original.payload::jsonb->'preshared_key_ref'->>'version')::bigint+1
 OR (op.input_json::jsonb->>'expected_generation')::bigint IS DISTINCT FROM NEW.old_generation
 OR (op.input_json::jsonb->>'expected_revision')::bigint IS DISTINCT FROM NEW.old_revision
 OR op.input_json::jsonb->'epoch_loss_digest' IS DISTINCT FROM to_jsonb(ARRAY(SELECT get_byte(NEW.loss_digest,i) FROM generate_series(0,31) i))
 OR op.input_json::jsonb->>'epoch_close_operation_id' IS DISTINCT FROM NEW.close_operation_id::text
 OR NOT EXISTS(SELECT 1 FROM user_accounts u WHERE u.resource_id=l.user_id AND u.revision=NEW.account_revision AND u.active AND NOT u.deleted)
 OR NOT EXISTS(SELECT 1 FROM accounting_lifetimes a WHERE a.lifetime=NEW.command_id::text AND a.user_id=l.user_id AND a.node_id=l.node_id AND a.protocol='wireguard' AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch recovery lacks exact lineage'; END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION wireguard_epoch_close_cancellation_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.operation_id::text));
 IF EXISTS(SELECT 1 FROM wireguard_epoch_closures WHERE operation_id=NEW.operation_id) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard closure cannot be cancellation'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_epoch_close_cancellation_identity BEFORE INSERT ON wireguard_cancellations FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_close_cancellation_identity_guard();
