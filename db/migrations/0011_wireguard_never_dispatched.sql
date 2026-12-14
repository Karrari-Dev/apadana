CREATE TABLE wireguard_cancellations (
 operation_id uuid PRIMARY KEY CHECK(operation_id<>'00000000-0000-0000-0000-000000000000'),
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 user_id uuid NOT NULL REFERENCES user_accounts(resource_id),
 ensure_id uuid NOT NULL REFERENCES sync_commands(id),
 lifetime text COLLATE "C" NOT NULL REFERENCES accounting_lifetimes(lifetime) CHECK(lifetime=ensure_id::text),
 ensure_digest bytea NOT NULL CHECK(octet_length(ensure_digest)=32),
 generation bigint NOT NULL CHECK(generation=1),
 revision bigint NOT NULL CHECK(revision=1),
 retire boolean NOT NULL,
 parent_operation_id uuid REFERENCES wireguard_cancellations(operation_id),
 input_json bytea NOT NULL CHECK(octet_length(input_json) BETWEEN 1 AND 2048),
 input_digest bytea NOT NULL CHECK(octet_length(input_digest)=32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id),
 UNIQUE(node_id,resource_id,retire),
 UNIQUE(ensure_id,retire),
 CHECK(operation_id<>ensure_id AND (parent_operation_id IS NULL OR (retire AND parent_operation_id<>operation_id)))
);
CREATE INDEX wireguard_cancellation_lifetime ON wireguard_cancellations(lifetime);

ALTER TABLE wireguard_placements
 DROP CONSTRAINT wireguard_rekey_state,
 DROP CONSTRAINT wireguard_rekey_command,
 ADD CONSTRAINT wireguard_cancel_state CHECK(state IN('pending','active','disabling','disabled','removing','retired','rekey_removing','cancelled_disabled','cancelled_retired')),
 ADD CONSTRAINT wireguard_cancel_command CHECK(
  (state IN('pending','active') AND revision=1 AND ((generation=1 AND command_id=provision_command_id) OR (generation>1 AND command_id<>provision_command_id)))
  OR (state IN('disabling','disabled','removing','retired','rekey_removing') AND revision>1 AND command_id<>provision_command_id)
  OR (state IN('cancelled_disabled','cancelled_retired') AND generation=1 AND revision=1 AND credential_revision=1 AND command_id=provision_command_id));
DROP INDEX wireguard_live_address;
DROP INDEX wireguard_live_public_key;
CREATE UNIQUE INDEX wireguard_live_address ON wireguard_placements(node_id,interface_id,address_ipv4) WHERE state NOT IN('retired','cancelled_retired');
CREATE UNIQUE INDEX wireguard_live_public_key ON wireguard_placements(node_id,public_key) WHERE state NOT IN('retired','cancelled_retired');

CREATE FUNCTION wireguard_cancel_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p wireguard_placements%ROWTYPE; c sync_commands%ROWTYPE; a accounting_lifetimes%ROWTYPE; prior wireguard_cancellations%ROWTYPE; control jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation history is immutable'; END IF;
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.operation_id::text));
 IF EXISTS(SELECT 1 FROM sync_commands WHERE id=NEW.operation_id) OR EXISTS(SELECT 1 FROM wireguard_operations WHERE id=NEW.operation_id) OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE ensure_id=NEW.operation_id) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard cancellation identity conflict'; END IF;
 BEGIN control:=convert_from(NEW.input_json,'UTF8')::jsonb;
 EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid wireguard cancellation control'; END;
 IF jsonb_typeof(control) IS DISTINCT FROM 'object' OR (control->>'operation_id') IS DISTINCT FROM NEW.operation_id::text OR (control->>'node_id') IS DISTINCT FROM NEW.node_id::text OR (control->>'resource_id') IS DISTINCT FROM NEW.resource_id::text OR (control->>'expected_generation') IS DISTINCT FROM '1' OR (control->>'expected_revision') IS DISTINCT FROM '1' OR (control->>'retire') IS DISTINCT FROM NEW.retire::text OR NEW.input_digest<>sha256(convert_to('apadana.wireguard.never-dispatched.v1','UTF8')||decode('00','hex')||NEW.input_json) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation control binding mismatch'; END IF;
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 SELECT * INTO c FROM sync_commands WHERE id=NEW.ensure_id;
 SELECT * INTO a FROM accounting_lifetimes WHERE lifetime=NEW.lifetime;
 IF p.resource_id IS NULL OR p.generation<>1 OR p.revision<>1 OR p.credential_revision<>1 OR p.command_id<>NEW.ensure_id OR p.provision_command_id<>NEW.ensure_id OR c.id IS NULL OR c.node_id<>NEW.node_id OR c.resource_id<>NEW.resource_id OR c.generation<>1 OR c.revision<>1 OR c.operation<>'ensure' OR c.digest<>NEW.ensure_digest OR c.attempts<>0 OR c.lease_token IS NOT NULL OR c.lease_until IS NOT NULL OR c.completed_lease_token IS NOT NULL OR c.error_code IS NOT NULL THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation delivery proof mismatch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM user_wireguard_bindings WHERE user_resource_id=NEW.user_id AND node_id=NEW.node_id AND peer_resource_id=NEW.resource_id AND is_current) OR a.lifetime IS NULL OR a.node_id<>NEW.node_id OR a.user_id<>NEW.user_id OR a.protocol<>'wireguard' OR a.baseline_sequence<>1 OR a.baseline_upload_bytes<>0 OR a.baseline_download_bytes<>0 OR a.baseline_terminal OR a.upload_bytes<>0 OR a.download_bytes<>0 OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id) OR NOT EXISTS(SELECT 1 FROM wireguard_operations WHERE id=NEW.ensure_id AND kind='provision' AND node_id=NEW.node_id AND resource_id=NEW.resource_id AND command_proof_id=NEW.ensure_id) OR EXISTS(SELECT 1 FROM sync_commands WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND id<>NEW.ensure_id) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation counter or lineage mismatch'; END IF;
 IF NEW.parent_operation_id IS NULL THEN
  IF p.state<>'pending' OR c.state<>'queued' OR c.finished_at IS NOT NULL OR a.sequence<>1 OR a.terminal THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard ensure may have been delivered'; END IF;
 ELSE
  SELECT * INTO prior FROM wireguard_cancellations WHERE operation_id=NEW.parent_operation_id;
  IF NOT NEW.retire OR prior.operation_id IS NULL OR prior.retire OR prior.parent_operation_id IS NOT NULL OR prior.node_id<>NEW.node_id OR prior.resource_id<>NEW.resource_id OR prior.user_id<>NEW.user_id OR prior.ensure_id<>NEW.ensure_id OR prior.ensure_digest<>NEW.ensure_digest OR p.state<>'cancelled_disabled' OR c.state<>'superseded' OR c.finished_at IS NULL OR a.sequence<>2 OR NOT a.terminal THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled retirement proof mismatch'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_record_guard BEFORE INSERT OR UPDATE OR DELETE ON wireguard_cancellations FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_record_guard();

CREATE FUNCTION wireguard_cancel_final_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM wireguard_placements p JOIN sync_commands c ON c.id=p.command_id JOIN accounting_lifetimes a ON a.lifetime=c.id::text WHERE p.node_id=NEW.node_id AND p.resource_id=NEW.resource_id AND p.generation=1 AND p.revision=1 AND p.command_id=NEW.ensure_id AND p.provision_command_id=NEW.ensure_id AND p.state=CASE WHEN NEW.retire THEN 'cancelled_retired' ELSE 'cancelled_disabled' END AND c.state='superseded' AND c.attempts=0 AND c.lease_token IS NULL AND c.lease_until IS NULL AND c.completed_lease_token IS NULL AND c.error_code IS NULL AND c.finished_at IS NOT NULL AND a.node_id=NEW.node_id AND a.user_id=NEW.user_id AND a.protocol='wireguard' AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal AND a.sequence=2 AND a.upload_bytes=0 AND a.download_bytes=0 AND a.terminal) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation did not commit atomically'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_cancel_final_guard AFTER INSERT ON wireguard_cancellations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_final_guard();

CREATE FUNCTION wireguard_cancel_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM wireguard_cancellations WHERE ensure_id=OLD.id) THEN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled command is immutable'; END IF;
  IF NEW.payload::text IS DISTINCT FROM OLD.payload::text OR (to_jsonb(NEW) IS DISTINCT FROM to_jsonb(OLD) AND NOT(OLD.state='queued' AND OLD.attempts=0 AND OLD.lease_token IS NULL AND OLD.lease_until IS NULL AND OLD.completed_lease_token IS NULL AND OLD.finished_at IS NULL AND OLD.error_code IS NULL AND NEW.state='superseded' AND NEW.finished_at IS NOT NULL AND (to_jsonb(NEW)-'state'-'finished_at')=(to_jsonb(OLD)-'state'-'finished_at'))) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled command cannot be delivered or applied'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_command_guard BEFORE UPDATE OR DELETE ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_command_guard();

CREATE FUNCTION wireguard_cancel_counter_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM wireguard_cancellations WHERE lifetime=OLD.lifetime) THEN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled counter is immutable'; END IF;
  IF (to_jsonb(NEW)-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'updated_at') AND NOT(OLD.sequence=1 AND NOT OLD.terminal AND OLD.upload_bytes=0 AND OLD.download_bytes=0 AND NEW.sequence=2 AND NEW.terminal AND (to_jsonb(NEW)-'sequence'-'terminal'-'updated_at')=(to_jsonb(OLD)-'sequence'-'terminal'-'updated_at')) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled counter cannot progress or reset'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_counter_guard BEFORE UPDATE OR DELETE ON accounting_lifetimes FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_counter_guard();

CREATE FUNCTION wireguard_cancel_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE candidate uuid;
BEGIN
 candidate:=NEW.id;
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(candidate::text));
 IF EXISTS(SELECT 1 FROM wireguard_cancellations WHERE operation_id=candidate) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard cancellation identity is not a command'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_command_identity BEFORE INSERT ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_identity_guard();
CREATE TRIGGER wireguard_cancel_operation_identity BEFORE INSERT ON wireguard_operations FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_identity_guard();

CREATE FUNCTION wireguard_cancel_rekey_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE candidate uuid;
BEGIN
 FOR candidate IN SELECT id FROM (VALUES(NEW.ensure_id),(NEW.operation_id)) v(id) ORDER BY id LOOP
  PERFORM pg_advisory_xact_lock(1095784263,hashtext(candidate::text));
 END LOOP;
 IF EXISTS(SELECT 1 FROM wireguard_cancellations WHERE operation_id IN(NEW.ensure_id,NEW.operation_id)) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard cancellation identity cannot be reserved'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_rekey_identity_guard BEFORE INSERT ON wireguard_rekeys FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_rekey_identity_guard();

CREATE FUNCTION wireguard_cancel_placement_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.state='cancelled_retired' AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled retirement is immutable'; END IF;
 IF NEW.state IN('cancelled_disabled','cancelled_retired') AND NOT EXISTS(SELECT 1 FROM wireguard_cancellations c WHERE c.node_id=NEW.node_id AND c.resource_id=NEW.resource_id AND c.ensure_id=NEW.command_id AND c.retire=(NEW.state='cancelled_retired')) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancellation proof required'; END IF;
 IF TG_OP='UPDATE' AND OLD.state='cancelled_disabled' THEN
  IF NEW.state='pending' THEN
   IF NEW.generation<>2 OR NEW.revision<>1 OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id OR NEW.interface_id<>OLD.interface_id OR NEW.public_key<>OLD.public_key OR NEW.address_ipv4<>OLD.address_ipv4 OR NEW.credential_revision<>OLD.credential_revision OR NEW.provision_command_id<>OLD.provision_command_id OR NEW.command_id=OLD.command_id OR NEW.psk_secret_id<>OLD.psk_secret_id OR NEW.private_secret_id<>OLD.private_secret_id OR NEW.psk_version<>OLD.psk_version+1 OR NEW.private_version<>OLD.private_version+1 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard cancelled resume changed preserved identity'; END IF;
  ELSIF NEW.state NOT IN('cancelled_disabled','cancelled_retired') OR (to_jsonb(NEW)-'state') IS DISTINCT FROM (to_jsonb(OLD)-'state') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid wireguard cancelled transition'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_cancel_placement_guard BEFORE INSERT OR UPDATE ON wireguard_placements FOR EACH ROW EXECUTE FUNCTION wireguard_cancel_placement_guard();

CREATE OR REPLACE FUNCTION wireguard_claim_placement_key() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE owner_id uuid;
BEGIN
 IF TG_OP='UPDATE' AND OLD.state IN('retired','cancelled_retired') AND (NEW.state<>OLD.state OR NEW.public_key<>OLD.public_key OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id) THEN RAISE EXCEPTION 'wireguard retired ownership conflict' USING ERRCODE='23514'; END IF;
 IF NEW.state IN('retired','cancelled_retired') AND EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND phase<>'active') THEN RAISE EXCEPTION 'wireguard rekey not completed' USING ERRCODE='23514'; END IF;
 IF NEW.state NOT IN('retired','cancelled_retired') THEN
  INSERT INTO wireguard_key_claims(node_id,public_key,resource_id) VALUES(NEW.node_id,NEW.public_key,NEW.resource_id) ON CONFLICT DO NOTHING;
  SELECT resource_id INTO owner_id FROM wireguard_key_claims WHERE node_id=NEW.node_id AND public_key=NEW.public_key;
  IF owner_id IS DISTINCT FROM NEW.resource_id THEN RAISE EXCEPTION 'wireguard key ownership conflict' USING ERRCODE='23505'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION wireguard_release_placement_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.state IN('retired','cancelled_retired') THEN DELETE FROM wireguard_key_claims WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 ELSIF OLD.public_key<>NEW.public_key THEN DELETE FROM wireguard_key_claims WHERE node_id=OLD.node_id AND resource_id=OLD.resource_id AND public_key=OLD.public_key;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION wireguard_key_claim_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM wireguard_key_claims WHERE node_id=NEW.node_id AND public_key=NEW.public_key AND resource_id=NEW.resource_id) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=NEW.node_id AND p.resource_id=NEW.resource_id AND p.state NOT IN('retired','cancelled_retired') AND (p.public_key=NEW.public_key OR EXISTS(SELECT 1 FROM wireguard_rekeys r WHERE r.node_id=p.node_id AND r.resource_id=p.resource_id AND r.new_public_key=NEW.public_key AND r.phase='removing'))) THEN RAISE EXCEPTION 'wireguard key claim lacks live owner' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION enforce_user_wireguard_binding_history() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE placement_state text; previous record;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer history is immutable'; END IF;
 IF TG_OP='UPDATE' THEN
  IF NEW.user_resource_id IS DISTINCT FROM OLD.user_resource_id OR NEW.node_id IS DISTINCT FROM OLD.node_id OR NEW.peer_resource_id IS DISTINCT FROM OLD.peer_resource_id OR NOT OLD.is_current OR NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid user peer history transition'; END IF;
  SELECT state INTO placement_state FROM wireguard_placements WHERE node_id=OLD.node_id AND resource_id=OLD.peer_resource_id FOR UPDATE;
  IF placement_state IS NULL OR placement_state NOT IN('retired','cancelled_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='user peer retirement proof required'; END IF;
 ELSE
  IF NOT NEW.is_current THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='new user peer must be current'; END IF;
  FOR previous IN SELECT b.is_current,p.state FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=NEW.user_resource_id AND b.node_id=NEW.node_id ORDER BY b.peer_resource_id FOR UPDATE OF b,p LOOP
   IF previous.is_current OR previous.state NOT IN('retired','cancelled_retired') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='previous user peer must be retired'; END IF;
  END LOOP;
 END IF;
 RETURN NEW;
END $$;
