CREATE TABLE wireguard_user_meters (
 user_id uuid PRIMARY KEY REFERENCES user_accounts(resource_id),
 meter_epoch uuid NOT NULL UNIQUE CHECK(meter_epoch<>'00000000-0000-0000-0000-000000000000'),
 first_observed_unix bigint NOT NULL CHECK(first_observed_unix BETWEEN 0 AND 253402300799),
 UNIQUE(user_id,meter_epoch)
);
CREATE FUNCTION wireguard_meter_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR TG_OP='UPDATE' AND (NEW.user_id<>OLD.user_id OR NEW.meter_epoch<>OLD.meter_epoch OR OLD.first_observed_unix<>0 AND NEW.first_observed_unix<>OLD.first_observed_unix OR OLD.first_observed_unix=0 AND NEW.first_observed_unix=0 AND NEW IS DISTINCT FROM OLD) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard user meter is immutable';
 END IF;
 IF TG_OP='UPDATE' AND OLD.first_observed_unix=0 AND NEW.first_observed_unix>0 AND NOT EXISTS(SELECT 1 FROM accounting_lifetimes WHERE user_id=NEW.user_id AND protocol='wireguard' AND (upload_bytes>baseline_upload_bytes OR download_bytes>baseline_download_bytes)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard first observation lacks native evidence';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_meter_guard BEFORE UPDATE OR DELETE ON wireguard_user_meters FOR EACH ROW EXECUTE FUNCTION wireguard_meter_guard();

CREATE TABLE wireguard_policy_commands (
 command_id uuid PRIMARY KEY REFERENCES sync_commands(id),
 user_id uuid NOT NULL,
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 command_revision bigint NOT NULL CHECK(command_revision>0),
 policy_revision bigint NOT NULL CHECK(policy_revision>0),
 lifetime text COLLATE "C" NOT NULL,
 meter_epoch uuid NOT NULL,
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN('peer','policy')),
 policy_json bytea NOT NULL CHECK(octet_length(policy_json) BETWEEN 1 AND 4096),
 policy_digest bytea NOT NULL CHECK(octet_length(policy_digest)=32 AND policy_digest<>decode(repeat('00',32),'hex')),
 command_digest bytea NOT NULL CHECK(octet_length(command_digest)=32 AND command_digest<>decode(repeat('00',32),'hex')),
 CHECK(user_id<>resource_id),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id),
 FOREIGN KEY(user_id,meter_epoch) REFERENCES wireguard_user_meters(user_id,meter_epoch),
 FOREIGN KEY(lifetime) REFERENCES accounting_lifetimes(lifetime) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(command_id) REFERENCES wireguard_operations(id) DEFERRABLE INITIALLY DEFERRED,
 UNIQUE(node_id,resource_id,generation,command_revision)
);
CREATE INDEX wireguard_policy_user_epoch ON wireguard_policy_commands(user_id,meter_epoch);
CREATE TABLE wireguard_policy_heads (
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 command_id uuid NOT NULL UNIQUE REFERENCES wireguard_policy_commands(command_id),
 PRIMARY KEY(node_id,resource_id),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id)
);
CREATE FUNCTION wireguard_policy_head_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy head ownership is immutable';END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_policy_head_identity_guard BEFORE UPDATE OR DELETE ON wireguard_policy_heads FOR EACH ROW EXECUTE FUNCTION wireguard_policy_head_identity_guard();
CREATE FUNCTION wireguard_policy_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy command is immutable'; END $$;
CREATE TRIGGER wireguard_policy_immutable BEFORE UPDATE OR DELETE ON wireguard_policy_commands FOR EACH ROW EXECUTE FUNCTION wireguard_policy_immutable();

CREATE FUNCTION wireguard_policy_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c sync_commands%ROWTYPE; body jsonb; op wireguard_operations%ROWTYPE; valid_count integer;
BEGIN
 SELECT * INTO c FROM sync_commands WHERE id=NEW.command_id;
 SELECT * INTO op FROM wireguard_operations WHERE id=NEW.command_id AND command_proof_id=NEW.command_id;
 BEGIN body:=convert_from(NEW.policy_json,'UTF8')::jsonb;
 EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid wireguard policy metadata'; END;
 IF c.id IS NULL OR op.id IS NULL OR jsonb_typeof(body) IS DISTINCT FROM 'object'
 OR NEW.policy_digest<>sha256(convert_to('apadana.wireguard.policy.v1','UTF8')||decode('00','hex')||NEW.policy_json)
 OR c.digest<>NEW.command_digest OR c.node_id<>NEW.node_id OR c.resource_id<>NEW.resource_id OR c.generation<>NEW.generation OR c.revision<>NEW.command_revision
 OR (c.payload->>'kind') IS DISTINCT FROM 'wireguard.peer.v2' OR (c.payload->>'purpose') IS DISTINCT FROM NEW.purpose OR c.payload::jsonb->'policy' IS DISTINCT FROM body
 OR (body->>'version') IS DISTINCT FROM '1' OR (body->>'user_id') IS DISTINCT FROM NEW.user_id::text OR (body->>'node_id') IS DISTINCT FROM NEW.node_id::text
 OR (body->>'resource_id') IS DISTINCT FROM NEW.resource_id::text OR (body->>'generation') IS DISTINCT FROM NEW.generation::text OR (body->>'revision') IS DISTINCT FROM NEW.policy_revision::text
 OR (body->>'lifetime') IS DISTINCT FROM NEW.lifetime OR (body->>'meter_epoch') IS DISTINCT FROM NEW.meter_epoch::text
 OR NOT EXISTS(SELECT 1 FROM user_wireguard_bindings WHERE user_resource_id=NEW.user_id AND node_id=NEW.node_id AND peer_resource_id=NEW.resource_id)
 OR NOT EXISTS(SELECT 1 FROM user_locations WHERE id=1 AND is_main AND node_id=NEW.node_id)
 OR NOT EXISTS(SELECT 1 FROM accounting_lifetimes WHERE lifetime=NEW.lifetime AND node_id=NEW.node_id AND user_id=NEW.user_id AND protocol='wireguard' AND baseline_sequence=1 AND baseline_upload_bytes=0 AND baseline_download_bytes=0 AND NOT baseline_terminal)
 OR NOT EXISTS(SELECT 1 FROM sync_commands WHERE id::text=NEW.lifetime AND node_id=NEW.node_id AND resource_id=NEW.resource_id AND generation=NEW.generation AND revision=1 AND operation='ensure')
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy lacks genuine command lineage'; END IF;
 SELECT count(*) INTO valid_count FROM jsonb_object_keys(body);
 IF valid_count<>18 OR NEW.purpose='policy' AND (c.operation<>'ensure' OR c.revision<=1 OR NEW.lifetime=c.id::text OR op.kind<>'policy' OR op.input_json::jsonb->'policy' IS DISTINCT FROM body)
 OR NEW.purpose='peer' AND NOT(c.operation='ensure' AND c.revision=1 AND NEW.lifetime=c.id::text OR c.operation='remove' AND c.revision>1 AND NEW.lifetime<>c.id::text)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy purpose mismatch'; END IF;
 IF c.operation='ensure' AND (NOT EXISTS(SELECT 1 FROM user_accounts WHERE resource_id=NEW.user_id AND active AND NOT deleted) OR NOT EXISTS(SELECT 1 FROM user_assignments WHERE resource_id=NEW.user_id AND node_id=NEW.node_id AND desired) OR (SELECT count(*) FROM user_assignments WHERE resource_id=NEW.user_id AND desired)<>1) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy is MAIN-only';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_policy_record_guard AFTER INSERT ON wireguard_policy_commands DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_policy_record_guard();

ALTER TABLE wireguard_operations DROP CONSTRAINT wireguard_operation_v3_kind,
 ADD CONSTRAINT wireguard_operation_policy_kind CHECK(kind IN('provision','suspend','resume','remove','rekey','rekey_apply','policy'));
ALTER TABLE wireguard_placements DROP CONSTRAINT wireguard_cancel_command,
 ADD CONSTRAINT wireguard_policy_command CHECK(
 (state IN('pending','active') AND ((revision=1 AND ((generation=1 AND command_id=provision_command_id) OR (generation>1 AND command_id<>provision_command_id))) OR (revision>1 AND command_id<>provision_command_id)))
 OR (state IN('disabling','disabled','removing','retired','rekey_removing') AND revision>1 AND command_id<>provision_command_id)
 OR (state IN('cancelled_disabled','cancelled_retired') AND generation=1 AND revision=1 AND credential_revision=1 AND command_id=provision_command_id));

CREATE FUNCTION wireguard_policy_current_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p wireguard_placements%ROWTYPE; c sync_commands%ROWTYPE; h uuid;
BEGIN
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 IF p.resource_id IS NULL THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy placement is missing'; END IF;
 SELECT * INTO c FROM sync_commands WHERE id=p.command_id;
 SELECT command_id INTO h FROM wireguard_policy_heads WHERE node_id=p.node_id AND resource_id=p.resource_id;
 IF h IS NOT NULL OR (c.payload->>'kind')='wireguard.peer.v2' OR (p.state IN('pending','active') AND p.revision>1) THEN
  IF h IS DISTINCT FROM p.command_id OR (c.payload->>'kind') IS DISTINCT FROM 'wireguard.peer.v2'
  OR NOT EXISTS(SELECT 1 FROM wireguard_policy_commands WHERE command_id=p.command_id AND node_id=p.node_id AND resource_id=p.resource_id AND generation=p.generation AND command_revision=p.revision AND command_digest=c.digest)
  OR NOT EXISTS(SELECT 1 FROM sync_resources WHERE node_id=p.node_id AND resource_id=p.resource_id AND command_id=p.command_id AND generation=p.generation AND revision=p.revision AND digest=c.digest)
  THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard managed state lacks exact policy head'; END IF;
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_policy_placement_guard AFTER INSERT OR UPDATE ON wireguard_placements DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_policy_current_guard();
CREATE CONSTRAINT TRIGGER wireguard_policy_head_guard AFTER INSERT OR UPDATE ON wireguard_policy_heads DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_policy_current_guard();

CREATE FUNCTION wireguard_policy_command_identity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM wireguard_policy_commands WHERE command_id=OLD.id) AND (TG_OP='DELETE' OR NEW.id<>OLD.id OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id OR NEW.generation<>OLD.generation OR NEW.revision<>OLD.revision OR NEW.operation<>OLD.operation OR NEW.digest<>OLD.digest OR NEW.payload::text IS DISTINCT FROM OLD.payload::text) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard managed command is immutable';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;RETURN NEW;
END $$;
CREATE TRIGGER wireguard_policy_command_identity_guard BEFORE UPDATE OR DELETE ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_policy_command_identity_guard();
