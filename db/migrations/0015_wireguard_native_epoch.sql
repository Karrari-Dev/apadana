CREATE TABLE wireguard_native_epoch_losses (
 digest bytea PRIMARY KEY CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 recovery_id uuid NOT NULL CHECK(recovery_id<>'00000000-0000-0000-0000-000000000000'),
 node_id uuid NOT NULL,
 interface_id uuid NOT NULL,
 old_epoch_id uuid NOT NULL CHECK(old_epoch_id<>'00000000-0000-0000-0000-000000000000'),
 old_boot_id uuid NOT NULL CHECK(old_boot_id<>'00000000-0000-0000-0000-000000000000'),
 current_boot_id uuid NOT NULL CHECK(current_boot_id<>old_boot_id AND current_boot_id<>'00000000-0000-0000-0000-000000000000'),
 resource_id uuid NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 user_id uuid NOT NULL REFERENCES user_accounts(resource_id),
 command_id uuid NOT NULL REFERENCES sync_commands(id),
 canonical bytea NOT NULL CHECK(octet_length(canonical) BETWEEN 1 AND 8192 AND jsonb_typeof(convert_from(canonical,'UTF8')::jsonb)='object'),
 CHECK(digest=sha256(convert_to('apadana.wireguard.epoch-loss.v1','UTF8')||decode('00','hex')||canonical)),
 outcome text COLLATE "C" NOT NULL CHECK(outcome IN('recoverable','blocked_gap','closed_after_epoch_loss','historical')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(node_id,old_epoch_id,resource_id,generation),
 FOREIGN KEY(node_id,interface_id) REFERENCES wireguard_interfaces(node_id,id),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id)
);
CREATE INDEX wireguard_epoch_losses_peer ON wireguard_native_epoch_losses(node_id,resource_id,generation);
CREATE INDEX wireguard_epoch_losses_user ON wireguard_native_epoch_losses(user_id,generation);
CREATE TABLE wireguard_accounting_gaps (
 loss_digest bytea PRIMARY KEY REFERENCES wireguard_native_epoch_losses(digest),
 user_id uuid NOT NULL REFERENCES user_accounts(resource_id),
 meter_epoch uuid CHECK(meter_epoch<>'00000000-0000-0000-0000-000000000000'),
 known_upload_bytes bigint NOT NULL CHECK(known_upload_bytes>=0),
 known_download_bytes bigint NOT NULL CHECK(known_download_bytes>=0),
 first_use_uncertain boolean NOT NULL,
 status text COLLATE "C" NOT NULL CHECK(status='unresolved')
);
CREATE INDEX wireguard_gap_user ON wireguard_accounting_gaps(user_id);
CREATE TABLE wireguard_native_epoch_recoveries (
 loss_digest bytea PRIMARY KEY REFERENCES wireguard_native_epoch_losses(digest),
 command_id uuid NOT NULL UNIQUE REFERENCES sync_commands(id) DEFERRABLE INITIALLY DEFERRED,
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 old_generation bigint NOT NULL CHECK(old_generation>0),
 old_revision bigint NOT NULL CHECK(old_revision>0),
 new_generation bigint NOT NULL CHECK(new_generation=old_generation+1),
 account_revision bigint NOT NULL CHECK(account_revision>0),
 FOREIGN KEY(node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id)
);
CREATE FUNCTION wireguard_epoch_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch history is immutable'; END $$;
CREATE TRIGGER wireguard_epoch_loss_immutable BEFORE UPDATE OR DELETE ON wireguard_native_epoch_losses FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_immutable();
CREATE TRIGGER wireguard_epoch_gap_immutable BEFORE UPDATE OR DELETE ON wireguard_accounting_gaps FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_immutable();
CREATE TRIGGER wireguard_epoch_recovery_immutable BEFORE UPDATE OR DELETE ON wireguard_native_epoch_recoveries FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_immutable();
ALTER TABLE wireguard_operations DROP CONSTRAINT wireguard_operation_policy_kind,
 ADD CONSTRAINT wireguard_operation_epoch_kind CHECK(kind IN('provision','suspend','resume','remove','rekey','rekey_apply','policy','recover_epoch'));
CREATE FUNCTION wireguard_epoch_policy_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE body jsonb;
BEGIN
 body:=convert_from(NEW.policy_json,'UTF8')::jsonb;
 IF EXISTS(SELECT 1 FROM sync_commands WHERE id=NEW.command_id AND operation='ensure') AND EXISTS(SELECT 1 FROM wireguard_accounting_gaps g WHERE g.user_id=NEW.user_id AND g.status='unresolved'
 AND ((body->>'volume_bytes')::bigint>0 OR ((body->>'expiry_mode')='first_connection' AND g.first_use_uncertain))) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy has unresolved accounting gap';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_epoch_policy_guard AFTER INSERT ON wireguard_policy_commands DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_policy_guard();
CREATE FUNCTION wireguard_epoch_recovery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE l wireguard_native_epoch_losses; c sync_commands; original sync_commands; p wireguard_placements; op wireguard_operations;
BEGIN
 SELECT * INTO l FROM wireguard_native_epoch_losses WHERE digest=NEW.loss_digest;
 SELECT * INTO c FROM sync_commands WHERE id=NEW.command_id;
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 SELECT * INTO original FROM sync_commands WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND generation=NEW.old_generation AND revision=1 AND operation='ensure';
 SELECT * INTO op FROM wireguard_operations WHERE id=NEW.command_id;
 IF l.digest IS NULL OR c.id IS NULL OR p.resource_id IS NULL OR op.id IS NULL
 OR l.outcome<>'recoverable' OR NEW.node_id<>l.node_id OR NEW.resource_id<>l.resource_id OR NEW.old_generation<>l.generation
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
 OR NOT EXISTS(SELECT 1 FROM user_accounts u WHERE u.resource_id=l.user_id AND u.revision=NEW.account_revision AND u.active AND NOT u.deleted)
 OR NOT EXISTS(SELECT 1 FROM accounting_lifetimes a WHERE a.lifetime=NEW.command_id::text AND a.user_id=l.user_id AND a.node_id=l.node_id AND a.protocol='wireguard' AND a.baseline_sequence=1 AND a.baseline_upload_bytes=0 AND a.baseline_download_bytes=0 AND NOT a.baseline_terminal)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard epoch recovery lacks exact lineage'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_epoch_recovery_guard AFTER INSERT ON wireguard_native_epoch_recoveries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_epoch_recovery_guard();

CREATE FUNCTION wireguard_lost_epoch_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM wireguard_native_epoch_losses l WHERE l.node_id=NEW.node_id AND l.resource_id=NEW.resource_id AND l.generation=NEW.generation) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard old native epoch is lost';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_lost_epoch_command_guard BEFORE INSERT ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_lost_epoch_command_guard();

CREATE FUNCTION wireguard_lost_epoch_ack_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.state='applied' AND OLD.state<>'applied' AND EXISTS(SELECT 1 FROM wireguard_native_epoch_losses l WHERE l.node_id=NEW.node_id AND l.resource_id=NEW.resource_id AND l.generation=NEW.generation) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard lost epoch cannot acquire a new native receipt';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_lost_epoch_ack_guard BEFORE UPDATE OF state ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_lost_epoch_ack_guard();
