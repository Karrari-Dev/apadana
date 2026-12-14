ALTER TABLE wireguard_placements
 DROP CONSTRAINT wireguard_lifecycle_state,
 DROP CONSTRAINT wireguard_lifecycle_command,
 ADD CONSTRAINT wireguard_rekey_state CHECK (state IN ('pending','active','disabling','disabled','removing','retired','rekey_removing')),
 ADD CONSTRAINT wireguard_rekey_command CHECK (
   (state IN ('pending','active') AND revision=1 AND
    ((generation=1 AND command_id=provision_command_id) OR (generation>1 AND command_id<>provision_command_id)))
   OR (state IN ('disabling','disabled','removing','retired','rekey_removing') AND revision>1 AND command_id<>provision_command_id));
ALTER TABLE wireguard_operations DROP CONSTRAINT wireguard_operations_kind_check,
 ADD CONSTRAINT wireguard_operation_v3_kind CHECK (kind IN ('provision','suspend','resume','remove','rekey','rekey_apply'));

CREATE TABLE wireguard_rekeys (
 operation_id uuid PRIMARY KEY CHECK (operation_id<>'00000000-0000-0000-0000-000000000000'),
 node_id uuid NOT NULL,
 resource_id uuid NOT NULL,
 interface_id uuid NOT NULL,
 address_ipv4 inet NOT NULL CHECK (family(address_ipv4)=4 AND masklen(address_ipv4)=32),
 old_generation bigint NOT NULL CHECK (old_generation>0),
 old_revision bigint NOT NULL CHECK (old_revision>1),
 old_credential_revision bigint NOT NULL CHECK (old_credential_revision>0),
 old_public_key bytea NOT NULL CHECK (octet_length(old_public_key)=32 AND old_public_key<>decode(repeat('00',32),'hex')),
 ensure_id uuid NOT NULL UNIQUE CHECK (ensure_id<>'00000000-0000-0000-0000-000000000000' AND ensure_id<>operation_id),
 new_generation bigint NOT NULL CHECK (new_generation>1 AND new_generation=old_generation+1),
 new_credential_revision bigint NOT NULL CHECK (new_credential_revision>1 AND new_credential_revision=old_credential_revision+1),
 new_public_key bytea NOT NULL CHECK (octet_length(new_public_key)=32 AND new_public_key<>decode(repeat('00',32),'hex') AND new_public_key<>old_public_key),
 ensure_digest bytea NOT NULL CHECK (octet_length(ensure_digest)=32 AND ensure_digest<>decode(repeat('00',32),'hex')),
 ensure_payload json NOT NULL CHECK (json_typeof(ensure_payload)='object' AND octet_length(ensure_payload::text)<=8192),
 phase text COLLATE "C" NOT NULL CHECK (phase IN ('removing','ensuring','active')),
 FOREIGN KEY (node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id),
 FOREIGN KEY (node_id,interface_id) REFERENCES wireguard_interfaces(node_id,id),
 FOREIGN KEY (operation_id) REFERENCES sync_commands(id),
 FOREIGN KEY (operation_id) REFERENCES wireguard_operations(id) DEFERRABLE INITIALLY DEFERRED
);
CREATE UNIQUE INDEX wireguard_rekey_inflight ON wireguard_rekeys(node_id,resource_id) WHERE phase<>'active';

CREATE TABLE wireguard_key_claims (
 node_id uuid NOT NULL,
 public_key bytea NOT NULL CHECK (octet_length(public_key)=32 AND public_key<>decode(repeat('00',32),'hex')),
 resource_id uuid NOT NULL,
 PRIMARY KEY (node_id,public_key),
 FOREIGN KEY (node_id,resource_id) REFERENCES wireguard_placements(node_id,resource_id) DEFERRABLE INITIALLY DEFERRED
);
INSERT INTO wireguard_key_claims(node_id,public_key,resource_id)
 SELECT node_id,public_key,resource_id FROM wireguard_placements WHERE state<>'retired';

CREATE FUNCTION wireguard_rekey_reserve_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.ensure_id::text));
 IF EXISTS(SELECT 1 FROM sync_commands WHERE id=NEW.ensure_id)
    OR EXISTS(SELECT 1 FROM wireguard_operations WHERE id=NEW.ensure_id)
    OR EXISTS(SELECT 1 FROM wireguard_rekeys WHERE ensure_id=NEW.operation_id) THEN
   RAISE EXCEPTION 'wireguard reserved identity conflict' USING ERRCODE='23505';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_rekey_reserve_id BEFORE INSERT ON wireguard_rekeys FOR EACH ROW EXECUTE FUNCTION wireguard_rekey_reserve_id();

CREATE FUNCTION wireguard_rekey_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (to_jsonb(NEW)-'phase') IS DISTINCT FROM (to_jsonb(OLD)-'phase')
    OR NOT (NEW.phase=OLD.phase OR OLD.phase='removing' AND NEW.phase='ensuring' OR OLD.phase='ensuring' AND NEW.phase='active') THEN
   RAISE EXCEPTION 'wireguard immutable preparation conflict' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_rekey_immutable BEFORE UPDATE ON wireguard_rekeys FOR EACH ROW EXECUTE FUNCTION wireguard_rekey_immutable();

CREATE FUNCTION wireguard_reserved_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r wireguard_rekeys%ROWTYPE;
BEGIN
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.id::text));
 SELECT * INTO r FROM wireguard_rekeys WHERE ensure_id=NEW.id;
 IF FOUND THEN
  IF r.phase<>'ensuring' OR NEW.node_id<>r.node_id OR NEW.resource_id<>r.resource_id
     OR NEW.generation<>r.new_generation OR NEW.revision<>1 OR NEW.operation<>'ensure'
     OR NEW.digest<>r.ensure_digest OR NEW.payload::jsonb<>r.ensure_payload::jsonb
     OR NOT EXISTS(SELECT 1 FROM sync_commands c WHERE c.id=r.operation_id AND c.node_id=r.node_id AND c.resource_id=r.resource_id AND c.operation='remove' AND c.generation=r.old_generation AND c.revision=r.old_revision AND c.state='applied' AND c.completed_lease_token IS NOT NULL)
     OR NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=r.node_id AND p.resource_id=r.resource_id AND p.state='rekey_removing' AND p.command_id=r.operation_id AND p.generation=r.old_generation AND p.revision=r.old_revision AND p.public_key=r.old_public_key AND p.credential_revision=r.old_credential_revision AND p.interface_id=r.interface_id AND p.address_ipv4=r.address_ipv4) THEN
   RAISE EXCEPTION 'wireguard prepared command not released' USING ERRCODE='23505';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_reserved_command_guard BEFORE INSERT ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_reserved_command_guard();

CREATE FUNCTION wireguard_reserved_operation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r wireguard_rekeys%ROWTYPE;
BEGIN
 PERFORM pg_advisory_xact_lock(1095784263,hashtext(NEW.id::text));
 SELECT * INTO r FROM wireguard_rekeys WHERE ensure_id=NEW.id;
 IF FOUND AND (r.phase<>'ensuring' OR NEW.kind<>'rekey_apply' OR NEW.node_id<>r.node_id OR NEW.resource_id<>r.resource_id OR NEW.command_proof_id<>r.ensure_id
    OR NOT EXISTS(SELECT 1 FROM sync_commands c WHERE c.id=r.ensure_id AND c.digest=r.ensure_digest AND c.node_id=r.node_id AND c.resource_id=r.resource_id AND c.generation=r.new_generation AND c.revision=1 AND c.operation='ensure')) THEN
  RAISE EXCEPTION 'wireguard reserved operation conflict' USING ERRCODE='23505';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_reserved_operation_guard BEFORE INSERT ON wireguard_operations FOR EACH ROW EXECUTE FUNCTION wireguard_reserved_operation_guard();

CREATE FUNCTION wireguard_claim_placement_key() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE owner_id uuid;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.state='retired' AND (NEW.state<>'retired' OR NEW.public_key<>OLD.public_key OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id) THEN
    RAISE EXCEPTION 'wireguard retired ownership conflict' USING ERRCODE='23514';
  END IF;
 END IF;
 IF NEW.state='retired' AND EXISTS(SELECT 1 FROM wireguard_rekeys WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND phase<>'active') THEN
   RAISE EXCEPTION 'wireguard rekey not completed' USING ERRCODE='23514';
 END IF;
 IF NEW.state<>'retired' THEN
   INSERT INTO wireguard_key_claims(node_id,public_key,resource_id) VALUES(NEW.node_id,NEW.public_key,NEW.resource_id) ON CONFLICT DO NOTHING;
   SELECT resource_id INTO owner_id FROM wireguard_key_claims WHERE node_id=NEW.node_id AND public_key=NEW.public_key;
   IF owner_id IS DISTINCT FROM NEW.resource_id THEN RAISE EXCEPTION 'wireguard key ownership conflict' USING ERRCODE='23505'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_claim_placement_key BEFORE INSERT OR UPDATE ON wireguard_placements FOR EACH ROW EXECUTE FUNCTION wireguard_claim_placement_key();

CREATE FUNCTION wireguard_release_placement_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.state='retired' THEN DELETE FROM wireguard_key_claims WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 ELSIF OLD.public_key<>NEW.public_key THEN DELETE FROM wireguard_key_claims WHERE node_id=OLD.node_id AND resource_id=OLD.resource_id AND public_key=OLD.public_key;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_release_placement_key AFTER UPDATE ON wireguard_placements FOR EACH ROW EXECUTE FUNCTION wireguard_release_placement_key();

CREATE FUNCTION wireguard_key_claim_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=NEW.node_id AND p.resource_id=NEW.resource_id AND p.state<>'retired'
   AND (p.public_key=NEW.public_key OR EXISTS(SELECT 1 FROM wireguard_rekeys r WHERE r.node_id=p.node_id AND r.resource_id=p.resource_id AND r.new_public_key=NEW.public_key AND r.phase='removing'))) THEN
   RAISE EXCEPTION 'wireguard key claim lacks live owner' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_key_claim_owner AFTER INSERT OR UPDATE ON wireguard_key_claims DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_key_claim_owner();

CREATE FUNCTION wireguard_key_claim_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'wireguard immutable key owner conflict' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_key_claim_immutable BEFORE UPDATE ON wireguard_key_claims FOR EACH ROW EXECUTE FUNCTION wireguard_key_claim_immutable();
