ALTER TABLE wireguard_native_epoch_recoveries
 ADD COLUMN continuity_version smallint NOT NULL DEFAULT 0
 CHECK(continuity_version IN(0,1));

DROP TRIGGER wireguard_epoch_policy_guard ON wireguard_policy_commands;
DROP FUNCTION wireguard_epoch_policy_guard();

CREATE OR REPLACE FUNCTION wireguard_epoch_recovery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE l wireguard_native_epoch_losses; c sync_commands; original sync_commands; p wireguard_placements; op wireguard_operations; cl wireguard_epoch_closures;
BEGIN
 SELECT * INTO l FROM wireguard_native_epoch_losses WHERE digest=NEW.loss_digest;
 SELECT * INTO c FROM sync_commands WHERE id=NEW.command_id;
 SELECT * INTO p FROM wireguard_placements WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id;
 SELECT * INTO original FROM sync_commands WHERE node_id=NEW.node_id AND resource_id=NEW.resource_id AND generation=NEW.old_generation AND revision=1 AND operation='ensure';
 SELECT * INTO op FROM wireguard_operations WHERE id=NEW.command_id;
 SELECT * INTO cl FROM wireguard_epoch_closures WHERE operation_id=NEW.close_operation_id;
 IF NEW.continuity_version<>1 OR (op.input_json::jsonb->>'continuity_policy_version')::bigint IS DISTINCT FROM NEW.continuity_version
 OR l.digest IS NULL OR c.id IS NULL OR p.resource_id IS NULL OR op.id IS NULL
 OR (NEW.close_operation_id IS NULL AND l.outcome NOT IN('recoverable','blocked_gap')) OR (NEW.close_operation_id IS NOT NULL AND (cl.operation_id IS NULL OR cl.retire OR cl.loss_digest<>NEW.loss_digest OR cl.node_id<>NEW.node_id OR cl.resource_id<>NEW.resource_id OR cl.generation<>NEW.old_generation OR cl.revision<>NEW.old_revision)) OR NEW.node_id<>l.node_id OR NEW.resource_id<>l.resource_id OR NEW.old_generation<>l.generation
 OR convert_from(l.canonical,'UTF8')::jsonb->'resource'->'policy' IS NULL
 OR convert_from(l.canonical,'UTF8')::jsonb->'resource'->'policy'='null'::jsonb
 OR convert_from(l.canonical,'UTF8')::jsonb->'resource'->'counter' IS NULL
 OR convert_from(l.canonical,'UTF8')::jsonb->'resource'->'counter'='null'::jsonb
 OR NOT EXISTS(SELECT 1 FROM wireguard_policy_commands pc WHERE pc.command_id::text=convert_from(l.canonical,'UTF8')::jsonb->'resource'->'policy'->>'command_id' AND pc.user_id=l.user_id AND pc.node_id=l.node_id AND pc.resource_id=l.resource_id AND pc.generation=l.generation AND convert_from(pc.policy_json,'UTF8')::jsonb=convert_from(l.canonical,'UTF8')::jsonb->'resource'->'policy'->'canonical_policy')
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
