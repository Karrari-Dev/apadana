CREATE OR REPLACE FUNCTION wireguard_policy_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
 IF c.operation='ensure' AND (NOT EXISTS(SELECT 1 FROM user_accounts WHERE resource_id=NEW.user_id AND active AND NOT deleted) OR NOT EXISTS(SELECT 1 FROM user_assignments WHERE resource_id=NEW.user_id AND node_id=NEW.node_id AND desired)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard policy is MAIN-only';
 END IF;
 RETURN NULL;
END $$;
