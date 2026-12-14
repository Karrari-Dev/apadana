ALTER TABLE sync_commands ADD COLUMN recovery_attempt integer,
 ADD CONSTRAINT sync_recovery_attempt CHECK(recovery_attempt IS NULL OR
   (operation='ensure' AND generation=1 AND revision=1 AND attempts>0 AND
    recovery_attempt::bigint BETWEEN attempts AND attempts::bigint+1));

ALTER TABLE user_wireguard_actions
 DROP CONSTRAINT user_wireguard_actions_kind_check,
 DROP CONSTRAINT user_wireguard_action_kind_proofs,
 ADD COLUMN retry_after_attempts integer,
 ADD COLUMN retry_previous_error text,
 ADD COLUMN retry_previous_finish timestamptz,
 ADD COLUMN retry_authorized_at timestamptz,
 ADD CONSTRAINT user_wireguard_actions_kind_check CHECK(kind IN ('change','delete','rekey','retry')),
 ADD CONSTRAINT user_wireguard_action_kind_proofs CHECK(
  (kind='rekey' AND cardinality(parent_ids)=1 AND cardinality(future_ids)=1 AND future_parents[1]=parent_ids[1] AND future_ids[1]<>parent_ids[1])
  OR (kind IN('change','delete') AND cardinality(future_ids)=0)
  OR (kind='retry' AND cardinality(parent_ids)=1 AND cardinality(future_ids)=0)),
 ADD CONSTRAINT user_wireguard_retry_evidence CHECK(
  (kind='retry' AND retry_after_attempts IS NOT NULL AND retry_after_attempts BETWEEN 1 AND 2147483646
    AND retry_previous_error IS NOT NULL AND retry_previous_error ~ '^[a-z][a-z0-9_]{0,63}$' AND retry_previous_finish IS NOT NULL AND retry_authorized_at IS NOT NULL)
  OR (kind<>'retry' AND retry_after_attempts IS NULL AND retry_previous_error IS NULL AND retry_previous_finish IS NULL AND retry_authorized_at IS NULL));
CREATE UNIQUE INDEX user_wireguard_retry_attempt ON user_wireguard_actions ((parent_ids[1]),retry_after_attempts) WHERE kind='retry';

CREATE VIEW wireguard_initial_retry_targets AS
 SELECT u.id AS user_id,u.revision AS account_revision,c.id AS command_id,c.digest,c.node_id,c.resource_id,
 c.attempts,c.finished_at,c.error_code,c.state,
 (c.state='dead' AND c.attempts BETWEEN 1 AND 2147483646 AND c.lease_token IS NULL AND c.lease_until IS NULL
  AND c.finished_at IS NOT NULL AND c.error_code ~ '^[a-z][a-z0-9_]{0,63}$') AS retryable
 FROM user_accounts u
 JOIN user_assignments a ON a.resource_id=u.resource_id AND a.desired
 JOIN user_locations l ON l.node_id=a.node_id AND l.id=1 AND l.is_main
 JOIN user_wireguard_bindings b ON b.user_resource_id=u.resource_id AND b.node_id=l.node_id AND b.is_current
 JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
 JOIN sync_commands c ON c.id=p.command_id AND c.id=p.provision_command_id AND c.node_id=p.node_id
    AND c.resource_id=p.resource_id AND c.generation=p.generation AND c.revision=p.revision
 JOIN sync_resources r ON r.node_id=c.node_id AND r.resource_id=c.resource_id AND r.command_id=c.id
    AND r.generation=c.generation AND r.revision=c.revision AND r.operation=c.operation
    AND r.digest=c.digest AND r.payload::text=c.payload::text
 JOIN wireguard_operations op ON op.id=c.id AND op.kind='provision' AND op.command_proof_id=c.id
    AND op.node_id=c.node_id AND op.resource_id=c.resource_id
 JOIN accounting_lifetimes al ON al.lifetime=c.id::text AND al.node_id=c.node_id AND al.user_id=u.resource_id
    AND al.protocol='wireguard' AND al.baseline_sequence=1 AND al.baseline_upload_bytes=0
    AND al.baseline_download_bytes=0 AND NOT al.baseline_terminal AND NOT al.terminal
 WHERE u.active AND NOT u.deleted AND u.policy->>'wireguard_enabled'='true'
 AND p.state='pending' AND p.generation=1 AND p.revision=1 AND p.credential_revision=1
 AND c.operation='ensure' AND c.completed_lease_token IS NULL
 AND NOT EXISTS(SELECT 1 FROM wireguard_native_epoch_losses e WHERE e.node_id=p.node_id AND e.resource_id=p.resource_id AND e.generation=p.generation)
 AND NOT EXISTS(SELECT 1 FROM sync_commands other WHERE other.node_id=p.node_id AND other.resource_id=p.resource_id AND other.id<>c.id);

CREATE FUNCTION wireguard_initial_retry_prepare() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t wireguard_initial_retry_targets%ROWTYPE; control jsonb;
BEGIN
 control:=convert_from(NEW.control_json,'UTF8')::jsonb;
 PERFORM pg_advisory_xact_lock(hashtextextended('wireguard-user-action:' || NEW.operation_id::text,0));
 PERFORM 1 FROM user_accounts WHERE id=NEW.user_id FOR UPDATE;
 PERFORM 1 FROM sync_commands WHERE id=NEW.parent_ids[1] FOR UPDATE;
 SELECT * INTO t FROM wireguard_initial_retry_targets
 WHERE command_id=NEW.parent_ids[1] AND digest=NEW.parent_digests[1] AND user_id=NEW.user_id AND account_revision=NEW.expected_revision AND retryable;
 IF NOT FOUND OR control->>'node_id' IS DISTINCT FROM '1' OR control->>'expected_generation' IS DISTINCT FROM '1'
    OR control->>'expected_peer_revision' IS DISTINCT FROM '1'
    OR NOT EXISTS(SELECT 1 FROM identity_admins WHERE id=NEW.actor_id AND role='admin')
    OR EXISTS(SELECT 1 FROM user_wireguard_audit WHERE operation_id=NEW.operation_id)
    OR EXISTS(SELECT 1 FROM user_operations WHERE operation_id=NEW.operation_id)
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard retry is no longer eligible'; END IF;
 NEW.retry_authorized_at:=clock_timestamp(); NEW.retry_after_attempts:=t.attempts; NEW.retry_previous_error:=t.error_code; NEW.retry_previous_finish:=t.finished_at;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_retry_prepare BEFORE INSERT ON user_wireguard_actions FOR EACH ROW
 WHEN (NEW.kind='retry') EXECUTE FUNCTION wireguard_initial_retry_prepare();

CREATE FUNCTION wireguard_initial_retry_enqueue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE sync_commands SET state='queued',available_at=clock_timestamp(),finished_at=NULL,recovery_attempt=attempts+1
 WHERE id=NEW.parent_ids[1] AND digest=NEW.parent_digests[1] AND state='dead' AND attempts=NEW.retry_after_attempts;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard retry exhausted'; END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER wireguard_retry_enqueue AFTER INSERT ON user_wireguard_actions FOR EACH ROW
 WHEN (NEW.kind='retry') EXECUTE FUNCTION wireguard_initial_retry_enqueue();

CREATE FUNCTION wireguard_initial_retry_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.recovery_attempt IS DISTINCT FROM OLD.recovery_attempt OR (OLD.state='dead' AND NEW.state IN('queued','leased')
    AND EXISTS(SELECT 1 FROM wireguard_operations WHERE id=OLD.id AND kind='provision')) THEN
  IF NOT(OLD.state='dead' AND NEW.state='queued' AND NEW.recovery_attempt IS NOT NULL
   AND NEW.attempts=OLD.attempts AND NEW.recovery_attempt::bigint=OLD.attempts::bigint+1
   AND EXISTS(SELECT 1 FROM user_wireguard_actions a WHERE a.kind='retry' AND a.parent_ids[1]=OLD.id AND a.parent_digests[1]=OLD.digest
     AND a.retry_after_attempts=OLD.attempts AND a.retry_previous_finish=OLD.finished_at AND a.retry_previous_error=OLD.error_code))
  THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='dead command lacks exact retry grant'; END IF;
 END IF;
 IF (OLD.recovery_attempt IS NOT NULL OR NEW.recovery_attempt IS NOT NULL) AND
   (NEW.id<>OLD.id OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id OR NEW.generation<>OLD.generation
    OR NEW.revision<>OLD.revision OR NEW.operation<>OLD.operation OR NEW.digest<>OLD.digest OR NEW.payload::text<>OLD.payload::text)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard retry command identity is immutable'; END IF;
 IF OLD.recovery_attempt IS NOT NULL AND NEW.attempts<OLD.attempts THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard retry cannot erase attempts';
 END IF;
 IF NEW.recovery_attempt IS NOT NULL AND NEW.state='applied' AND NEW.state<>OLD.state AND NOT EXISTS(
  SELECT 1 FROM wireguard_initial_retry_targets t WHERE t.command_id=NEW.id AND t.digest=NEW.digest)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard recovery target changed'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_retry_command_guard BEFORE UPDATE ON sync_commands FOR EACH ROW EXECUTE FUNCTION wireguard_initial_retry_command_guard();

CREATE FUNCTION wireguard_initial_retry_create_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('wireguard-user-action:' || NEW.operation_id::text,0));
 IF EXISTS(SELECT 1 FROM user_wireguard_actions WHERE operation_id=NEW.operation_id AND kind='retry')
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='wireguard create operation conflicts with retry'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_retry_create_identity BEFORE INSERT ON user_wireguard_audit
 FOR EACH ROW EXECUTE FUNCTION wireguard_initial_retry_create_identity();
