ALTER TABLE sync_commands DROP CONSTRAINT sync_recovery_attempt;
ALTER TABLE sync_commands ADD CONSTRAINT sync_recovery_attempt CHECK (
    recovery_attempt IS NULL OR (
        attempts > 0
        AND recovery_attempt::bigint BETWEEN attempts AND attempts::bigint + 1
        AND (
            operation = 'ensure'
            OR operation = 'remove'
        )
    )
);

CREATE OR REPLACE FUNCTION wireguard_initial_retry_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.recovery_attempt IS DISTINCT FROM OLD.recovery_attempt OR (OLD.state='dead' AND NEW.state IN('queued','leased')
    AND EXISTS(SELECT 1 FROM wireguard_operations WHERE id=OLD.id AND kind='provision')) THEN
  IF NOT(
   (OLD.state='dead' AND NEW.state='queued' AND NEW.recovery_attempt IS NOT NULL
    AND NEW.attempts=OLD.attempts AND NEW.recovery_attempt::bigint=OLD.attempts::bigint+1
    AND EXISTS(SELECT 1 FROM user_wireguard_actions a WHERE a.kind='retry' AND a.parent_ids[1]=OLD.id AND a.parent_digests[1]=OLD.digest
      AND a.retry_after_attempts=OLD.attempts AND a.retry_previous_finish=OLD.finished_at AND a.retry_previous_error=OLD.error_code))
   OR
   (OLD.operation='remove' AND NEW.operation='remove' AND OLD.state='dead' AND NEW.state='queued'
    AND NEW.recovery_attempt IS NOT NULL AND NEW.attempts=OLD.attempts
    AND NEW.recovery_attempt::bigint=OLD.attempts::bigint+1
    AND OLD.lease_token IS NULL AND OLD.lease_until IS NULL AND OLD.completed_lease_token IS NULL
    AND OLD.finished_at IS NOT NULL AND NEW.finished_at IS NULL
    AND NEW.lease_token IS NULL AND NEW.lease_until IS NULL AND NEW.completed_lease_token IS NULL
    AND EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=OLD.node_id AND p.resource_id=OLD.resource_id
      AND p.command_id=OLD.id AND p.state IN('removing','disabling')))
   OR
   (OLD.operation='ensure' AND NEW.operation='ensure' AND (OLD.generation>1 OR OLD.revision>1)
    AND OLD.state='dead' AND NEW.state='queued'
    AND NEW.recovery_attempt IS NOT NULL AND NEW.attempts=OLD.attempts
    AND NEW.recovery_attempt::bigint=OLD.attempts::bigint+1
    AND OLD.lease_token IS NULL AND OLD.lease_until IS NULL AND OLD.completed_lease_token IS NULL
    AND OLD.finished_at IS NOT NULL AND NEW.finished_at IS NULL
    AND NEW.lease_token IS NULL AND NEW.lease_until IS NULL AND NEW.completed_lease_token IS NULL
    AND EXISTS(SELECT 1 FROM wireguard_placements p WHERE p.node_id=OLD.node_id AND p.resource_id=OLD.resource_id
      AND p.command_id=OLD.id AND p.state IN('pending','active')))
  ) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='dead command lacks exact retry grant'; END IF;
 END IF;
 IF (OLD.recovery_attempt IS NOT NULL OR NEW.recovery_attempt IS NOT NULL) AND
   (NEW.id<>OLD.id OR NEW.node_id<>OLD.node_id OR NEW.resource_id<>OLD.resource_id OR NEW.generation<>OLD.generation
    OR NEW.revision<>OLD.revision OR NEW.operation<>OLD.operation OR NEW.digest<>OLD.digest OR NEW.payload::text<>OLD.payload::text)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard retry command identity is immutable'; END IF;
 IF OLD.recovery_attempt IS NOT NULL AND NEW.attempts<OLD.attempts THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard retry cannot erase attempts';
 END IF;
 IF NEW.recovery_attempt IS NOT NULL AND NEW.operation<>'remove' AND NEW.generation=1 AND NEW.revision=1 AND NEW.state='applied' AND NEW.state<>OLD.state AND NOT EXISTS(
  SELECT 1 FROM wireguard_initial_retry_targets t WHERE t.command_id=NEW.id AND t.digest=NEW.digest)
 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard recovery target changed'; END IF;
 RETURN NEW;
END $$;
