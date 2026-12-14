ALTER TABLE user_accounts ADD COLUMN local_revoke_pending boolean NOT NULL DEFAULT false;
ALTER TABLE user_accounts ADD CHECK (NOT local_revoke_pending OR (deleted AND erase_pending AND NOT active));
ALTER TABLE wireguard_user_policy_intents
 ADD COLUMN duration_reset_revision bigint NOT NULL DEFAULT 0
 CHECK(duration_reset_revision BETWEEN 0 AND account_revision);

CREATE OR REPLACE FUNCTION wireguard_desired_policy_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE u user_accounts%ROWTYPE; changed boolean; renewed boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired policy history cannot be deleted'; END IF;
 SELECT * INTO u FROM user_accounts WHERE resource_id=NEW.user_id;
 IF u.resource_id IS NULL OR NEW.account_revision<>u.revision OR NEW.expiry_mode IS DISTINCT FROM u.policy->>'expiry_type'
 OR COALESCE(to_jsonb(NEW.expiry_days),'null'::jsonb) IS DISTINCT FROM u.policy->'expiry_days'
 OR (NEW.expiry_at IS NULL) IS DISTINCT FROM ((u.policy->>'expiry_at') IS NULL)
 OR NEW.expiry_at IS NOT NULL AND NEW.expiry_at IS DISTINCT FROM (u.policy->>'expiry_at')::timestamptz THEN
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired policy lacks current user revision'; END IF;
 IF TG_OP='UPDATE' THEN
  IF NEW.user_id<>OLD.user_id OR NEW.account_revision<OLD.account_revision THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired policy ownership is immutable'; END IF;
  changed:=NEW.expiry_mode IS DISTINCT FROM OLD.expiry_mode OR NEW.expiry_days IS DISTINCT FROM OLD.expiry_days OR NEW.expiry_at IS DISTINCT FROM OLD.expiry_at;
  renewed:=NEW.duration_reset_revision IS DISTINCT FROM OLD.duration_reset_revision;
  IF renewed AND (NEW.expiry_mode<>'duration_days' OR NEW.duration_reset_revision<>NEW.account_revision
    OR NEW.account_revision<=OLD.account_revision OR NEW.duration_reset_revision<=OLD.duration_reset_revision) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration reset requires an accepted revision';
  END IF;
  IF NOT changed AND NOT renewed AND (NEW.duration_anchor IS DISTINCT FROM OLD.duration_anchor OR NEW.deadline_unix<>OLD.deadline_unix) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired expiry cannot extend on metadata change'; END IF;
  IF (changed OR renewed) AND NEW.expiry_mode='duration_days' AND NEW.duration_anchor IS DISTINCT FROM u.updated_at THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration requires accepted update time'; END IF;
 ELSE
  IF NEW.duration_reset_revision<>0 THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration reset requires a previous revision'; END IF;
  IF NEW.expiry_mode='duration_days' AND NEW.duration_anchor IS DISTINCT FROM u.created_at THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration requires accepted creation time';
  END IF;
 END IF;
 RETURN NEW;
END $$;
