CREATE INDEX accounting_lifetimes_user_protocol ON accounting_lifetimes(user_id,protocol);
CREATE TABLE wireguard_user_policy_intents (
 user_id uuid PRIMARY KEY REFERENCES user_accounts(resource_id),
 account_revision bigint NOT NULL CHECK(account_revision>0),
 expiry_mode text COLLATE "C" NOT NULL CHECK(expiry_mode IN('none','fixed','duration_days','first_connection')),
 expiry_days bigint,
 expiry_at timestamptz,
 duration_anchor timestamptz,
 deadline_unix bigint NOT NULL CHECK(deadline_unix BETWEEN 0 AND 253402300799),
 CHECK((expiry_mode='none' AND expiry_days IS NULL AND expiry_at IS NULL AND duration_anchor IS NULL AND deadline_unix=0)
 OR(expiry_mode='fixed' AND expiry_days IS NULL AND expiry_at IS NOT NULL AND duration_anchor IS NULL AND deadline_unix=extract(epoch FROM date_trunc('second',expiry_at))::bigint)
 OR(expiry_mode='duration_days' AND expiry_days IS NOT NULL AND expiry_days BETWEEN 1 AND 3650 AND expiry_at IS NULL AND duration_anchor IS NOT NULL AND deadline_unix=extract(epoch FROM date_trunc('second',duration_anchor))::bigint+expiry_days*86400)
 OR(expiry_mode='first_connection' AND expiry_days IS NOT NULL AND expiry_days BETWEEN 1 AND 3650 AND expiry_at IS NULL AND duration_anchor IS NULL AND deadline_unix=0))
);
CREATE FUNCTION wireguard_desired_policy_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE u user_accounts%ROWTYPE; changed boolean;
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
  IF NOT changed AND (NEW.duration_anchor IS DISTINCT FROM OLD.duration_anchor OR NEW.deadline_unix<>OLD.deadline_unix) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired expiry cannot extend on metadata change'; END IF;
  IF changed AND NEW.expiry_mode='duration_days' AND NEW.duration_anchor IS DISTINCT FROM u.updated_at THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration requires accepted update time'; END IF;
 ELSIF NEW.expiry_mode='duration_days' AND NEW.duration_anchor IS DISTINCT FROM u.created_at THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard duration requires accepted creation time';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER wireguard_desired_policy_guard BEFORE INSERT OR UPDATE OR DELETE ON wireguard_user_policy_intents FOR EACH ROW EXECUTE FUNCTION wireguard_desired_policy_guard();
CREATE FUNCTION wireguard_desired_policy_current_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM wireguard_user_policy_intents p JOIN user_accounts u ON u.resource_id=p.user_id WHERE u.resource_id=NEW.resource_id AND p.account_revision<>u.revision) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='wireguard desired policy revision must commit atomically';END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER wireguard_desired_policy_current_guard AFTER UPDATE ON user_accounts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wireguard_desired_policy_current_guard();
