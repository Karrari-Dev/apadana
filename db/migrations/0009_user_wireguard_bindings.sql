CREATE TABLE user_wireguard_bindings (
    user_resource_id uuid NOT NULL,
    node_id uuid NOT NULL,
    peer_resource_id uuid NOT NULL,
    is_current boolean NOT NULL,
    PRIMARY KEY (user_resource_id,node_id,peer_resource_id),
    UNIQUE (node_id,peer_resource_id),
    CHECK (user_resource_id <> peer_resource_id),
    FOREIGN KEY (user_resource_id,node_id) REFERENCES user_assignments(resource_id,node_id),
    FOREIGN KEY (node_id,peer_resource_id) REFERENCES wireguard_placements(node_id,resource_id)
);
CREATE UNIQUE INDEX user_wireguard_one_current ON user_wireguard_bindings(user_resource_id,node_id) WHERE is_current;

CREATE FUNCTION enforce_user_wireguard_binding_history() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE placement_state text; previous record;
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='user peer history is immutable';
    END IF;
    IF TG_OP='UPDATE' THEN
        IF NEW.user_resource_id IS DISTINCT FROM OLD.user_resource_id OR NEW.node_id IS DISTINCT FROM OLD.node_id OR NEW.peer_resource_id IS DISTINCT FROM OLD.peer_resource_id OR NOT OLD.is_current OR NEW.is_current THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid user peer history transition';
        END IF;
        SELECT state INTO placement_state FROM wireguard_placements WHERE node_id=OLD.node_id AND resource_id=OLD.peer_resource_id FOR UPDATE;
        IF placement_state IS DISTINCT FROM 'retired' THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='user peer retirement proof required';
        END IF;
    ELSE
        IF NOT NEW.is_current THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='new user peer must be current';
        END IF;
        FOR previous IN SELECT b.is_current,p.state FROM user_wireguard_bindings b JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id WHERE b.user_resource_id=NEW.user_resource_id AND b.node_id=NEW.node_id ORDER BY b.peer_resource_id FOR UPDATE OF b,p LOOP
            IF previous.is_current OR previous.state<>'retired' THEN
                RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='previous user peer must be retired';
            END IF;
        END LOOP;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER user_wireguard_binding_history BEFORE INSERT OR UPDATE OR DELETE ON user_wireguard_bindings FOR EACH ROW EXECUTE FUNCTION enforce_user_wireguard_binding_history();

CREATE TABLE user_wireguard_audit (
    operation_id uuid PRIMARY KEY CHECK (operation_id <> '00000000-0000-0000-0000-000000000000'),
    actor_id bigint NOT NULL REFERENCES identity_admins(id),
    user_id bigint NOT NULL REFERENCES user_accounts(id),
    kind text COLLATE "C" NOT NULL CHECK (kind='create'),
    command_ids uuid[] NOT NULL CHECK (cardinality(command_ids)<=50 AND (array_ndims(command_ids) IS NULL OR array_ndims(command_ids)=1) AND array_position(command_ids,NULL) IS NULL),
    command_digests bytea[] NOT NULL CHECK (cardinality(command_digests)=cardinality(command_ids) AND (array_ndims(command_digests) IS NULL OR array_ndims(command_digests)=1) AND array_position(command_digests,NULL) IS NULL)
);
CREATE FUNCTION enforce_user_wireguard_audit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE valid_count integer;
BEGIN
    IF TG_OP<>'INSERT' THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='user intent audit is immutable';
    END IF;
    IF NOT EXISTS(SELECT 1 FROM user_accounts WHERE id=NEW.user_id AND resource_id=NEW.operation_id AND owner_id=NEW.actor_id) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='user intent audit attribution mismatch';
    END IF;
    SELECT count(*) INTO valid_count FROM unnest(NEW.command_ids,NEW.command_digests) AS p(id,digest) JOIN sync_commands c ON c.id=p.id AND c.digest=p.digest WHERE octet_length(p.digest)=32;
    IF valid_count<>cardinality(NEW.command_ids) OR cardinality(NEW.command_ids)<>(SELECT count(DISTINCT id) FROM unnest(NEW.command_ids) AS p(id)) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='user intent audit command proof mismatch';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER user_wireguard_audit_history BEFORE INSERT OR UPDATE OR DELETE ON user_wireguard_audit FOR EACH ROW EXECUTE FUNCTION enforce_user_wireguard_audit();
