CREATE TABLE identity_admins (
    id bigint GENERATED ALWAYS AS IDENTITY (MINVALUE 1 MAXVALUE 9007199254740991) PRIMARY KEY
        CHECK (id BETWEEN 1 AND 9007199254740991),
    username text COLLATE "C" NOT NULL CHECK (username ~ '^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$'),
    password_hash text COLLATE "C" NOT NULL CHECK (
        octet_length(password_hash) <= 128 AND
        password_hash ~ '^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{21}[AQgw]\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$'),
    role text COLLATE "C" NOT NULL CHECK (role IN ('admin','reseller')),
    security_epoch bigint NOT NULL CHECK (security_epoch > 0),
    enabled boolean NOT NULL,
    mfa_enabled boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX identity_admin_username_fold ON identity_admins ((lower(username COLLATE "C")));

CREATE TABLE identity_bootstrap (
    id smallint PRIMARY KEY CHECK (id = 1),
    initial_admin_id bigint UNIQUE REFERENCES identity_admins(id),
    completed_at timestamptz,
    CHECK ((initial_admin_id IS NULL) = (completed_at IS NULL))
);
INSERT INTO identity_bootstrap(id) VALUES (1);

CREATE TABLE identity_sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32 AND token_hash <> decode(repeat('00',32),'hex')),
    admin_id bigint NOT NULL REFERENCES identity_admins(id),
    security_epoch bigint NOT NULL CHECK (security_epoch > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '12 hours'),
    revoked_at timestamptz
);
CREATE INDEX identity_sessions_admin_expiry ON identity_sessions(admin_id,expires_at);

CREATE TABLE identity_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    admin_id bigint NOT NULL REFERENCES identity_admins(id),
    action text COLLATE "C" NOT NULL CHECK (action IN ('setup','login','logout','credentials_changed')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 1024)
);

CREATE TABLE identity_rate_buckets (
    route text COLLATE "C" NOT NULL CHECK (route IN ('setup','login','credentials')),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('global','ip','account')),
    bucket smallint NOT NULL CHECK (bucket BETWEEN 0 AND 4095 AND (kind <> 'global' OR bucket = 0)),
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL CHECK (attempts >= 0 AND attempts <= CASE WHEN route = 'setup' THEN 3 WHEN kind = 'global' THEN 60 WHEN kind = 'ip' THEN 10 ELSE 5 END),
    PRIMARY KEY(route,kind,bucket)
);
