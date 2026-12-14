DROP TABLE identity_rate_buckets;
CREATE TABLE identity_login_failures (
    route text COLLATE "C" NOT NULL CHECK (route IN ('setup','login','credentials')),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('pair','account')),
    subject bytea NOT NULL CHECK (octet_length(subject) = 32),
    window_start timestamptz NOT NULL,
    failures integer NOT NULL CHECK (failures >= 0 AND failures < 20),
    locked_until timestamptz,
    PRIMARY KEY(route,kind,subject)
);
