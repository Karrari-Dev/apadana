CREATE TABLE panel_ssl (
    id smallint PRIMARY KEY CHECK (id = 1),
    acme_email text NOT NULL DEFAULT '' CHECK (char_length(acme_email) <= 255)
);

INSERT INTO panel_ssl (id) VALUES (1);

CREATE TABLE panel_ssl_bindings (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    surface text NOT NULL CHECK (surface IN ('panel', 'subscription')),
    reseller_id bigint NOT NULL DEFAULT 0 CHECK (reseller_id >= 0),
    hostname text NOT NULL CHECK (char_length(hostname) BETWEEN 1 AND 255),
    is_primary boolean NOT NULL DEFAULT false,
    mode text NOT NULL CHECK (mode IN ('auto', 'manual')),
    status text NOT NULL CHECK (status IN ('inactive', 'pending', 'active', 'error')),
    expires_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512),
    issuer text NOT NULL DEFAULT '' CHECK (char_length(issuer) <= 255),
    UNIQUE (hostname)
);
