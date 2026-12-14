CREATE TABLE panel_setup (
    id smallint PRIMARY KEY CHECK (id = 1),
    token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON panel_setup TO apadana;
