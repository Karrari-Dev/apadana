ALTER TABLE remote_nodes
    ADD COLUMN wireguard_pool cidr,
    ADD CONSTRAINT remote_nodes_wireguard_pool_check CHECK (
        wireguard_pool IS NULL OR (family(wireguard_pool) = 4 AND masklen(wireguard_pool) = 16)
    );

CREATE UNIQUE INDEX remote_nodes_wireguard_pool_key ON remote_nodes (wireguard_pool) WHERE wireguard_pool IS NOT NULL;

DO $$
DECLARE
    rec record;
    second integer;
    candidate cidr;
    taken boolean;
BEGIN
    FOR rec IN SELECT id FROM remote_nodes WHERE wireguard_pool IS NULL ORDER BY id LOOP
        FOR second IN
            SELECT n FROM (
                SELECT generate_series(80, 255) AS n
                UNION ALL
                SELECT generate_series(0, 79)
            ) AS series
        LOOP
            candidate := format('10.%s.0.0/16', second)::cidr;
            SELECT
                EXISTS (SELECT 1 FROM remote_nodes WHERE wireguard_pool = candidate)
                OR EXISTS (SELECT 1 FROM wireguard_interfaces WHERE pool && candidate)
                OR candidate && '10.77.30.0/24'::cidr
                OR candidate && '10.77.31.0/24'::cidr
                OR candidate && '10.77.32.0/24'::cidr
            INTO taken;
            IF NOT taken THEN
                UPDATE remote_nodes SET wireguard_pool = candidate WHERE id = rec.id;
                EXIT;
            END IF;
        END LOOP;
        IF NOT EXISTS (SELECT 1 FROM remote_nodes WHERE id = rec.id AND wireguard_pool IS NOT NULL) THEN
            RAISE EXCEPTION 'wireguard pool is exhausted';
        END IF;
    END LOOP;
END $$;
