DO $$
DECLARE
    cname text;
BEGIN
    FOR cname IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'ocserv_accounts'::regclass
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%password_ciphertext%'
    LOOP
        EXECUTE format('ALTER TABLE ocserv_accounts DROP CONSTRAINT %I', cname);
    END LOOP;
END $$;

ALTER TABLE ocserv_accounts
    ADD CONSTRAINT ocserv_accounts_password_ciphertext_check
    CHECK (octet_length(password_ciphertext) BETWEEN 20 AND 36);

DO $$
DECLARE
    cname text;
BEGIN
    FOR cname IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'l2tp_accounts'::regclass
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%password_ciphertext%'
    LOOP
        EXECUTE format('ALTER TABLE l2tp_accounts DROP CONSTRAINT %I', cname);
    END LOOP;
END $$;

ALTER TABLE l2tp_accounts
    ADD CONSTRAINT l2tp_accounts_password_ciphertext_check
    CHECK (octet_length(password_ciphertext) BETWEEN 20 AND 36);
