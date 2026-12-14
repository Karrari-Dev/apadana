ALTER TABLE ocserv_accounts
    DROP CONSTRAINT ocserv_accounts_password_ciphertext_check,
    ADD CONSTRAINT ocserv_accounts_password_ciphertext_check
    CHECK (octet_length(password_ciphertext) BETWEEN 20 AND 1040);

ALTER TABLE l2tp_accounts
    DROP CONSTRAINT l2tp_accounts_password_ciphertext_check,
    ADD CONSTRAINT l2tp_accounts_password_ciphertext_check
    CHECK (octet_length(password_ciphertext) BETWEEN 20 AND 1040);
