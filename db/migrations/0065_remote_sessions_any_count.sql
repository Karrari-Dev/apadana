ALTER TABLE remote_sessions
    DROP CONSTRAINT remote_sessions_sessions_check,
    ADD CONSTRAINT remote_sessions_sessions_check CHECK (sessions >= 0 AND sessions <= 1048576);
