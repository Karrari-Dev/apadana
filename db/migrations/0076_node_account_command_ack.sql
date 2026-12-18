CREATE INDEX node_commands_account_ack
    ON node_commands (node_id, (payload->>'resource_id'), (payload->>'assignment_revision'))
    WHERE kind='account' AND acked_at IS NOT NULL AND payload ? 'assignment_revision';
