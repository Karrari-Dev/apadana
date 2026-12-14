CREATE INDEX remote_usage_unowned ON remote_usage(username) WHERE owner_id IS NULL;
