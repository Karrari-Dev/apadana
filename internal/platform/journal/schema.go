package journal

const schemaSQL = `
CREATE TABLE journal_meta (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 node_id TEXT NOT NULL CHECK(length(node_id)=36)
) STRICT;
CREATE TABLE inbox (
 command_id TEXT PRIMARY KEY NOT NULL CHECK(length(command_id)=36),
 resource_id TEXT NOT NULL CHECK(length(resource_id)=36),
 generation INTEGER NOT NULL CHECK(generation>0),
 revision INTEGER NOT NULL CHECK(revision>0),
 operation TEXT NOT NULL CHECK(operation IN ('ensure','remove')),
 digest BLOB NOT NULL CHECK(length(digest)=32),
 state TEXT NOT NULL CHECK(state IN ('pending','completed','superseded')),
 completed_at INTEGER,
 UNIQUE(resource_id,generation,revision),
 CHECK((state='completed') = (completed_at IS NOT NULL))
) STRICT;
CREATE INDEX inbox_pending_resource ON inbox(resource_id) WHERE state='pending';
CREATE TABLE resource_highwater (
 resource_id TEXT PRIMARY KEY NOT NULL CHECK(length(resource_id)=36),
 generation INTEGER NOT NULL CHECK(generation>0),
 revision INTEGER NOT NULL CHECK(revision>0),
 command_id TEXT NOT NULL REFERENCES inbox(command_id),
 operation TEXT NOT NULL CHECK(operation IN ('ensure','remove')),
 digest BLOB NOT NULL CHECK(length(digest)=32)
) STRICT;
`
