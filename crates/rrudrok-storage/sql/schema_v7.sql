PRAGMA user_version = 7;
CREATE TABLE api_usage_records (
 id TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 node_name TEXT NOT NULL,
 capture_id TEXT NOT NULL,
 boot_id TEXT NOT NULL,
 payload TEXT NOT NULL
);
CREATE INDEX api_usage_scope ON api_usage_records(node_name,capture_id,boot_id,kind);
