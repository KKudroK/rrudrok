-- Control socket metadata lives once in the JSONL pack; bytes live only in BinPack.
PRAGMA user_version = 5;
CREATE TABLE control_socket_connections (
 id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, node_name TEXT NOT NULL,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE TABLE control_socket_owners (
 connection_id TEXT NOT NULL, socket TEXT NOT NULL, process_key TEXT NOT NULL,
 host_pid INTEGER NOT NULL, pod_uid TEXT, pod_name TEXT, pod_namespace TEXT,
 PRIMARY KEY(connection_id, socket, process_key)
);
CREATE INDEX control_owner_pod ON control_socket_owners(pod_uid, pod_namespace, pod_name);
CREATE TABLE control_socket_evidence (
 id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, node_name TEXT NOT NULL,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE TABLE control_socket_calls (
 id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, node_name TEXT NOT NULL,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX control_calls_connection ON control_socket_calls(connection_id);
CREATE INDEX control_evidence_connection ON control_socket_evidence(connection_id);
