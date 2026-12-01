PRAGMA user_version = 10;
-- Byte offsets in record_refs, blob_refs and source_span address the same bytes
-- through SQLite or the optional exported pack.
CREATE TABLE evidence_pack_chunks (
    pack_path TEXT NOT NULL, byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
    data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 262144),
    PRIMARY KEY(pack_path,byte_offset)
) STRICT, WITHOUT ROWID;
CREATE TABLE recovered_content (
    sha256 BLOB PRIMARY KEY CHECK(length(sha256)=32), content_bytes BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE cached_file_extents (
    file_id TEXT NOT NULL REFERENCES kernel_files_dcache(file_id),
    file_offset INTEGER NOT NULL CHECK(file_offset>=0), physical_address INTEGER NOT NULL CHECK(physical_address>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0), content_sha256 BLOB REFERENCES recovered_content(sha256),
    read_error TEXT, CHECK((content_sha256 IS NULL)=(read_error IS NOT NULL)),
    PRIMARY KEY(file_id,file_offset,physical_address)
) STRICT, WITHOUT ROWID;
CREATE INDEX cached_file_physical ON cached_file_extents(file_id,physical_address);
-- Inventory of node-local SQL projections available inside a merged database.
CREATE TABLE node_reader_tables (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id), table_name TEXT NOT NULL,
    column_names_json TEXT NOT NULL CHECK(json_type(column_names_json)='array'),
    source_schema_version INTEGER NOT NULL,
    PRIMARY KEY(node_id,table_name)
) STRICT, WITHOUT ROWID;

-- Each local indicator points back to exactly one row of captured evidence.
ALTER TABLE kernel_sockets ADD COLUMN capture_node_id TEXT REFERENCES capture_nodes(node_id);
CREATE TABLE indicator_evidence (
    indicator_evidence_id INTEGER PRIMARY KEY,
    indicator_kind TEXT NOT NULL CHECK(indicator_kind IN ('ip','domain','url','sha256')),
    indicator_value TEXT NOT NULL, socket_id INTEGER REFERENCES kernel_sockets(id),
    session_id TEXT REFERENCES session_buffers(session_id), drift_id TEXT REFERENCES container_drift_files(drift_id),
    CHECK((socket_id IS NOT NULL)+(session_id IS NOT NULL)+(drift_id IS NOT NULL)=1)
) STRICT;
CREATE INDEX indicator_lookup ON indicator_evidence(indicator_kind,indicator_value);
CREATE VIEW indicator_candidates AS
SELECT i.*,coalesce(n.node_name,s.node_name,d.node_name) AS node_name,
       coalesce(s.pod_uid,d.pod_uid) AS pod_uid,coalesce(s.host_pid,d.host_pid) AS host_pid,
       d.path AS file_path,d.recovered_bytes,d.size_bytes,
       CASE WHEN i.drift_id IS NOT NULL THEN CASE WHEN d.recovered_bytes=d.size_bytes THEN 'complete' ELSE 'partial' END END AS hash_coverage
FROM indicator_evidence i LEFT JOIN kernel_sockets k ON i.socket_id=k.id
LEFT JOIN capture_nodes n ON n.node_id=k.capture_node_id
LEFT JOIN session_buffers s USING(session_id) LEFT JOIN container_drift_files d USING(drift_id);

-- Completed comparisons are identified by both node and Pod UID on each side.
CREATE TABLE pod_comparisons (
    baseline_node TEXT NOT NULL, baseline_pod_uid TEXT NOT NULL,
    target_node TEXT NOT NULL, target_pod_uid TEXT NOT NULL,
    comparison_json TEXT NOT NULL CHECK(json_type(comparison_json)='object'),
    PRIMARY KEY(baseline_node,baseline_pod_uid,target_node,target_pod_uid)
) STRICT, WITHOUT ROWID;
CREATE TABLE service_account_chains (
    chain_index INTEGER PRIMARY KEY, node_name TEXT NOT NULL,
    account_namespace TEXT NOT NULL, service_account TEXT NOT NULL,
    capture_id TEXT NOT NULL, record_json TEXT NOT NULL CHECK(json_type(record_json)='object')
) STRICT;
CREATE TABLE workload_image_flows (
    flow_index INTEGER PRIMARY KEY, node_name TEXT NOT NULL, pod_uid TEXT, pod_name TEXT,
    record_json TEXT NOT NULL CHECK(json_type(record_json)='object')
) STRICT;
