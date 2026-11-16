-- Capture scoped typed observations; metadata in JSONL, captured bytes remain in BinPack.
PRAGMA user_version = 6;
CREATE TABLE isolation_scopes (
 id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, node_name TEXT NOT NULL,
 capture_id TEXT NOT NULL, boot_id TEXT NOT NULL, task_id TEXT,
 process_key TEXT, host_tid INTEGER, host_tgid INTEGER,
 pod_uid TEXT, pod_name TEXT, pod_namespace TEXT, container_id TEXT,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX isolation_scopes_scope ON isolation_scopes(node_name,capture_id,boot_id,scope_id);
CREATE INDEX isolation_scopes_filter ON isolation_scopes(pod_uid,host_tgid,process_key);
CREATE INDEX isolation_scopes_task ON isolation_scopes(task_id);
CREATE TABLE isolation_tasks (
 id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, node_name TEXT NOT NULL,
 capture_id TEXT NOT NULL, boot_id TEXT NOT NULL, task_id TEXT,
 process_key TEXT, host_tid INTEGER, host_tgid INTEGER,
 pod_uid TEXT, pod_name TEXT, pod_namespace TEXT, container_id TEXT,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX isolation_tasks_scope ON isolation_tasks(node_name,capture_id,boot_id,scope_id);
CREATE INDEX isolation_tasks_filter ON isolation_tasks(pod_uid,host_tgid,process_key);
CREATE INDEX isolation_tasks_task ON isolation_tasks(task_id);
CREATE TABLE isolation_mounts (
 id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, node_name TEXT NOT NULL,
 capture_id TEXT NOT NULL, boot_id TEXT NOT NULL, task_id TEXT,
 process_key TEXT, host_tid INTEGER, host_tgid INTEGER,
 pod_uid TEXT, pod_name TEXT, pod_namespace TEXT, container_id TEXT,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX isolation_mounts_scope ON isolation_mounts(node_name,capture_id,boot_id,scope_id);
CREATE INDEX isolation_mounts_filter ON isolation_mounts(pod_uid,host_tgid,process_key);
CREATE INDEX isolation_mounts_task ON isolation_mounts(task_id);
CREATE TABLE host_accesses (
 id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, node_name TEXT NOT NULL,
 capture_id TEXT NOT NULL, boot_id TEXT NOT NULL, task_id TEXT,
 process_key TEXT, host_tid INTEGER, host_tgid INTEGER,
 pod_uid TEXT, pod_name TEXT, pod_namespace TEXT, container_id TEXT,
 detail_file TEXT NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX host_accesses_scope ON host_accesses(node_name,capture_id,boot_id,scope_id);
CREATE INDEX host_accesses_filter ON host_accesses(pod_uid,host_tgid,process_key);
CREATE INDEX host_accesses_task ON host_accesses(task_id);
