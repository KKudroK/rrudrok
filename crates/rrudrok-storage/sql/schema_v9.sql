PRAGMA user_version = 9;
INSERT OR REPLACE INTO storage_state(key,value) VALUES ('view_state','building'),('catalog_complete','0');

CREATE TABLE IF NOT EXISTS pod_diff_profiles (
    node_name TEXT NOT NULL,
    pod_uid TEXT NOT NULL,
    pod_name TEXT,
    pod_namespace TEXT,
    state TEXT NOT NULL,
    workload_stem TEXT,
    anomaly_score INTEGER NOT NULL DEFAULT 0,
    profile_json TEXT NOT NULL,
    PRIMARY KEY(node_name, pod_uid)
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    clock_domain TEXT NOT NULL,
    timestamp_raw TEXT NOT NULL,
    timestamp_display TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT,
    pod_name TEXT,
    host_pid INTEGER,
    host_tgid INTEGER,
    kind TEXT NOT NULL,
    visibility_scope TEXT NOT NULL DEFAULT 'default',
    summary TEXT NOT NULL,
    time_basis TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_domain_node ON timeline_events(clock_domain, node_name);

CREATE TABLE IF NOT EXISTS pod_dossiers (
    node_name TEXT NOT NULL,
    pod_uid TEXT NOT NULL,
    pod_name TEXT,
    pod_namespace TEXT,
    dossier_json TEXT NOT NULL,
    PRIMARY KEY(node_name, pod_uid)
);
