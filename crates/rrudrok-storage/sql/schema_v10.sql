-- One analysis bundle contains one completed evaluation of its configured rules.
PRAGMA user_version = 10;
CREATE TABLE function_flow_views (
    unit_id TEXT PRIMARY KEY REFERENCES code_units(unit_id),
    flow_json TEXT NOT NULL CHECK(json_type(flow_json)='object')
) STRICT;

CREATE TABLE attack_evaluations (
    analysis_run_id TEXT PRIMARY KEY REFERENCES analysis_runs(run_id),
    catalog_version TEXT NOT NULL,
    rule_set_sha256 TEXT NOT NULL CHECK(length(rule_set_sha256)=64),
    malicious_image_digests_json TEXT NOT NULL CHECK(json_type(malicious_image_digests_json)='array'),
    evaluation_status TEXT NOT NULL CHECK(evaluation_status IN ('building','complete','failed')),
    failure_reason TEXT,
    CHECK ((evaluation_status='failed')=(failure_reason IS NOT NULL))
) STRICT;

CREATE TABLE attack_techniques (
    technique_id TEXT PRIMARY KEY, technique_name TEXT NOT NULL, definition_version TEXT NOT NULL, technique_url TEXT NOT NULL
) STRICT;
CREATE TABLE attack_findings (
    finding_id INTEGER PRIMARY KEY,
    analysis_run_id TEXT NOT NULL REFERENCES attack_evaluations(analysis_run_id),
    technique_id TEXT NOT NULL REFERENCES attack_techniques,
    verdict TEXT NOT NULL CHECK(verdict IN ('observed','insufficient_evidence')),
    node_name TEXT NOT NULL, boot_id TEXT, pod_uid TEXT, pod_name TEXT, pod_namespace TEXT,
    host_pid INTEGER, target_id TEXT, source_chain_id TEXT REFERENCES cross_layer_chains(chain_id),
    behavior TEXT NOT NULL, interpretation_limit TEXT NOT NULL, built_image_used_by_pod INTEGER,
    evidence_basis_json TEXT CHECK(json_valid(evidence_basis_json))
) STRICT;
CREATE INDEX attack_findings_by_technique ON attack_findings(technique_id,verdict,finding_id);
CREATE TABLE attack_finding_evidence (
    finding_id INTEGER NOT NULL REFERENCES attack_findings,
    evidence_index INTEGER NOT NULL, evidence_ref TEXT NOT NULL,
    PRIMARY KEY(finding_id,evidence_index)
) STRICT;
CREATE TABLE attack_condition_checks (
    finding_id INTEGER NOT NULL REFERENCES attack_findings, condition_index INTEGER NOT NULL,
    condition_key TEXT NOT NULL, description TEXT NOT NULL, condition_met INTEGER NOT NULL CHECK(condition_met IN (0,1)),
    rule_expression TEXT NOT NULL, evaluation_origin TEXT NOT NULL,
    operands_json TEXT NOT NULL CHECK(json_type(operands_json)='array'),
    PRIMARY KEY(finding_id,condition_index)
) STRICT;
CREATE TABLE attack_behavior_chains (
    chain_index INTEGER PRIMARY KEY, chain_id TEXT NOT NULL UNIQUE,
    analysis_run_id TEXT NOT NULL REFERENCES attack_evaluations(analysis_run_id),
    node_names_json TEXT NOT NULL, pod_uids_json TEXT NOT NULL, tactics_json TEXT NOT NULL, technique_ids_json TEXT NOT NULL,
    order_status TEXT NOT NULL, interpretation_limit TEXT NOT NULL, pivots_json TEXT NOT NULL CHECK(json_type(pivots_json)='array')
) STRICT;
CREATE TABLE attack_chain_stages (
    chain_id TEXT NOT NULL REFERENCES attack_behavior_chains(chain_id),
    step_index INTEGER NOT NULL, finding_id INTEGER NOT NULL REFERENCES attack_findings,
    stage_json TEXT NOT NULL CHECK(json_type(stage_json)='object'),
    PRIMARY KEY(chain_id,step_index)
) STRICT;

-- Stable read-only SQL entry points shared by CLI and external result readers.
CREATE VIEW attack_finding_records AS
SELECT f.finding_id, json_object(
    'technique',json_object('id',t.technique_id,'name',t.technique_name,'definition_version',t.definition_version,'url',t.technique_url),
    'status',f.verdict,'behavior',f.behavior,'limitation',f.interpretation_limit,'run_id',f.analysis_run_id,
    'node',f.node_name,'boot_id',f.boot_id,'pod_uid',f.pod_uid,'pod_name',f.pod_name,
    'built_image_used_by_pod',json(CASE f.built_image_used_by_pod WHEN 1 THEN 'true' WHEN 0 THEN 'false' ELSE 'null' END),
    'basis',json(f.evidence_basis_json),
    'evidence_ids',(SELECT json_group_array(evidence_ref) FROM (SELECT evidence_ref FROM attack_finding_evidence e WHERE e.finding_id=f.finding_id ORDER BY evidence_index)),
    'conditions',(SELECT json_group_array(json_object('condition',condition_key,'label',description,
        'met',json(CASE condition_met WHEN 1 THEN 'true' ELSE 'false' END),
        'evaluation',json_object('rule',rule_expression,'origin',evaluation_origin,'operands',json(operands_json))))
        FROM (SELECT * FROM attack_condition_checks c WHERE c.finding_id=f.finding_id ORDER BY condition_index))
) AS finding_json
FROM attack_findings f JOIN attack_techniques t USING(technique_id)
JOIN attack_evaluations e USING(analysis_run_id) WHERE e.evaluation_status='complete';

CREATE VIEW attack_chain_records AS
SELECT c.chain_index,c.chain_id,json_object(
    'chain_id',c.chain_id,'nodes',json(c.node_names_json),'pod_uids',json(c.pod_uids_json),'tactics',json(c.tactics_json),
    'technique_ids',json(c.technique_ids_json),'order_status',c.order_status,'limitation',c.interpretation_limit,'pivots',json(c.pivots_json),
    'stages',(SELECT json_group_array(json(stage_json)) FROM (SELECT stage_json FROM attack_chain_stages s WHERE s.chain_id=c.chain_id ORDER BY step_index))
) AS chain_json FROM attack_behavior_chains c JOIN attack_evaluations e USING(analysis_run_id) WHERE e.evaluation_status='complete';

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
