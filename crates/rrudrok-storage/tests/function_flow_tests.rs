use rrudrok_storage::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};
use rrudrok_storage::{AnalysisReader, QueryFilter};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn setup(dir: &Path) -> Connection {
    let conn = Connection::open(dir.join("analysis.db")).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(SCHEMA_V2).unwrap();
    conn.execute_batch(
        "PRAGMA user_version=2;
         INSERT INTO analysis_runs(run_id, started_at, overall_status, boot_id, node_name)
             VALUES('run','0','complete','boot-a','node-a');
         INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
             VALUES('core','run','core','core','unused',0,'complete');
         INSERT INTO processes(process_key,target_id,host_pid,comm,pod_uid,pod_name,pod_namespace,match_status,detail_file,json_pointer)
             VALUES('process-1','target-1',42,'test-process','8794e560-3104-4090-83e7-60713c5f967e','test-pod','test-ns','matched','','');",
    ).unwrap();
    conn
}

fn unit(conn: &Connection, id: &str, target: &str, start: u64, end: u64) {
    conn.execute(
        "INSERT INTO code_units(unit_id,engine,target_id,input_id,module_id,name,kind)
             VALUES(?1,'runtime',?2,'core','main',?1,'function')",
        params![id, target],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_ranges VALUES(?1,0,'virtual',?2,?3)",
        params![
            id,
            start.to_be_bytes().as_slice(),
            end.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
}

fn representation(
    conn: &Connection,
    dir: &Path,
    id: &str,
    kind: &str,
    producer: &str,
    data: Value,
) {
    let record = format!("{id}-{kind}");
    let path = format!("{record}.json");
    let bytes = serde_json::to_vec(&data).unwrap();
    fs::write(dir.join(&path), &bytes).unwrap();
    conn.execute(
        "INSERT INTO record_refs(record_id,kind,engine,target_id,path,byte_offset,byte_length,sha256)
             VALUES(?1,?2,'runtime','target-1',?3,0,?4,'unused')",
        params![record, kind, path, bytes.len() as i64],
    ).unwrap();
    conn.execute(
        "INSERT INTO code_representations(representation_id,unit_id,kind,producer,producer_version,status,record_id)
             VALUES(?1,?2,?3,?4,'1','complete',?1)",
        params![record, id, kind, producer],
    ).unwrap();
}

#[test]
fn legacy_function_flow_exposes_saved_paths_without_deriving_annotations() {
    let td = tempfile::tempdir().unwrap();
    let conn = setup(td.path());
    unit(&conn, "handler", "target-1", 0x100, 0x118);
    unit(&conn, "handler-collision", "target-2", 0x100, 0x118);
    representation(
        &conn,
        td.path(),
        "handler",
        "control_flow",
        "go_runtime_analyzer",
        json!({
            "cfg_closed": true,
            "blocks": [
                {"start":"0x100","end":"0x104","instructions":1,"terminator":"conditional_jump"},
                {"start":"0x104","end":"0x110","instructions":2,"terminator":"fallthrough"},
                {"start":"0x110","end":"0x114","instructions":2,"terminator":"conditional_jump"},
                {"start":"0x114","end":"0x118","instructions":1,"terminator":"return"}
            ],
            "edges": [
                {"source":"0x100","target":"0x110","kind":"branch_true","status":"resolved"},
                {"source":"0x100","target":"0x104","kind":"branch_false","status":"resolved"},
                {"source":"0x104","target":"0x110","kind":"fallthrough","status":"resolved"},
                {"source":"0x110","target":"0x104","kind":"branch_true","status":"resolved"},
                {"source":"0x110","target":"0x114","kind":"branch_false","status":"resolved"}
            ],
            "calls": [
                {"pc":"0x104","target":"0x200","target_name":"worker","kind":"direct","target_status":"resolved_name",
                 "arg_status":"identified","arguments":[{"name":"count","location":"rax","status":"known","value":"7","origin_pcs":["0x101"]}]},
                {"pc":"0x10a","target":null,"target_name":"guessed_name","args":["raw register guess"],"tail":false}
            ]
        }),
    );
    representation(
        &conn,
        td.path(),
        "handler",
        "disassembly",
        "go_runtime_analyzer",
        json!({
            "instructions": [
                {"pc":"0x100","size":4,"mnemonic":"je"},
                {"pc":"0x104","size":6,"mnemonic":"call"},
                {"pc":"0x10a","size":6,"mnemonic":"call"},
                {"pc":"0x113","size":1,"mnemonic":"jne"},
                {"pc":"0x117","size":1,"mnemonic":"ret"}
            ]
        }),
    );
    drop(conn);

    let reader = AnalysisReader::open(td.path()).unwrap();
    let filter = QueryFilter {
        query: Some("0x100".into()),
        kind: Some("go".into()),
        pid: Some(42),
        limit: 1,
        ..Default::default()
    };
    let rows = reader.function_flows(&filter).unwrap();
    assert_eq!(rows.len(), 1);
    let flow = &rows[0];
    assert_eq!(flow.dialect.as_deref(), Some("go"));
    assert_eq!(flow.pod_name.as_deref(), Some("test-pod"));
    assert_eq!(flow.status, "partial");
    assert!(!flow.precomputed);
    assert!(flow
        .issues
        .iter()
        .any(|issue| issue == "precomputed_flow_unavailable"));
    assert!(!flow.execution_history);
    assert!(flow.blocks[0].condition.is_none());
    assert!(flow.blocks[2].terminator_pc.is_none());
    assert!(flow
        .edges
        .iter()
        .all(|edge| !edge.in_cycle && edge.status == "recorded"));
    assert!(flow.calls[0].block.is_none());
    assert_eq!(flow.calls[0].arguments[0].origin_pcs, ["0x101"]);
    assert_eq!(flow.calls[1].kind, "unknown");
    assert_eq!(flow.calls[1].target_status, "unverified_name");
    assert!(flow.calls[1].arguments.is_empty());
    assert_eq!(flow.calls[1].legacy_arg_candidates, ["raw register guess"]);
    assert!(flow
        .evidence
        .iter()
        .any(|e| e.record_id.as_deref() == Some("handler-control_flow")));
    assert_eq!(
        reader
            .function_flow_at("node-a", None, "target-1", "0x100")
            .unwrap()
            .unwrap()
            .unit_id,
        "handler"
    );
    assert_eq!(
        reader
            .function_flow_at("node-a", None, "target-2", "0x100")
            .unwrap()
            .unwrap()
            .status,
        "unavailable"
    );
    assert!(reader
        .function_flow_at("node-a", None, "target-1", "0x101")
        .unwrap()
        .is_none());
}

#[test]
fn legacy_function_flow_keeps_recorded_edges_without_reconstructing_missing_paths() {
    let td = tempfile::tempdir().unwrap();
    let conn = setup(td.path());
    unit(&conn, "partial", "target-1", 0x100, 0x141);
    unit(&conn, "duplicate-one", "target-1", 0x200, 0x210);
    unit(&conn, "duplicate-two", "target-1", 0x200, 0x220);
    representation(
        &conn,
        td.path(),
        "partial",
        "control_flow",
        "native_runtime_analyzer",
        json!({
            "cfg_closed": true,
            "blocks": [
                {"start":"0x100","end":"0x110","instructions":2,"terminator":"conditional_jump"},
                {"start":"0x140","end":"0x141","instructions":1,"terminator":"return"}
            ],
            "edges": [{"source":"0x100","target":"0x140","kind":"branch_false","status":"resolved"}],
            "calls": []
        }),
    );
    drop(conn);

    let reader = AnalysisReader::open(td.path()).unwrap();
    let flow = reader
        .function_flow_by_id("node-a", None, "target-1", "partial")
        .unwrap()
        .unwrap();
    assert_eq!(flow.status, "partial");
    assert_eq!(flow.cfg_closed, None);
    assert_eq!(flow.edges.len(), 1);
    assert_eq!(flow.edges[0].status, "recorded");
    assert_eq!(flow.edges[0].kind, "branch_false");
    assert!(flow.edges.iter().all(|edge| !edge.in_cycle));
    assert!(reader
        .function_flow_at("node-a", None, "target-1", "0x200")
        .unwrap()
        .is_none());
}

#[test]
fn function_flow_applies_dialect_before_paging_and_preserves_catalog_only_functions() {
    let td = tempfile::tempdir().unwrap();
    let conn = setup(td.path());
    conn.execute_batch(
        "ALTER TABLE code_units ADD COLUMN source_file TEXT;
         ALTER TABLE code_units ADD COLUMN source_line INTEGER;
         ALTER TABLE code_units ADD COLUMN dialect TEXT;",
    )
    .unwrap();
    for (index, (id, dialect)) in [
        ("a", "go"),
        ("b", "rust"),
        ("c", "c"),
        ("d", "c++"),
        ("e", "c++"),
    ]
    .into_iter()
    .enumerate()
    {
        let start = 0x100 + index as u64 * 0x10;
        unit(&conn, id, "target-1", start, start + 0x10);
        conn.execute(
            "UPDATE code_units SET dialect=?1 WHERE unit_id=?2",
            params![dialect, id],
        )
        .unwrap();
    }
    drop(conn);

    let reader = AnalysisReader::open(td.path()).unwrap();
    let rows = reader
        .function_flows(&QueryFilter {
            kind: Some("cpp".into()),
            offset: 1,
            limit: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].unit_id, "e");
    assert_eq!(rows[0].status, "unavailable");
    assert_eq!(rows[0].issues, ["control_flow_unavailable"]);
    let all = reader
        .function_flows(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|unit| unit.dialect.as_deref())
            .collect::<Vec<_>>(),
        [
            Some("go"),
            Some("rust"),
            Some("c"),
            Some("c++"),
            Some("c++")
        ]
    );
}

#[test]
fn exact_function_flow_lookup_disambiguates_captures_with_the_same_node_name() {
    let td = tempfile::tempdir().unwrap();
    let conn = setup(td.path());
    conn.execute_batch(SCHEMA_V4).unwrap();
    for source in ["first", "second"] {
        conn.execute(
            "INSERT INTO capture_nodes(node_id,node_name,sub_output_dir) VALUES(?1,'node-a',?1)",
            [source],
        )
        .unwrap();
        let path = td.path().join(source);
        fs::create_dir(&path).unwrap();
        let child = setup(&path);
        unit(&child, source, "target-1", 0x100, 0x110);
    }
    drop(conn);

    let reader = AnalysisReader::open(td.path()).unwrap();
    assert!(reader
        .function_flow_at("node-a", None, "target-1", "0x100")
        .unwrap()
        .is_none());
    let first = reader
        .function_flow_at("node-a", Some("first"), "target-1", "0x100")
        .unwrap()
        .unwrap();
    let second = reader
        .function_flow_at("node-a", Some("second"), "target-1", "0x100")
        .unwrap()
        .unwrap();
    assert_eq!(first.unit_id, "first");
    assert_eq!(second.unit_id, "second");
}
