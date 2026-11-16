use rrudrok_core::{control_socket::CaptureScope, isolation::*};
use rrudrok_storage::{AnalysisReader, QueryFilter};
use rusqlite::{params, Connection};

#[test]
fn host_target_filter_uses_matched_identity_and_capture_scope() {
    let dir = tempfile::tempdir().unwrap();
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    for schema in [
        include_str!("../sql/schema.sql"),
        include_str!("../sql/schema_v2.sql"),
        include_str!("../sql/schema_v4.sql"),
        include_str!("../sql/schema_v6.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('capture','now','complete','boot','node'); INSERT INTO processes(process_key,target_id,host_pid,comm,match_status,detail_file,json_pointer,node_name) VALUES('kernel:a','100:7',100,'app','matched','','','node');").unwrap();
    let scope = CaptureScope {
        capture_id: "capture".into(),
        boot_id: "boot".into(),
        node_name: "node".into(),
    };
    let mut bytes = Vec::new();
    let mut insert = |table: &str,
                      id: &str,
                      task: &str,
                      key: &str,
                      scope: &CaptureScope,
                      value: serde_json::Value| {
        let data = serde_json::to_vec(&value).unwrap();
        db.execute(&format!("INSERT INTO {table}(id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,container_id,detail_file,byte_offset,byte_length) VALUES(?1,'scope','node',?2,?3,?4,?5,100,100,'container','records/details.jsonl',?6,?7)"),params![id,scope.capture_id,scope.boot_id,task,key,bytes.len() as i64,data.len() as i64]).unwrap();
        bytes.extend(data);
        bytes.push(b'\n');
    };
    insert(
        "isolation_scopes",
        "scope",
        "",
        "",
        &scope,
        serde_json::to_value(IsolationSnapshot {
            scope: scope.clone(),
            feature_status: "available".into(),
            access_status: "available".into(),
            ..Default::default()
        })
        .unwrap(),
    );
    for (id, key, boot) in [
        ("right", "kernel:a", "boot"),
        ("wrong-key", "100:7", "boot"),
        ("wrong-boot", "kernel:a", "other"),
    ] {
        let task_scope = CaptureScope {
            boot_id: boot.into(),
            ..scope.clone()
        };
        let task = TaskIsolationRecord {
            id: id.into(),
            process_key: key.into(),
            scope: task_scope.clone(),
            host_tid: 100,
            host_tgid: 100,
            ..Default::default()
        };
        insert(
            "isolation_tasks",
            id,
            id,
            key,
            &task_scope,
            serde_json::to_value(task).unwrap(),
        );
        insert(
            "host_accesses",
            id,
            id,
            key,
            &task_scope,
            serde_json::to_value(HostAccessRecord {
                id: id.into(),
                task_id: id.into(),
                scope: task_scope.clone(),
                fd: Some(5),
                ..Default::default()
            })
            .unwrap(),
        );
    }
    std::fs::create_dir(dir.path().join("records")).unwrap();
    std::fs::write(dir.path().join("records/details.jsonl"), bytes).unwrap();
    drop(db);
    let r = AnalysisReader::open(dir.path()).unwrap();
    let f = QueryFilter {
        target_id: Some("100:7".into()),
        all: true,
        ..Default::default()
    };
    assert_eq!(
        r.isolation(&f)
            .unwrap()
            .tasks
            .iter()
            .map(|t| t.id.as_str())
            .collect::<Vec<_>>(),
        ["right"]
    );
    assert_eq!(
        r.host_access(&f)
            .unwrap()
            .accesses
            .iter()
            .map(|t| t.id.as_str())
            .collect::<Vec<_>>(),
        ["right"]
    );
    for id in ["kernel:a", "container", "right"] {
        let f = QueryFilter {
            target_id: Some(id.into()),
            all: true,
            ..Default::default()
        };
        assert!(r.isolation(&f).unwrap().tasks.is_empty(), "{id}");
    }
}
