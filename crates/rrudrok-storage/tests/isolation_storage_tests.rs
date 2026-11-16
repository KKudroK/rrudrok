use rrudrok_storage::reader::{AnalysisReader, QueryFilter};
#[test]
fn old_v2_v4_v5_are_unavailable_without_modifying_db() {
    for version in [2, 4, 5] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("analysis.db");
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(&format!("PRAGMA user_version={version};"))
            .unwrap();
        drop(c);
        let before = std::fs::read(&path).unwrap();
        let reader = AnalysisReader::open(d.path()).unwrap();
        let isolation = reader.isolation(&QueryFilter::default()).unwrap();
        assert_eq!(isolation.feature_status, "unavailable");
        assert!(isolation
            .reasons
            .iter()
            .any(|r| r.contains("not_preserved")));
        assert_eq!(
            reader
                .host_access(&QueryFilter::default())
                .unwrap()
                .feature_status,
            "unavailable"
        );
        drop(reader);
        assert_eq!(before, std::fs::read(&path).unwrap());
    }
}

// Dropping typed observations, scope identity, or source completeness must fail this fixture.
#[test]
fn v6_typed_observations_filters_and_partial_empty_are_preserved() {
    use rrudrok_core::{control_socket::CaptureScope, isolation::*};

    let d = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
    for sql in [
        include_str!("../sql/schema.sql"),
        include_str!("../sql/schema_v2.sql"),
        include_str!("../sql/schema_v4.sql"),
        include_str!("../sql/schema_v5.sql"),
        include_str!("../sql/schema_v6.sql"),
    ] {
        db.execute_batch(sql).unwrap();
    }
    db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES ('r','now','complete','boot','node'); INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES ('lime:primary','r','lime','memory','sha',0,'complete');").unwrap();
    let scope = CaptureScope {
        capture_id: "r".into(),
        node_name: "node".into(),
        boot_id: "boot".into(),
    };
    let task = TaskIsolationRecord {
        id: "isolation:task:a".into(),
        scope: scope.clone(),
        host_tid: 12,
        host_tgid: 12,
        process_key: "12:3".into(),
        pod_uid: Some("uid".into()),
        pod_name: Some("app".into()),
        namespace: Some("demo".into()),
        comparisons: vec![NamespaceComparison {
            namespace: "net".into(),
            state: "host_shared".into(),
            ..Default::default()
        }],
        credentials: CredentialState {
            euid: Observed::observed(0),
            ..Default::default()
        },
        ..Default::default()
    };
    let access = HostAccessRecord {
        id: "host-access:a".into(),
        scope: scope.clone(),
        task_id: task.id.clone(),
        resource_kind: "fd_held".into(),
        fd: Some(4),
        fd_flags: Observed::observed(0),
        facts: vec!["held_fd".into()],
        ..Default::default()
    };
    let snapshot = IsolationSnapshot {
        scope,
        tasks: vec![task],
        accesses: vec![access],
        feature_status: "partial".into(),
        access_status: "partial".into(),
        diagnostics: vec!["task_scan_budget".into()],
        ..Default::default()
    };
    std::fs::create_dir_all(d.path().join("records")).unwrap();
    let mut bytes = Vec::new();
    let mut scope_metadata = snapshot.clone();
    scope_metadata.tasks.clear();
    scope_metadata.accesses.clear();
    for (table, id, value, task_id, pid, pod, name, ns) in [
        (
            "isolation_scopes",
            "scope",
            serde_json::to_value(scope_metadata).unwrap(),
            "",
            0,
            "",
            "",
            "",
        ),
        (
            "isolation_tasks",
            "isolation:task:a",
            serde_json::to_value(&snapshot.tasks[0]).unwrap(),
            "isolation:task:a",
            12,
            "uid",
            "app",
            "demo",
        ),
        (
            "host_accesses",
            "host-access:a",
            serde_json::to_value(&snapshot.accesses[0]).unwrap(),
            "isolation:task:a",
            12,
            "uid",
            "app",
            "demo",
        ),
    ] {
        let data = serde_json::to_vec(&value).unwrap();
        let offset = bytes.len();
        db.execute(&format!("INSERT INTO {table}(id,scope_id,node_name,capture_id,boot_id,task_id,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,detail_file,byte_offset,byte_length) VALUES (?1,'scope','node','r','boot',?2,?3,?3,?4,?5,?6,'records/details.jsonl',?7,?8)"),rusqlite::params![id,task_id,pid,pod,name,ns,offset as i64,data.len() as i64]).unwrap();
        bytes.extend(data);
        bytes.push(b'\n');
    }
    std::fs::write(d.path().join("records/details.jsonl"), bytes).unwrap();
    drop(db);
    let r = AnalysisReader::open(d.path()).unwrap();
    let f = QueryFilter {
        pod: Some("demo/app".into()),
        pid: Some(12),
        ..Default::default()
    };
    let v = r.isolation(&f).unwrap();
    assert_eq!(v.feature_status, "partial");
    assert_eq!(v.summary["net"], "host_shared");
    assert_eq!(v.tasks[0].credentials.euid.value, Some(0));
    assert!(v.scopes[0].tasks.is_empty());
    let a = r.host_access(&f).unwrap();
    assert_eq!(a.accesses[0].fd_flags.value, Some(0));
    assert_eq!(a.total_matched, 1);
    assert_eq!(r.inspect("host-access:a").unwrap()["facts"][0], "held_fd");
    let empty = r
        .isolation(&QueryFilter {
            pid: Some(99),
            ..Default::default()
        })
        .unwrap();
    assert!(empty.tasks.is_empty());
    assert_eq!(empty.summary["network"], "unknown");
    assert_eq!(empty.feature_status, "partial");
    assert!(empty.reasons.iter().any(|x| x == "task_scan_budget"));
}
