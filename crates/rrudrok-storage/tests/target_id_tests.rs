use rrudrok_core::control_socket::{CaptureScope, ControlConnection, SocketHolder};
use rrudrok_storage::{AnalysisReader, QueryFilter};
use rusqlite::{params, Connection};
use std::{fs, path::Path};

fn fixture(path: &Path, node: &str) {
    fs::create_dir_all(path.join("records")).unwrap();
    let db = Connection::open(path.join("analysis.db")).unwrap();
    for schema in [
        include_str!("../sql/schema.sql"),
        include_str!("../sql/schema_v2.sql"),
        include_str!("../sql/schema_v4.sql"),
        include_str!("../sql/schema_v5.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    db.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    db.execute("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('capture','now','complete','boot',?1)",[node]).unwrap();
    for (key, target, pid, status) in [
        ("kernel:a", Some("100:7"), 100, "matched"),
        ("kernel:b", Some("200:7"), 200, "matched"),
        ("300:7", None, 300, "kernel_only"),
        ("400:7", Some("400:7"), 400, "core_only"),
    ] {
        db.execute("INSERT INTO processes(process_key,target_id,host_pid,host_tgid,comm,starttime_ticks,node_name,match_status,detail_file,json_pointer) VALUES(?1,?2,?3,?3,'app',7,?4,?5,'','')",params![key,target,pid,node,status]).unwrap();
    }
    for (id, target, pid) in [("a", "100:7", 100), ("b", "200:7", 200)] {
        for source in ["core_rw_buffer", "go_http_request"] {
            db.execute("INSERT INTO session_buffers(session_id,node_name,target_id,host_pid,protocol,source_kind) VALUES(?1,?2,?3,?4,'http',?5)",params![format!("{id}:{source}"),node,target,pid,source]).unwrap();
        }
        db.execute("INSERT INTO code_units(unit_id,engine,target_id,input_id,module_id,name,kind) VALUES(?1,'go',?2,'input','m','main.work','function')",params![id,target]).unwrap();
        db.execute("INSERT INTO runtime_objects(object_id,engine,target_id,input_id,address,type_name,object_kind,status,record_id) VALUES(?1,'go',?2,'input',X'0000000000000001','main.Object','go_value','available','missing')",params![id,target]).unwrap();
        db.execute("INSERT INTO goroutines(target_id,goid,status_label,detail_file,json_pointer) VALUES(?1,'1','waiting','','')",[target]).unwrap();
        db.execute("INSERT INTO diagnostics(engine_name,severity,code,target_id,message) VALUES('go','info','test',?1,'test')",[target]).unwrap();
    }
    let mut bytes = Vec::new();
    for (id, key, cid, pid, capture, boot) in [
        ("right", "kernel:a", None, 100, "capture", "boot"),
        ("key-decoy", "100:7", None, 999, "capture", "boot"),
        (
            "container-decoy",
            "kernel:b",
            Some("100:7"),
            200,
            "capture",
            "boot",
        ),
        ("boot-decoy", "kernel:a", None, 100, "capture", "other-boot"),
        (
            "capture-decoy",
            "kernel:a",
            None,
            100,
            "other-capture",
            "boot",
        ),
        ("kernel-only", "300:7", None, 300, "capture", "boot"),
        ("core-only", "400:7", None, 400, "capture", "boot"),
    ] {
        let mut holders = vec![SocketHolder {
            process_key: key.into(),
            host_pid: pid,
            container_id: cid.map(String::from),
            ..Default::default()
        }];
        if id == "right" {
            holders.push(SocketHolder {
                process_key: "shared-other".into(),
                host_pid: 900,
                ..Default::default()
            });
        }
        let value = ControlConnection {
            id: id.into(),
            scope: CaptureScope {
                node_name: node.into(),
                capture_id: capture.into(),
                boot_id: boot.into(),
            },
            holders,
            ..Default::default()
        };
        let data = serde_json::to_vec(&value).unwrap();
        db.execute(
            "INSERT INTO control_socket_connections VALUES(?1,?1,?2,'records/details.jsonl',?3,?4)",
            params![id, node, bytes.len() as i64, data.len() as i64],
        )
        .unwrap();
        bytes.extend(data);
        bytes.push(b'\n');
    }
    fs::write(path.join("records/details.jsonl"), bytes).unwrap();
}
fn filter(id: &str) -> QueryFilter {
    QueryFilter {
        target_id: Some(id.into()),
        all: true,
        ..Default::default()
    }
}

#[test]
fn target_id_resolves_stored_process_and_never_container_or_pid_aliases() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "node-a");
    let r = AnalysisReader::open(dir.path()).unwrap();
    let result = r.control_sockets(&filter("100:7")).unwrap();
    assert_eq!(
        result
            .connections
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        ["right"]
    );
    assert_eq!(
        result.connections[0].holders.len(),
        2,
        "shared FD holders remain visible"
    );
    for id in ["7", "100", "kernel:a", "300:7", "400:7", "unknown:100:7"] {
        assert!(
            r.control_sockets(&filter(id))
                .unwrap()
                .connections
                .is_empty(),
            "{id}"
        );
    }
    let f = QueryFilter {
        pid: Some(900),
        ..filter("100:7")
    };
    assert!(
        r.control_sockets(&f).unwrap().connections.is_empty(),
        "filters must match the same holder"
    );
    let f = QueryFilter {
        pid: Some(300),
        all: true,
        ..Default::default()
    };
    assert_eq!(
        r.control_sockets(&f).unwrap().connections[0].id,
        "kernel-only"
    );
}

#[test]
fn target_id_does_not_match_other_processes_with_the_same_starttime_suffix() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "node-a");
    let r = AnalysisReader::open(dir.path()).unwrap();
    let f = filter("100:7");
    assert_eq!(r.sessions(&f).unwrap().len(), 1);
    assert_eq!(r.requests(&f).unwrap().len(), 1);
    assert_eq!(r.processes(&f).unwrap().len(), 1);
    assert_eq!(r.code(&f).unwrap().len(), 1);
    assert_eq!(r.objects(&f).unwrap().len(), 1);
    assert_eq!(r.goroutines(&f).unwrap().goroutines.len(), 1);
    assert_eq!(r.diagnostics(&f).unwrap().len(), 1);
    for id in ["7", "unknown:100:7"] {
        let f = filter(id);
        assert!(r.sessions(&f).unwrap().is_empty());
        assert!(r.code(&f).unwrap().is_empty());
        assert!(r.objects(&f).unwrap().is_empty());
        assert!(r.goroutines(&f).unwrap().goroutines.is_empty());
    }
}

#[test]
fn target_id_node_prefixes_are_exact_and_bare_cluster_ids_must_be_unambiguous() {
    use rrudrok_storage::reader::{DbCapabilities, SubNodeHandle};
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "node-a");
    for (slug, node) in [("a", "node-a"), ("b", "node-b")] {
        fixture(&dir.path().join(slug), node);
    }
    let mut r = AnalysisReader::open(dir.path()).unwrap();
    for (slug, node) in [("a", "node-a"), ("b", "node-b")] {
        let path = dir.path().join(slug);
        let conn = Connection::open(path.join("analysis.db")).unwrap();
        let caps = DbCapabilities::inspect(&conn).unwrap();
        r.sub_nodes.push(SubNodeHandle {
            node_id: slug.into(),
            node_name: node.into(),
            dir: path,
            conn,
            caps,
        });
    }
    assert!(r
        .objects(&filter("100:7"))
        .unwrap_err()
        .to_string()
        .contains("Ambiguous"));
    assert!(r
        .control_sockets(&filter("100:7"))
        .unwrap_err()
        .to_string()
        .contains("Ambiguous"));
    let v = r.objects(&filter("b:100:7")).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].node_name, "node-b");
    let f = QueryFilter {
        node: Some("node-b".into()),
        ..filter("100:7")
    };
    assert_eq!(r.objects(&f).unwrap().len(), 1);
    let f = QueryFilter {
        node: Some("node-a".into()),
        ..filter("b:100:7")
    };
    assert!(r.objects(&f).unwrap().is_empty());
}

#[test]
fn qualified_target_selects_one_capture_even_when_node_names_are_identical() {
    use rrudrok_storage::reader::{DbCapabilities, SubNodeHandle};
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "worker");
    let mut r = AnalysisReader::open(dir.path()).unwrap();
    // The aggregate DB uses qualified IDs; per-source DBs retain local IDs.
    Connection::open(dir.path().join("analysis.db"))
        .unwrap()
        .execute_batch(
            "UPDATE processes SET target_id='b:' || target_id;
        UPDATE processes SET pod_name='app',pod_namespace='ns';
        UPDATE diagnostics SET target_id='b:' || target_id;
        UPDATE goroutines SET target_id='b:' || target_id;",
        )
        .unwrap();
    for slug in ["a", "b"] {
        let path = dir.path().join(slug);
        fixture(&path, "worker");
        let conn = Connection::open(path.join("analysis.db")).unwrap();
        conn.execute("UPDATE analysis_runs SET run_id=?1", [slug])
            .unwrap();
        conn.execute("UPDATE runtime_objects SET type_name='runtime.g'", [])
            .unwrap();
        let caps = DbCapabilities::inspect(&conn).unwrap();
        r.sub_nodes.push(SubNodeHandle {
            node_id: slug.into(),
            node_name: "worker".into(),
            dir: path,
            conn,
            caps,
        });
    }
    let f = filter("b:100:7");
    assert_eq!(r.code(&f).unwrap().len(), 1);
    assert_eq!(r.objects(&f).unwrap().len(), 1);
    assert_eq!(
        r.count_filtered_boilerplate_objects(&QueryFilter {
            all: false,
            ..f.clone()
        })
        .unwrap(),
        1
    );
    let f = QueryFilter {
        pid: Some(100),
        pod: Some("ns/app".into()),
        ..f
    };
    assert_eq!(r.processes(&f).unwrap().len(), 1);
    assert_eq!(r.code(&f).unwrap().len(), 1);
    assert_eq!(r.objects(&f).unwrap().len(), 1);
    assert_eq!(r.goroutines(&f).unwrap().goroutines.len(), 1);
}

#[test]
fn target_and_pod_filters_intersect_on_the_local_process() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "node-a");
    let r = AnalysisReader::open(dir.path()).unwrap();
    Connection::open(dir.path().join("analysis.db")).unwrap().execute_batch("UPDATE processes SET pod_name='app',pod_namespace='ns' WHERE target_id='100:7';
        UPDATE session_buffers SET pod_name='app',pod_namespace='ns',peer_pod_name='peer' WHERE target_id='100:7';").unwrap();
    let peer = QueryFilter {
        pod: Some("peer".into()),
        ..filter("100:7")
    };
    assert!(r.sessions(&peer).unwrap().is_empty());
    assert!(r.requests(&peer).unwrap().is_empty());
    let local = QueryFilter {
        pod: Some("ns/app".into()),
        ..filter("100:7")
    };
    assert_eq!(r.sessions(&local).unwrap().len(), 1);
    assert_eq!(r.requests(&local).unwrap().len(), 1);
    assert_eq!(r.processes(&local).unwrap().len(), 1);
    assert_eq!(r.code(&local).unwrap().len(), 1);
    assert_eq!(r.objects(&local).unwrap().len(), 1);
    assert_eq!(r.goroutines(&local).unwrap().goroutines.len(), 1);
    let unfiltered_peer = QueryFilter {
        target_id: None,
        ..peer
    };
    assert_eq!(r.sessions(&unfiltered_peer).unwrap().len(), 1);
    assert_eq!(r.requests(&unfiltered_peer).unwrap().len(), 1);
}

#[test]
fn diagnostics_preserve_existing_node_labels_without_a_target_filter() {
    use rrudrok_storage::reader::{DbCapabilities, SubNodeHandle};
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), "worker");
    let mut r = AnalysisReader::open(dir.path()).unwrap();
    Connection::open(dir.path().join("analysis.db"))
        .unwrap()
        .execute_batch("UPDATE diagnostics SET target_id='worker_2:' || target_id;")
        .unwrap();
    let path = dir.path().join("worker_2");
    fixture(&path, "worker");
    let conn = Connection::open(path.join("analysis.db")).unwrap();
    let caps = DbCapabilities::inspect(&conn).unwrap();
    r.sub_nodes.push(SubNodeHandle {
        node_id: "worker_2".into(),
        node_name: "worker".into(),
        dir: path,
        conn,
        caps,
    });
    let f = QueryFilter {
        all: true,
        ..Default::default()
    };
    assert!(r
        .diagnostics(&f)
        .unwrap()
        .iter()
        .all(|d| d.node_name == "worker_2"));
    assert_eq!(r.diagnostics(&filter("worker_2:100:7")).unwrap().len(), 1);
}
