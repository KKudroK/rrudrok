use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{path::Path, process::Command};

fn database(dir: &Path) -> Connection {
    let db = Connection::open(dir.join("analysis.db")).unwrap();
    for schema in [
        include_str!("../../rrudrok-storage/sql/schema.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v2.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v4.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    db.execute_batch("INSERT INTO analysis_runs (run_id, started_at, overall_status, boot_id, node_name)
        VALUES ('run-1','','complete','boot-a','node-a');
        INSERT INTO capture_nodes (node_id,node_name,boot_id) VALUES ('a','node-a','boot-a'), ('b','node-b','boot-b');").unwrap();
    db
}

fn insert(db: &Connection, id: &str, node: &str, kind: &str, basis: Value) {
    db.execute("INSERT INTO cross_layer_chains(chain_id,scope,chain_kind,src_node,dst_node,dst_pod_uid,confidence,basis_json)
        VALUES (?1,'intra_node',?2,?3,?3,'pod-1','HIGH',?4)", params![id,kind,node,basis.to_string()]).unwrap();
}

fn query(dir: &Path, args: &[&str]) -> Vec<Value> {
    let result = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(dir)
        .args(["attack", "--json"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn host_build_requires_matching_boot_and_keeps_image_use_scoped_to_node() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let digest = format!("sha256:{}", "a".repeat(64));
    let image = json!({"digest":digest,"digest_kind":"config","pod_status_record":1});
    let build = json!({"source":"podman_journal","local_build_event":{
        "config_digest":digest,"file_id":"file-1","entry_offset":8,"realtime_usec":100,"boot_id":"boot-a"},"runtime_image":image});
    insert(
        &db,
        "build",
        "node-a",
        "host_image_build_chain",
        build.clone(),
    );
    insert(&db, "use-a", "node-a", "runtime_image_match", image.clone());
    insert(&db, "use-b", "node-b", "runtime_image_match", image);
    insert(&db, "wrong-boot", "node-b", "host_image_build_chain", build);
    insert(&db, "old", "node-a", "host_image_build_chain", json!({}));
    let rows = query(dir.path(), &["--technique", "t1612", "--all"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "observed");
    assert_eq!(rows[0]["evidence_ids"], json!(["build", "use-a"]));
    assert_eq!(rows[0]["run_id"], "run-1");
    assert!(query(dir.path(), &["--offset", "1", "--limit", "1"]).is_empty());
    assert!(query(dir.path(), &["--node", "node-b"]).is_empty());
    let partial = query(
        dir.path(),
        &["--node", "node-b", "--technique", "T1612", "--detail"],
    );
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0]["evidence_ids"], json!(["wrong-boot"]));
    assert_eq!(partial[0]["conditions"][0]["met"], false);
}

#[test]
fn scheduling_uses_owner_identity_and_distinguishes_a_dispatch_from_a_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let mut path = json!({"source":"metadata.ownerReferences","pod_uid":"pod-1","pod_to_controller":[
        {"kind":"Pod","uid":"pod-1","name":"p","namespace":"n"},
        {"kind":"Job","uid":"job-1","name":"j","namespace":"n"},
        {"kind":"CronJob","uid":"cron-1","name":"c","namespace":"n"}]});
    insert(&db, "owner", "node-a", "k8s_controller_chain", path.clone());
    path["pod_to_controller"][0]["uid"] = json!("reused-pod-name");
    insert(
        &db,
        "ambiguous",
        "node-a",
        "k8s_controller_chain",
        path.clone(),
    );
    path["pod_to_controller"].as_array_mut().unwrap().pop();
    insert(&db, "job-only", "node-a", "k8s_controller_chain", path);
    let journal = json!({"source":{"type":"cron_journal","file_id":"f","offset":8},"boot_id":"boot-a",
        "offset_and_realtime_usec":[[8,100]],"user":"daemon","command":"example"});
    insert(&db, "dispatch", "node-a", "host_cron_chain", journal);
    insert(
        &db,
        "schedule-only",
        "node-a",
        "host_cron_chain",
        json!({"source":"config"}),
    );
    let rows = query(dir.path(), &["--technique", "T1053.007"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["evidence_ids"], json!(["owner"]));
    let rows = query(dir.path(), &["--technique", "T1053.007", "--detail"]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["status"], "insufficient_evidence");
    let rows = query(dir.path(), &["--technique", "T1053.003", "--detail"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["basis"]["source"]["offset"], 8);
    assert_eq!(rows[0]["status"], "observed");
}

#[test]
fn matrix_keeps_unsupported_cells_and_links_evidence_safely() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let command = "<script>example</script>";
    insert(
        &db,
        "dispatch",
        "node-a",
        "host_cron_chain",
        json!({"source":{"type":"cron_journal","file_id":"f","offset":8},"boot_id":"boot-a",
        "offset_and_realtime_usec":[[8,100]],"user":"daemon","command":command}),
    );
    let path = dir.path().join("matrix.html");
    let report = || {
        Command::new(env!("CARGO_BIN_EXE_rrudrok"))
            .args(["show", "-o"])
            .arg(dir.path())
            .args(["attack", "--matrix"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let first = report();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(
        html.contains("4 / 48")
            && html.contains("메모리 패턴은 아직 없습니다")
            && html.contains("일치 기록 없음")
    );
    assert!(html.contains("&lt;script&gt;example") && html.contains("id=\"row-0\""));
    assert!(!report().status.success());
}

#[test]
fn typed_response_requires_same_core_boot_request_pod_and_uri() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let bytes = json!([{"input_id":"core:12:233","address":256,"length":8}]);
    db.execute_batch("INSERT INTO processes(process_key,target_id,node_name,host_pid,starttime_ticks,pod_uid,core_input_id,match_status,detail_file,json_pointer) VALUES('12:233','12:233','node-a',12,233,'pod-1','core:12:233','matched','','')").unwrap();
    let uri = "/api/v1/namespaces/farm/pods?limit=5";
    let b = json!({"source":"go_response_and_apiserver_audit","capture_id":"run-1","boot_id":"boot-a","target_id":"12:233","process_key":"12:233",
        "pod_uid":"pod-1","response_audit_id":"event-id","url":format!("https://api.example.invalid{uri}"),"method":"GET","response_status":200,
        "request_address":256,"response_address":320,"response_evidence":bytes,"request_evidence":bytes,
        "audit":{"source":{"type":"apiserver_audit","file_id":"42","offset":32},"audit_id":"event-id","bound_pod_uid":"pod-1","authenticated_user":"sample","request_uri":uri,"response_code":200,
            "object":{"resource":"pods","namespace":"farm"},"verb":"list"}});
    insert(&db, "full", "node-a", "go_k8s_pod_list", b.clone());
    let fields = [
        ("/boot_id", json!("other"), "capture_identity"),
        ("/capture_id", json!("other"), "capture_identity"),
        (
            "/response_evidence/0/input_id",
            json!("core:12:455"),
            "go_objects",
        ),
        ("/request_evidence", json!([]), "go_objects"),
        ("/response_address", json!(0), "go_objects"),
        ("/audit/bound_pod_uid", json!("another"), "pod_identity"),
        ("/audit/audit_id", json!("different"), "request_identity"),
        ("/audit/source/offset", Value::Null, "request_identity"),
        (
            "/audit/request_uri",
            json!("/api/v1/namespaces/another/pods"),
            "successful_list",
        ),
        ("/response_status", json!(403), "successful_list"),
    ];
    for (i, (field, value, _)) in fields.iter().enumerate() {
        let mut bad = b.clone();
        *bad.pointer_mut(field).unwrap() = value.clone();
        insert(
            &db,
            &format!("partial-{i}"),
            "node-a",
            "go_k8s_pod_list",
            bad,
        );
    }
    insert(
        &db,
        "server-only",
        "node-a",
        "k8s_pod_list_audit",
        b["audit"].clone(),
    );
    db.execute(
        "UPDATE cross_layer_chains SET dst_pid=12 WHERE chain_kind='go_k8s_pod_list'",
        [],
    )
    .unwrap();
    let observed = query(dir.path(), &["--all"]);
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0]["technique"]["id"], "T1613");
    let details = query(dir.path(), &["--technique", "T1613", "--detail", "--all"]);
    assert_eq!(details.len(), 1 + fields.len());
    for (i, (_, _, code)) in fields.iter().enumerate() {
        let row = details
            .iter()
            .find(|r| r["evidence_ids"][0] == format!("partial-{i}"))
            .unwrap();
        assert_eq!(row["status"], "insufficient_evidence");
        assert!(row["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["condition"] == *code && c["met"] == false));
    }
}
#[test]
fn deployment_requires_the_created_uid_and_a_matched_non_sandbox_core() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let b = json!({"source":{"type":"apiserver_audit","file_id":"audit","offset":128},"verb":"create","response_code":201,"audit_id":"event","authenticated_user":"operator",
        "request_uri":"/api/v1/namespaces/demo/pods","object_uid":"b384a049-09ce-4f80-90b5-355fd69b03f8","object_name":"selected","namespace":"demo"});
    insert(&db, "creation", "node-a", "k8s_pod_created", b);
    db.execute_batch("INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,pause_pid,confidence,basis_json) VALUES('node-a','b384a049-09ce-4f80-90b5-355fd69b03f8','selected','demo','target',50,'HIGH','{}');
        INSERT INTO processes(process_key,node_name,host_pid,starttime_ticks,pod_uid,comm,container_id,core_input_id,cgroup_path,match_status,detail_file,json_pointer) VALUES('50:120','node-a',50,120,'b384a049-09ce-4f80-90b5-355fd69b03f8','sandbox','x','core:50:120','/x','matched','','');").unwrap();
    db.execute(
        "UPDATE cross_layer_chains SET dst_pod_uid=?1",
        ["b384a049-09ce-4f80-90b5-355fd69b03f8"],
    )
    .unwrap();
    let read = || query(dir.path(), &["--all"]);
    assert!(read().is_empty());
    db.execute_batch("INSERT INTO processes(process_key,node_name,host_pid,starttime_ticks,pod_uid,comm,container_id,core_input_id,cgroup_path,match_status,detail_file,json_pointer) VALUES('88:123','node-a',88,123,'other','work','y','core:88:123','/y','matched','','')").unwrap();
    assert!(read().is_empty());
    db.execute(
        "UPDATE processes SET pod_uid='b384a049-09ce-4f80-90b5-355fd69b03f8' WHERE host_pid=88",
        [],
    )
    .unwrap();
    assert!(read().is_empty());
    db.execute("UPDATE processes SET cgroup_path='/kubepods/podb384a049-09ce-4f80-90b5-355fd69b03f8/worker' WHERE host_pid=88",[]).unwrap();
    assert_eq!(read()[0]["evidence_ids"], json!(["creation", "88:123"]));
    db.execute("UPDATE pod_inventory SET pod_namespace='elsewhere'", [])
        .unwrap();
    assert!(read().is_empty());
}
