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
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["status"], "observed");
    assert_eq!(rows[0]["evidence_ids"], json!(["build", "use-a"]));
    assert_eq!(rows[0]["run_id"], "run-1");
    assert!(rows[1..]
        .iter()
        .all(|r| r["status"] == "insufficient_evidence"));
    assert_eq!(
        query(dir.path(), &["--offset", "1", "--limit", "1"]),
        rows[1..2]
    );
    assert_eq!(query(dir.path(), &["--node", "node-b"]).len(), 2);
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
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["evidence_ids"], json!(["owner"]));
    assert_eq!(rows[1]["status"], "insufficient_evidence");
    let rows = query(dir.path(), &["--technique", "T1053.003", "--detail"]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["basis"]["source"]["offset"], 8);
    assert_eq!(rows[0]["status"], "observed");
    assert_eq!(rows[1]["status"], "insufficient_evidence");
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
        html.contains("3 / 48")
            && html.contains("Rule unavailable")
            && html.contains("No matching evidence")
    );
    assert!(html.contains("&lt;script&gt;example") && html.contains("id=\"row-0\""));
    assert!(!report().status.success());
}
