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

// These fixtures deliberately change evidence between scenarios. Publish a fresh
// analysis snapshot explicitly before running the same read-only CLI as a user.
fn analyze_fixture(dir: &Path, images: &[String]) {
    let mut db = Connection::open(dir.join("analysis.db")).unwrap();
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    if version < 10 {
        db.execute_batch(rrudrok_storage::writer::SCHEMA_V10)
            .unwrap();
    } else {
        db.execute_batch("DELETE FROM attack_chain_stages; DELETE FROM attack_behavior_chains; DELETE FROM attack_condition_checks; DELETE FROM attack_finding_evidence; DELETE FROM attack_findings; DELETE FROM attack_techniques; DELETE FROM attack_evaluations;").unwrap();
    }
    rrudrok_storage::attack::materialize_attack_results(dir, &mut db, images).unwrap();
}

fn query(dir: &Path, args: &[&str]) -> Vec<Value> {
    let images = args
        .windows(2)
        .filter(|a| a[0] == "--malicious-image")
        .map(|a| a[1].to_owned())
        .collect::<Vec<_>>();
    analyze_fixture(dir, &images);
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
fn matrix_shows_only_clean_board_and_embeds_escaped_formula_payload() {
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
        analyze_fixture(dir.path(), &[]);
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
    let expected_native = serde_json::from_str::<Value>(include_str!("../src/containers_v20.json"))
        .unwrap()["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["techniques"].as_object().unwrap().keys())
        .filter(|id| rrudrok_storage::attack::native_rule(id))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    assert!(
        html.contains("0 / 48") && html.contains(&format!("<strong>{expected_native}</strong>"))
    );
    assert!(!html.contains("행동 확인") && !html.contains("일치 기록 없음"));
    assert!(!html.contains("파드와 노드별 근거") && !html.contains("기법별 확인 기준"));
    assert!(
        !html.contains("Go 1.26")
            && !html.contains("K3s")
            && !html.contains("Ubuntu/Linux")
            && !html.contains("cmd=확인")
    );
    assert!(!html.contains("<script>example</script>"));
    assert!(html.contains("\\u003cscript\\u003eexample\\u003c/script\\u003e"));
    assert!(html.contains("\"formula\"") && html.contains("\"expression\":\"A ∧ B\""));
    assert!(!report().status.success());
}

#[test]
fn attack_serve_rejects_non_loopback_and_serves_read_only_dashboard() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    insert(
        &db,
        "dispatch",
        "node-a",
        "host_cron_chain",
        json!({"source":{"type":"cron_journal","file_id":"f","offset":8},"boot_id":"boot-a",
        "offset_and_realtime_usec":[[8,100]],"user":"daemon","command":"/bin/true"}),
    );

    analyze_fixture(dir.path(), &[]);
    let bad = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(dir.path())
        .args(["attack", "--serve", "0.0.0.0:0"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let mut child = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(dir.path())
        .args(["attack", "--serve", "127.0.0.1:0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    let mut buf = [0u8; 1];
    while stdout.read(&mut buf).unwrap_or(0) > 0 {
        line.push(buf[0] as char);
        if line.ends_with('\n') {
            break;
        }
    }
    let addr = line
        .split("http://")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap_or("")
        .to_owned();
    assert!(addr.starts_with("127.0.0.1:"), "unexpected line: {line}");

    let mut s1 = TcpStream::connect(&addr).unwrap();
    s1.write_all(b"GET /api/matrix HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s1.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"T1053.003\"") && resp.contains("\"terms\""));

    let mut s2 = TcpStream::connect(&addr).unwrap();
    s2.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut html_resp = String::new();
    s2.read_to_string(&mut html_resp).unwrap();
    assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(html_resp.contains("id=\"matrix-data\""));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn attack_from_saved_renders_and_serves_preexported_bundle() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let live_dir = tempfile::tempdir().unwrap();
    let db = database(live_dir.path());
    insert(
        &db,
        "dispatch",
        "node-a",
        "host_cron_chain",
        json!({"source":{"type":"cron_journal","file_id":"f","offset":8},"boot_id":"boot-a",
        "offset_and_realtime_usec":[[8,100]],"user":"daemon","command":"/bin/true"}),
    );

    analyze_fixture(live_dir.path(), &[]);
    let attack_out = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(live_dir.path())
        .args(["attack", "--json", "--all", "--detail"])
        .output()
        .unwrap();
    assert!(attack_out.status.success());

    let chains_out = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(live_dir.path())
        .args(["attack", "--chains", "--json"])
        .output()
        .unwrap();
    assert!(chains_out.status.success());

    let saved_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        live_dir.path().join("analysis.db"),
        saved_dir.path().join("analysis.db"),
    )
    .unwrap();
    std::fs::write(saved_dir.path().join("attack.json"), &attack_out.stdout).unwrap();
    std::fs::write(saved_dir.path().join("chains.json"), &chains_out.stdout).unwrap();

    // Missing --matrix/--serve or combining --malicious-image with --from-saved must fail cleanly.
    assert!(!Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args(["attack", "--from-saved"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args([
            "attack",
            "--from-saved",
            "--matrix",
            saved_dir.path().join("bad.html").to_str().unwrap(),
            "--malicious-image",
            &format!("sha256:{}", "a".repeat(64)),
        ])
        .output()
        .unwrap()
        .status
        .success());

    let out_html = saved_dir.path().join("matrix.html");
    let mat = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(&out_html)
        .output()
        .unwrap();
    assert!(
        mat.status.success(),
        "{}",
        String::from_utf8_lossy(&mat.stderr)
    );
    let html = std::fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("\"T1053.003\"") && html.contains("\"formula\""));
    assert!(
        html.contains("✓ 참") && html.contains("판정 공식 & 변수 실제값"),
        "expected restored formula labels in rendered HTML"
    );
    assert!(
        html.contains("source.type == \\\"cron_journal\\\"")
            || html.contains("source.type == \"cron_journal\""),
        "expected computational operator rule in rendered HTML"
    );

    let mut invalid: Value = serde_json::from_slice(&attack_out.stdout).unwrap();
    invalid[0]["conditions"][0]["met"] = json!(false);
    std::fs::write(saved_dir.path().join("attack.json"), invalid.to_string()).unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(saved_dir.path().join("invalid.html"))
        .output()
        .unwrap();
    assert!(
        !rejected.status.success()
            && String::from_utf8_lossy(&rejected.stderr).contains("contradicts")
    );
    std::fs::write(saved_dir.path().join("attack.json"), &attack_out.stdout).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args(["attack", "--from-saved", "--serve", "127.0.0.1:0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    let mut buf = [0u8; 1];
    while stdout.read(&mut buf).unwrap_or(0) > 0 {
        line.push(buf[0] as char);
        if line.ends_with('\n') {
            break;
        }
    }
    let addr = line
        .split("http://")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap_or("")
        .to_owned();
    assert!(addr.starts_with("127.0.0.1:"), "unexpected line: {line}");

    let mut s1 = TcpStream::connect(&addr).unwrap();
    s1.write_all(b"GET /api/matrix HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s1.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"T1053.003\"") && resp.contains("\"terms\""));

    let _ = child.kill();
    let _ = child.wait();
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

#[test]
fn image_digest_requires_independent_operation_and_exact_source_scope() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let d = format!("sha256:{}", "ab".repeat(32));
    let put = json!({"boot_id":"boot-a","source":{"type":"registry_access","file_id":"access","offset":10},"blob":{"type":"registry_blob","file_id":"blob"},"repository_link":{"type":"registry_revision","file_id":"link"},"registry_pod":"12345678-1234-4321-8000-123456789012","request_id":"12345678-1234-4321-8000-123456789013","digest":d,"status":201});
    insert(&db, "put", "node-a", "registry_manifest_put", put.clone());
    insert(&db, "misbound", "node-b", "registry_manifest_put", put);
    let start = json!({"boot_id":"boot-a","digest":d,"image":format!("r.example/t@{d}"),"container_id":"c".repeat(64),"source":{"type":"podman_journal","file_id":"journal","offset":4},"terminal_source":{"type":"linux_audit","file_id":"audit","offset":0},"login_uid":1001,"session":3});
    insert(
        &db,
        "start",
        "node-a",
        "terminal_image_start",
        start.clone(),
    );
    let mut missing = start;
    missing["terminal_source"] = Value::Null;
    insert(&db, "missing", "node-a", "terminal_image_start", missing);
    assert!(query(dir.path(), &["--all"]).is_empty());
    let rows = query(dir.path(), &["--all", "--malicious-image", &d, "--detail"]);
    let ids: std::collections::BTreeSet<_> = rows
        .iter()
        .map(|r| r["technique"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        std::collections::BTreeSet::from(["T1204", "T1204.003", "T1525"])
    );
    assert_eq!(rows.len(), 3);
}

#[test]
fn image_classification_and_completion_must_both_match() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let digest = format!("sha256:{}", "1".repeat(64));
    let source = |s: &str| json!({"type":s, "offset":7,"file_id":"record"});
    let terminal = json!({"source":source("podman_journal"),"terminal_source":source("linux_audit"),"boot_id":"boot-a",
        "image":format!("test.invalid/image@{digest}"),"digest":digest,"session":10,"login_uid":1000,"container_id":"a".repeat(64)});
    let put = json!({"source":source("registry_access"),"boot_id":"boot-a","digest":digest,
        "registry_pod":"c0dbde93-d678-417d-a5b8-f5df55bc6e23","request_id":"e0392475-038d-45ad-b48c-8a412c54b080",
        "blob":source("registry_blob"),"repository_link":source("registry_revision"),"status":201});
    insert(
        &db,
        "terminal",
        "node-a",
        "terminal_image_start",
        terminal.clone(),
    );
    insert(&db, "put", "node-a", "registry_manifest_put", put.clone());
    assert!(query(dir.path(), &["--all"]).is_empty());
    let kinds = |rs: Vec<Value>| {
        rs.into_iter()
            .map(|r| r["technique"]["id"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        kinds(query(dir.path(), &["--all", "--malicious-image", &digest])),
        ["T1204", "T1204.003", "T1525"].map(str::to_owned).into()
    );
    db.execute("UPDATE cross_layer_chains SET basis_json=json_set(basis_json,'$.terminal_source.offset',null,'$.status',403)",[]).unwrap();
    assert!(query(dir.path(), &["--all", "--malicious-image", &digest]).is_empty());
}
#[test]
fn sampled_traffic_needs_measured_discards_at_the_same_boot() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let b = json!({"source":"local_sflow_agent","boot_id":"boot-a","sources":20,"first_packet":"sample-a","last_packet":"sample-b","discarded":18});
    insert(
        &db,
        "measurement",
        "node-a",
        "sampled_link_pressure",
        b.clone(),
    );
    insert(&db, "old-measurement", "node-b", "sampled_link_pressure", b);
    let rs = query(dir.path(), &["--technique", "T1498", "--all"]);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0]["node"], "node-a");
    db.execute(
        "UPDATE cross_layer_chains SET basis_json=json_set(basis_json,'$.discarded',0)",
        [],
    )
    .unwrap();
    assert!(query(dir.path(), &["--technique", "T1498", "--all"]).is_empty());
}

#[test]
fn saved_mode_rejects_forged_evidence_and_deployment_links_cross_node_workers() {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let worker_uid = "3b6689a4-c862-46d7-8f4a-a614a0411812";
    let creation = json!({"source":{"type":"apiserver_audit","file_id":"audit","offset":128},"verb":"create","response_code":201,"audit_id":"event","authenticated_user":"operator",
        "request_uri":"/api/v1/namespaces/demo/pods","object_uid":worker_uid,"object_name":"worker-pod","namespace":"demo"});
    insert(&db, "creation", "node-a", "k8s_pod_created", creation);
    db.execute_batch(
        "INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,pause_pid,confidence,basis_json)
         VALUES('node-b','3b6689a4-c862-46d7-8f4a-a614a0411812','worker-pod','demo','target',50,'HIGH','{}');
         INSERT INTO processes(process_key,node_name,host_pid,starttime_ticks,pod_uid,comm,container_id,core_input_id,cgroup_path,match_status,detail_file,json_pointer)
         VALUES('88:123','node-b',88,123,'3b6689a4-c862-46d7-8f4a-a614a0411812','work','y','core:88:123','/kubepods/pod3b6689a4-c862-46d7-8f4a-a614a0411812/worker','matched','','');",
    )
    .unwrap();

    let rows = query(dir.path(), &["--technique", "T1610", "--all", "--detail"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["node"], "node-b");
    assert_eq!(rows[0]["basis"]["audit_node"], "node-a");

    db.execute("INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,pause_pid,confidence,basis_json) VALUES('node-a',?1,'other','demo','target',2,'HIGH','{}')",[worker_uid]).unwrap();
    let ambiguous = query(dir.path(), &["--technique", "T1610", "--all", "--detail"]);
    assert_eq!(ambiguous[0]["status"], "insufficient_evidence");
    db.execute(
        "DELETE FROM pod_inventory WHERE node_name='node-a' AND pod_uid=?",
        [worker_uid],
    )
    .unwrap();
    analyze_fixture(dir.path(), &[]);

    // Flipping node-b -> node-a without matching task on node-a must fail --from-saved validation.
    let mut forged = serde_json::to_value(&rows).unwrap();
    forged[0]["node"] = json!("node-a");
    forged[0]["boot_id"] = json!("boot-a");
    std::fs::write(dir.path().join("attack.json"), forged.to_string()).unwrap();
    std::fs::write(dir.path().join("chains.json"), "[]").unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(dir.path().join("bad1.html"))
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Forged k8s_serviceaccount_memory_chain T1136 without api_usage_records must fail too.
    let forged_t1136 = json!([{
        "technique": {"id": "T1136", "name": "Create Account", "definition_version": "2.0", "url": "https://attack.mitre.org/versions/v20/techniques/T1136/"},
        "status": "observed",
        "behavior": "forged",
        "limitation": "test",
        "run_id": "run-1",
        "node": "node-a",
        "boot_id": "boot-a",
        "pod_uid": worker_uid,
        "evidence_ids": ["api:req:1", "api:tok:1", "api:req:2"],
        "conditions": [
            {"condition": "producer", "label": "같은 수집 노드에서 확인된 기록 작성자와 원본 위치", "met": true},
            {"condition": "actor", "label": "기록에 남은 계정 또는 프로세스와 대상이 확인됨", "met": true},
            {"condition": "action", "label": "계정 생성 성공 및 생성 대상 확인", "met": true}
        ],
        "basis": {
            "pattern": "k8s_serviceaccount_memory_chain",
            "source_request_id": "api:req:1",
            "token_id": "api:tok:1",
            "new_account_request_id": "api:req:2"
        }
    }]);
    std::fs::write(dir.path().join("attack.json"), forged_t1136.to_string()).unwrap();
    let bad_t1136 = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(dir.path().join("bad2.html"))
        .output()
        .unwrap();
    assert!(!bad_t1136.status.success());

    // Valid go_k8s_pod_list (T1613) keeps host_pid on cross_layer_chains.dst_pid rather than basis_json,
    // so --from-saved must accept a valid saved export and reject a tampered pod_uid.
    let list_dir = tempfile::tempdir().unwrap();
    let list_db = database(list_dir.path());
    let bytes = json!([{"input_id":"core:12:233","address":256,"length":8}]);
    list_db.execute_batch("INSERT INTO processes(process_key,target_id,node_name,host_pid,starttime_ticks,pod_uid,core_input_id,match_status,detail_file,json_pointer) VALUES('12:233','12:233','node-a',12,233,'pod-1','core:12:233','matched','','')").unwrap();
    let uri = "/api/v1/namespaces/farm/pods";
    let list_basis = json!({
        "source": "go_response_and_apiserver_audit",
        "capture_id": "run-1",
        "boot_id": "boot-a",
        "target_id": "12:233",
        "process_key": "12:233",
        "pod_uid": "pod-1",
        "response_audit_id": "event-id",
        "url": format!("https://api.example.invalid{uri}"),
        "method": "GET",
        "response_status": 200,
        "request_address": 256,
        "response_address": 320,
        "response_evidence": bytes,
        "request_evidence": bytes,
        "audit": {
            "source": {"type": "apiserver_audit", "file_id": "42", "offset": 32},
            "audit_id": "event-id",
            "bound_pod_uid": "pod-1",
            "authenticated_user": "sample",
            "request_uri": uri,
            "response_code": 200,
            "object": {"resource": "pods", "namespace": "farm"},
            "verb": "list"
        }
    });
    insert(&list_db, "list-1", "node-a", "go_k8s_pod_list", list_basis);
    list_db
        .execute(
            "UPDATE cross_layer_chains SET dst_pod_uid='pod-1', dst_pid=12 WHERE chain_id='list-1'",
            [],
        )
        .unwrap();
    let list_rows = query(
        list_dir.path(),
        &["--technique", "T1613", "--all", "--detail"],
    );
    assert_eq!(list_rows.len(), 1);
    std::fs::write(
        list_dir.path().join("attack.json"),
        serde_json::to_string(&list_rows).unwrap(),
    )
    .unwrap();
    std::fs::write(list_dir.path().join("chains.json"), "[]").unwrap();
    let ok_list = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(list_dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(list_dir.path().join("ok_list.html"))
        .output()
        .unwrap();
    assert!(
        ok_list.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_list.stderr)
    );

    let mut tampered = serde_json::to_value(&list_rows).unwrap();
    tampered[0]["pod_uid"] = json!("pod-forged");
    std::fs::write(list_dir.path().join("attack.json"), tampered.to_string()).unwrap();
    let bad_list = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(list_dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(list_dir.path().join("bad_list.html"))
        .output()
        .unwrap();
    assert!(!bad_list.status.success());

    let mut forged_extra_ref = serde_json::to_value(&list_rows).unwrap();
    forged_extra_ref[0]["evidence_ids"] = json!(["list-1", "forged-extra"]);
    std::fs::write(
        list_dir.path().join("attack.json"),
        forged_extra_ref.to_string(),
    )
    .unwrap();
    let bad_extra_ref = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(list_dir.path())
        .args(["attack", "--from-saved", "--matrix"])
        .arg(list_dir.path().join("bad_extra_ref.html"))
        .output()
        .unwrap();
    assert!(!bad_extra_ref.status.success());
}

#[test]
fn unlinked_active_executable_avoids_duplicate_key_and_supports_saved_digests() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path());
    let uid = "3b6689a4-c862-46d7-8f4a-a614a0411812";
    db.execute(
        "INSERT INTO processes(process_key,target_id,node_name,host_pid,starttime_ticks,pod_uid,pod_name,container_id,core_input_id,cgroup_path,match_status,detail_file,json_pointer)
         VALUES('88:123','88:123','node-a',88,123,?1,'worker-1','cid-1','core:88:123',?2,'matched','','')",
        params![uid, format!("/kubepods/pod{uid}/worker")],
    )
    .unwrap();
    db.execute(
        "INSERT INTO kernel_code_anomalies(node_name,process_key,host_pid,comm,pod_uid,kind,vma_start,vma_end,perms,backing_path)
         VALUES('node-a','88:123',88,'worker',?1,'UNLINKED_EXEC_ACTIVE','0x400000','0x401000','r-xp','/memfd:worker (deleted)')",
        [uid],
    )
    .unwrap();
    let rows = query(dir.path(), &["--technique", "T1070", "--detail", "--all"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["evidence_ids"],
        json!(["kernel_code_anomalies:1", "88:123"])
    );

    let saved_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        dir.path().join("analysis.db"),
        saved_dir.path().join("analysis.db"),
    )
    .unwrap();
    let attack_bytes = serde_json::to_vec(&rows).unwrap();
    let chains_bytes = b"[]";
    std::fs::write(saved_dir.path().join("attack.json"), &attack_bytes).unwrap();
    std::fs::write(saved_dir.path().join("chains.json"), chains_bytes).unwrap();
    let digests = format!(
        "{},{}",
        hex::encode(Sha256::digest(&attack_bytes)),
        hex::encode(Sha256::digest(chains_bytes))
    );
    let ok = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args([
            "attack",
            "--from-saved",
            "--saved-digests",
            &digests,
            "--matrix",
        ])
        .arg(saved_dir.path().join("ok.html"))
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Historical exports with the duplicated trailing key remain accepted when supplied with valid digests.
    let mut legacy = serde_json::to_value(&rows).unwrap();
    legacy[0]["evidence_ids"] = json!(["kernel_code_anomalies:1", "88:123", "88:123"]);
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    std::fs::write(saved_dir.path().join("attack.json"), &legacy_bytes).unwrap();
    let legacy_digests = format!(
        "{},{}",
        hex::encode(Sha256::digest(&legacy_bytes)),
        hex::encode(Sha256::digest(chains_bytes))
    );
    let legacy_ok = Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "-o"])
        .arg(saved_dir.path())
        .args([
            "attack",
            "--from-saved",
            "--saved-digests",
            &legacy_digests,
            "--matrix",
        ])
        .arg(saved_dir.path().join("legacy_ok.html"))
        .output()
        .unwrap();
    assert!(
        legacy_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&legacy_ok.stderr)
    );
}
