use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rrudrok")
}

#[test]
fn case_template_is_valid_and_never_overwrites_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("case.json");
    let output = Command::new(bin()).arg("init").arg(&path).output().unwrap();
    assert!(output.status.success());
    let before = fs::read(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(value["version"], 1);
    assert!(value["nodes"][0]["pod_manifests"].is_array());
    assert!(!Command::new(bin())
        .arg("init")
        .arg(&path)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(before, fs::read(&path).unwrap());
}

#[test]
fn local_selection_resolves_show_and_explicit_path_wins() {
    let dir = tempfile::tempdir().unwrap();
    let result = dir.path().join("result");
    fs::create_dir(&result).unwrap();
    let conn = rusqlite::Connection::open(result.join("analysis.db")).unwrap();
    conn.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT); INSERT INTO meta VALUES('schema_version','4');").unwrap();
    drop(conn);
    let run = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir.path())
            .env_remove("RRUDROK_OUT")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["use", "result"]).status.success());
    assert!(run(&["show", "pods", "--json"]).status.success());
    assert!(!run(&["show", "pods", "-o", "missing"]).status.success());
    assert!(!run(&["use", "missing"]).status.success());
    assert!(run(&["show", "pods", "--json"]).status.success());
}

#[test]
fn case_conflicts_and_unknown_fields_fail_before_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.json");
    fs::write(
        &path,
        r#"{"version":1,"cluster":"a","nodes":[],"clusters":["b"]}"#,
    )
    .unwrap();
    let output = Command::new(bin())
        .current_dir(dir.path())
        .args(["analyze", "--case", "bad.json", "--check-inputs"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown field"));
    assert!(!dir.path().join("result").exists());
    let output = Command::new(bin())
        .args(["analyze", "--case", "bad.json", "--kernel-dump", "other"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
}

#[test]
fn cli_help_commands_work_and_read_memory_exposes_length_alias() {
    for args in [
        &["--help"][..],
        &["analyze", "--help"][..],
        &["show", "--help"][..],
        &["read-memory", "--help"][..],
        &["inspect", "--help"][..],
        &["show", "cases", "--help"][..],
    ] {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let top_help = Command::new(bin()).arg("--help").output().unwrap();
    let top_text = String::from_utf8_lossy(&top_help.stdout);
    assert!(!top_text.contains("\n  inspect "));

    let rm_help = Command::new(bin())
        .args(["read-memory", "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&rm_help.stdout);
    assert!(text.contains("--size"));
    assert!(text.contains("--length"));

    let show_help = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .unwrap();
    let show_text = String::from_utf8_lossy(&show_help.stdout);
    assert!(show_text.contains("between"));
    assert!(show_text.contains("goroutines"));
    assert!(show_text.contains("timeline"));
    for removed in [
        "raw-pointer",
        "memory-reads",
        "\n  artifacts ",
        "\n  diagnostics ",
        "\n  cases ",
    ] {
        assert!(
            !show_text.contains(removed),
            "internal/removed command `{removed}` still present in `show --help`:\n{show_text}"
        );
    }

    let analyze_help = Command::new(bin())
        .args(["analyze", "--help"])
        .output()
        .unwrap();
    let analyze_text = String::from_utf8_lossy(&analyze_help.stdout);
    assert!(analyze_text.contains("--daemon-core"));

    let out = Command::new(bin())
        .args(["show", "pod", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("--section"));
}

#[test]
fn progress_reports_aborted_input_but_respects_json_and_quiet() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid_case.json");
    fs::write(&path, r#"{"version":1,"cluster":"lab","nodes":[]}"#).unwrap();
    for flag in [None, Some("--json"), Some("--quiet")] {
        let mut command = Command::new(bin());
        command.args(["analyze", "--case"]).arg(&path);
        if let Some(flag) = flag {
            command.arg(flag);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.contains("Step 1/4: Validating inputs"),
            flag.is_none()
        );
        assert_eq!(stderr.contains("FAILED"), flag.is_none());
        assert!(output.stdout.is_empty());
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn collect_src_rs_files(crates_dir: &Path, out: &mut Vec<PathBuf>) {
    for crate_entry in fs::read_dir(crates_dir).unwrap() {
        let src_dir = crate_entry.unwrap().path().join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, out);
        }
    }
}

#[test]
fn workspace_sources_use_neutral_forensic_terminology() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir.parent().unwrap();
    let mut rs_files = Vec::new();
    collect_src_rs_files(crates_dir, &mut rs_files);
    assert!(!rs_files.is_empty());

    let banned = ["ATTACK PATH", "COMPROMISED", "DECOY"];
    for path in rs_files {
        let body = fs::read_to_string(&path).unwrap();
        for term in banned {
            assert!(
                !body.contains(term),
                "prohibited verdict label '{}' found in {}",
                term,
                path.display()
            );
        }
    }
}

#[test]
fn show_help_lists_v030_semantic_subcommands() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "--help"])
        .output()
        .expect("run rrudrok show --help");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for sub in ["chains", "secrets", "sessions", "drift", "--all"] {
        assert!(
            text.contains(sub),
            "expected `{sub}` in `rrudrok show --help`, got:\n{text}"
        );
    }
}

#[test]
fn control_socket_old_bundle_has_visible_unavailable_and_json() {
    let d = tempfile::tempdir().unwrap();
    rusqlite::Connection::open(d.path().join("analysis.db"))
        .unwrap()
        .execute_batch("PRAGMA user_version=4")
        .unwrap();
    for extra in [
        vec!["--detail", "--color", "always", "--width", "60"],
        vec!["--json"],
    ] {
        let out = Command::new(bin())
            .args(["show", "control-sockets", "-o"])
            .arg(d.path())
            .args(&extra)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.to_ascii_lowercase().contains("unavailable"));
        assert!(text.contains("raw_not_preserved"));
    }
}

#[test]
fn control_socket_table_escapes_untrusted_terminal_sequences() {
    use rrudrok_core::control_socket::*;
    let d = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
    db.execute_batch(include_str!("../../rrudrok-storage/sql/schema_v5.sql"))
        .unwrap();
    let c = ControlConnection {
        id: "control:test".into(),
        scope: CaptureScope {
            node_name: "node\x1b[31m".into(),
            ..Default::default()
        },
        holders: vec![SocketHolder {
            comm: "process\x1b[32m".into(),
            host_pid: 1,
            ..Default::default()
        }],
        candidate_paths: vec!["/run/custom\x1b[33m.sock".into()],
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&c).unwrap();
    fs::create_dir(d.path().join("records")).unwrap();
    fs::write(d.path().join("records/details.jsonl"), &bytes).unwrap();
    db.execute("INSERT INTO control_socket_connections VALUES ('control:test','control:test','node','records/details.jsonl',0,?1)",[bytes.len()]).unwrap();
    drop(db);
    let output = Command::new(bin())
        .args(["show", "control-sockets", "--color", "never", "-o"])
        .arg(d.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!output.stdout.contains(&27));
}

#[test]
fn host_sharing_commands_expose_old_bundle_limitations() {
    let dir = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute_batch("PRAGMA user_version=5;").unwrap();
    drop(db);
    let mut sections = serde_json::Map::new();
    for kind in ["sharing", "access"] {
        let output = Command::new(bin())
            .args([
                "show",
                "share-host",
                "--kind",
                kind,
                "--out",
                dir.path().to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(data["feature_status"], "unavailable");
        assert!(data["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap().contains("not_preserved")));
        sections.insert(kind.into(), data);
    }
    let output = Command::new(bin())
        .args(["show", "share-host", "--json", "--out"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::Value::Object(sections)
    );
}

#[test]
fn host_access_inspect_explains_chain_and_keeps_json_machine_readable() {
    use rrudrok_core::isolation::{HostAccessRecord, Observed, PathIdentity};
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("records")).unwrap();
    let a = HostAccessRecord {
        id: "host-access:test".into(),
        task_id: "isolation:task:subject".into(),
        fd: Some(7),
        file: Some(0x1000),
        path: Observed::observed(PathIdentity {
            mnt: 0x2000,
            dentry: 0x3000,
        }),
        container_path: Observed::observed("/lab/config".into()),
        host_paths: vec!["/var/lib/lab/config".into()],
        facts: vec!["fd_held".into()],
        reasons: vec!["completed_io_not_observed".into()],
        ..Default::default()
    };
    let data = serde_json::to_vec(&a).unwrap();
    fs::write(d.path().join("records/details.jsonl"), &data).unwrap();
    let db = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
    db.execute_batch(include_str!("../../rrudrok-storage/sql/schema_v6.sql"))
        .unwrap();
    db.execute("INSERT INTO host_accesses(id,scope_id,node_name,capture_id,boot_id,detail_file,byte_offset,byte_length) VALUES('host-access:test','s','n','c','b','records/details.jsonl',0,?1)",[data.len() as i64]).unwrap();
    drop(db);
    let args = [
        "inspect",
        "host-access:test",
        "--out",
        d.path().to_str().unwrap(),
    ];
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Object chain"), "{text}");
    assert!(text.contains("/var/lib/lab/config"));
    assert!(text.contains("completed_io_not_observed"));
    let out = Command::new(bin())
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["file"], 0x1000);
}

#[test]
fn show_help_lists_v070_diff_and_grouped_views() {
    let show_help = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .expect("run rrudrok show --help");
    assert!(show_help.status.success());
    let help_text = String::from_utf8_lossy(&show_help.stdout);
    for needle in [
        "diff",
        "Investigation Stages:",
        "share-host",
        "control-sockets",
        "requests",
        "objects",
        "net",
    ] {
        assert!(
            help_text.contains(needle),
            "expected `{needle}` in `rrudrok show --help`, got:\n{help_text}"
        );
    }

    let checks: &[(&[&str], &[&str])] = &[
        (
            &["show", "share-host", "--help"],
            &["--kind", "sharing", "access"],
        ),
        (&["show", "diff", "--help"], &["--namespace"]),
        (&["show", "chains", "--help"], &["--kind", "--scope"]),
        (
            &["show", "secrets", "--help"],
            &["--kind", "--mismatch-only"],
        ),
        (&["show", "sessions", "--help"], &["--protocol", "--source"]),
        (&["show", "drift", "--help"], &["--kind"]),
        (
            &["show", "net", "--help"],
            &["--protocol", "--external-only"],
        ),
        (
            &["show", "objects", "--help"],
            &["--category", "k8s", "db", "exec"],
        ),
        (&["show", "requests", "--help"], &["--protocol"]),
        (&["show", "timeline", "--help"], &["--kind"]),
    ];
    for (args, expected_flags) in checks {
        let out = Command::new(bin()).args(*args).output().unwrap();
        assert!(out.status.success(), "{args:?} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for flag in *expected_flags {
            assert!(
                stdout.contains(flag),
                "expected `{flag}` in `{args:?}`, got:\n{stdout}"
            );
        }
    }
}

#[test]
fn show_diff_and_orthogonal_filters_work_end_to_end() {
    use rrudrok_storage::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};
    use rusqlite::params;
    use serde_json::json;

    let td = tempfile::tempdir().unwrap();
    let out_dir = td.path().join("res");
    fs::create_dir_all(out_dir.join("records")).unwrap();

    let rec_path = out_dir.join("records/details.jsonl");
    let mut rec_bytes = Vec::new();
    let mut push_rec = |conn: &rusqlite::Connection,
                        rec_id: &str,
                        kind: &str,
                        target_id: &str,
                        val: &serde_json::Value| {
        let off = rec_bytes.len() as i64;
        let line = serde_json::to_vec(val).unwrap();
        let len = line.len() as i64;
        rec_bytes.extend_from_slice(&line);
        rec_bytes.push(b'\n');
        conn.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES (?1, ?2, 'runtime', ?3, 'core:a', 'records/details.jsonl', ?4, ?5, 'deadbeef', 'records/details.jsonl', '/0', 4)",
            params![rec_id, kind, target_id, off, len],
        )
        .unwrap();
    };

    let conn = rusqlite::Connection::open(out_dir.join("analysis.db")).unwrap();
    for s in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
        conn.execute_batch(s).unwrap();
    }
    conn.execute_batch("PRAGMA user_version = 4;").unwrap();
    conn.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-cli', '2026-11-16T00:00:00Z', '2026-11-16T00:00:05Z', 'complete', 'boot-1', 'n1', '6.8.0', '{}', 0, 'details/result.json')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
         VALUES ('n1', 'n1', 'boot-1', '6.8.0', '2026-11-16T00:00:00Z', '2026-11-16T00:00:01Z', 'standard', 0, 2, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('core:a', 'run-cli', 'poddump_core', '/tmp/a.core', '', 100, 'complete')",
        [],
    )
    .unwrap();

    let uid_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1";
    let uid_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2";
    conn.execute(
        "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json)
         VALUES ('n1', ?1, 'report-api-7d4b9-aaa11', 'prod', '10.42.0.10', 'active', 4026532001, 'HIGH', '{}'),
                ('n1', ?2, 'report-api-7d4b9-bbb22', 'prod', '10.42.0.11', 'active', 4026532002, 'HIGH', '{}')",
        params![uid_a, uid_b],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(process_key, target_id, host_pid, ppid, comm, pod_name, pod_namespace, pod_uid, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:100', 't:a', 100, 1, 'report-api', 'report-api-7d4b9-aaa11', 'prod', ?1, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/0', 'n1', 'go'),
                ('k:200', 't:b', 200, 1, 'report-api', 'report-api-7d4b9-bbb22', 'prod', ?2, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/1', 'n1', 'go')",
        params![uid_a, uid_b],
    )
    .unwrap();

    push_rec(
        &conn,
        "rec:cfg:a",
        "go_object",
        "t:a",
        &json!({
            "address": "0xc000100000",
            "type_name": "*main.AppConfig",
            "category": "config",
            "fields": {"AuthBypass": false}
        }),
    );
    push_rec(
        &conn,
        "rec:cfg:b",
        "go_object",
        "t:b",
        &json!({
            "address": "0xc000900000",
            "type_name": "*main.AppConfig",
            "category": "config",
            "fields": {"AuthBypass": true}
        }),
    );
    for (oid, tid, addr, rid) in [
        ("obj:cfg:a", "t:a", 0xc000100000u64, "rec:cfg:a"),
        ("obj:cfg:b", "t:b", 0xc000900000u64, "rec:cfg:b"),
    ] {
        conn.execute(
            "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
             VALUES (?1, 'go', ?2, 'core:a', ?3, '*main.AppConfig', 'go_object', 'recovered', ?4)",
            params![oid, tid, addr.to_be_bytes().as_slice(), rid],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO cross_layer_chains(chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pid, src_comm, dst_node, dst_pod_uid, dst_pod_name, dst_endpoint, data_artifacts_json, correlation_ids_json, payload_summary, confidence, basis_json)
         VALUES ('chain:cri:1', 'single_node', 'cri_exec_chain', 'n1', ?1, 'report-api-7d4b9-bbb22', 200, 'report-api', 'n1', ?1, 'report-api-7d4b9-bbb22', '/run/k3s/containerd/containerd.sock', '[]', '[]', 'CRI ExecSync', 'HIGH', '{\"caller_scope\":\"in_pod_container_mount\",\"exit_code_wire_present\":false}')",
        params![uid_b],
    )
    .unwrap();
    let raw_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJrdWJlcm5ldGVzIn0.RAW_UNMASKED_SIG";
    conn.execute(
        "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_pod_name, jwt_pod_uid, origin_node, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, cross_node_spread, basis_json)
         VALUES ('sec:1', 'k8s_sa_jwt', 'victim-sa', '2222bbbb', ?1, 'victim-auth', 'uid-victim', 'n1', 'uid-victim', 'victim-auth', 1, 1, 0, '{\"holder_mismatch\":true,\"anomaly_code\":\"TOKEN_POD_UID_MISMATCH\"}')",
        params![raw_jwt],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, drift_kind, backing_source, path, unlinked, is_executable)
         VALUES ('drift:sock:1', 'n1', ?1, 'report-api-7d4b9-bbb22', 'prod', 200, 'report-api', 'host_socket_mount', 'kernel_fd', '/host-run/containerd/containerd.sock', 0, 0)",
        params![uid_b],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, detail_file, json_pointer)
         VALUES ('0xsk1', 4026532002, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.11', 44123, '127.0.0.1', 8080, 'details/net.json', '/0'),
                ('0xsk2', 4026532002, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.11', 44124, '1.1.1.1', 443, 'details/net.json', '/1')",
        [],
    )
    .unwrap();
    fs::write(&rec_path, &rec_bytes).unwrap();
    drop(conn);

    let run = |args: &[&str]| {
        let o = Command::new(bin())
            .arg("--color")
            .arg("never")
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "cmd {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    let out_s = out_dir.to_str().unwrap();
    let diff_text = run(&["show", "-o", out_s, "diff"]);
    assert!(diff_text.contains("Pod Comparison"), "{diff_text}");
    assert!(diff_text.contains("AuthBypass"), "{diff_text}");

    let diff_json: serde_json::Value =
        serde_json::from_str(&run(&["--json", "show", "-o", out_s, "diff"])).unwrap();
    assert_eq!(diff_json["mode"], "auto_replicas");
    assert_eq!(diff_json["pairs"].as_array().unwrap().len(), 1);

    let chains_text = run(&["show", "-o", out_s, "chains", "--kind", "cri_exec"]);
    assert!(chains_text.contains("cri_exec_chain"), "{chains_text}");

    let sec_text = run(&["show", "-o", out_s, "secrets", "--mismatch-only"]);
    assert!(sec_text.contains("TOKEN_POD_UID_MISMATCH"), "{sec_text}");
    assert!(
        sec_text.contains(raw_jwt),
        "raw secret must stay unmasked: {sec_text}"
    );

    let drift_text = run(&["show", "-o", out_s, "drift", "--kind", "host_socket_mount"]);
    assert!(drift_text.contains("host_socket_mount"), "{drift_text}");

    let obj_text = run(&["show", "-o", out_s, "objects", "--category", "config"]);
    assert!(obj_text.contains("AppConfig"), "{obj_text}");

    let net_json: serde_json::Value = serde_json::from_str(&run(&[
        "--json",
        "show",
        "-o",
        out_s,
        "net",
        "--external-only",
    ]))
    .unwrap();
    let socks = net_json["sockets"].as_array().unwrap();
    assert_eq!(socks.len(), 1);
    assert_eq!(socks[0]["dst_ip"], "1.1.1.1");
}

#[test]
fn requests_protocol_filter_and_k8s_object_render() {
    use rrudrok_storage::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};
    use rusqlite::params;
    use serde_json::json;

    let td = tempfile::tempdir().unwrap();
    let out_dir = td.path().join("res");
    fs::create_dir_all(out_dir.join("records")).unwrap();

    let rec_path = out_dir.join("records/details.jsonl");
    let mut rec_bytes = Vec::new();
    let mut push_rec = |conn: &rusqlite::Connection,
                        rec_id: &str,
                        kind: &str,
                        target_id: &str,
                        val: &serde_json::Value| {
        let off = rec_bytes.len() as i64;
        let line = serde_json::to_vec(val).unwrap();
        let len = line.len() as i64;
        rec_bytes.extend_from_slice(&line);
        rec_bytes.push(b'\n');
        conn.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES (?1, ?2, 'runtime', ?3, 'core:a', 'records/details.jsonl', ?4, ?5, 'deadbeef', 'records/details.jsonl', '/0', 4)",
            params![rec_id, kind, target_id, off, len],
        )
        .unwrap();
    };

    let conn = rusqlite::Connection::open(out_dir.join("analysis.db")).unwrap();
    for s in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
        conn.execute_batch(s).unwrap();
    }
    conn.execute_batch("PRAGMA user_version = 4;").unwrap();
    conn.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-req', '2026-11-19T00:00:00Z', '2026-11-19T00:00:05Z', 'complete', 'boot-1', 'n1', '6.8.0', '{}', 0, 'details/result.json')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
         VALUES ('n1', 'n1', 'boot-1', '6.8.0', '2026-11-19T00:00:00Z', '2026-11-19T00:00:01Z', 'standard', 0, 1, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('core:a', 'run-req', 'poddump_core', '/tmp/a.core', '', 100, 'complete')",
        [],
    )
    .unwrap();
    let uid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1";
    conn.execute(
        "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json)
         VALUES ('n1', ?1, 'api-gw', 'prod', '10.42.0.10', 'active', 4026532001, 'HIGH', '{}')",
        params![uid],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(process_key, target_id, host_pid, ppid, comm, pod_name, pod_namespace, pod_uid, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:100', 't:a', 100, 1, 'api-gw', 'api-gw', 'prod', ?1, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/0', 'n1', 'go')",
        params![uid],
    )
    .unwrap();
    push_rec(
        &conn,
        "rec:k8s:1",
        "go_k8s_config",
        "t:a",
        &json!({
            "address": "0xc000200000",
            "category": "k8s",
            "host": "https://10.96.0.1:443"
        }),
    );
    conn.execute(
        "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
         VALUES ('obj:k8s:1', 'go', 't:a', 'core:a', ?1, 'k8s.io/client-go/rest.Config', 'go_k8s_config', 'recovered', 'rec:k8s:1')",
        params![0xc000200000u64.to_be_bytes().as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm, protocol, direction, source_kind, fd, local_endpoint, remote_endpoint, method_or_status, path_or_uri, host_header, correlation_ids_json, byte_length, address_or_offset, preview_utf8, preview_hex, basis_json)
         VALUES ('sess:h1', 'n1', ?1, 'api-gw', 'prod', 'k:100', 't:a', 100, 'api-gw', 'http', 'inbound', 'go_http_request', 8, '10.42.0.10:8080', '10.42.0.9:51000', 'GET', '/v1/health', 'api-gw.local', '[]', 64, '0xc000300000', 'GET /v1/health', '474554', '{}'),
                ('sess:h2', 'n1', ?1, 'api-gw', 'prod', 'k:100', 't:a', 100, 'api-gw', 'http2', 'inbound', 'go_http2_stream', 9, '10.42.0.10:8443', '10.42.0.9:51001', 'POST', '/v2/token', 'api-gw.local', '[]', 128, '0xc000400000', 'POST /v2/token', '504f5354', '{}')",
        params![uid],
    )
    .unwrap();
    fs::write(&rec_path, &rec_bytes).unwrap();
    drop(conn);

    let run = |args: &[&str]| {
        let o = Command::new(bin())
            .arg("--color")
            .arg("never")
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "cmd {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    let out_s = out_dir.to_str().unwrap();
    let h1_text = run(&["show", "-o", out_s, "requests", "--protocol", "http1"]);
    assert!(h1_text.contains("Go HTTP/1 Server Requests"), "{h1_text}");
    assert!(h1_text.contains("/v1/health"), "{h1_text}");
    assert!(!h1_text.contains("/v2/token"), "{h1_text}");

    let h2_text = run(&["show", "-o", out_s, "requests", "--protocol", "http2"]);
    assert!(
        h2_text.contains("Typed Runtime Requests (HTTP/1, HTTP/2, gRPC)"),
        "{h2_text}"
    );
    assert!(
        h2_text.contains("PROTOCOL   http2  (go_http2_stream)"),
        "{h2_text}"
    );
    assert!(h2_text.contains("/v2/token"), "{h2_text}");
    assert!(!h2_text.contains("/v1/health"), "{h2_text}");

    let k8s_text = run(&["show", "-o", out_s, "objects", "--category", "k8s"]);
    assert!(k8s_text.contains("rest.Config"), "{k8s_text}");
}

#[test]
fn token_inspect_renders_evidence_without_limits() {
    let d = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
    db.execute_batch(include_str!("../../rrudrok-storage/sql/schema_v7.sql"))
        .unwrap();
    let token = serde_json::json!({"id":"api:token:abc","fingerprint":"abc","claims":{"namespace":"prod","service_account":"reader","audiences":[],"raw_claims":{}},"signature":"not_verified","locations":[{"id":"loc","host_pid":123,"pod_uid":"uid","pod_name":"web","namespace":"prod","source":"process_memory","evidence":[{"input_id":"lime:primary","address":4096,"length":8,"kind":"physical_file_bytes"}],"scope":{"node_name":"n","capture_id":"c","boot_id":"b"}}],"request_ids":[],"findings":[]});
    db.execute(
        "INSERT INTO api_usage_records VALUES('stored','token','n','c','b',?1)",
        [token.to_string()],
    )
    .unwrap();
    drop(db);
    let args = ["inspect", "api:token:abc"];
    let out = Command::new(bin())
        .args(args)
        .args(["--out", d.path().to_str().unwrap(), "--color", "never"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("api:token:abc"), "{text}");
    assert!(text.contains("prod/reader"), "{text}");
    assert!(text.contains("PA 0x1000"), "{text}");
    assert!(!text.contains("Limits"), "{text}");
}

#[test]
fn secrets_filters_join_scoped_api_relations_without_changing_default_shape() {
    use serde_json::{json, Value};
    let dir = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
    for schema in [
        include_str!("../../rrudrok-storage/sql/schema.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v2.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v4.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v7.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    for (id, kind, ns, sa) in [
        ("api:token:a", "k8s_sa_jwt", "prod", "reader"),
        ("api:token:b", "k8s_sa_jwt", "prod", "reader"),
        ("sec:password", "env_secret", "", ""),
    ] {
        db.execute("INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix,jwt_namespace,jwt_service_account) VALUES(?1,?2,?1,'test',?3,?4)",rusqlite::params![id,kind,ns,sa]).unwrap();
    }
    let scope = json!({"node_name":"n1","capture_id":"c1","boot_id":"boot"});
    for (token, pid, pod, ns) in [
        ("a", 10, "web", "prod"),
        ("a", 20, "debug", "prod"),
        ("b", 30, "web", "other"),
    ] {
        let id = format!("api:token:{token}");
        let holder = json!({"id":format!("loc:{pid}"),"scope":scope,"host_pid":pid,"process_key":format!("{pid}:1"),"target_id":format!("target:{pid}"),"pod_uid":format!("uid:{pid}"),"pod_name":pod,"namespace":ns,"source":"go_typed_request","request_ids":[]});
        let t = json!({"id":id,"fingerprint":token,"claims":{"namespace":"prod","service_account":"reader","audiences":[],"raw_claims":{}},"locations":[holder],"signature":"not_verified"});
        db.execute(
            "INSERT INTO api_usage_records VALUES(?1,'token','n1','c1','boot',?2)",
            rusqlite::params![format!("stored:{pid}"), t.to_string()],
        )
        .unwrap();
        db.execute("INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,pod_namespace,host_pid,location_kind) VALUES(?1,'n1',?2,?3,?4,?5,'go_typed_request')",rusqlite::params![id,format!("uid:{pid}"),pod,ns,pid]).unwrap();
        for i in 0..if pid == 10 {
            2
        } else if pid == 20 {
            1
        } else {
            0
        } {
            let r = json!({"id":format!("api:request:{pid}:{i}"),"scope":scope,"holder":holder,"token_id":id,"artifact":{"method":"GET","url":format!("https://kubernetes.default/api/v1/pods?pid={pid}&i={i}"),"source":"go_typed_request","headers":{},"evidence":[],"reasons":[],"response":{"status":403,"headers":{},"body_complete":false,"evidence":[]}},"server_identity":"candidate"});
            db.execute(
                "INSERT INTO api_usage_records VALUES(?1,'request','n1','c1','boot',?2)",
                rusqlite::params![r["id"].as_str().unwrap(), r.to_string()],
            )
            .unwrap();
        }
    }
    let run = |view: &str, args: &[&str]| {
        let o = Command::new(bin())
            .args([
                "show",
                view,
                "--out",
                dir.path().to_str().unwrap(),
                "--color",
                "never",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    let plain: Value = serde_json::from_str(&run("secrets", &["--json", "--all"])).unwrap();
    assert_eq!(plain.as_array().unwrap().len(), 3);
    assert!(plain
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r.get("api_usage").is_none()));
    let detail = run(
        "secrets",
        &[
            "--pod",
            "prod/web",
            "--service-account",
            "prod/reader",
            "--token",
            "api:token:a",
            "--detail",
            "--limit",
            "1",
            "--json",
        ],
    );
    let parsed: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(
        parsed[0]["api_usage"]["total_requests"], 2,
        "secret pagination must not truncate this token's requests"
    );
    assert_eq!(
        parsed[0]["api_usage"]["requests"][0]["holder"]["host_pid"],
        10
    );
    assert_eq!(
        parsed[0]["api_usage"]["requests"][0]["artifact"]["response"]["status"],
        403
    );
    assert_eq!(
        run(
            "lineage",
            &[
                "--pod",
                "prod/web",
                "--service-account",
                "prod/reader",
                "--token",
                "api:token:a",
                "--detail",
                "--limit",
                "1",
                "--json"
            ]
        ),
        detail
    );
    for args in [
        vec!["--pod", "prod/web", "--pid", "20"],
        vec!["--pod", "prod/web", "--token", "api:token:b"],
        vec!["--service-account", "prod/missing"],
        vec!["--kind", "env_secret", "--service-account", "prod/reader"],
        vec!["--pod", "prod/web", "--target-id", "target:20"],
    ] {
        let mut a = args;
        a.push("--json");
        assert_eq!(
            serde_json::from_str::<Value>(&run("secrets", &a)).unwrap(),
            json!([])
        );
    }
    let human = run(
        "secrets",
        &["--token", "api:token:a", "--pod", "prod/web", "--detail"],
    );
    assert!(human.contains("API usage"), "{human}");
    assert!(human.contains("HTTP status   403"), "{human}");
    assert!(!human.contains("Limits"));
    assert!(!human.contains("api:request:20"));
    let namespace: Value =
        serde_json::from_str(&run("secrets", &["--pod", "prod", "--detail", "--json"])).unwrap();
    assert_eq!(
        namespace.as_array().unwrap().len(),
        1,
        "namespace selection uses observed namespace"
    );
    let token_only: Value = serde_json::from_str(&run(
        "secrets",
        &["--token", "api:token:b", "--detail", "--json"],
    ))
    .unwrap();
    assert_eq!(token_only[0]["api_usage"]["total_requests"], 0);
    assert_ne!(token_only[0]["api_usage"]["feature_status"], "unavailable");
    // Old bundles still show credentials, with API availability distinguished from no requests.
    db.execute_batch("DROP TABLE api_usage_records").unwrap();
    let old: Value = serde_json::from_str(&run(
        "secrets",
        &[
            "--token",
            "api:token:a",
            "--service-account",
            "prod/reader",
            "--detail",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(old[0]["api_usage"]["feature_status"], "unavailable");
    let generic: Value = serde_json::from_str(&run(
        "secrets",
        &["--kind", "env_secret", "--detail", "--json"],
    ))
    .unwrap();
    assert_eq!(generic.as_array().unwrap().len(), 1);
    assert!(generic[0].get("api_usage").is_none());
}

#[test]
fn api_usage_command_is_removed_and_secrets_filters_remain_available() {
    let removed = Command::new(bin())
        .args(["show", "api-usage", "--help"])
        .output()
        .unwrap();
    assert!(
        !removed.status.success(),
        "removed command must not remain as an alias"
    );
    assert!(String::from_utf8_lossy(&removed.stderr).contains("unrecognized subcommand"));
    let help = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stdout).contains("api-usage"));
    let secrets = Command::new(bin())
        .args(["show", "secrets", "--help"])
        .output()
        .unwrap();
    assert!(secrets.status.success());
    let text = String::from_utf8(secrets.stdout).unwrap();
    assert!(text.contains("--service-account"));
    assert!(text.contains("--token"));
}

#[test]
fn host_sharing_kind_rejects_removed_command_and_invalid_values() {
    for args in [
        vec!["show", "host-access", "--help"],
        vec!["show", "share-host", "--kind", "all"],
        vec!["show", "share-host", "--kind", "unknown"],
        vec!["show", "share-host", "--kind"],
    ] {
        let output = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    let output = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("host-access"));
}

#[test]
fn host_sharing_combines_filtered_results_with_independent_pagination() {
    use rrudrok_core::{control_socket::CaptureScope, isolation::*};
    use serde_json::{json, Value};
    let dir = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
    for schema in [
        include_str!("../../rrudrok-storage/sql/schema.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v2.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v4.sql"),
        include_str!("../../rrudrok-storage/sql/schema_v6.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    let scope = CaptureScope {
        node_name: "node".into(),
        capture_id: "capture".into(),
        boot_id: "boot".into(),
    };
    let snapshot = IsolationSnapshot {
        scope: scope.clone(),
        feature_status: "available".into(),
        access_status: "partial".into(),
        diagnostics: vec!["fd_scan_budget".into()],
        ..Default::default()
    };
    let mut bytes = Vec::new();
    let mut insert = |table: &str, id: &str, task: &str, pid: i64, pod: &str, value: Value| {
        let data = serde_json::to_vec(&value).unwrap();
        db.execute(&format!("INSERT INTO {table}(id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,detail_file,byte_offset,byte_length) VALUES (?1,'scope','node','capture','boot',?2,?2,?3,?3,?4,?4,'demo','records/details.jsonl',?5,?6)"),rusqlite::params![id,task,pid,pod,bytes.len() as i64,data.len() as i64]).unwrap();
        bytes.extend(data);
        bytes.push(b'\n');
    };
    insert("isolation_scopes", "scope", "", 0, "", json!(snapshot));
    for (pid, pod) in [(10, "app"), (20, "other")] {
        let task = TaskIsolationRecord {
            id: format!("isolation:task:{pid}"),
            scope: scope.clone(),
            host_tid: pid,
            host_tgid: pid,
            pod_uid: Some(pod.into()),
            pod_name: Some(pod.into()),
            namespace: Some("demo".into()),
            ..Default::default()
        };
        insert("isolation_tasks", &task.id, &task.id, pid, pod, json!(task));
        for fd in 4..if pid == 10 { 6 } else { 5 } {
            let access = HostAccessRecord {
                id: format!("host-access:{pid}:{fd}"),
                scope: scope.clone(),
                task_id: task.id.clone(),
                fd: Some(fd),
                host_paths: vec![format!("/host/{pod}/{fd}")],
                ..Default::default()
            };
            insert(
                "host_accesses",
                &access.id,
                &task.id,
                pid,
                pod,
                json!(access),
            );
        }
    }
    fs::create_dir(dir.path().join("records")).unwrap();
    fs::write(dir.path().join("records/details.jsonl"), bytes).unwrap();
    drop(db);
    let run = |args: &[&str], json_output: bool| {
        let mut cmd = Command::new(bin());
        cmd.args(["show", "share-host", "--color", "never", "--out"])
            .arg(dir.path())
            .args(args);
        if json_output {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    for filters in [
        vec![],
        vec!["--pod", "demo/app"],
        vec!["--node", "node", "--pid", "10"],
        vec!["--target-id", "isolation:task:10"],
        vec!["--pod", "demo/missing"],
        vec!["--pod", "demo/app", "--pid", "20"],
        vec!["--limit", "1", "--offset", "1"],
        vec!["--limit", "1", "--all"],
    ] {
        let combined: Value = serde_json::from_str(&run(&filters, true)).unwrap();
        let mut texts = Vec::new();
        for kind in ["sharing", "access"] {
            let mut args = filters.clone();
            args.extend(["--kind", kind]);
            let single: Value = serde_json::from_str(&run(&args, true)).unwrap();
            assert_eq!(combined[kind], single, "{filters:?} {kind}");
            texts.push(run(&args, false));
        }
        assert_eq!(run(&filters, false), format!("{}\n{}", texts[0], texts[1]));
    }
    let scoped: Value = serde_json::from_str(&run(&["--pod", "demo/app"], true)).unwrap();
    assert_eq!(scoped["sharing"]["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(scoped["access"]["accesses"].as_array().unwrap().len(), 2);
    assert_eq!(scoped["sharing"]["feature_status"], "available");
    assert_eq!(scoped["access"]["feature_status"], "partial");
    let paged: Value =
        serde_json::from_str(&run(&["--limit", "1", "--offset", "1"], true)).unwrap();
    assert_eq!(paged["sharing"]["tasks"][0]["host_tid"], 20);
    assert_eq!(paged["access"]["accesses"][0]["fd"], 5);
    let all: Value = serde_json::from_str(&run(&["--limit", "1", "--all"], true)).unwrap();
    assert_eq!(all["sharing"]["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(all["access"]["accesses"].as_array().unwrap().len(), 3);
}

#[test]
fn v100_views_render_code_objects_aead_goroutines_and_node_read_mem() {
    use rrudrok_storage::writer::{
        SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
    };
    use rusqlite::params;
    use serde_json::{json, Value};

    let td = tempfile::tempdir().unwrap();
    let out_dir = td.path().join("single");
    fs::create_dir_all(out_dir.join("records")).unwrap();

    let rec_path = out_dir.join("records/details.jsonl");
    let mut rec_bytes = Vec::new();
    let mut push_rec = |conn: &rusqlite::Connection,
                        rec_id: &str,
                        kind: &str,
                        engine: &str,
                        target_id: &str,
                        val: &Value| {
        let off = rec_bytes.len() as i64;
        let line = serde_json::to_vec(val).unwrap();
        let len = line.len() as i64;
        rec_bytes.extend_from_slice(&line);
        rec_bytes.push(b'\n');
        conn.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES (?1, ?2, ?3, ?4, 'core:a', 'records/details.jsonl', ?5, ?6, 'deadbeef', 'records/details.jsonl', '/0', 8)",
            params![rec_id, kind, engine, target_id, off, len],
        )
        .unwrap();
    };

    let conn = rusqlite::Connection::open(out_dir.join("analysis.db")).unwrap();
    for s in [
        SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
    ] {
        conn.execute_batch(s).unwrap();
    }
    conn.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-v100', '2026-11-18T00:00:00Z', '2026-11-18T00:00:02Z', 'complete', 'boot-v100', 'node-a', '6.8.0', '{}', 0, 'details/result.json')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
         VALUES ('node-a', 'node-a', 'boot-v100', '6.8.0', '2026-11-18T00:00:00Z', '2026-11-18T00:00:01Z', 'standard', 0, 1, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('core:a', 'run-v100', 'poddump_core', '/tmp/enc.core', '', 100, 'complete')",
        [],
    )
    .unwrap();

    let pod_uid = "11111111-1111-1111-1111-111111111111";
    conn.execute(
        "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json)
         VALUES ('node-a', ?1, 'enc-pod', 'default', '10.42.0.20', 'active', 4026532010, 'HIGH', '{}')",
        params![pod_uid],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(process_key, target_id, host_pid, ppid, comm, pod_name, pod_namespace, pod_uid, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('300:100', 'target:300', 300, 1, 'aes_encryptor', 'enc-pod', 'default', ?1, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/0', 'node-a', 'go')",
        params![pod_uid],
    )
    .unwrap();

    // 1. Code unit + representations (pseudocode, control_flow, disassembly) with dialect & DWARF/line metadata.
    let unit_id = "unit:main.holdState";
    push_rec(
        &conn,
        unit_id,
        "function",
        "code",
        "target:300",
        &json!({"function": {"name": "main.holdState", "source_file": "/app/main.go", "source_line": 42, "dialect": "go"}}),
    );
    push_rec(
        &conn,
        "rec:code:pseudo",
        "pseudocode",
        "code",
        "target:300",
        &json!({
            "mode": "go_abi_register",
            "status": {"complete": true, "issues": []},
            "text": "func main.holdState(state *main.EncryptionState) {\n  _ = state.HoldReader.Read(buf[:])\n}",
            "literals": [{"address": "0x4a1000", "text": "AES-256-GCM"}],
        }),
    );
    push_rec(
        &conn,
        "rec:code:cfg",
        "control_flow",
        "code",
        "target:300",
        &json!({
            "blocks": [{"id": 0}],
            "edges": [{"from": 0, "to": 1}],
            "calls": [{"call_site": "0x401020", "target_name": "os.(*File).Read"}],
            "cfg_closed": true,
        }),
    );
    push_rec(
        &conn,
        "rec:code:dis",
        "disassembly",
        "code",
        "target:300",
        &json!({"text": "0x401000: mov rax, rdi\n0x401003: ret"}),
    );
    conn.execute(
        "INSERT INTO code_units(unit_id, engine, target_id, input_id, module_id, name, kind, record_id, source_file, source_line, dialect)
         VALUES (?1, 'go', 'target:300', 'core:a', 'main', 'main.holdState', 'function', ?1, '/app/main.go', 42, 'go')",
        params![unit_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_ranges(unit_id, ordinal, address_space, start_addr, end_addr)
         VALUES (?1, 0, 'process_virtual', ?2, ?3)",
        params![
            unit_id,
            0x401000u64.to_be_bytes().as_slice(),
            0x401080u64.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
    for (rid, rkind, rec_id) in [
        ("rep:pseudo", "pseudocode", "rec:code:pseudo"),
        ("rep:cfg", "control_flow", "rec:code:cfg"),
        ("rep:dis", "disassembly", "rec:code:dis"),
    ] {
        conn.execute(
            "INSERT INTO code_representations(representation_id, unit_id, kind, producer, producer_version, status, record_id)
             VALUES (?1, ?2, ?3, 'rrudrok', '1.0.0', 'complete', ?4)",
            params![rid, unit_id, rkind, rec_id],
        )
        .unwrap();
    }

    // 2. Global .bss runtime_object + runtime_roots + runtime_resource_bindings.
    push_rec(
        &conn,
        "obj:held:1",
        "go_object",
        "go",
        "target:300",
        &json!({
            "address": "0xc0000b0000",
            "type_name": "*main.EncryptionState",
            "category": "crypto",
            "semantic_summary": "AES-256-GCM encryption state retained in global main.heldState",
            "fields": {"Algorithm": "AES-256-GCM", "FilesEncrypted": 4}
        }),
    );
    push_rec(
        &conn,
        "rec:root:bss",
        "go_root",
        "go",
        "target:300",
        &json!({"symbol_name": "main.heldState", "section_name": ".bss"}),
    );
    push_rec(
        &conn,
        "rec:bind:pipe",
        "runtime_resource_binding",
        "storage",
        "target:300",
        &json!({"fd": 5, "kind": "go_os_file_pipe"}),
    );
    conn.execute(
        "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
         VALUES ('obj:held:1', 'go', 'target:300', 'core:a', ?1, '*main.EncryptionState', 'go_value', 'observed', 'obj:held:1')",
        params![0xc0000b0000u64.to_be_bytes().as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runtime_roots(root_id, engine, target_id, input_id, kind, slot_address, value_address, func_name, status, record_id, root_kind, symbol_name, section_name, target_object_id, type_name)
         VALUES ('root:bss:1', 'go', 'target:300', 'core:a', 'go_global', ?1, ?2, 'main.heldState', 'resolved', 'rec:root:bss', 'go_global_var', 'main.heldState', '.bss', 'obj:held:1', '*main.EncryptionState')",
        params![
            0x560100u64.to_be_bytes().as_slice(),
            0xc0000b0000u64.to_be_bytes().as_slice()
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runtime_resource_bindings(binding_id, engine, target_id, process_key, resource_id, fd_number, binding_kind, status, confidence, reason, object_id, record_id)
         VALUES ('bind:pipe:1', 'go', 'target:300', '300:100', NULL, 5, 'go_os_file_pipe', 'matched', 'HIGH', 'EncryptionState.HoldReader->Sysfd', 'obj:held:1', 'rec:bind:pipe')",
        [],
    )
    .unwrap();

    // 3. Container drift file with tag-verified AEAD decryption.
    let dbasis = json!({
        "cipher": "AES-256-GCM",
        "layout": "nonce12+ct+tag16",
        "nonce_hex": "00112233445566778899aabb",
        "key_label": "go_global:main.heldState.Key",
        "key_sha256_prefix": "a1b2c3d4e5f6",
        "key_owner_pod_uid": pod_uid,
    });
    conn.execute(
        "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, drift_kind, backing_source, path, unlinked, is_executable, decrypted_status, decrypted_preview_utf8, decrypted_preview_hex, decrypted_basis_json)
         VALUES ('drift:enc:1', 'node-a', ?1, 'enc-pod', 'default', 300, 'aes_encryptor', 'writable_container_artifact', 'kernel_page_cache', '/var/log/auth.log.enc', 0, 0, 'tag_verified', 'recovered-log-line', '7265636f7665726564', ?2)",
        params![pod_uid, dbasis.to_string()],
    )
    .unwrap();

    // 4. AEAD session buffer + cross_node_peer_key.
    let sbasis = json!({
        "tag_verified": true,
        "cipher": "AES-256-GCM",
        "layout": "nonce12+ct+tag16",
        "nonce_hex": "aabbccddeeff001122334455",
        "key_label": "go_global:main.activeSend.Key",
        "key_sha256_prefix": "fedcba987654",
        "key_owner_pod_uid": "22222222-2222-2222-2222-222222222222",
        "cross_node_peer_key": true,
        "frame_source": "ReceiveState.Frame",
    });
    conn.execute(
        "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm, protocol, direction, source_kind, fd, sock_address, local_endpoint, remote_endpoint, byte_length, preview_utf8, preview_hex, basis_json)
         VALUES ('sess:aead:1', 'node-a', ?1, 'enc-pod', 'default', '300:100', 'target:300', 300, 'aes_encryptor', 'aead', 'cross_node', 'aead_runtime_frame', 6, '0xffff888012340000', '10.42.0.20:5000', '10.42.1.30:5001', 17, 'cross-node-secret', '63726f7373', ?2)",
        params![pod_uid, sbasis.to_string()],
    )
    .unwrap();

    // 5. Goroutine for query filtering.
    conn.execute(
        "INSERT INTO goroutines(target_id, goid, g_address, status_label, waitreason, top_func_name, top_pc, frame_count, detail_file, json_pointer)
         VALUES ('target:300', '1', '0xc0000061c0', 'Gwaiting', 'pipe read', 'main.holdState', '0x401000', 1, 'runtime-state.json', '/goroutines/0')",
        [],
    )
    .unwrap();

    fs::write(&rec_path, &rec_bytes).unwrap();
    drop(conn);

    let run = |args: &[&str]| -> String {
        let o = Command::new(bin())
            .arg("--color")
            .arg("never")
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "cmd {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let out_s = out_dir.to_str().unwrap();

    // Verify show code --detail & inspect <unit_id>
    let code_text = run(&["show", "-o", out_s, "code", "--detail"]);
    assert!(code_text.contains("DIALECT"), "{code_text}");
    assert!(code_text.contains("SOURCE"), "{code_text}");
    assert!(code_text.contains("/app/main.go:42"), "{code_text}");
    assert!(code_text.contains("[PSEUDOCODE]"), "{code_text}");
    assert!(code_text.contains("[CONTROL FLOW]"), "{code_text}");
    assert!(code_text.contains("[DISASSEMBLY]"), "{code_text}");

    for target in [unit_id, "main.holdState"] {
        let inspect_text = run(&["inspect", "-o", out_s, target]);
        assert!(inspect_text.contains("CODE UNIT"), "{inspect_text}");
        assert!(inspect_text.contains("[PSEUDOCODE]"), "{inspect_text}");
        assert!(inspect_text.contains("[CONTROL FLOW]"), "{inspect_text}");
        assert!(inspect_text.contains("[DISASSEMBLY]"), "{inspect_text}");
    }
    let inspect_json: Value =
        serde_json::from_str(&run(&["--json", "inspect", "-o", out_s, unit_id])).unwrap();
    assert_eq!(inspect_json.as_array().unwrap().len(), 1);
    assert_eq!(inspect_json[0]["dialect"], "go");

    let obj_inspect_json: Value =
        serde_json::from_str(&run(&["--json", "inspect", "-o", out_s, "obj:held:1"])).unwrap();
    let obj_arr = obj_inspect_json.as_array().unwrap();
    assert_eq!(obj_arr.len(), 1);
    assert!(
        !obj_arr[0]["roots"].as_array().unwrap().is_empty(),
        "{obj_inspect_json}"
    );
    assert!(
        !obj_arr[0]["resource_bindings"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{obj_inspect_json}"
    );

    // Verify show objects --detail renders ROOT_AND_BINDING + ROOT + BINDING
    let obj_text = run(&["show", "-o", out_s, "objects", "--detail"]);
    assert!(obj_text.contains("ROOT_AND_BINDING"), "{obj_text}");
    assert!(
        obj_text.contains("global:main.heldState (.bss)"),
        "{obj_text}"
    );
    assert!(obj_text.contains("fd=5"), "{obj_text}");
    assert!(obj_text.contains("ROOT "), "{obj_text}");
    assert!(obj_text.contains("BINDING "), "{obj_text}");

    // Verify show drift (brief + --detail) renders AEAD DECRYPT + DECRYPTED FILE DATA
    for drift_args in [
        vec!["show", "-o", out_s, "drift"],
        vec!["show", "-o", out_s, "drift", "--detail"],
    ] {
        let drift_text = run(&drift_args);
        assert!(drift_text.contains("AEAD DECRYPT"), "{drift_text}");
        assert!(
            drift_text.contains("tag=VERIFIED (128-bit)"),
            "{drift_text}"
        );
        assert!(drift_text.contains("DECRYPTED FILE DATA"), "{drift_text}");
        assert!(drift_text.contains("recovered-log-line"), "{drift_text}");
    }

    // Verify show sessions --protocol aead
    let sess_text = run(&["show", "-o", out_s, "sessions", "--protocol", "aead"]);
    assert!(sess_text.contains("sock=0xffff888012340000"), "{sess_text}");
    assert!(sess_text.contains("AEAD DECRYPT"), "{sess_text}");
    assert!(sess_text.contains("KEY SCOPE"), "{sess_text}");
    assert!(sess_text.contains("cross_node=true"), "{sess_text}");
    assert!(sess_text.contains("DECRYPTED AEAD DATA"), "{sess_text}");
    assert!(sess_text.contains("cross-node-secret"), "{sess_text}");

    // Verify show goroutines <query>
    let go_text = run(&["show", "-o", out_s, "goroutines", "holdState"]);
    assert!(go_text.contains("QUERY"), "{go_text}");
    assert!(go_text.contains("main.holdState"), "{go_text}");

    // 6. Multi-node read-memory --node resolution & unknown node error.
    let cluster_dir = td.path().join("cluster");
    let node_a_dir = cluster_dir.join("nodes/node-a");
    let node_b_dir = cluster_dir.join("nodes/node-b");
    fs::create_dir_all(&node_a_dir).unwrap();
    fs::create_dir_all(&node_b_dir).unwrap();
    for (sub_dir, name, input_path) in [
        (
            &node_a_dir,
            "node-a",
            cluster_dir.join("marker_node_a.lime"),
        ),
        (
            &node_b_dir,
            "node-b",
            cluster_dir.join("marker_node_b.lime"),
        ),
    ] {
        let c = rusqlite::Connection::open(sub_dir.join("analysis.db")).unwrap();
        for s in [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
        ] {
            c.execute_batch(s).unwrap();
        }
        c.execute(
            "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
             VALUES (?1, '2026-11-18T00:00:00Z', '2026-11-18T00:00:01Z', 'complete', 'boot', ?2, '6.8.0', '{}', 0, 'summary.json')",
            params![format!("run-{name}"), name],
        )
        .unwrap();
        c.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
             VALUES (?1, ?2, 'kernel_lime', ?3, '', 0, 'complete')",
            params![
                format!("lime:{name}"),
                format!("run-{name}"),
                input_path.to_str().unwrap()
            ],
        )
        .unwrap();
    }
    let croot = rusqlite::Connection::open(cluster_dir.join("analysis.db")).unwrap();
    for s in [
        SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
    ] {
        croot.execute_batch(s).unwrap();
    }
    croot
        .execute(
            "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
             VALUES ('node-a', 'node-a', 'b1', '6.8.0', '2026-11-18T00:00:00Z', '2026-11-18T00:00:01Z', 'standard', 0, 0, 'nodes/node-a'),
                    ('node-b', 'node-b', 'b2', '6.8.0', '2026-11-18T00:00:00Z', '2026-11-18T00:00:01Z', 'standard', 0, 0, 'nodes/node-b')",
            [],
        )
        .unwrap();
    drop(croot);

    let cluster_s = cluster_dir.to_str().unwrap();
    let missing_out = Command::new(bin())
        .args([
            "read-memory",
            "-o",
            cluster_s,
            "--node",
            "missing-node",
            "--input-id",
            "lime:node-a",
            "--space",
            "physical",
            "--address",
            "0x1000",
            "--size",
            "16",
        ])
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
    let missing_err = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_err.contains("missing-node") && missing_err.contains("not found in cluster"),
        "{missing_err}"
    );

    let node_a_out = Command::new(bin())
        .args([
            "read-memory",
            "-o",
            cluster_s,
            "--node",
            "node-a",
            "--input-id",
            "lime:node-a",
            "--space",
            "physical",
            "--address",
            "0x1000",
            "--size",
            "16",
        ])
        .output()
        .unwrap();
    assert!(!node_a_out.status.success());
    let node_a_err = String::from_utf8_lossy(&node_a_out.stderr);
    assert!(
        node_a_err.contains("marker_node_a.lime"),
        "expected read-memory --node node-a to route to node-a DB input, got: {node_a_err}"
    );
}
