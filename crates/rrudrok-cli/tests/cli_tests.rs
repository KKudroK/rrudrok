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
        &["inspect", "--help"][..],
        &["read-memory", "--help"][..],
    ] {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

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
    assert!(show_text.contains("cases"));

    let analyze_help = Command::new(bin())
        .args(["analyze", "--help"])
        .output()
        .unwrap();
    let analyze_text = String::from_utf8_lossy(&analyze_help.stdout);
    assert!(analyze_text.contains("--daemon-core"));

    for args in [
        &["show", "cases", "--help"][..],
        &["show", "pod", "--help"][..],
    ] {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert!(out.status.success(), "{:?} failed", args);
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("--section"));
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
    for view in ["share-host", "host-access"] {
        let output = Command::new(bin())
            .args([
                "show",
                view,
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
    }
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
