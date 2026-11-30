use rrudrok_storage::AnalysisReader;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Output};

fn setup(dir: &Path) -> Connection {
    let db = Connection::open(dir.join("analysis.db")).unwrap();
    db.execute_batch(rrudrok_storage::writer::SCHEMA_V1)
        .unwrap();
    db.execute_batch(include_str!("../../rrudrok-storage/sql/core_inventory.sql"))
        .unwrap();
    db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name)
        VALUES('run','now','complete','boot','worker');
        INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
        VALUES('core','run','core','no-such-dump','','128','partial');
        INSERT INTO memory_sources VALUES('core','process_virtual','pod-target','partial','missing tail');
        INSERT INTO memory_regions VALUES('core',1,'fffffffffffffff8',8,64,6,4,'elf_load');
        INSERT INTO memory_extents VALUES('core',1,0,2,'stored',64,x'001b'),('core',1,2,4,'zero',66,NULL),
            ('core',1,6,2,'not_captured',NULL,NULL);
        INSERT INTO processes(process_key,target_id,host_pid,pod_uid,pod_name,pod_namespace,match_status,detail_file,json_pointer)
            VALUES('p','pod-target',32,'uid','app','test','matched','','');").unwrap();
    db
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .current_dir(dir)
        .env_remove("RRUDROK_OUT")
        .args(["show", "memory", "--json"])
        .args(args)
        .output()
        .unwrap()
}

fn success(data: Output) -> Value {
    assert!(
        data.status.success(),
        "{}",
        String::from_utf8_lossy(&data.stderr)
    );
    serde_json::from_slice(&data.stdout).unwrap()
}

#[test]
fn byte_windows_read_only_the_database_and_preserve_gaps_and_zeroes() {
    let dir = tempfile::tempdir().unwrap();
    drop(setup(dir.path()));
    let path = dir.path().join("analysis.db");
    let original = std::fs::read(&path).unwrap();
    let sources = success(run(dir.path(), &["--pod", "test/app", "--pid", "32"]));
    assert_eq!(sources[0]["input_id"], "core");
    assert_eq!(sources[0]["status"], "partial");
    let regions = success(run(dir.path(), &["--input", "core"]));
    assert_eq!(regions[0]["address"], "0xfffffffffffffff8");
    let data = success(run(
        dir.path(),
        &[
            "--input",
            "core",
            "--address",
            "0xfffffffffffffff7",
            "--length",
            "9",
        ],
    ));
    let chunks = data["chunks"].as_array().unwrap();
    assert_eq!(
        chunks
            .iter()
            .map(|r| r["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["outside_indexed_regions", "stored", "zero", "not_captured"]
    );
    assert_eq!(chunks[1]["bytes_hex"], "001b");
    assert_eq!(chunks[2]["bytes_hex"], "00000000");
    assert!(chunks[3]["bytes_hex"].is_null());
    let sub = success(run(
        dir.path(),
        &[
            "--input",
            "core",
            "--region",
            "1",
            "--address",
            "fffffffffffffff9",
            "--length",
            "1",
        ],
    ));
    assert_eq!(sub["chunks"][0]["bytes_hex"], "1b");
    assert_eq!(sub["chunks"][0]["source_offset"], 65);
    assert!(!run(
        dir.path(),
        &[
            "--input",
            "core",
            "--address",
            "ffffffffffffffff",
            "--length",
            "2"
        ]
    )
    .status
    .success());
    assert!(!run(
        dir.path(),
        &["--input", "core", "--address", "0", "--length", "65537"]
    )
    .status
    .success());
    assert_eq!(original, std::fs::read(path).unwrap());
}

#[test]
fn repeated_virtual_addresses_require_an_explicit_region() {
    let dir = tempfile::tempdir().unwrap();
    let db = setup(dir.path());
    db.execute_batch(
        "INSERT INTO memory_regions VALUES('core',4,'fffffffffffffffc',2,0,2,4,'elf_load');
        INSERT INTO memory_extents VALUES('core',4,0,2,'stored',0,x'beef');",
    )
    .unwrap();
    drop(db);
    let reader = AnalysisReader::open(dir.path()).unwrap();
    assert!(reader
        .memory_bytes(None, "core", None, 0xfffffffffffffffc, 2)
        .unwrap_err()
        .to_string()
        .contains("Overlapping"));
    assert_eq!(
        reader
            .memory_bytes(None, "core", Some(4), 0xfffffffffffffffc, 2)
            .unwrap()["chunks"][0]["bytes_hex"],
        "beef"
    );
    assert!(reader.memory_regions(Some("wrong"), "core", 0, 20).is_err());
}

#[test]
fn collector_gaps_and_kernel_fields_retain_their_original_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let db = setup(dir.path());
    db.execute_batch(include_str!(
        "../../rrudrok-storage/sql/kernel_inventory.sql"
    ))
    .unwrap();
    db.execute_batch("INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
        VALUES('manifest','run','manifest','missing.json','',1,'complete');
        INSERT INTO memory_manifest_gaps VALUES('core','manifest',0,'000000000000c000',4096,'read_error','unreadable',5);
        INSERT INTO kernel_field_reads(owner_type,owner_address,member,status,field_address,bit_offset,bit_width,
            value_kind,value_text,inline_bytes,target_type,target_address)
        VALUES('sock','ffffffffabccdef0','sk_filter','observed','ffffffffabccdef8',64,64,
            'pointer','0',x'0000000000000000','sk_filter','0000000000000000');
        INSERT INTO kernel_field_spans VALUES('sock','ffffffffabccdef0','sk_filter',0,'000000000000ab00',12345,8);").unwrap();
    drop(db);
    let gaps = success(run(dir.path(), &["--input", "core", "--gaps"]));
    assert_eq!(gaps[0]["errno"], 5);
    assert_eq!(gaps[0]["origin"], "manifest");
    assert_eq!(gaps[1]["status"], "not_captured");
    let fields = success(run(
        dir.path(),
        &[
            "--fields",
            "--type",
            "sock",
            "--field",
            "sk_filter",
            "--address",
            "ffffffffabccdef0",
        ],
    ));
    assert_eq!(fields[0]["target_address"], "0x0000000000000000");
    assert_eq!(fields[0]["spans"][0]["source_offset"], 12345);
}

#[test]
fn mixed_nodes_cannot_share_an_input_address_or_leak_across_pages() {
    let dir = tempfile::tempdir().unwrap();
    let db = setup(dir.path());
    db.execute_batch("CREATE TABLE capture_nodes(node_id TEXT,node_name TEXT,sub_output_dir TEXT);
        INSERT INTO capture_nodes VALUES('a','worker','nodes/a'),('b','worker','nodes/b');
        CREATE TABLE node_reader_tables(node_id TEXT,table_name TEXT,column_names_json TEXT,source_schema_version INTEGER);").unwrap();
    for table in [
        "processes",
        "inputs",
        "memory_sources",
        "memory_regions",
        "memory_extents",
    ] {
        let cols: Vec<String> = db
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        db.execute_batch(&format!(
            "CREATE TABLE node_local_{table} AS SELECT 'a' AS source_node_id,* FROM {table};
            INSERT INTO node_local_{table} SELECT 'b',* FROM {table};"
        ))
        .unwrap();
        for node in ["a", "b"] {
            db.execute(
                "INSERT INTO node_reader_tables VALUES(?,?,?,2)",
                rusqlite::params![node, table, json!(cols).to_string()],
            )
            .unwrap();
        }
    }
    db.execute_batch("UPDATE node_local_memory_extents SET data=x'beef' WHERE source_node_id='b' AND status='stored'").unwrap();
    drop(db);
    let sources = success(run(dir.path(), &["--limit", "1", "--offset", "1"]));
    assert_eq!(sources[0]["node_id"], "b");
    assert_eq!(sources.as_array().unwrap().len(), 1);
    let reader = AnalysisReader::open(dir.path()).unwrap();
    assert!(reader
        .memory_bytes(None, "core", None, 0xfffffffffffffff8, 2)
        .is_err());
    assert!(reader
        .memory_bytes(Some("worker"), "core", None, 0xfffffffffffffff8, 2)
        .is_err());
    let data = reader
        .memory_bytes(Some("b"), "core", None, 0xfffffffffffffff8, 2)
        .unwrap();
    assert_eq!(data["chunks"][0]["bytes_hex"], "beef");
}

#[test]
fn legacy_result_requests_reanalysis_without_opening_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute_batch(rrudrok_storage::writer::SCHEMA_V1)
        .unwrap();
    let output = run(dir.path(), &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Run analyze"));
}
