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

#[test]
fn analyze_help_exposes_no_compression_flag() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["analyze", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    assert!(!help.contains("compress"));
}

#[test]
fn show_memory_filters_and_standalone_v12_preserve_sha256() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("analysis.db");
    let db = Connection::open(&db_path).unwrap();
    db.execute_batch(include_str!("../../rrudrok-storage/sql/schema_v12.sql"))
        .unwrap();
    db.execute_batch(
        r#"
        INSERT INTO analysis_runs(run_id,capture_id,started_at,overall_status,boot_id,node_name,view_state,dashboard_view_state,catalog_complete)
        VALUES('r12','cap:00112233445566778899aabb','2026-01-01T00:00:00Z','complete','boot-1','worker-1','complete','complete',1);
        INSERT INTO capture_nodes(node_id,node_name,boot_id)
        VALUES('worker-1','worker-1','boot-1');
        INSERT INTO processes(node_id,process_key,target_id,task_address,host_pid,host_tgid,comm,starttime_ticks,pod_uid,match_status,node_name,detail_file,json_pointer)
        VALUES('worker-1','2200:10','2200:10','0xffff888000010000',2200,2200,'tcpdump',10,'pod-1','matched','worker-1','details/p.json','/0');
        INSERT INTO kernel_socket_entries(node_id,id,socket_lifecycle,sock_address,family,protocol,state,src_ip,src_port,detail_file,json_pointer)
        VALUES('worker-1',1,'live','0xffff888000020000','AF_INET','RAW','CLOSE','0.0.0.0',0,'details/n.json','/0'),
              ('worker-1',2,'live','0xffff888000020100','AF_INET','TCP','LISTEN','0.0.0.0',80,'details/n.json','/1');
        INSERT INTO socket_process_owners(node_id,socket_id,owner_key,sock_address,process_key,host_pid,starttime_ticks,fd,pod_uid,ownership_kind,ownership_status,basis)
        VALUES('worker-1',1,'2200:10:3','0xffff888000020000','2200:10',2200,10,3,'pod-1','fd_table','exclusive','fd_table');
        INSERT INTO kernel_socket_filters(
            node_id,socket_id,sock_address,sk_filter_status,filter_presence,sk_filter_address,bpf_prog_address,
            filter_kind,prog_type,prog_id,prog_tag_hex,jited,jited_len,converted_insn_len,orig_fprog_address,
            orig_insn_len,orig_filter_address,orig_bytecode_byte_len,orig_bytecode_pa,orig_bytecode_source_offset,
            orig_bytecode_hex,orig_bytecode_sha256,bytecode_status,decoded_summary,owner_count,
            primary_process_key,primary_host_pid,primary_fd,primary_pod_uid,interpretation_limit
        ) VALUES
        ('worker-1',1,'0xffff888000020000','observed','attached','0xffff888000030000','0xffff888000040000',
         'classic_cbpf',1,7,'aabbccdd11223344',1,138,28,'0xffff888000050000',
         6,'0xffff888000060000',48,'00000000002f6000',3104576,
         '1500000100005293','deadbeef','complete','[0] jeq #0x5293 jt+0 jf+1',1,
         '2200:10',2200,3,'pod-1','Attached cBPF instructions observed; intent/purpose requires analyst review.'),
        ('worker-1',2,'0xffff888000020100','observed','none',NULL,NULL,
         'none',NULL,NULL,NULL,NULL,NULL,NULL,NULL,
         NULL,NULL,NULL,NULL,NULL,
         NULL,NULL,'not_applicable',NULL,0,
         NULL,NULL,NULL,NULL,'sk_filter pointer is NULL.');
        "#,
    )
    .unwrap();
    drop(db);

    let before = hex::encode(Sha256::digest(std::fs::read(&db_path).unwrap()));
    let attached = success(run(dir.path(), &["--filters", "--presence", "attached"]));
    let rows = attached.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["filter_kind"], "classic_cbpf");
    assert_eq!(rows[0]["orig_insn_len"], 6);
    assert_eq!(rows[0]["orig_bytecode_source_offset"], 3104576);
    let after = hex::encode(Sha256::digest(std::fs::read(&db_path).unwrap()));
    assert_eq!(
        before, after,
        "standalone v12 DB SHA-256 must not change on show"
    );
}
