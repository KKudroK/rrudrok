use rrudrok_core::elf_core::PodManifestLoaded;
use rrudrok_kernel::network::SocketQueuePayloadRecord;
use rrudrok_kernel::processes::ProcessRecord;
use rrudrok_kernel::slab::PodPathHint;
use rrudrok_storage::net::{
    format_capture_timestamp, normalize_ip, normalize_pod_uid, normalize_tcp_state, parse_pod_path,
};
use rrudrok_storage::pod_inventory::{
    derive_intra_node_relations, populate_pod_inventory_and_backfill,
};
use rrudrok_storage::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};
use rrudrok_storage::{
    correlate_nodes, AnalysisReader, ConntrackRow, NodeNetworkEvidence, PodRow, QueryFilter,
    SocketRow, TimewaitRow,
};
use rusqlite::{params, Connection};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rrudrok_test_{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_initialized_v4_db(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(SCHEMA_V2).unwrap();
    conn.execute_batch(SCHEMA_V4).unwrap();
    conn.execute_batch("PRAGMA user_version = 4;").unwrap();
    conn
}

fn store_fixture_views(dir: &std::path::Path, comparisons: bool) {
    use rrudrok_storage::writer::{SCHEMA_V10, SCHEMA_V9};
    let mut db = Connection::open(dir.join("analysis.db")).unwrap();
    db.execute_batch(SCHEMA_V9).unwrap();
    if comparisons {
        db.execute_batch(SCHEMA_V10).unwrap();
        db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status) SELECT 'fixture','0','complete' WHERE NOT EXISTS(SELECT 1 FROM analysis_runs)").unwrap();
    }
    rrudrok_storage::materialize_schema_v9_views(dir, &mut db).unwrap();
    if comparisons {
        rrudrok_storage::attack::materialize_attack_results(dir, &mut db, &[]).unwrap();
    }
}

#[test]
fn code_query_loads_primary_rust_source_without_changing_native_or_go_details() {
    let td = TestDir::new("rust_source_query");
    let conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    conn.execute_batch("INSERT INTO analysis_runs VALUES ('run','0','1','complete','boot','node','6.8','{}',0,'summary.json');
        INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
        VALUES ('core','run','core','core','unused',0,'complete');").unwrap();
    let rust = json!({"text":"pub unsafe fn recovered() -> u64 { 7 }","primary":true,"language":"rust","status":{"complete":true}});
    let native = json!({"text":"native_entry() { return 7; }"});
    for (id, kind, payload) in [
        ("rust_entry", "rust_like", &rust),
        ("native_entry", "pseudocode", &native),
        ("go_entry", "pseudocode", &native),
    ] {
        let bytes = serde_json::to_vec(payload).unwrap();
        fs::write(td.path.join(format!("{id}.json")), &bytes).unwrap();
        conn.execute("INSERT INTO record_refs(record_id,kind,engine,target_id,path,byte_offset,byte_length,sha256)
            VALUES (?1,?2,'runtime',?1,?3,0,?4,'unused')",params![id,kind,format!("{id}.json"),bytes.len() as i64]).unwrap();
        conn.execute("INSERT INTO code_units(unit_id,engine,target_id,input_id,module_id,name,kind,record_id)
            VALUES (?1,'runtime',?1,'core','main',?1,'function',?1)",params![id]).unwrap();
        conn.execute("INSERT INTO code_representations(representation_id,unit_id,kind,producer,producer_version,status,record_id)
            VALUES (?1,?1,?2,'test','1','complete',?1)",params![id,kind]).unwrap();
    }
    drop(conn);
    let reader = AnalysisReader::open(&td.path).unwrap();
    for id in ["rust_entry", "native_entry", "go_entry"] {
        let rows = reader
            .code(&QueryFilter {
                query: Some(id.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rows.len(), 1);
        if id == "rust_entry" {
            assert_eq!(
                rows[0].detail.as_ref().unwrap()["rust_like"]["text"],
                rust["text"]
            );
        } else {
            assert!(rows[0].detail.is_none());
        }
    }
    assert!(reader
        .code(&QueryFilter::default())
        .unwrap()
        .iter()
        .all(|r| r.detail.is_none()));
}

#[test]
fn typed_request_view_paginates_separately_from_plaintext_buffers() {
    let td = TestDir::new("typed_requests");
    let conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    conn.execute_batch("INSERT INTO analysis_runs VALUES ('run','0','1','partial','boot','node','6.8','{}',0,'summary.json');
        INSERT INTO session_buffers(session_id,node_name,pod_name,host_pid,protocol,source_kind,path_or_uri) VALUES
        ('a','node','server',10,'http','core_rw_buffer','/raw'),
        ('b','node','server',10,'http','go_http_request','/first'),
        ('c','node','server',10,'http','go_http_request','/second');").unwrap();
    drop(conn);
    let reader = AnalysisReader::open(&td.path).unwrap();
    let counts = reader.summary().unwrap().counts;
    assert_eq!(counts.runtime_requests, 2);
    assert_eq!(counts.session_buffers, 1);
    let rows = reader
        .requests(&QueryFilter {
            limit: 1,
            offset: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].path_or_uri.as_deref(), Some("/second"));
    assert_eq!(reader.sessions(&QueryFilter::default()).unwrap().len(), 1);
    assert!(reader
        .requests(&QueryFilter {
            pid: Some(99),
            ..Default::default()
        })
        .unwrap()
        .is_empty());
}

#[test]
fn timeline_preserves_numeric_times_and_keeps_dead_task_addresses_undated() {
    let td = TestDir::new("timeline_domains");
    let conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    conn.execute_batch("INSERT INTO analysis_runs VALUES ('run','2026-11-15T00:00:00Z','2026-11-15T00:00:01Z','partial','boot-a','node-a','6.18','{}',0,'summary.json');
        INSERT INTO capture_nodes(node_id,node_name,boot_id,capture_started_utc,capture_finished_utc) VALUES ('node-a','node-a','boot-a','12000000000','13000000000');
        INSERT INTO processes(process_key,target_id,host_pid,comm,starttime_ticks,match_status,detail_file,json_pointer,node_name)
        VALUES ('p10','core10',10,'later',1000,'matched','details.json','/0','node-a'),
               ('p9','core9',9,'earlier',900,'matched','details.json','/1','node-a'),
               ('p1',NULL,1,'kernel',1,'kernel_only','details.json','/2','node-a');
        INSERT INTO slab_dead_tasks(node_name,task_address,host_pid,comm,state,exit_code,pod_uid,pod_name)
        VALUES ('node-a','0xffff888000123000',20,'exited','dead',0,'uid-gone','gone');").unwrap();
    drop(conn);
    store_fixture_views(&td.path, false);
    let reader = AnalysisReader::open(&td.path).unwrap();
    let counts = reader.summary().unwrap().counts;
    assert_eq!(
        (counts.core_processes, counts.kernel_only_processes),
        (2, 1)
    );
    let rows = reader
        .timeline(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    let starts: Vec<_> = rows
        .iter()
        .filter(|r| r.kind == "process_start")
        .map(|r| r.timestamp_raw.as_str())
        .collect();
    assert_eq!(starts, vec!["9000000000", "10000000000"]);
    let capture = rows.iter().find(|r| r.kind == "capture_start").unwrap();
    assert_eq!(capture.timestamp_raw, "12000000000");
    let dead = rows.iter().find(|r| r.kind == "slab_dead_task").unwrap();
    assert_eq!(dead.clock_domain, "UNKNOWN_TIME");
    assert!(dead.timestamp_raw.is_empty());
    assert!(dead.summary.contains("0xffff888000123000"));
    let mut conn = Connection::open(td.path.join("analysis.db")).unwrap();
    conn.execute("INSERT INTO pod_inventory(node_name,pod_uid,state,confidence,basis_json) VALUES ('node-a','path-only-pod','dead','LOW','{}')", []).unwrap();
    let residual_filter = QueryFilter {
        query: Some("pod_residual".into()),
        ..Default::default()
    };
    assert!(reader.timeline(&residual_filter).unwrap().is_empty());
    rrudrok_storage::materialize_schema_v9_views(&td.path, &mut conn).unwrap();
    let residuals = reader
        .timeline(&QueryFilter {
            query: Some("pod_residual".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(residuals.len(), 1);
    assert_eq!(residuals[0].clock_domain, "UNKNOWN_TIME");
    assert!(residuals[0].summary.contains("confidence=LOW"));
    assert!(reader
        .timeline(&QueryFilter {
            pid: Some(10),
            query: Some("pod_residual".into()),
            ..Default::default()
        })
        .unwrap()
        .is_empty());
    assert!(reader
        .timeline(&QueryFilter {
            node: Some("node-b".into()),
            all: true,
            ..Default::default()
        })
        .unwrap()
        .is_empty());

    // SLAB dead process & diverged thread start_boottime_ns appear in KERN_BOOT_NS
    conn.execute_batch(
        "INSERT INTO processes(process_key,target_id,host_pid,comm,starttime_ticks,pod_uid,pod_name,match_status,detail_file,json_pointer,node_name)
         VALUES ('p3174','core3174',3174,'kworker/u4:2',1050,'pod-t','tampered','matched','details.json','/3','node-a');
         INSERT INTO slab_dead_tasks(node_name,task_address,host_pid,host_tgid,comm,state,exit_code,start_boottime_ns,pod_uid,pod_name)
         VALUES ('node-a','0xffff888000200000',3203,3203,'crictl','dead',0,10800000000,NULL,NULL),
                ('node-a','0xffff888000201000',3185,3174,'memfd:stage2','dead',0,10600000000,'pod-t','tampered'),
                ('node-a','0xffff888000202000',3186,3174,'memfd:stage2','dead',0,10610000000,'pod-t','tampered');",
    )
    .unwrap();
    rrudrok_storage::materialize_schema_v9_views(&td.path, &mut conn).unwrap();
    let exited_rows = reader
        .timeline(&QueryFilter {
            kind: Some("exited".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(exited_rows.len(), 2, "{exited_rows:?}");
    assert_eq!(exited_rows[0].kind, "exited_threads_start");
    assert_eq!(exited_rows[0].timestamp_raw, "10600000000");
    assert!(exited_rows[0].summary.contains("2 threads"));
    assert!(exited_rows[0]
        .summary
        .contains("live leader comm=kworker/u4:2"));
    assert_eq!(exited_rows[1].kind, "exited_proc_start");
    assert_eq!(exited_rows[1].timestamp_raw, "10800000000");
}

#[test]
fn schema_v4_all_writer_and_reader_statements_prepare_cleanly() {
    let td = TestDir::new("schema_prepare");
    let conn = open_initialized_v4_db(&td.path.join("analysis.db"));

    let stmts = [
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        "INSERT INTO engine_runs(engine_name, run_id, status, started_at, ended_at, error_count, warning_count, detail_manifest_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        "INSERT OR REPLACE INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        "INSERT OR REPLACE INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, container_id, container_name, cgroup_path, core_input_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
        "INSERT OR IGNORE INTO process_sections(process_key, section, engine, record_id, status) VALUES (?1,?2,?3,?4,?5)",
        "INSERT INTO kernel_fds(process_key, host_pid, fd, file_address, kind, path, inode_address, inode_number, sk_address, filesystem_magic, unlinked, superblock_address, mapping_address, detail_file, json_pointer, binding_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        "INSERT INTO kernel_sockets(sock_address, file_address, inode_number, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        "INSERT OR IGNORE INTO socket_owners(socket_id, host_pid) VALUES (?1,?2)",
        "INSERT OR REPLACE INTO kernel_socket_states(sock_address, file_address, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, receive_unread_bytes, send_not_sent_bytes, send_unacknowledged_bytes, peer_receive_window_bytes, queued_bytes, copied_seq, rcv_nxt, write_seq, snd_nxt, snd_una, snd_wnd, packets_out, payload_recovered_bytes, payload_status, payload_preview_utf8, payload_preview_hex, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
        "INSERT INTO kernel_timewait_sockets(sk_address, family, state, src_ip, src_port, dst_ip, dst_port, netns_address, netns_inum, tw_substate, tw_rcv_nxt, tw_snd_nxt, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        "INSERT INTO kernel_conntrack(sock_address, file_address, ct_address, netns_address, zone, status_bits, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, owner_pids_json, peer_sk_addresses_json, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
        "INSERT INTO kernel_arp_neighbors(neighbour_address, ip_address, mac_address, nud_state, interface, net_device_address, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        "INSERT INTO kernel_threads(process_key, tid, task_address, comm, rip, rsp, rbp, source, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        "INSERT INTO kernel_thread_activities(process_key, tid, task_address, syscall_name, syscall_status, saved_rip, saved_rsp, vma_path, vma_perms, is_anonymous_exec, exe_path, exe_unlinked, backing_status, target_fd, target_file_address, source, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        "INSERT INTO kernel_syscall_buffers(process_key, tid, fd, current_file_address, argument, role, buffer_va, requested_bytes, recovered_bytes, source, preview_utf8, preview_hex, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        "INSERT INTO kernel_files_dcache(file_id, path, inode_address, inode_number, size_bytes, cached_pages, cached_bytes, status, detail_file, line_number, byte_offset, byte_length) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        "INSERT OR IGNORE INTO file_records(file_id, record_id) VALUES (?1,?2)",
        "INSERT INTO printk_events(seq, ts_nsec, level, facility, caller, message, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        "INSERT OR IGNORE INTO slab_dead_tasks(node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns, parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        "INSERT OR IGNORE INTO slab_namespaces(node_name, nsproxy_address, nodename, netns_inum, mntns_inum, status, live_owners_json) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        "INSERT OR IGNORE INTO vfs_residual_files(node_name, inode_address, inode_number, fs_kind, path, nlink, unlinked, size_bytes, cached_pages, is_elf, vfs_state, preview) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        "INSERT OR REPLACE INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, pause_pid, netns_inum, mntns_inum, live_proc_count, dead_slab_count, target_dump_count, death_cause, confidence, basis_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        "INSERT OR REPLACE INTO horizontal_relations(relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint, dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip, observed_clock_domain, observed_at, confidence, basis_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        "INSERT OR REPLACE INTO code_units(unit_id, engine, target_id, input_id, module_id, name, kind, record_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        "INSERT OR REPLACE INTO code_ranges(unit_id, ordinal, address_space, start_addr, end_addr) VALUES (?1,0,'virtual',?2,?3)",
        "INSERT OR REPLACE INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        "INSERT INTO kernel_vmas(node_name, process_key, host_pid, start_va, end_va, flags, perms, file_path, inode_address, unlinked, is_anon_exec) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        "INSERT INTO kernel_code_anomalies(node_name, process_key, host_pid, comm, pod_uid, kind, vma_start, vma_end, perms, backing_path, modified_pages, preview_hex, detail_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        "INSERT INTO kernel_tty_buffers(node_name, tty_address, tty_name, driver_name, index_num, pgrp_pid, session_pid, owner_pids_json, pod_uid, source, read_buf_utf8, echo_buf_utf8, flip_active_utf8, flip_free_residual_utf8, recovered_bytes) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        "INSERT INTO carved_artifacts(node_name, kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, address_or_path, text_preview, detail_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        "INSERT OR REPLACE INTO resources(resource_id, engine, kind, label, file_address, inode_address, sock_address, detail_file, json_pointer) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        "INSERT OR IGNORE INTO resource_owners(resource_id, process_key, fd, binding_pointer, observation_pointer) VALUES (?1,?2,?3,?4,?5)",
        "INSERT OR REPLACE INTO evidence_links(link_id, engine, source_id, target_id, relationship, status, record_id, member_name, element_index) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    ];

    for sql in stmts {
        conn.prepare(sql)
            .unwrap_or_else(|e| panic!("SQL failed to prepare: {sql}\nError: {e}"));
    }
}

#[test]
fn pod_inventory_backfill_and_v4_reader_roundtrip_with_blobs() {
    let td = TestDir::new("v4_roundtrip");
    fs::create_dir_all(td.path.join("records")).unwrap();

    let mut conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    let tx = conn.transaction().unwrap();

    tx.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-1', '2026-11-14T00:00:00Z', '2026-11-14T00:00:05Z', 'complete', 'boot-1', 'worker-1', '7.0.0-1014-aws', '{}', 0, 'details/result.json')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
         VALUES ('worker-1', 'worker-1', 'boot-1', '7.0.0-1014-aws', '2026-11-14T00:00:00Z', '2026-11-14T00:00:01Z', 'standard', 0, 1, NULL)",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('core:t1', 'run-1', 'poddump_core', '/tmp/t1.core', 'stat:100:1', 100, 'complete')",
        [],
    ).unwrap();

    // Process has pod_uid but missing pod_name (to verify backfill from SLAB/CRI/path hints!)
    tx.execute(
        "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
         pod_name, pod_namespace, pod_uid, container_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:42', 't1', '0xffff88801234', 42, 42, 1, 'demo\x1b[31m_bin', 1200,
                 NULL, NULL, '1f580c8f-a702-45d0-8573-5a1734d7dea1', 'cid123', 'matched', 'rust', '1.86.0', 'details/kernel/summary.json', '/processes/0', 'worker-1', 'rust')",
        [],
    ).unwrap();

    // Test 8-byte big-endian BLOBs for code_ranges + runtime_objects
    let rec_payload = serde_json::to_vec(&json!({ "disasm": ["push rbp", "ret"] })).unwrap();
    let rec_path = td.path.join("records/details.jsonl");
    fs::write(&rec_path, [&rec_payload[..], b"\n"].concat()).unwrap();
    tx.execute(
        "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
         VALUES ('rec:cu1', 'code_disasm', 'runtime', 't1', 'core:t1', 'records/details.jsonl', 0, ?1, 'abc', 'records/details.jsonl', '/0', 2)",
        params![rec_payload.len() as i64],
    ).unwrap();
    tx.execute(
        "INSERT INTO code_units(unit_id, engine, target_id, input_id, module_id, name, kind, record_id)
         VALUES ('cu:main', 'runtime', 't1', 'core:t1', 'main', 'demo::main', 'function', 'rec:cu1')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO code_ranges(unit_id, ordinal, address_space, start_addr, end_addr) VALUES ('cu:main', 0, 'virtual', ?1, ?2)",
        params![0x401000u64.to_be_bytes().as_slice(), 0x401080u64.to_be_bytes().as_slice()],
    ).unwrap();
    tx.execute(
        "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
         VALUES ('obj:1', 'runtime', 't1', 'core:t1', ?1, 'tokio::Runtime', 'async_runtime', 'recovered', 'rec:cu1')",
        params![0x600000u64.to_be_bytes().as_slice()],
    ).unwrap();

    let cri_payloads = vec![SocketQueuePayloadRecord {
        sock_address: "0xffff88809999".to_string(),
        direction: "recv".to_string(),
        skb_address: "0xffff8880aaaa".to_string(),
        bytes_len: 128,
        text_preview: Some("GET /health HTTP/1.1".to_string()),
        sha256: "00".repeat(32),
        http_start_line: Some("GET /health HTTP/1.1".to_string()),
        cri_pod_uid: Some("1f580c8f_a702_45d0_8573_5a1734d7dea1".to_string()),
        cri_pod_name: Some("frontend-pod".to_string()),
        cri_pod_namespace: Some("default".to_string()),
        cri_container_id: Some("cid123".to_string()),
        ..Default::default()
    }];
    let kprocs = vec![ProcessRecord {
        process_key: "k:42".to_string(),
        task_address: "0xffff88801234".to_string(),
        host_pid: 42,
        host_tgid: 42,
        ppid: 1,
        comm: "demo".to_string(),
        starttime_ticks: 1200,
        cgroup_path: None,
        pod_uid: Some("1f580c8f-a702-45d0-8573-5a1734d7dea1".to_string()),
        container_id: Some("cid123".to_string()),
        mm_address: 0x1000,
        mm_pgd_phys: Some(0x2000),
        exe_path: Some("/app/demo".to_string()),
        argv: vec![],
        environ: vec!["API_SECRET=raw_unmasked_value".to_string()],
        uts_nodename: Some("frontend-pod".to_string()),
        netns_inum: Some(4026532999),
        mntns_inum: Some(4026533000),
        ..Default::default()
    }];

    populate_pod_inventory_and_backfill(
        &tx,
        "worker-1",
        &Vec::<PodManifestLoaded>::new(),
        &Vec::<PodPathHint>::new(),
        &kprocs,
        &cri_payloads,
    )
    .unwrap();
    derive_intra_node_relations(&tx, "worker-1", Some("2026-11-14T00:00:00Z")).unwrap();
    tx.commit().unwrap();

    let reader = AnalysisReader::open(&td.path).unwrap();
    let sum = reader.summary().unwrap();
    assert_eq!(sum.schema_version, 4);
    assert_eq!(sum.counts.pods, 1);

    let pods = reader.pods(&QueryFilter::default()).unwrap();
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].pod_name.as_deref(), Some("frontend-pod"));
    assert_eq!(pods[0].pod_namespace.as_deref(), Some("default"));
    assert_eq!(pods[0].netns_inum, Some(4026532999));

    // Backfilled process should now carry pod_name and escape ESC via safe_text!
    let procs = reader.processes(&QueryFilter::default()).unwrap();
    assert_eq!(procs[0].pod_name.as_deref(), Some("frontend-pod"));
    assert!(!procs[0].comm.contains('\x1b'));

    // Verify 8-byte BE BLOB decoding on code_units & runtime_objects
    let codes = reader
        .code(&QueryFilter {
            detail: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].start_addr.as_deref(), Some("0x401000"));
    assert_eq!(codes[0].end_addr.as_deref(), Some("0x401080"));
    let objs = reader.objects(&QueryFilter::default()).unwrap();
    assert_eq!(objs[0].address.as_deref(), Some("0x600000"));
}

#[test]
fn schema_v2_backward_compatible_read_succeeds() {
    let td = TestDir::new("v2_compat");
    let conn = Connection::open(td.path.join("analysis.db")).unwrap();
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch(SCHEMA_V2).unwrap();
    conn.execute_batch("PRAGMA user_version = 2;").unwrap();
    conn.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('v2-run', '2026-11-12T10:00:00Z', '2026-11-12T10:00:05Z', 'complete', 'b2', 'legacy-node', '6.8.0', '{}', 1, 'details/result.json')",
        [],
    ).unwrap();
    conn.execute(
        "INSERT INTO processes(process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, match_status, runtime_family, runtime_version, detail_file, json_pointer)
         VALUES ('p:10', 'go-t', 10, 'server', 'aaaa1111-2222-3333-4444-555566667777', 'go-pod', 'prod', 'matched', 'go', 'go1.26.10', 'details/summary.json', '/p/0')",
        [],
    ).unwrap();
    drop(conn);

    let reader = AnalysisReader::open(&td.path).unwrap();
    let s = reader.summary().unwrap();
    assert_eq!(s.schema_version, 2);
    assert_eq!(s.counts.processes, 1);
    // Synthesizes pod inventory cleanly from `processes` even though `pod_inventory` table doesn't exist
    let pods = reader.pods(&QueryFilter::default()).unwrap();
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].pod_name.as_deref(), Some("go-pod"));
    let procs = reader.processes(&QueryFilter::default()).unwrap();
    assert_eq!(procs[0].runtime_version.as_deref(), Some("go1.26.10"));
}

#[test]
fn correlate_nodes_4_tiers_and_neutral_isolation_labels() {
    let nodes = vec![
        NodeNetworkEvidence {
            node_name: "kkudrok-worker-1".to_string(),
            capture_started_utc: Some("2026-11-13T12:00:00Z".to_string()),
            pods: vec![PodRow {
                pod_uid: "1f580c8f-a702-45d0-8573-5a1734d7dea1".to_string(),
                pod_name: Some("frontend-pod".to_string()),
                pod_ip: Some("10.244.245.134".to_string()),
                ..Default::default()
            }],
            sockets: vec![SocketRow {
                protocol: "TCP".to_string(),
                state: "ESTABLISHED".to_string(),
                src_ip: "10.244.245.134".to_string(),
                src_port: 56614,
                dst_ip: "10.111.204.229".to_string(),
                dst_port: 18080,
                first_owner_pid: Some(1001),
                ..Default::default()
            }],
            timewaits: vec![],
            conntracks: vec![ConntrackRow {
                protocol: "TCP".to_string(),
                orig_src_ip: "10.244.245.134".to_string(),
                orig_src_port: 56614,
                orig_dst_ip: "10.111.204.229".to_string(),
                orig_dst_port: 18080,
                reply_src_ip: "10.244.51.134".to_string(),
                reply_src_port: 18080,
                reply_dst_ip: "10.244.245.134".to_string(),
                reply_dst_port: 56614,
                status_bits: 0x19e,
            }],
        },
        NodeNetworkEvidence {
            node_name: "kkudrok-worker-2".to_string(),
            capture_started_utc: Some("2026-11-13T12:00:01Z".to_string()),
            pods: vec![PodRow {
                pod_uid: "2bcee6e8-d086-415f-8db0-d69d1c1ce29d".to_string(),
                pod_name: Some("backend-pod".to_string()),
                pod_ip: Some("10.244.51.134".to_string()),
                ..Default::default()
            }],
            sockets: vec![],
            timewaits: vec![TimewaitRow {
                src_ip: "10.244.51.134".to_string(),
                src_port: 18080,
                dst_ip: "10.244.245.134".to_string(),
                dst_port: 56614,
                ..Default::default()
            }],
            conntracks: vec![],
        },
        NodeNetworkEvidence {
            node_name: "kkudrok-worker-3".to_string(),
            capture_started_utc: Some("2026-11-13T12:00:02Z".to_string()),
            pods: vec![PodRow {
                pod_uid: "9d8783d1-81d6-4a2c-b6e6-a5320f872d00".to_string(),
                pod_name: Some("decoy-pod".to_string()),
                pod_ip: Some("10.244.88.10".to_string()),
                ..Default::default()
            }],
            sockets: vec![],
            timewaits: vec![],
            conntracks: vec![],
        },
    ];

    let rels = correlate_nodes(&nodes);
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].relation_kind, "conntrack_dnat_timewait");
    assert_eq!(rels[0].confidence, "HIGH");
    assert_eq!(rels[0].service_vip.as_deref(), Some("10.111.204.229:18080"));
    assert_eq!(rels[0].src_node, "kkudrok-worker-1");
    assert_eq!(rels[0].dst_node, "kkudrok-worker-2");

    // Ensure zero banned non-neutral terminology in serialized relation outputs
    let dumped = format!("{:?}", rels).to_ascii_uppercase();
    assert!(!dumped.contains("ATTACK PATH"));
    assert!(!dumped.contains("COMPROMISED"));
}

#[test]
fn pod_inventory_four_state_and_pod_case_dossier_roundtrip() {
    let td = TestDir::new("pod_case_states");
    fs::create_dir_all(td.path.join("records")).unwrap();

    let mut conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    let tx = conn.transaction().unwrap();
    tx.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-4', '2026-11-14T01:00:00Z', '2026-11-14T01:00:05Z', 'complete', 'boot-4', 'worker-a', '7.0.0-1014-aws', '{}', 0, 'details/result.json')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir, policy_summary_json)
         VALUES ('worker-a', 'worker-a', 'boot-4', '7.0.0-1014-aws', '2026-11-14T01:00:00Z', '2026-11-14T01:00:05Z', 'selective', 0, 1, NULL, '{\"profile\":\"selective\",\"policy_status\":\"POLICY_EXCLUDED\",\"excluded_anon_pages\":4096,\"captured_slab_pages\":512}')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('daemon:containerd', 'run-4', 'daemon_core', '/tmp/containerd.core', 'abc', 2048, 'complete')",
        [],
    ).unwrap();

    // Pod 1: SANDBOX_ALIVE (pause + live worker)
    tx.execute(
        "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
         pod_name, pod_namespace, pod_uid, container_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:100', NULL, '0xffff100', 100, 100, 1, 'pause', 10, 'alive-pod', 'default', '11111111-1111-1111-1111-111111111111', 'cid-pause-1', 'kernel_only', NULL, NULL, 'd.json', '/p/0', 'worker-a', NULL)",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
         pod_name, pod_namespace, pod_uid, container_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:101', NULL, '0xffff101', 101, 101, 100, 'worker', 12, 'alive-pod', 'default', '11111111-1111-1111-1111-111111111111', 'cid-work-1', 'kernel_only', 'go', 'go1.26.10', 'd.json', '/p/1', 'worker-a', 'go')",
        [],
    ).unwrap();

    // Pod 2: SANDBOX_EMPTY_OR_RESTARTING (only /pause live + dead SLAB task)
    tx.execute(
        "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
         pod_name, pod_namespace, pod_uid, container_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:200', NULL, '0xffff200', 200, 200, 1, 'pause', 20, 'restarting-pod', 'default', '22222222-2222-2222-2222-222222222222', 'cid-pause-2', 'kernel_only', NULL, NULL, 'd.json', '/p/2', 'worker-a', NULL)",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO slab_dead_tasks(node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
         parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json)
         VALUES ('worker-a', '0xffffdead2', 201, 201, 'sh', 'TASK_DEAD', 9, 5000, 'containerd-shim',
                 '22222222-2222-2222-2222-222222222222', 'restarting-pod', 'cid-dead-2',
                 '/kubepods/burstable/pod22222222_2222_2222_2222_222222222222/cid-dead-2', 0,
                 '{\"mm\":\"ZEROED\",\"active_mm\":\"ZEROED\",\"fs\":\"ZEROED\",\"files\":\"ZEROED\",\"nsproxy\":\"ZEROED\",\"signal\":\"0xffffsig2\",\"sighand\":\"ZEROED\",\"cred\":\"0xffffcred2\",\"real_parent\":\"0xffffpar2\",\"term_signal\":9,\"exit_status\":0,\"oom_score_adj\":999}')",
        [],
    ).unwrap();

    // Pod 3: SANDBOX_DEAD_RESIDUAL (dead SLAB task + OOM printk + TTY residual, NO live proc)
    tx.execute(
        "INSERT INTO slab_dead_tasks(node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
         parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json)
         VALUES ('worker-a', '0xffffdead3', 301, 301, 'oom-app', 'TASK_DEAD', 9, 7000, 'containerd-shim',
                 '33333333-3333-3333-3333-333333333333', 'oom-pod', 'cid-dead-3',
                 '/kubepods/burstable/pod33333333_3333_3333_3333_333333333333/cid-dead-3', 0,
                 '{\"mm\":\"ZEROED\",\"active_mm\":\"ZEROED\",\"fs\":\"ZEROED\",\"files\":\"ZEROED\",\"nsproxy\":\"ZEROED\",\"signal\":\"ZEROED\",\"sighand\":\"ZEROED\",\"cred\":\"0xffffcred3\",\"real_parent\":\"0xffffpar3\",\"term_signal\":9,\"exit_status\":0,\"oom_score_adj\":1000}')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO printk_events(seq, ts_nsec, level, facility, caller, message, detail_file, json_pointer)
         VALUES (1, 9000000000, 3, 0, 'kernel', 'Killed process 301 (oom-app) total-vm:1048576kB', 'd.json', '/printk/0')",
        [],
    ).unwrap();
    tx.execute(
        "INSERT INTO kernel_tty_buffers(node_name, tty_address, tty_name, driver_name, index_num, pgrp_pid, session_pid, owner_pids_json, pod_uid, source, read_buf_utf8, echo_buf_utf8, flip_active_utf8, flip_free_residual_utf8, recovered_bytes)
         VALUES ('worker-a', '0xfffftty3', 'pts0', 'pty_slave', 0, 301, 301, '[301]', NULL, 'tty_struct', 'id && cat /etc/shadow', NULL, 'exfil_cmd', NULL, 30)",
        [],
    ).unwrap();

    // Pod 4: POLICY_BOUNDARY_ONLY (only carved containerd metadata, zero live/dead tasks)
    tx.execute(
        "INSERT INTO carved_artifacts(node_name, kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, address_or_path, text_preview, detail_json)
         VALUES ('worker-a', 'k8s_pod_json', 'daemon_core', '44444444-4444-4444-4444-444444444444', 'excluded-pod', 'restricted-ns', 'cid-excl-4', NULL, '0x7f1234', 'sandbox restricted-ns/excluded-pod', '{\"namespace\":\"restricted-ns\"}')",
        [],
    ).unwrap();

    let kprocs = vec![
        ProcessRecord {
            process_key: "k:100".to_string(),
            task_address: "0xffff100".to_string(),
            host_pid: 100,
            host_tgid: 100,
            ppid: 1,
            comm: "pause".to_string(),
            starttime_ticks: 10,
            pod_uid: Some("11111111-1111-1111-1111-111111111111".to_string()),
            container_id: Some("cid-pause-1".to_string()),
            uts_nodename: Some("alive-pod".to_string()),
            netns_inum: Some(4026533100),
            mntns_inum: Some(4026533101),
            ..Default::default()
        },
        ProcessRecord {
            process_key: "k:101".to_string(),
            task_address: "0xffff101".to_string(),
            host_pid: 101,
            host_tgid: 101,
            ppid: 100,
            comm: "worker".to_string(),
            starttime_ticks: 12,
            pod_uid: Some("11111111-1111-1111-1111-111111111111".to_string()),
            container_id: Some("cid-work-1".to_string()),
            uts_nodename: Some("alive-pod".to_string()),
            netns_inum: Some(4026533100),
            mntns_inum: Some(4026533102),
            ..Default::default()
        },
        ProcessRecord {
            process_key: "k:200".to_string(),
            task_address: "0xffff200".to_string(),
            host_pid: 200,
            host_tgid: 200,
            ppid: 1,
            comm: "pause".to_string(),
            starttime_ticks: 20,
            pod_uid: Some("22222222-2222-2222-2222-222222222222".to_string()),
            container_id: Some("cid-pause-2".to_string()),
            uts_nodename: Some("restarting-pod".to_string()),
            netns_inum: Some(4026533200),
            mntns_inum: Some(4026533201),
            ..Default::default()
        },
    ];
    populate_pod_inventory_and_backfill(
        &tx,
        "worker-a",
        &Vec::<PodManifestLoaded>::new(),
        &Vec::<PodPathHint>::new(),
        &kprocs,
        &Vec::<SocketQueuePayloadRecord>::new(),
    )
    .unwrap();
    tx.commit().unwrap();

    store_fixture_views(&td.path, false);
    let reader = AnalysisReader::open(&td.path).unwrap();
    let pods = reader
        .pods(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(pods.len(), 4);

    let by_name = |name: &str| {
        pods.iter()
            .find(|p| p.pod_name.as_deref() == Some(name))
            .cloned()
            .unwrap()
    };
    assert_eq!(
        by_name("alive-pod").sandbox_status.as_deref(),
        Some("SANDBOX_ALIVE")
    );
    assert_eq!(
        by_name("restarting-pod").sandbox_status.as_deref(),
        Some("SANDBOX_EMPTY_OR_RESTARTING")
    );
    assert_ne!(
        by_name("restarting-pod").death_cause.as_deref(),
        Some("HOST_SIGKILL"),
        "SIGKILL without explicit attribution must never fabricate HOST_SIGKILL"
    );
    let oom_pod = by_name("oom-pod");
    assert_eq!(
        oom_pod.sandbox_status.as_deref(),
        Some("SANDBOX_DEAD_RESIDUAL")
    );
    assert_eq!(oom_pod.death_cause.as_deref(), Some("oom_kill"));

    let excl_pod = by_name("excluded-pod");
    assert_eq!(
        excl_pod.sandbox_status.as_deref(),
        Some("POLICY_BOUNDARY_ONLY")
    );

    // Check `pod_case` sections on oom-pod and excluded-pod
    let oom_case = reader.pod_case("oom-pod").unwrap();
    assert_eq!(oom_case.slab_decay.len(), 1);
    assert_eq!(oom_case.slab_decay[0].intact_count, 2); // cred + real_parent
    assert_eq!(oom_case.tty_buffers.len(), 1);
    assert!(oom_case.tty_buffers[0]
        .read_buf_utf8
        .as_deref()
        .unwrap()
        .contains("id && cat /etc/shadow"));
    assert!(oom_case
        .evidence_gaps
        .iter()
        .any(|g| g.code == "NO_POD_COREDUMP"));

    let excl_case = reader.pod_case("restricted-ns/excluded-pod").unwrap();
    assert_eq!(excl_case.carved_artifacts.len(), 1);
    assert!(excl_case.capture_boundary.daemon_core_supplied);
    assert!(excl_case
        .evidence_gaps
        .iter()
        .any(|g| g.code == "POLICY_EXCLUDED"));

    let all_cases = reader
        .cases(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all_cases.len(), 4);
}

#[test]
fn correlation_timewait_netns_tcp_seq_and_cni_infra_filter() {
    let nodes = vec![
        NodeNetworkEvidence {
            node_name: "w1".to_string(),
            capture_started_utc: Some("2026-11-14T02:00:00Z".to_string()),
            pods: vec![PodRow {
                pod_uid: "aaaa1111-1111-1111-1111-111111111111".to_string(),
                pod_name: Some("client-pod".to_string()),
                pod_ip: Some("10.244.1.5".to_string()),
                netns_inum: Some(4026535001),
                ram_artifacts: vec!["token-alpha-secret".to_string()],
            }],
            sockets: vec![],
            timewaits: vec![TimewaitRow {
                src_ip: "10.244.1.5".to_string(),
                src_port: 41234,
                dst_ip: "10.244.2.9".to_string(),
                dst_port: 8080,
                netns_inum: Some(4026535001),
                tw_snd_nxt: Some(100050),
                tw_rcv_nxt: Some(200010),
            }],
            conntracks: vec![],
        },
        NodeNetworkEvidence {
            node_name: "w2".to_string(),
            capture_started_utc: Some("2026-11-14T02:00:01Z".to_string()),
            pods: vec![PodRow {
                pod_uid: "bbbb2222-2222-2222-2222-222222222222".to_string(),
                pod_name: Some("server-pod".to_string()),
                pod_ip: Some("10.244.2.9".to_string()),
                netns_inum: Some(4026535002),
                ram_artifacts: vec!["GET /token-alpha-secret HTTP/1.1".to_string()],
            }],
            sockets: vec![SocketRow {
                protocol: "TCP".to_string(),
                state: "ESTABLISHED".to_string(),
                src_ip: "10.244.2.9".to_string(),
                src_port: 8080,
                dst_ip: "10.244.1.5".to_string(),
                dst_port: 41234,
                first_owner_pid: Some(555),
                netns_inum: Some(4026535002),
                snd_nxt: Some(200010),
                rcv_nxt: Some(100050),
                snd_una: Some(200010),
                copied_seq: Some(100050),
                payload_preview: Some("GET /token-ok HTTP/1.1".to_string()),
            }],
            timewaits: vec![],
            conntracks: vec![],
        },
    ];
    let rels = correlate_nodes(&nodes);
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].flow_category, "workload");
    let basis: serde_json::Value = serde_json::from_str(&rels[0].basis_json).unwrap();
    assert_eq!(basis["tcp_seq_check"]["available"].as_bool(), Some(true));
    assert_eq!(basis["tcp_seq_check"]["matched"].as_bool(), Some(true));

    // Verify Reader::between() hides `cni_infra` unless `filter.all == true`
    let td = TestDir::new("between_infra_filter");
    let conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    conn.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('r1', '2026-11-14T02:00:00Z', '2026-11-14T02:00:02Z', 'complete', 'b1', 'cluster', '7.0', '{}', 0, 's.json')",
        [],
    ).unwrap();
    conn.execute(
        "INSERT INTO horizontal_relations(relation_id, relation_kind, tier, src_node, dst_node, confidence, basis_json, flow_category)
         VALUES ('rel-work', 'socket_tuple_match', 'tier2', 'w1', 'w2', 'HIGH', '{}', 'workload')",
        [],
    ).unwrap();
    conn.execute(
        "INSERT INTO horizontal_relations(relation_id, relation_kind, tier, src_node, dst_node, confidence, basis_json, flow_category)
         VALUES ('rel-cni', 'socket_tuple_match', 'tier2', 'w1', 'w2', 'HIGH', '{}', 'cni_infra')",
        [],
    ).unwrap();
    drop(conn);

    let reader = AnalysisReader::open(&td.path).unwrap();
    let default_bv = reader.between(&QueryFilter::default()).unwrap();
    assert_eq!(default_bv.relations.len(), 1);
    assert_eq!(default_bv.relations[0].relation_id, "rel-work");
    assert_eq!(default_bv.hidden_infra_count, 1);

    let all_bv = reader
        .between(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all_bv.relations.len(), 2);
    assert_eq!(all_bv.hidden_infra_count, 0);
}

#[test]
fn net_normalizers_handle_ipv6_mapped_and_timestamps() {
    assert_eq!(
        normalize_ip(Some("::ffff:10.244.51.134")).as_deref(),
        Some("10.244.51.134")
    );
    assert_eq!(normalize_tcp_state(Some("6")).as_deref(), Some("TIME_WAIT"));
    assert_eq!(
        normalize_pod_uid(Some("1F580C8F_A702_45D0_8573_5A1734D7DEA1")).as_deref(),
        Some("1f580c8f-a702-45d0-8573-5a1734d7dea1")
    );
    let parsed = parse_pod_path(
        "/var/log/pods/default_web-1_1f580c8f_a702_45d0_8573_5a1734d7dea1/app/0.log",
    )
    .unwrap();
    assert_eq!(parsed.pod_namespace.as_deref(), Some("default"));
    assert_eq!(parsed.pod_name.as_deref(), Some("web-1"));
    assert_eq!(parsed.container_name.as_deref(), Some("app"));

    let (dom1, _) = format_capture_timestamp(Some("2026-11-13T12:00:00Z"));
    let (dom2, _) = format_capture_timestamp(Some("1234567890"));
    assert_eq!(dom1, Some("CAPTURE_UTC"));
    assert_eq!(dom2, Some("KERN_BOOT_NS"));
}

#[test]
fn runtime_boilerplate_filter_distinguishes_stdlib_from_forensic_types() {
    use rrudrok_storage::is_runtime_boilerplate_object;

    assert!(is_runtime_boilerplate_object(
        "go_value",
        Some("*runtime.g")
    ));
    assert!(is_runtime_boilerplate_object(
        "go_value",
        Some("sync.Mutex")
    ));
    assert!(is_runtime_boilerplate_object(
        "cpp_vtable_instance",
        Some("std::basic_string<char>")
    ));
    assert!(is_runtime_boilerplate_object(
        "rust_box_dyn",
        Some("alloc::boxed::Box<dyn core::fmt::Debug>")
    ));

    assert!(!is_runtime_boilerplate_object(
        "go_value",
        Some("*internal/poll.FD")
    ));
    assert!(!is_runtime_boilerplate_object(
        "go_value",
        Some("*main.TokenHandler")
    ));
    assert!(!is_runtime_boilerplate_object(
        "cpp_vtable_instance",
        Some("TokenHandler")
    ));
    assert!(!is_runtime_boilerplate_object(
        "rust_hashmap",
        Some("hashbrown::raw::RawTable")
    ));
    assert!(is_runtime_boilerplate_object(
        "native_global",
        Some("_nl_default_dirname")
    ));
    assert!(!is_runtime_boilerplate_object(
        "native_global",
        Some("main_rw_global")
    ));
    assert!(!is_runtime_boilerplate_object(
        "native_global",
        Some("g_c_banner")
    ));
}

#[test]
fn schema_v4_semantic_views_and_schema_v2_compatibility() {
    // 1. Schema v2 (without new tables) degrades gracefully to empty vectors and zero counts
    let td_v2 = TestDir::new("v2_compat");
    {
        let conn = Connection::open(td_v2.path.join("analysis.db")).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(SCHEMA_V2).unwrap();
        conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        conn.execute(
            "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
             VALUES ('r2', '2026-11-12T00:00:00Z', '2026-11-12T00:00:05Z', 'complete', 'b2', 'n2', '6.8', '{}', 0, 's.json')",
            [],
        ).unwrap();
    }
    let r2 = AnalysisReader::open(&td_v2.path).unwrap();
    let sum2 = r2.summary().unwrap();
    assert_eq!(sum2.counts.cross_layer_chains, 0);
    assert_eq!(sum2.counts.secrets, 0);
    assert_eq!(sum2.counts.session_buffers, 0);
    assert_eq!(sum2.counts.drift_files, 0);
    assert!(r2.chains(&QueryFilter::default()).unwrap().is_empty());
    assert!(r2.secrets(&QueryFilter::default()).unwrap().is_empty());
    assert!(r2.sessions(&QueryFilter::default()).unwrap().is_empty());
    assert!(r2.drift(&QueryFilter::default()).unwrap().is_empty());

    // 2. Schema v4 semantic views + pod_case Sections 09..12 + boilerplate filtering
    let td_v4 = TestDir::new("v4_semantic");
    {
        let conn = open_initialized_v4_db(&td_v4.path.join("analysis.db"));
        conn.execute(
            "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
             VALUES ('r4', '2026-11-14T00:00:00Z', '2026-11-14T00:00:05Z', 'complete', 'b4', 'node-1', '7.0', '{}', 0, 's.json')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('node-1', 'uid-pod-1', 'frontend', 'default', '10.244.1.5', 'RUNNING', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:100', 't:100', '0xffff01', 100, 100, 1, 'server', 10, 'frontend', 'default', 'uid-pod-1', 'matched', 'go', 'd.json', '/p/0', 'node-1')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status) VALUES ('i1', 'r4', 'core', 'c1', '00', 100, 'complete')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES ('rec:1', 'runtime_object', 'runtime', 't:100', 'i1', 'r.jsonl', 0, 10, '00', 'r.jsonl', '/0', 4)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
             VALUES ('obj-noise', 'runtime', 't:100', 'i1', X'0000000000001000', '*runtime.g', 'go_value', 'ok', 'rec:1'),
                    ('obj-keep', 'runtime', 't:100', 'i1', X'0000000000002000', '*main.Session', 'go_value', 'ok', 'rec:1')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO cross_layer_chains(chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state, src_pid, src_comm, dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, service_vip, data_artifacts_json, correlation_ids_json, confidence)
             VALUES ('ch-1', 'cluster', 'cross_node_service', 'node-1', 'uid-pod-1', 'frontend', 'RUNNING', 100, 'server', 'node-2', 'uid-pod-2', 'backend', 'DEAD', '10.96.0.10:8080', '[\"sa_jwt:sha256:abcd\"]', '[\"EXPLOIT-REQ-1\"]', 'HIGH')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, origin_node, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, cross_node_spread)
             VALUES ('sec-1', 'k8s_sa_jwt', 'sa:default/web-sa', 'abcd1234', 'eyJhbGciOiJSUzI1NiJ9.payload.sig', 'node-1', 'uid-pod-1', 'frontend', 2, 1, 1)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO secret_sightings(secret_id, node_name, pod_uid, pod_name, host_pid, comm, location_kind, address_or_path, is_origin_pod)
             VALUES ('sec-1', 'node-1', 'uid-pod-1', 'frontend', 100, 'server', 'dcache_projected_file', '/token', 1),
                    ('sec-1', 'node-2', 'uid-pod-2', 'backend', 200, 'exfil', 'core_rw_jwt', '0x7000', 0)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, target_id, host_pid, comm, protocol, direction, source_kind, fd, local_endpoint, remote_endpoint, method_or_status, path_or_uri, correlation_ids_json, byte_length, preview_utf8)
             VALUES ('sess-1', 'node-1', 'uid-pod-1', 'frontend', 't:100', 100, 'server', 'http', 'request', 'core_rw_buffer', 7, '10.244.1.5:41000', '10.96.0.10:8080', 'POST', '/steal', '[\"EXPLOIT-REQ-1\"]', 64, 'POST /steal HTTP/1.1')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, host_pid, comm, drift_kind, backing_source, path, file_id, unlinked, is_executable, elf_classification, size_bytes, recovered_bytes, reconstructed_unit_count)
             VALUES ('drift-1', 'node-1', 'uid-pod-1', 'frontend', 100, 'server', 'memfd_fileless', 'vma', '/memfd:stage2', 'f-1', 1, 1, 'valid_elf64_x86_64', 4096, 4096, 3)",
            [],
        ).unwrap();
    }
    store_fixture_views(&td_v4.path, false);
    let r4 = AnalysisReader::open(&td_v4.path).unwrap();
    let sum4 = r4.summary().unwrap();
    assert_eq!(sum4.counts.cross_layer_chains, 1);
    assert_eq!(sum4.counts.secrets, 1);
    assert_eq!(sum4.counts.session_buffers, 1);
    assert_eq!(sum4.counts.drift_files, 1);
    assert_eq!(sum4.counts.reconstructed_elfs, 1);

    let default_objs = r4.objects(&QueryFilter::default()).unwrap();
    assert_eq!(default_objs.len(), 1);
    assert_eq!(default_objs[0].object_id, "obj-keep");
    assert_eq!(
        r4.count_filtered_boilerplate_objects(&QueryFilter::default())
            .unwrap(),
        1
    );
    let all_objs = r4
        .objects(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all_objs.len(), 2);

    let pc = r4.pod_case("frontend").unwrap();
    assert_eq!(pc.filtered_boilerplate_objects, 1);
    assert_eq!(pc.chains.len(), 1);
    assert_eq!(pc.secrets.len(), 1);
    assert_eq!(pc.secrets[0].sightings.len(), 2);
    assert_eq!(pc.sessions.len(), 1);
    assert_eq!(pc.drift_files.len(), 1);

    let (target_dir, resolved_fid) = r4.resolve_drift_file_target("drift-1").unwrap();
    assert_eq!(target_dir, td_v4.path);
    assert_eq!(resolved_fid, "f-1");
}

#[test]
fn v4_precision_regression_active_conntrack_isolated_peer_and_secret_dedup() {
    use rrudrok_storage::correlate_existing_node_dirs;

    let td = TestDir::new("v4_precision_regression");
    let n1_dir = td.path.join("nodes/node-1");
    let n2_dir = td.path.join("nodes/node-2");
    let n3_dir = td.path.join("nodes/node-3");
    let cluster_dir = td.path.join("cluster_out");
    for d in [&n1_dir, &n2_dir, &n3_dir, &cluster_dir.join("details")] {
        fs::create_dir_all(d).unwrap();
    }

    let seed_node = |dir: &PathBuf, node: &str, slug: &str| -> Connection {
        let c = open_initialized_v4_db(&dir.join("analysis.db"));
        let rid = format!("run-{slug}");
        c.execute(
            "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
             VALUES (?1, '2026-11-15T00:00:00Z', '2026-11-15T00:00:01Z', 'complete', 'boot-1', ?2, '6.8.0', '{}', 0, 'details/result.json')",
            params![rid, node],
        ).unwrap();
        c.execute(
            "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_policy, atomic, poddump_count, sub_output_dir)
             VALUES (?1, ?2, 'boot-1', '6.8.0', '2026-11-15T00:00:00Z', 'targeted', 0, 1, '.')",
            params![slug, node],
        ).unwrap();
        c.execute("INSERT INTO cross_layer_chains(chain_id,scope,chain_kind,src_node,confidence,basis_json)
            VALUES ('event:1','intra_node','recorded_operation',?1,'HIGH','{}')",[node]).unwrap();
        c
    };

    // Node 1: active frontend pod, dead client pod, secret as env_secret (trailing \n)
    {
        let c = seed_node(&n1_dir, "worker-1", "worker-1");
        c.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('worker-1', 'uid-front-1', 'frontend-pod', 'default', '10.244.1.5', 'active', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}'),
                    ('worker-1', 'uid-dead-1', 'dead-client', 'default', '10.244.1.9', 'dead', 'SANDBOX_DEAD', 0, 1, 0, 'HIGH', '{}')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:100', 't:100', '0xffff10', 100, 100, 1, 'frontend', 10, 'frontend-pod', 'default', 'uid-front-1', 'matched', 'go', 'd.json', '/p/0', 'worker-1')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, owner_pids_json, detail_file, json_pointer)
             VALUES ('0xsk1', 101, 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.1.5', 41000, '10.244.2.5', 9000, '[100]', 's.json', '/0')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_conntrack(ct_address, zone, status_bits, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, detail_file, json_pointer)
             VALUES ('0xct1', 0, 0, 'TCP', '10.244.1.5', 41000, '10.96.240.155', 9000, '10.244.2.5', 9000, '10.244.1.5', 41000, 'ct.json', '/0')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_timewait_sockets(sk_address, family, state, src_ip, src_port, dst_ip, dst_port, netns_inum, detail_file, json_pointer)
             VALUES ('0xtw1', 'AF_INET', 'TIME_WAIT', '10.244.1.9', 42000, '10.244.2.5', 9000, 102, 'tw.json', '/0')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, host_pid, comm, protocol, direction, source_kind, local_endpoint, remote_endpoint, correlation_ids_json, byte_length, preview_utf8)
             VALUES ('s-n1', 'worker-1', 'uid-front-1', 'frontend-pod', 100, 'frontend', 'http', 'request', 'core_rw_buffer', '10.244.1.5:41000', '10.244.2.5:9000', '[\"EXPLOIT-REQ-20261115-1\"]', 64, 'POST /steal HTTP/1.1')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, origin_node, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, cross_node_spread)
             VALUES ('sec-n1', 'env_secret', 'DB_PASSWORD', '00000000', 'SuperSecretP@ss\n', 'worker-1', 'uid-front-1', 'frontend-pod', 1, 0, 0)",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO secret_sightings(secret_id, node_name, pod_uid, pod_name, host_pid, comm, location_kind, address_or_path, is_origin_pod)
             VALUES ('sec-n1', 'worker-1', 'uid-front-1', 'frontend-pod', 100, 'frontend', 'core_environ', 'DB_PASSWORD', 1)",
            [],
        ).unwrap();
    }

    // An unrelated socket buffer in the same process must not enrich the real flow.
    {
        let c = Connection::open(n1_dir.join("analysis.db")).unwrap();
        c.execute("INSERT INTO session_buffers(session_id,node_name,pod_uid,pod_name,host_pid,comm,protocol,direction,source_kind,fd,local_endpoint,remote_endpoint,correlation_ids_json,byte_length,preview_utf8) VALUES ('unrelated','worker-1','uid-front-1','frontend-pod',100,'frontend','http','request','kernel_socket_queue',99,'10.244.1.5:49999','192.0.2.10:8080','[\"UNRELATED-REQUEST\"]',32,'GET /unrelated HTTP/1.1')", []).unwrap();
    }

    // Node 2: target backend pod, duplicate secret as runtime_credential
    {
        let c = seed_node(&n2_dir, "worker-2", "worker-2");
        c.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('worker-2', 'uid-back-2', 'backend-pod', 'default', '10.244.2.5', 'target', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:200', 't:200', '0xffff20', 200, 200, 1, 'pause', 10, 'backend-pod', 'default', 'uid-back-2', 'matched', NULL, 'd.json', '/p/0', 'worker-2'),
                    ('pk:201', 't:201', '0xffff21', 201, 201, 1, 'backend', 11, 'backend-pod', 'default', 'uid-back-2', 'matched', 'native', 'd.json', '/p/1', 'worker-2')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, owner_pids_json, detail_file, json_pointer)
             VALUES ('0xsk2', 201, 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.2.5', 9000, '10.244.1.5', 41000, '[201]', 's.json', '/0'),
                    ('0xsk3', 201, 'AF_INET', 'TCP', 'TIME_WAIT', '10.244.2.5', 9000, '10.244.1.9', 42000, '[201]', 's.json', '/1')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_timewait_sockets(sk_address, family, state, src_ip, src_port, dst_ip, dst_port, netns_inum, detail_file, json_pointer)
             VALUES ('0xtw2', 'AF_INET', 'TIME_WAIT', '10.244.2.5', 9000, '10.244.1.9', 42000, 201, 'tw.json', '/0')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, host_pid, comm, protocol, direction, source_kind, local_endpoint, remote_endpoint, correlation_ids_json, byte_length, preview_utf8)
             VALUES ('s-n2', 'worker-2', 'uid-back-2', 'backend-pod', 201, 'backend', 'http', 'response', 'core_rw_buffer', '10.244.2.5:9000', '10.244.1.5:41000', '[\"EXPLOIT-REQ-20261115-1\"]', 48, 'HTTP/1.1 200 OK')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, origin_node, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, cross_node_spread)
             VALUES ('sec-n2', 'runtime_credential', 'password', '00000000', 'SuperSecretP@ss', 'worker-2', 'uid-back-2', 'backend-pod', 1, 0, 0)",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO secret_sightings(secret_id, node_name, pod_uid, pod_name, host_pid, comm, location_kind, address_or_path, is_origin_pod)
             VALUES ('sec-n2', 'worker-2', 'uid-back-2', 'backend-pod', 201, 'backend', 'core_rw_kv', '0x8000', 0)",
            [],
        ).unwrap();
    }

    // Node 3: disconnected pod carrying the same correlation string in RAM/session with zero network edge
    {
        let c = seed_node(&n3_dir, "worker-3", "worker-3");
        c.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('worker-3', 'uid-iso-3', 'isolated-pod', 'default', '10.244.3.7', 'active', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:300', 't:300', '0xffff30', 300, 300, 1, 'isolated', 10, 'isolated-pod', 'default', 'uid-iso-3', 'matched', 'native', 'd.json', '/p/0', 'worker-3')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, host_pid, comm, protocol, direction, source_kind, local_endpoint, remote_endpoint, correlation_ids_json, byte_length, preview_utf8)
             VALUES ('s-n3', 'worker-3', 'uid-iso-3', 'isolated-pod', 300, 'isolated', 'json', 'buffer', 'core_rw_buffer', '10.244.3.7', NULL, '[\"EXPLOIT-REQ-20261115-1\"]', 42, '{\"request_id\":\"EXPLOIT-REQ-20261115-1\"}')",
            [],
        ).unwrap();
    }

    correlate_existing_node_dirs(
        &cluster_dir,
        &[
            ("worker-1".to_string(), n1_dir),
            ("worker-2".to_string(), n2_dir),
            ("worker-3".to_string(), n3_dir),
        ],
    )
    .unwrap();

    let reader = AnalysisReader::open(&cluster_dir).unwrap();
    let chains = reader.chains(&QueryFilter::default()).unwrap();
    for source in ["worker-1", "worker-2", "worker-3"] {
        assert!(chains
            .iter()
            .any(|c| c.chain_id == format!("{source}:event:1")
                && c.src_node.as_deref() == Some(source)
                && c.chain_kind == "recorded_operation"));
    }
    let front_back = chains
        .iter()
        .find(|c| {
            c.src_pod_name.as_deref() == Some("frontend-pod")
                && c.dst_pod_name.as_deref() == Some("backend-pod")
        })
        .expect("frontend->backend chain");
    assert_eq!(front_back.chain_kind, "conntrack_dnat_chain");
    assert_eq!(front_back.dst_comm.as_deref(), Some("backend"));
    assert_ne!(front_back.src_fd, Some(99));
    assert!(!front_back
        .correlation_ids
        .iter()
        .any(|id| id == "UNRELATED-REQUEST"));

    assert!(chains
        .iter()
        .any(|c| c.chain_kind == "dead_pod_peer_reconstruction"
            && c.src_pod_name.as_deref() == Some("dead-client")));

    let multi = chains
        .iter()
        .find(|c| c.chain_kind == "multi_hop_correlation")
        .expect("multi_hop_correlation between connected pods");
    assert!(!multi
        .payload_summary
        .as_deref()
        .unwrap_or("")
        .contains("worker-3"));
    assert!(chains.iter().all(|c| {
        c.src_pod_name.as_deref() != Some("isolated-pod")
            && c.dst_pod_name.as_deref() != Some("isolated-pod")
            && !c
                .basis
                .as_ref()
                .map(|b| b.to_string().contains("isolated-pod"))
                .unwrap_or(false)
    }));

    let secrets = reader.secrets(&QueryFilter::default()).unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].secret_kind, "env_secret");
    assert_eq!(secrets[0].key_or_label, "DB_PASSWORD");
    assert_eq!(secrets[0].raw_value.as_deref(), Some("SuperSecretP@ss"));
    assert_eq!(secrets[0].sightings.len(), 2);
}

#[test]
fn query_filters_and_pod_replica_diff_work_end_to_end() {
    use rrudrok_storage::diff::DiffOptions;

    let td = TestDir::new("filters_and_diff");
    fs::create_dir_all(td.path.join("records")).unwrap();
    let rec_path = td.path.join("records/details.jsonl");
    let mut rec_bytes: Vec<u8> = Vec::new();
    let mut push_rec = |tx: &rusqlite::Transaction<'_>,
                        rec_id: &str,
                        kind: &str,
                        target_id: &str,
                        val: &serde_json::Value| {
        let off = rec_bytes.len() as i64;
        let line = serde_json::to_vec(val).unwrap();
        let len = line.len() as i64;
        rec_bytes.extend_from_slice(&line);
        rec_bytes.push(b'\n');
        tx.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES (?1, ?2, 'runtime', ?3, 'core:a', 'records/details.jsonl', ?4, ?5, 'deadbeef', 'records/details.jsonl', '/0', 4)",
            params![rec_id, kind, target_id, off, len],
        )
        .unwrap();
    };

    let mut conn = open_initialized_v4_db(&td.path.join("analysis.db"));
    let tx = conn.transaction().unwrap();
    tx.execute(
        "INSERT INTO analysis_runs(run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release, translation_json, post_analysis_hash_verified, summary_json_path)
         VALUES ('run-v4', '2026-11-16T00:00:00Z', '2026-11-16T00:00:05Z', 'complete', 'boot-1', 'worker-1', '6.8.0', '{}', 0, 'details/result.json')",
        [],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir)
         VALUES ('worker-1', 'worker-1', 'boot-1', '6.8.0', '2026-11-16T00:00:00Z', '2026-11-16T00:00:01Z', 'standard', 0, 3, NULL)",
        [],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('core:a', 'run-v4', 'poddump_core', '/tmp/a.core', '', 100, 'complete')",
        [],
    )
    .unwrap();

    let uid_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1";
    let uid_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2";
    let uid_c = "cccccccc-cccc-cccc-cccc-ccccccccccc3";
    tx.execute(
        "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json)
         VALUES ('worker-1', ?1, 'report-api-7d4b9-aaa11', 'prod', '10.42.0.10', 'active', 4026532001, 'HIGH', '{}'),
                ('worker-1', ?2, 'report-api-7d4b9-bbb22', 'prod', '10.42.0.11', 'active', 4026532002, 'HIGH', '{}'),
                ('worker-1', ?3, 'victim-auth-5c8f1-ccc33', 'prod', '10.42.0.12', 'active', 4026532003, 'HIGH', '{}')",
        params![uid_a, uid_b, uid_c],
    )
    .unwrap();

    tx.execute(
        "INSERT INTO processes(process_key, target_id, host_pid, ppid, comm, pod_name, pod_namespace, pod_uid, match_status, runtime_family, runtime_version, detail_file, json_pointer, node_name, runtime_kind)
         VALUES ('k:100', 't:a', 100, 1, 'report-api', 'report-api-7d4b9-aaa11', 'prod', ?1, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/0', 'worker-1', 'go'),
                ('k:200', 't:b', 200, 1, 'report-api', 'report-api-7d4b9-bbb22', 'prod', ?2, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/1', 'worker-1', 'go'),
                ('k:250', 't:imp', 250, 199, 'kworker/u4:2', 'report-api-7d4b9-bbb22', 'prod', ?2, 'matched', 'go', 'go1.26.8', 'details/summary.json', '/p/2', 'worker-1', 'go')",
        params![uid_a, uid_b],
    )
    .unwrap();

    // Runtime objects: pointer-only difference must be ignored in diff while AppConfig fields trigger go_object_diffs
    push_rec(
        &tx,
        "rec:cfg:a",
        "go_object",
        "t:a",
        &json!({
            "address": "0xc000100000",
            "type_name": "*main.AppConfig",
            "category": "config",
            "fields": {
                "AuthBypass": false,
                "RouteMode": "strict",
                "HeapPtr": "0xc000222000"
            }
        }),
    );
    push_rec(
        &tx,
        "rec:cfg:b",
        "go_object",
        "t:b",
        &json!({
            "address": "0xc000900000",
            "type_name": "*main.AppConfig",
            "category": "config",
            "fields": {
                "AuthBypass": true,
                "RouteMode": "shadow_hijack",
                "HeapPtr": "0xc000888000"
            }
        }),
    );
    push_rec(
        &tx,
        "rec:tls:b",
        "go_object",
        "t:b",
        &json!({
            "address": "0xc000300000",
            "type_name": "*tls.Conn",
            "category": "tls",
            "fields": {"serverName": "collector.example.com"}
        }),
    );
    push_rec(
        &tx,
        "rec:crypto:b",
        "go_object",
        "t:b",
        &json!({
            "address": "0xc000400000",
            "type_name": "*aes.aesCipherAsm",
            "category": "crypto",
            "fields": {"keyLen": 32}
        }),
    );
    for (oid, tid, addr, tname, rec_id) in [
        (
            "obj:cfg:a",
            "t:a",
            0xc000100000u64,
            "*main.AppConfig",
            "rec:cfg:a",
        ),
        (
            "obj:cfg:b",
            "t:b",
            0xc000900000u64,
            "*main.AppConfig",
            "rec:cfg:b",
        ),
        (
            "obj:tls:b",
            "t:b",
            0xc000300000u64,
            "*tls.Conn",
            "rec:tls:b",
        ),
        (
            "obj:aes:b",
            "t:b",
            0xc000400000u64,
            "*aes.aesCipherAsm",
            "rec:crypto:b",
        ),
    ] {
        tx.execute(
            "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
             VALUES (?1, 'go', ?2, 'core:a', ?3, ?4, 'go_object', 'recovered', ?5)",
            params![oid, tid, addr.to_be_bytes().as_slice(), tname, rec_id],
        )
        .unwrap();
    }

    tx.execute(
        "INSERT INTO cross_layer_chains(chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pid, src_comm, dst_node, dst_pod_uid, dst_pod_name, dst_endpoint, data_artifacts_json, correlation_ids_json, payload_summary, confidence, basis_json)
         VALUES ('chain:cri:1', 'single_node', 'cri_exec_chain', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 200, 'report-api', 'worker-1', ?1, 'report-api-7d4b9-bbb22', '/run/k3s/containerd/containerd.sock', '[]', '[]', 'CRI ExecSync', 'HIGH', '{\"caller_scope\":\"in_pod_container_mount\"}'),
                ('chain:tls:1', 'cluster', 'tls_egress_chain', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 200, 'report-api', NULL, NULL, NULL, '1.1.1.1:443', '[]', '[]', 'TLS SNI collector.example.com', 'HIGH', '{\"sni\":\"collector.example.com\"}')",
        params![uid_b],
    )
    .unwrap();

    tx.execute(
        "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_pod_name, jwt_pod_uid, origin_node, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, cross_node_spread, basis_json)
         VALUES ('sec:local', 'k8s_sa_jwt', 'self-sa', '1111aaaa', 'eyJ.self.sig', 'report-api-7d4b9-aaa11', ?1, 'worker-1', ?1, 'report-api-7d4b9-aaa11', 1, 0, 0, '{\"holder_mismatch\":false}'),
                ('sec:stolen', 'k8s_sa_jwt', 'victim-sa', '2222bbbb', 'eyJ.stolen.sig', 'victim-auth-5c8f1-ccc33', ?3, 'worker-1', ?3, 'victim-auth-5c8f1-ccc33', 2, 1, 0, '{\"holder_mismatch\":true,\"anomaly_code\":\"TOKEN_POD_UID_MISMATCH\",\"mismatched_holder_pods\":[\"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2\"]}')",
        params![uid_a, uid_b, uid_c],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO secret_sightings(secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, location_kind, address_or_path, is_origin_pod)
         VALUES ('sec:stolen', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 'prod', 200, 'report-api', 'go_http_header', '0xc000500000', 0)",
        params![uid_b],
    )
    .unwrap();

    tx.execute(
        "INSERT INTO session_buffers(session_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, protocol, direction, source_kind, method_or_status, path_or_uri, host_header, byte_length)
         VALUES ('sess:cri:1', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 'prod', 200, 'report-api', 'http2', 'outbound', 'kernel_cri_skb', 'ExecSync', '/runtime.v1.RuntimeService/ExecSync', 'localhost', 128),
                ('sess:tls:1', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 'prod', 200, 'report-api', 'https', 'outbound', 'go_http_client', 'POST', 'https://1.1.1.1/collect', 'collector.example.com', 256)",
        params![uid_b],
    )
    .unwrap();

    tx.execute(
        "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, drift_kind, backing_source, path, unlinked, is_executable)
         VALUES ('drift:sock:1', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 'prod', 200, 'report-api', 'host_socket_mount', 'kernel_fd', '/host-run/containerd/containerd.sock', 0, 0),
                ('drift:id:1', 'worker-1', ?1, 'report-api-7d4b9-bbb22', 'prod', 250, 'kworker/u4:2', 'identity_mismatch', 'proc_identity', '/memfd:stage2', 1, 1)",
        params![uid_b],
    )
    .unwrap();

    tx.execute(
        "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, detail_file, json_pointer)
         VALUES ('0xsk1', 4026532001, 'AF_INET', 'tcp', 'ESTABLISHED', '127.0.0.1', 19090, '127.0.0.1', 50001, 'details/net.json', '/0'),
                ('0xsk2', 4026532002, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.11', 44123, '10.42.0.12', 8080, 'details/net.json', '/1'),
                ('0xsk3', 4026532002, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.11', 44124, '1.1.1.1', 443, 'details/net.json', '/2')",
        [],
    )
    .unwrap();

    fs::write(&rec_path, &rec_bytes).unwrap();
    tx.commit().unwrap();

    store_fixture_views(&td.path, true);
    let reader = AnalysisReader::open(&td.path).unwrap();

    let tls_objs = reader
        .objects(&QueryFilter {
            category: Some("tls".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(tls_objs.len(), 1);
    assert_eq!(tls_objs[0].object_id, "obj:tls:b");

    let crypto_objs = reader
        .objects(&QueryFilter {
            category: Some("crypto".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(crypto_objs.len(), 1);
    assert_eq!(crypto_objs[0].object_id, "obj:aes:b");

    let cfg_objs = reader
        .objects(&QueryFilter {
            category: Some("config".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cfg_objs.len(), 2);

    let cri_chains = reader
        .chains(&QueryFilter {
            kind: Some("cri_exec".into()),
            scope: Some("single_node".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cri_chains.len(), 1);
    assert_eq!(cri_chains[0].chain_id, "chain:cri:1");

    let mismatched_secrets = reader
        .secrets(&QueryFilter {
            kind: Some("k8s_sa_jwt".into()),
            mismatch_only: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(mismatched_secrets.len(), 1);
    assert_eq!(mismatched_secrets[0].secret_id, "sec:stolen");

    let cri_sessions = reader
        .sessions(&QueryFilter {
            protocol: Some("http2".into()),
            source: Some("cri".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cri_sessions.len(), 1);
    assert_eq!(cri_sessions[0].session_id, "sess:cri:1");

    let sock_drift = reader
        .drift(&QueryFilter {
            kind: Some("host_socket_mount".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sock_drift.len(), 1);
    assert_eq!(sock_drift[0].drift_id, "drift:sock:1");

    let ext_net = reader
        .net(&QueryFilter {
            protocol: Some("tcp".into()),
            external_only: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ext_net.sockets.len(), 1);
    assert_eq!(ext_net.sockets[0].dst_ip.as_deref(), Some("1.1.1.1"));
    let stored_socket_id: i64 = reader
        .conn
        .query_row(
            "SELECT id FROM kernel_sockets WHERE sock_address='0xsk3'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ext_net.sockets[0].socket_id, Some(stored_socket_id));

    let auto_diff = reader.diff(&DiffOptions::default()).unwrap();
    assert_eq!(auto_diff.mode, "auto_replicas");
    assert_eq!(auto_diff.pairs.len(), 1);
    let pair = &auto_diff.pairs[0];
    assert_eq!(
        pair.baseline.pod_name.as_deref(),
        Some("report-api-7d4b9-aaa11")
    );
    assert_eq!(
        pair.target.pod_name.as_deref(),
        Some("report-api-7d4b9-bbb22")
    );
    assert!(pair
        .go_object_diffs
        .iter()
        .any(|d| d.field_path.contains("AuthBypass") && d.left_value.as_deref() == Some("false")));
    assert!(!pair
        .go_object_diffs
        .iter()
        .any(|d| d.field_path.contains("HeapPtr")));
    assert!(!pair.process_diffs.is_empty());
    assert!(!pair.drift_diffs.is_empty());

    let explicit_diff = reader
        .diff(&DiffOptions {
            left: Some("report-api-7d4b9-aaa11".into()),
            right: Some("report-api-7d4b9-bbb22".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(explicit_diff.mode, "explicit");
    assert_eq!(explicit_diff.pairs.len(), 1);

    assert_eq!(
        rrudrok_storage::diff::derive_workload_stem("report-api-7f9c8-clean").as_deref(),
        Some("report-api")
    );
    assert_eq!(
        rrudrok_storage::diff::derive_workload_stem("report-api-7f9c8-tampered").as_deref(),
        Some("report-api")
    );
    assert_eq!(
        rrudrok_storage::diff::derive_workload_stem("victim-auth"),
        None
    );
}

#[allow(clippy::arc_with_non_send_sync)]
#[test]
fn go_bss_global_key_pipe_binding_and_overlayfs_aead_decryption() {
    use rrudrok_core::capture::DumpCase;
    use rrudrok_core::control_socket::ControlTrace;
    use rrudrok_core::isf::Isf;
    use rrudrok_core::isolation::IsolationSnapshot;
    use rrudrok_core::linux::LinuxKernel;
    use rrudrok_core::paging::PageTable;
    use rrudrok_core::tls_crypto::seal_aes_gcm;
    use rrudrok_kernel::carve::CapturePolicySummary;
    use rrudrok_kernel::dcache::DcacheFileRecord;
    use rrudrok_kernel::network::NetworkScanResult;
    use rrudrok_kernel::page_cache::FileExtent;
    use rrudrok_kernel::processes::{HostMountExposure, KernelFdRecord};
    use rrudrok_kernel::slab::SlabScanResult;
    use rrudrok_kernel::KernelAnalysisReport;
    use rrudrok_runtime::{
        CodeRepRecord, CodeUnitRecord, EvidenceRecordItem, RuntimeLinkRecord, RuntimeObjectRecord,
        RuntimeRootRecord, TargetAnalysisResult,
    };
    use rrudrok_storage::{write_analysis_outputs, WriteParams};
    use std::sync::Arc;

    let td = TestDir::new("go_bss_overlayfs_aead");
    let kdump_dir = td.path.join("kdump");
    let out_dir = td.path.join("out");
    fs::create_dir_all(&kdump_dir).unwrap();

    let key: [u8; 32] = *b"rrudrok-v100-aes256-test-key-01!";
    let key_hex = format!("0x{}", hex::encode(key));
    let nonce = [0x24u8; 12];
    let ct_tag = seal_aes_gcm(&key, &nonce, &[], b"SECRET_LOG_LINE_2026\n").unwrap();
    let mut enc_blob = nonce.to_vec();
    enc_blob.extend_from_slice(&ct_tag);

    let mut phys_ram = enc_blob.clone();
    phys_ram.resize(4096, 0);
    let mut lime = vec![0u8; 32];
    lime[0..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime.extend_from_slice(&phys_ram);
    fs::write(kdump_dir.join("memory.lime"), &lime).unwrap();
    let ram_len = phys_ram.len() as u64;
    fs::write(
        kdump_dir.join("ranges.jsonl"),
        format!("{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"),
    )
    .unwrap();
    fs::write(
        kdump_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "schema": 2,
            "tool": "kerneldump",
            "artifact": "memory.lime",
            "ram_ranges": [[0u64, ram_len]],
            "source": {
                "node": "n1",
                "boot_id": "boot-aead",
                "kernel_release": "6.8.0-test",
                "page_offset_base": 0xffff_8880_0000_0000u64
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let isf_path = td.path.join("isf.json");
    fs::write(
        &isf_path,
        r#"{"symbols":{},"user_types":{},"base_types":{},"enums":{}}"#,
    )
    .unwrap();

    let case = Arc::new(DumpCase::open(&kdump_dir, false).unwrap());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = Arc::new(LinuxKernel {
        case: Arc::clone(&case),
        isf,
        layer: PageTable::new(case, 0),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: 0xffff_8880_0000_0000,
        vmemmap_base: 0xffff_ea00_0000_0000,
    });

    let pod_uid = "aaaaaaaa-1111-2222-3333-444444444444".to_string();
    let kp = ProcessRecord {
        process_key: "400:9000".into(),
        task_address: "0xffff888000010000".into(),
        host_pid: 400,
        host_tgid: 400,
        ppid: 1,
        comm: "aes_encryptor".into(),
        starttime_ticks: 9000,
        cgroup_path: Some(format!("/kubepods/pod{pod_uid}/ctr1234567890abcdef")),
        pod_uid: Some(pod_uid.clone()),
        container_id: Some("ctr1234567890abcdef".into()),
        mm_address: 0xffff_8880_0002_0000,
        mm_pgd_phys: None,
        exe_path: Some("/usr/local/bin/aes_encryptor".into()),
        exe_inode_addr: None,
        exe_unlinked: false,
        spoofed_comm: false,
        argv: vec!["/usr/local/bin/aes_encryptor".into()],
        environ: vec![],
        uts_nodename: Some("encryptor-pod".into()),
        netns_inum: Some(4026539000),
        mntns_inum: Some(4026539001),
        parent_comm: Some("containerd-shim".into()),
        is_shim_exec_child: false,
        delta_ticks_after_sandbox: None,
        host_mounts: vec![HostMountExposure {
            mountpoint: "/var/log".into(),
            source_path: "/var/log".into(),
            devname: Some("overlay".into()),
            exposure_kind: "host_mount".into(),
        }],
    };
    let pipe_fd = KernelFdRecord {
        process_key: "400:9000".into(),
        host_pid: 400,
        fd: 7,
        file_address: "0xffff888000030000".into(),
        kind: "pipe".into(),
        path: "pipe:[9001]".into(),
        inode_address: Some("0xffff888000040000".into()),
        inode_number: Some("9001".into()),
        sk_address: None,
        filesystem_magic: Some(0x5049_5045),
        unlinked: Some(0),
        superblock_address: None,
        mapping_address: None,
    };
    let enc_dc = DcacheFileRecord {
        file_id: "dcache:1".into(),
        path: "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/var/log/secret.enc".into(),
        fs_type: "overlayfs".into(),
        inode_address: "0xffff888000050000".into(),
        inode_number: "5001".into(),
        size_bytes: enc_blob.len() as i64,
        cached_pages: 1,
        cached_bytes: enc_blob.len() as i64,
        unlinked: 0,
        status: "cached".into(),
        extents: vec![FileExtent {
            file_offset: 0,
            phys_addr: 0,
            length: enc_blob.len() as u64,
        }],
        issues: vec![],
    };

    let mut kernel_report = KernelAnalysisReport {
        kernel,
        node_name: "n1".into(),
        boot_id: "boot-aead".into(),
        kernel_release: "6.8.0-test".into(),
        capture_policy: "targeted".into(),
        policy_summary: CapturePolicySummary::default(),
        root_pgt_physical: 0,
        kaslr_slide: 0,
        processes: vec![kp],
        fds: vec![pipe_fd],
        threads: vec![],
        thread_activities: vec![],
        syscall_buffers: vec![],
        vmas: vec![],
        code_anomalies: vec![],
        dcache_files: vec![enc_dc],
        network: NetworkScanResult::default(),
        control_trace: ControlTrace::default(),
        slab: SlabScanResult::default(),
        tty_buffers: vec![],
        printk_events: vec![],
        carved_artifacts: vec![],
        isolation: IsolationSnapshot::default(),
        scan_warnings: vec![],
    };

    let manifest_path = td.path.join("pod_manifest.json");
    fs::write(&manifest_path, b"{}").unwrap();
    let core_path = td.path.join("core.400.9000");
    fs::write(&core_path, b"CORE_PLACEHOLDER").unwrap();
    let pod_target = rrudrok_core::elf_core::PodTarget {
        target_id: "400:9000".into(),
        host_pid: 400,
        starttime_ticks: 9000,
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("encryptor-pod".into()),
        pod_namespace: Some("default".into()),
        container_id: Some("ctr1234567890abcdef".into()),
        container_name: Some("aes-encryptor".into()),
        cgroup: None,
        executable: Some("/usr/local/bin/aes_encryptor".into()),
        args: vec!["/usr/local/bin/aes_encryptor".into()],
        capture_status: "complete".into(),
        core_sha256: Some("0000".into()),
        begin_ns: None,
        end_ns: None,
        core_path,
        manifest_path: manifest_path.clone(),
        manifest_mappings: vec![],
    };
    let mut manifest = PodManifestLoaded {
        manifest_path,
        manifest_sha256: "0000".into(),
        schema: Some(2),
        node: Some("n1".into()),
        boot_id: Some("boot-aead".into()),
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("encryptor-pod".into()),
        pod_namespace: Some("default".into()),
        begin_ns: None,
        end_ns: None,
        status: Some("complete".into()),
        targets: vec![pod_target.clone()],
        warnings: vec![],
        memory_gaps: Default::default(),
    };

    let rt = TargetAnalysisResult {
        target_id: "400:9000".into(),
        engine: "runtime".into(),
        runtime: "go".into(),
        version: Some("go1.26.2".into()),
        status: "complete".into(),
        records: vec![
            EvidenceRecordItem {
                record_id: "obj:enc".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                kind: "runtime_object".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "type_name": "main.EncryptionState",
                    "fields": {
                        "Key": key_hex,
                        "HoldReader": { "file": { "pfd": { "Sysfd": 7 }, "name": "pipe:[9001]" } }
                    }
                }),
            },
            EvidenceRecordItem {
                record_id: "obj:file7".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                kind: "runtime_object".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "type_name": "*os.File",
                    "fields": {
                        "file": { "fields": { "pfd": { "fields": { "Sysfd": 7 } }, "name": "pipe:[9001]" } }
                    }
                }),
            },
            EvidenceRecordItem {
                record_id: "cu:1:meta".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                kind: "code_unit".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "function": {
                        "source_file": "main.go",
                        "source_line": 42,
                        "dialect": "go",
                        "pseudocode": "func main.encryptLogs() {\n    gcm.Seal(...)\n}"
                    }
                }),
            },
            EvidenceRecordItem {
                record_id: "cu:1:cfg".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                kind: "control_flow".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "cfg_closed": true,
                    "blocks": [
                        {"start":"0x490000","end":"0x49000a","instructions":3,"terminator":"conditional_jump"},
                        {"start":"0x49000a","end":"0x49000b","instructions":1,"terminator":"return"}
                    ],
                    "edges": [
                        {"source":"0x490000","target":"0x490000","kind":"branch_true","status":"resolved"},
                        {"source":"0x490000","target":"0x49000a","kind":"branch_false","status":"resolved"}
                    ],
                    "calls": [{
                        "pc":"0x490004","target":"0x480000","target_name":"main.consume",
                        "kind":"direct","target_status":"resolved_name","arg_status":"partial",
                        "signature_basis":"observed_callee_input_uses",
                        "arguments":[{
                            "name":"input","location":"rax","status":"entry_register","value":"entry rax",
                            "origin_pcs":["0x490000"],"value_class":"buffer","length":14,"capacity":16,
                            "source":{"kind":"function_parameter","name":"path","ordinal":1},
                            "input_use":{"slot":1,"pc":"0x480010","callee":"main.consume","role":"buffer","value_class":"buffer"},
                            "new_optional_field":"older Readers ignore additive annotations"
                        }, {
                            "name":"path","location":"rsi","status":"process_argv_element","value":"argv[1]",
                            "origin_pcs":["0x490000"],"value_class":"pointer",
                            "source":{"kind":"process_argv_element","pc":"0x490000","argv_index":1,
                                      "startup_proof_pcs":["0x470000","0x470010"]}
                        }]
                    }]
                }),
            },
            EvidenceRecordItem {
                record_id: "cu:1:dis".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                kind: "disassembly".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "instructions":[
                        {"pc":"0x490000","size":4,"mnemonic":"mov"},
                        {"pc":"0x490004","size":4,"mnemonic":"call"},
                        {"pc":"0x490008","size":2,"mnemonic":"jne"},
                        {"pc":"0x49000a","size":1,"mnemonic":"ret"}
                    ]
                }),
            },
        ],
        observations: vec![],
        code_units: vec![
            CodeUnitRecord {
                unit_id: "cu:1".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                module_id: "main".into(),
                name: "main.encryptLogs".into(),
                kind: "function".into(),
                record_id: "cu:1:meta".into(),
                start_addr: 0x490000,
                end_addr: 0x490100,
            },
            CodeUnitRecord {
                unit_id: "cu:catalog".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                module_id: "main".into(),
                name: "main.catalogOnly".into(),
                kind: "function".into(),
                record_id: "".into(),
                start_addr: 0x491000,
                end_addr: 0x491100,
            },
        ],
        code_reps: vec![
            CodeRepRecord {
                representation_id: "rep:1".into(),
                unit_id: "cu:1".into(),
                kind: "pseudocode".into(),
                producer: "rrudrok-runtime".into(),
                producer_version: "1.0.0".into(),
                status: "complete".into(),
                record_id: "cu:1:meta".into(),
            },
            CodeRepRecord {
                representation_id: "rep:cfg".into(),
                unit_id: "cu:1".into(),
                kind: "control_flow".into(),
                producer: "rrudrok-runtime".into(),
                producer_version: "1.0.0".into(),
                status: "complete".into(),
                record_id: "cu:1:cfg".into(),
            },
            CodeRepRecord {
                representation_id: "rep:dis".into(),
                unit_id: "cu:1".into(),
                kind: "disassembly".into(),
                producer: "rrudrok-runtime".into(),
                producer_version: "1.0.0".into(),
                status: "complete".into(),
                record_id: "cu:1:dis".into(),
            },
        ],
        blobs: vec![],
        runtime_objects: vec![
            RuntimeObjectRecord {
                object_id: "obj:enc".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                address: Some(0x00c0_0010_0000),
                type_name: "main.EncryptionState".into(),
                object_kind: "go_value".into(),
                status: "complete".into(),
            },
            RuntimeObjectRecord {
                object_id: "obj:file7".into(),
                target_id: "400:9000".into(),
                input_id: "core:400:9000".into(),
                address: Some(0x00c0_0010_0100),
                type_name: "*os.File".into(),
                object_kind: "go_value".into(),
                status: "complete".into(),
            },
        ],
        goroutines: vec![],
        capabilities: vec![],
        runtime_issues: vec![],
        core_scan: None,
        runtime_roots: vec![RuntimeRootRecord {
            root_id: "root:bss:1".into(),
            target_id: "400:9000".into(),
            input_id: "core:400:9000".into(),
            kind: "global_bss".into(),
            root_name: Some("main.heldState".into()),
            goroutine_address: None,
            frame_index: None,
            slot_address: 0x501000,
            value_address: Some(0x00c0_0010_0000),
            func_name: None,
            raw_pc: None,
            argp: None,
            frame_identity: None,
            status: "resolved".into(),
            target_object_id: Some("obj:enc".into()),
            basis: "dwarf_bss_symbol".into(),
        }],
        runtime_links: vec![RuntimeLinkRecord {
            link_id: "link:holdreader:1".into(),
            target_id: "400:9000".into(),
            input_id: "core:400:9000".into(),
            source_id: "obj:enc".into(),
            dst_id: "obj:file7".into(),
            relationship: "field_ptr".into(),
            member_name: Some("HoldReader".into()),
            element_index: None,
            status: "resolved".into(),
            record_id: None,
            basis: "struct_field_pointer".into(),
        }],
    };

    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-aead-v8",
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: std::slice::from_ref(&manifest),
        pod_targets: std::slice::from_ref(&pod_target),
        pod_core_dirs: &[],
        runtime_results: std::slice::from_ref(&rt),
        verify_hashes: false,
        started_at: "2026-11-18T00:00:00Z",
        finished_at: "2026-11-18T00:00:05Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let secrets = reader.secrets(&QueryFilter::default()).unwrap();
    let sym = secrets
        .iter()
        .find(|s| s.secret_kind == "symmetric_key")
        .expect("symmetric_key in secret_lineage");
    assert_eq!(sym.raw_value.as_deref(), Some(key_hex.as_str()));

    // Recovery may add ELF symbols after the initial kernel and runtime index was written.
    // The public reader must include the entire final index, including late record bounds.
    for table in ["code_units", "runtime_objects", "record_refs"] {
        let (public, stored): (i64, i64) = reader
            .conn
            .query_row(
                &format!(
                    "SELECT (SELECT count(*) FROM {table}), (SELECT count(*) FROM main.{table})"
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(public, stored, "{table}");
    }
    let storage_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(storage_manifest["evidence_format"], 1);
    let packs = storage_manifest["packs"].as_array().unwrap();
    for name in ["blobs/audit_runs.bin", "blobs/socket_messages.bin"] {
        use sha2::{Digest, Sha256};
        let entry = packs.iter().find(|v| v["path"] == name).expect(name);
        let bytes = fs::read(out_dir.join(name)).unwrap();
        assert_eq!(entry["size_bytes"].as_u64(), Some(bytes.len() as u64));
        assert_eq!(entry["sha256"], hex::encode(Sha256::digest(&bytes)));
    }

    let objs = reader
        .objects(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    let enc_obj = objs
        .iter()
        .find(|o| o.object_id == "obj:enc")
        .expect("obj:enc present");
    assert!(enc_obj
        .roots
        .iter()
        .any(|r| r["symbol_name"].as_str() == Some("main.heldState")
            && r["section_name"].as_str() == Some(".bss")));
    let file_obj = objs
        .iter()
        .find(|o| o.object_id == "obj:file7")
        .expect("obj:file7 present");
    assert!(file_obj
        .resource_bindings
        .iter()
        .any(|b| b["fd_number"].as_i64() == Some(7)));

    let units = reader.code(&QueryFilter::default()).unwrap();
    assert_eq!(units[0].dialect.as_deref(), Some("go"));
    assert_eq!(units[0].source_file.as_deref(), Some("main.go"));
    assert_eq!(units[0].source_line, Some(42));

    let saved: String = reader
        .conn
        .query_row(
            "SELECT flow_json FROM function_flow_views WHERE unit_id='cu:1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
    let stored_count = reader
        .conn
        .query_row("SELECT count(*) FROM function_flow_views", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(stored_count, 1);
    assert_eq!(saved["blocks"][0]["terminator_pc"], "0x490008");
    assert_eq!(saved["edges"][0]["in_cycle"], true);
    assert_eq!(
        saved["calls"][0]["arguments"][0]["input_use"]["role"],
        "buffer"
    );
    assert!(saved.get("disassembly").is_none());

    let isolated = td.path.join("flow_db_only");
    fs::create_dir(&isolated).unwrap();
    fs::copy(out_dir.join("analysis.db"), isolated.join("analysis.db")).unwrap();
    let before = fs::read(isolated.join("analysis.db")).unwrap();
    let standalone = AnalysisReader::open(&isolated.join("analysis.db")).unwrap();
    let flow = standalone
        .function_flows(&QueryFilter {
            query: Some("main.encryptLogs".into()),
            ..Default::default()
        })
        .unwrap()
        .pop()
        .unwrap();
    assert!(flow.precomputed);
    assert_eq!(flow.blocks[0].condition.as_deref(), Some("jne"));
    assert!(flow.edges[0].in_cycle);
    assert_eq!(flow.calls[0].block.as_deref(), Some("0x490000"));
    let argument = &flow.calls[0].arguments[0];
    let source = argument.source.as_ref().unwrap();
    assert_eq!(source.name.as_deref(), Some("path"));
    assert_eq!(source.ordinal, Some(1));
    assert_eq!(argument.length, Some(14));
    assert_eq!(argument.capacity, Some(16));
    assert_eq!(argument.input_use.as_ref().unwrap().pc, "0x480010");
    assert_eq!(
        argument.input_use.as_ref().unwrap().value_class.as_deref(),
        Some("buffer")
    );
    let argv_argument = &flow.calls[0].arguments[1];
    let argv_source = argv_argument.source.as_ref().unwrap();
    assert_eq!(argv_source.kind, "process_argv_element");
    assert_eq!(argv_source.argv_index, Some(1));
    assert_eq!(argv_source.pc.as_deref(), Some("0x490000"));
    assert_eq!(argv_source.startup_proof_pcs, ["0x470000", "0x470010"]);
    assert_eq!(argv_argument.origin_pcs, ["0x490000"]);
    assert_eq!(fs::read(isolated.join("analysis.db")).unwrap(), before);

    let second_dir = td.path.join("flow_second_node");
    kernel_report.node_name = "n2".into();
    kernel_report.boot_id = "boot-aead-2".into();
    kernel_report.isolation.scope = rrudrok_core::control_socket::CaptureScope {
        node_name: "n2".into(),
        boot_id: "boot-aead-2".into(),
        capture_id: "run-aead-v8-2".into(),
    };
    manifest.node = Some("n2".into());
    manifest.boot_id = Some("boot-aead-2".into());
    write_analysis_outputs(&WriteParams {
        out_dir: &second_dir,
        run_id: "run-aead-v8-2",
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: &[manifest],
        pod_targets: &[pod_target],
        pod_core_dirs: &[],
        runtime_results: &[rt],
        verify_hashes: false,
        started_at: "2026-11-18T00:00:10Z",
        finished_at: "2026-11-18T00:00:15Z",
    })
    .unwrap();

    let cluster_dir = td.path.join("flow_cluster");
    fs::create_dir_all(cluster_dir.join("details")).unwrap();
    rrudrok_storage::correlate_existing_node_dirs(
        &cluster_dir,
        &[
            ("first".into(), out_dir.clone()),
            ("second".into(), second_dir),
        ],
    )
    .unwrap();
    let isolated_cluster = td.path.join("flow_cluster_db_only");
    fs::create_dir(&isolated_cluster).unwrap();
    fs::copy(
        cluster_dir.join("analysis.db"),
        isolated_cluster.join("analysis.db"),
    )
    .unwrap();
    let clustered = AnalysisReader::open(&isolated_cluster.join("analysis.db")).unwrap();
    let flows = clustered
        .function_flows(&QueryFilter {
            query: Some("main.encryptLogs".into()),
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(flows.len(), 2);
    assert!(flows
        .iter()
        .all(|flow| flow.precomputed && flow.edges[0].in_cycle));
    let mut sources: Vec<_> = flows
        .iter()
        .filter_map(|flow| flow.source_node_id.as_deref())
        .collect();
    sources.sort_unstable();
    assert_eq!(sources, ["first", "second"]);

    let drifts = reader.drift(&QueryFilter::default()).unwrap();
    let enc_drift = drifts
        .iter()
        .find(|d| d.path == "/var/log/secret.enc")
        .expect("OverlayFS stripped /var/log/secret.enc drift row");
    assert_eq!(enc_drift.decrypted_status.as_deref(), Some("tag_verified"));
    assert!(enc_drift
        .decrypted_preview_utf8
        .as_deref()
        .unwrap_or("")
        .contains("SECRET_LOG_LINE_2026"));

    let chains = reader.chains(&QueryFilter::default()).unwrap();
    assert!(chains.iter().any(|c| c.chain_kind == "workload_file_impact"
        && c.data_artifacts.iter().any(|p| p == "/var/log/secret.enc")));
}

#[test]
fn cluster_peer_key_cross_node_aead_decryption() {
    use rrudrok_core::tls_crypto::seal_aes_gcm;
    use rrudrok_storage::correlate_existing_node_dirs;
    use rrudrok_storage::writer::{SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8};

    let td = TestDir::new("cluster_peer_aead");
    let n1_dir = td.path.join("nodes/node-a");
    let n2_dir = td.path.join("nodes/node-b");
    let cluster_dir = td.path.join("cluster_out");
    for d in [
        &n1_dir.join("records"),
        &n2_dir.join("records"),
        &cluster_dir.join("details"),
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let seed_v8 = |dir: &PathBuf, node: &str, slug: &str| -> Connection {
        let c = open_initialized_v4_db(&dir.join("analysis.db"));
        for s in [SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8] {
            c.execute_batch(s).unwrap();
        }
        c.execute(
            "INSERT INTO analysis_runs VALUES (?1, '2026-11-18T00:00:00Z', '2026-11-18T00:00:01Z', 'complete', 'boot', ?2, '6.8', '{}', 1, 'details/result.json')",
            params![format!("run-{slug}"), node],
        ).unwrap();
        c.execute(
            "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, capture_policy, atomic, poddump_count, sub_output_dir)
             VALUES (?1, ?2, 'boot', '6.8', '2026-11-18T00:00:00Z', 'targeted', 0, 1, '.')",
            params![slug, node],
        ).unwrap();
        c
    };

    let key: [u8; 32] = *b"rrudrok-v100-xnode-aead-key-002!";
    let key_hex = format!("0x{}", hex::encode(key));
    let nonce = [0x99u8; 12];
    let ct_tag = seal_aes_gcm(&key, &nonce, &[], b"CROSS_NODE_SECRET_PAYLOAD").unwrap();
    let mut frame = nonce.to_vec();
    frame.extend_from_slice(&ct_tag);
    let frame_hex = format!("0x{}", hex::encode(&frame));

    // Node A holds TransferState.Key and sends to Node B
    {
        let c = seed_v8(&n1_dir, "node-a", "node-a");
        c.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('node-a', 'uid-send-a', 'sender-pod', 'default', '10.244.1.10', 'target', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:10', '10:1', '0xffff1', 10, 10, 1, 'sender', 1, 'sender-pod', 'default', 'uid-send-a', 'matched', 'go', 'd.json', '/p/0', 'node-a')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, owner_pids_json, detail_file, json_pointer)
             VALUES ('0xska', 1001, 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.1.10', 45000, '10.244.2.20', 18443, '[10]', 's.json', '/0')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, origin_node, origin_pod_uid, origin_pod_name, origin_source, sighting_count, cross_pod_spread, cross_node_spread)
             VALUES ('sec:aead:1', 'symmetric_key', 'main.TransferState.Key', '00112233', ?1, 'node-a', 'uid-send-a', 'sender-pod', 'runtime_root_object', 1, 0, 0)",
            params![key_hex],
        ).unwrap();
    }

    // Node B holds ReceiveState.Frame in runtime_objects with no local key
    {
        let c = seed_v8(&n2_dir, "node-b", "node-b");
        c.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, live_proc_count, dead_slab_count, target_dump_count, confidence, basis_json)
             VALUES ('node-b', 'uid-recv-b', 'receiver-pod', 'default', '10.244.2.20', 'target', 'SANDBOX_ALIVE', 1, 0, 1, 'HIGH', '{}')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO processes(process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid, match_status, runtime_family, detail_file, json_pointer, node_name)
             VALUES ('pk:20', '20:1', '0xffff2', 20, 20, 1, 'receiver', 1, 'receiver-pod', 'default', 'uid-recv-b', 'matched', 'go', 'd.json', '/p/0', 'node-b')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, owner_pids_json, detail_file, json_pointer)
             VALUES ('0xskb', 2002, 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.2.20', 18443, '10.244.1.10', 45000, '[20]', 's.json', '/0')",
            [],
        ).unwrap();
        let line = serde_json::to_vec(&json!({
            "type_name": "main.ReceiveState",
            "fields": { "Frame": frame_hex }
        }))
        .unwrap();
        fs::write(n2_dir.join("records/details.jsonl"), &line).unwrap();
        c.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
             VALUES ('core:20:1', 'run-node-b', 'poddump_core', 'core.20', 'deadbeef', 1024, 'complete')",
            [],
        ).unwrap();
        c.execute(
            "INSERT INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES ('obj:recv', 'runtime_object', 'runtime', '20:1', 'core:20:1', 'records/details.jsonl', 0, ?1, 'deadbeef', 'records/details.jsonl', '/0', 8)",
            params![line.len() as i64],
        ).unwrap();
        c.execute(
            "INSERT INTO runtime_objects(object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id)
             VALUES ('obj:recv', 'runtime', '20:1', 'core:20:1', X'000000c000200000', 'main.ReceiveState', 'go_value', 'complete', 'obj:recv')",
            [],
        ).unwrap();
    }

    correlate_existing_node_dirs(
        &cluster_dir,
        &[("node-a".into(), n1_dir), ("node-b".into(), n2_dir)],
    )
    .unwrap();

    let reader = AnalysisReader::open(&cluster_dir).unwrap();
    let _ = reader.summary().unwrap();
    let sockets = reader
        .net(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap()
        .sockets;
    assert_eq!(sockets.len(), 2);
    for socket in &sockets {
        let catalog_id: i64 = reader
            .conn
            .query_row(
                "SELECT id FROM kernel_sockets WHERE sock_address=?1",
                [&socket.sock_address],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(socket.socket_id, Some(catalog_id));
    }
    let sess = reader
        .sessions(&QueryFilter {
            protocol: Some("aead".into()),
            ..Default::default()
        })
        .unwrap();
    let hit = sess
        .iter()
        .find(|s| s.source_kind == "aead_cross_node_frame")
        .expect("aead_cross_node_frame decrypted via peer key");
    assert_eq!(hit.pod_uid.as_deref(), Some("uid-recv-b"));
    assert_eq!(hit.basis.as_ref().unwrap()["tag_verified"], json!(true));
    assert_eq!(
        hit.basis.as_ref().unwrap()["cross_node_peer_key"],
        json!(true)
    );
    assert!(hit
        .preview_utf8
        .as_deref()
        .unwrap_or("")
        .contains("CROSS_NODE_SECRET_PAYLOAD"));
}

#[allow(clippy::arc_with_non_send_sync)]
#[test]
fn ingests_known_library_streams_residuals_exec_k8s_db_ssh_end_to_end() {
    use rrudrok_core::capture::DumpCase;
    use rrudrok_core::control_socket::ControlTrace;
    use rrudrok_core::elf_core::{PodManifestLoaded, PodTarget};
    use rrudrok_core::isf::Isf;
    use rrudrok_core::isolation::IsolationSnapshot;
    use rrudrok_core::linux::LinuxKernel;
    use rrudrok_core::paging::PageTable;
    use rrudrok_kernel::carve::CapturePolicySummary;
    use rrudrok_kernel::network::{KernelSocketRecord, NetworkScanResult};
    use rrudrok_kernel::processes::{KernelFdRecord, ProcessRecord};
    use rrudrok_kernel::slab::SlabScanResult;
    use rrudrok_kernel::KernelAnalysisReport;
    use rrudrok_runtime::{EvidenceRecordItem, RuntimeObjectRecord, TargetAnalysisResult};
    use rrudrok_storage::{write_analysis_outputs, WriteParams};
    use std::sync::Arc;

    let td = TestDir::new("known_lib_integration");
    let kdump_dir = td.path.join("kdump");
    let out_dir = td.path.join("out");
    fs::create_dir_all(&kdump_dir).unwrap();

    let phys_ram = vec![0u8; 4096];
    let mut lime = vec![0u8; 32];
    lime[0..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime.extend_from_slice(&phys_ram);
    fs::write(kdump_dir.join("memory.lime"), &lime).unwrap();
    let ram_len = phys_ram.len() as u64;
    fs::write(
        kdump_dir.join("ranges.jsonl"),
        format!("{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"),
    )
    .unwrap();
    fs::write(
        kdump_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "schema": 2,
            "tool": "kerneldump",
            "artifact": "memory.lime",
            "ram_ranges": [[0u64, ram_len]],
            "source": {
                "node": "node-v7",
                "boot_id": "boot-v7",
                "kernel_release": "6.8.0-test",
                "page_offset_base": 0xffff_8880_0000_0000u64
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let isf_path = td.path.join("isf.json");
    fs::write(
        &isf_path,
        r#"{"symbols":{},"user_types":{},"base_types":{},"enums":{}}"#,
    )
    .unwrap();

    let case = Arc::new(DumpCase::open(&kdump_dir, false).unwrap());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = Arc::new(LinuxKernel {
        case: Arc::clone(&case),
        isf,
        layer: PageTable::new(case, 0),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: 0xffff_8880_0000_0000,
        vmemmap_base: 0xffff_ea00_0000_0000,
    });

    let pod_uid = "11111111-2222-3333-4444-555555555555".to_string();
    let mut rt = TargetAnalysisResult {
        target_id: "100:10".into(),
        engine: "runtime".into(),
        runtime: "go".into(),
        status: "complete".into(),
        ..Default::default()
    };
    rt.records.extend([
        EvidenceRecordItem {
            record_id: "h2_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_http2_stream".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "stream_address": "0x200010",
                "protocol": "http2",
                "method": "POST",
                "path": "/v2/token",
                "host": "api.cluster.local",
                "active": true,
                "fd": 9,
                "local_endpoint": "10.0.0.5:443",
                "remote_endpoint": "10.0.0.8:52000",
                "unread_preview": "grant_type=client_credentials"
            }),
        },
        EvidenceRecordItem {
            record_id: "grpc_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_grpc_stream".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "stream_address": "0x200040",
                "protocol": "grpc",
                "method": "/runtime.v1.RuntimeService/ExecSync",
                "path": "/runtime.v1.RuntimeService/ExecSync",
                "host": "unix://containerd.sock",
                "active": true,
                "fd": 9,
                "local_endpoint": "10.0.0.5:443",
                "remote_endpoint": "10.0.0.8:52000"
            }),
        },
        EvidenceRecordItem {
            record_id: "hpack_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_http2_hpack_table".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x200080",
                "active": false,
                "residual_kind": "hpack_dynamic_table_residual",
                "headers": [
                    {"name": "authorization", "value": "Bearer hpack-res-secret-v7", "sensitive": true}
                ]
            }),
        },
        EvidenceRecordItem {
            record_id: "bufio_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_bufio_buffer".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x2000c0",
                "role": "bufio.Reader",
                "fd": 9,
                "unread_bytes": 12,
                "unread_text": "LIVE_UNREAD!",
                "consumed_residual_bytes": 10,
                "consumed_residual_text": "OLD_READ!!"
            }),
        },
        EvidenceRecordItem {
            record_id: "exec_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_exec_cmd".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x200100",
                "category": "exec",
                "path": "/usr/bin/curl",
                "args": ["curl", "https://10.0.0.8/ex"],
                "child_pid": 202,
                "pipes": [{"stream": "stdin", "fd": 9}]
            }),
        },
        EvidenceRecordItem {
            record_id: "k8s_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_k8s_config".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x200200",
                "category": "k8s",
                "host": "https://10.96.0.1:443",
                "bearer_token": "k8s-restcfg-bearer-v7-tok",
                "key_data": "-----BEGIN EC PRIVATE KEY-----\nv7key"
            }),
        },
        EvidenceRecordItem {
            record_id: "db_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_db_client".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x200300",
                "category": "db",
                "driver": "pgx",
                "host": "10.0.0.9",
                "database": "prod",
                "user": "app",
                "password": "pgx-db-password-v7",
                "fd": 9,
                "local_endpoint": "10.0.0.5:443",
                "remote_endpoint": "10.0.0.8:52000"
            }),
        },
        EvidenceRecordItem {
            record_id: "ssh_1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "go_ssh_session".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "address": "0x200400",
                "category": "ssh",
                "user": "deploy",
                "session_id": "deadbeef01",
                "fd": 9,
                "local_endpoint": "10.0.0.5:443",
                "remote_endpoint": "10.0.0.8:52000"
            }),
        },
    ]);
    rt.runtime_objects.extend([
        RuntimeObjectRecord {
            object_id: "obj:k8s:1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            address: Some(0x200200),
            type_name: "k8s.io/client-go/rest.Config".into(),
            object_kind: "go_k8s_config".into(),
            status: "observed".into(),
        },
        RuntimeObjectRecord {
            object_id: "obj:db:1".into(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            address: Some(0x200300),
            type_name: "pgconn.PgConn".into(),
            object_kind: "go_db_client".into(),
            status: "observed".into(),
        },
    ]);

    let kp_parent = ProcessRecord {
        process_key: "100:10".into(),
        task_address: "0xffff888000010000".into(),
        host_pid: 100,
        host_tgid: 100,
        ppid: 1,
        comm: "srv".into(),
        starttime_ticks: 10,
        cgroup_path: Some(format!("/kubepods/pod{pod_uid}/ctr1234567890abcdef")),
        pod_uid: Some(pod_uid.clone()),
        container_id: Some("ctr1234567890abcdef".into()),
        mm_address: 0xffff_8880_0002_0000,
        mm_pgd_phys: None,
        exe_path: Some("/app/srv".into()),
        exe_inode_addr: None,
        exe_unlinked: false,
        spoofed_comm: false,
        argv: vec!["/app/srv".into()],
        environ: vec![],
        uts_nodename: Some("srv-pod".into()),
        netns_inum: Some(4000),
        mntns_inum: Some(4001),
        parent_comm: Some("containerd-shim".into()),
        is_shim_exec_child: false,
        delta_ticks_after_sandbox: None,
        host_mounts: vec![],
    };
    let kp_child = ProcessRecord {
        process_key: "202:20".into(),
        task_address: "0xffff888000020000".into(),
        host_pid: 202,
        host_tgid: 202,
        ppid: 100,
        comm: "curl".into(),
        starttime_ticks: 20,
        cgroup_path: Some(format!("/kubepods/pod{pod_uid}/ctr1234567890abcdef")),
        pod_uid: Some(pod_uid.clone()),
        container_id: Some("ctr1234567890abcdef".into()),
        mm_address: 0xffff_8880_0003_0000,
        mm_pgd_phys: None,
        exe_path: Some("/usr/bin/curl".into()),
        exe_inode_addr: None,
        exe_unlinked: false,
        spoofed_comm: false,
        argv: vec!["/usr/bin/curl".into()],
        environ: vec![],
        uts_nodename: Some("srv-pod".into()),
        netns_inum: Some(4000),
        mntns_inum: Some(4001),
        parent_comm: Some("srv".into()),
        is_shim_exec_child: false,
        delta_ticks_after_sandbox: None,
        host_mounts: vec![],
    };
    let kfd = KernelFdRecord {
        process_key: "100:10".into(),
        host_pid: 100,
        fd: 9,
        file_address: "0xffff888000030000".into(),
        kind: "socket".into(),
        path: "socket:[99]".into(),
        inode_address: Some("0xffff888000040000".into()),
        inode_number: Some("99".into()),
        sk_address: Some("0xsock9".into()),
        filesystem_magic: None,
        unlinked: Some(0),
        superblock_address: None,
        mapping_address: None,
    };
    let mut knet = NetworkScanResult::default();
    knet.sockets.push(KernelSocketRecord {
        sock_address: "0xsock9".into(),
        protocol: "TCP".into(),
        state: "ESTABLISHED".into(),
        src_ip: Some("10.0.0.5".into()),
        src_port: Some(443),
        dst_ip: Some("10.0.0.8".into()),
        dst_port: Some(52000),
        owner_pids: vec![100],
        netns_inum: Some(4000),
        ..Default::default()
    });

    let kernel_report = KernelAnalysisReport {
        kernel,
        node_name: "node-v7".into(),
        boot_id: "boot-v7".into(),
        kernel_release: "6.8.0-test".into(),
        capture_policy: "targeted".into(),
        policy_summary: CapturePolicySummary::default(),
        root_pgt_physical: 0,
        kaslr_slide: 0,
        processes: vec![kp_parent, kp_child],
        fds: vec![kfd],
        threads: vec![],
        thread_activities: vec![],
        syscall_buffers: vec![],
        vmas: vec![],
        code_anomalies: vec![],
        dcache_files: vec![],
        network: knet,
        control_trace: ControlTrace::default(),
        slab: SlabScanResult::default(),
        tty_buffers: vec![],
        printk_events: vec![],
        carved_artifacts: vec![],
        isolation: IsolationSnapshot::default(),
        scan_warnings: vec![],
    };

    let manifest_path = td.path.join("pod_manifest.json");
    fs::write(&manifest_path, b"{}").unwrap();
    let core_path = td.path.join("core.100.10");
    fs::write(&core_path, b"CORE_PLACEHOLDER").unwrap();
    let pod_target = PodTarget {
        target_id: "100:10".into(),
        host_pid: 100,
        starttime_ticks: 10,
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("srv-pod".into()),
        pod_namespace: Some("default".into()),
        container_id: Some("ctr1234567890abcdef".into()),
        container_name: Some("srv".into()),
        cgroup: None,
        executable: Some("/app/srv".into()),
        args: vec!["/app/srv".into()],
        capture_status: "complete".into(),
        core_sha256: Some("0000".into()),
        begin_ns: None,
        end_ns: None,
        core_path,
        manifest_path: manifest_path.clone(),
        manifest_mappings: vec![],
    };
    let manifest = PodManifestLoaded {
        manifest_path,
        manifest_sha256: "0000".into(),
        schema: Some(2),
        node: Some("node-v7".into()),
        boot_id: Some("boot-v7".into()),
        pod_uid: Some(pod_uid),
        pod_name: Some("srv-pod".into()),
        pod_namespace: Some("default".into()),
        begin_ns: None,
        end_ns: None,
        status: Some("complete".into()),
        targets: vec![pod_target.clone()],
        warnings: vec![],
        memory_gaps: Default::default(),
    };

    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-v7-libs",
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: &[manifest],
        pod_targets: &[pod_target],
        pod_core_dirs: &[],
        runtime_results: &[rt],
        verify_hashes: false,
        started_at: "2026-11-19T00:00:00Z",
        finished_at: "2026-11-19T00:00:05Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let reqs = reader.requests(&QueryFilter::default()).unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "expected http2 + grpc in requests(): {reqs:?}"
    );
    let h2_only = reader
        .requests(&QueryFilter {
            protocol: Some("http2".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(h2_only.len(), 1);
    assert_eq!(h2_only[0].path_or_uri.as_deref(), Some("/v2/token"));

    let sess = reader.sessions(&QueryFilter::default()).unwrap();
    assert!(sess.iter().any(|s| s.source_kind == "go_http2_hpack_table"));
    assert!(sess
        .iter()
        .any(|s| s.source_kind == "bufio_consumed_residual"));

    let k8s_objs = reader
        .objects(&QueryFilter {
            category: Some("k8s".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(k8s_objs.len(), 1);

    let secrets = reader.secrets(&QueryFilter::default()).unwrap();
    assert!(secrets.iter().any(|s| s.secret_kind == "k8s_client_cert"));
    assert!(secrets.iter().any(|s| s.secret_kind == "db_credential"));
    assert!(secrets.iter().any(|s| s.secret_kind == "k8s_bearer_token"));

    let chains = reader.chains(&QueryFilter::default()).unwrap();
    assert!(chains
        .iter()
        .any(|c| c.chain_kind == "exec_subprocess_chain"));
    assert!(chains.iter().any(|c| c.chain_kind == "db_session_chain"));
    assert!(chains.iter().any(|c| c.chain_kind == "ssh_tunnel_chain"));
}

#[allow(clippy::arc_with_non_send_sync)]
#[test]
fn pod_core_verified_ciphertext_recovers_locked_file_when_dcache_extents_empty() {
    use rrudrok_core::capture::DumpCase;
    use rrudrok_core::control_socket::ControlTrace;
    use rrudrok_core::elf_core::{PodManifestLoaded, PodTarget};
    use rrudrok_core::isf::Isf;
    use rrudrok_core::isolation::IsolationSnapshot;
    use rrudrok_core::linux::LinuxKernel;
    use rrudrok_core::paging::PageTable;
    use rrudrok_core::tls_crypto::seal_aes_gcm;
    use rrudrok_kernel::carve::CapturePolicySummary;
    use rrudrok_kernel::dcache::DcacheFileRecord;
    use rrudrok_kernel::network::NetworkScanResult;
    use rrudrok_kernel::processes::{KernelFdRecord, ProcessRecord};
    use rrudrok_kernel::slab::SlabScanResult;
    use rrudrok_kernel::KernelAnalysisReport;
    use rrudrok_runtime::{EvidenceRecordItem, RuntimeObjectRecord, TargetAnalysisResult};
    use rrudrok_storage::{write_analysis_outputs, WriteParams};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    let td = TestDir::new("pod_core_verified_ciphertext");
    let kdump_dir = td.path.join("kdump");
    let out_dir = td.path.join("out");
    fs::create_dir_all(&kdump_dir).unwrap();

    let phys_ram = vec![0u8; 4096];
    let mut lime = vec![0u8; 32];
    lime[0..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime.extend_from_slice(&phys_ram);
    fs::write(kdump_dir.join("memory.lime"), &lime).unwrap();
    let ram_len = phys_ram.len() as u64;
    fs::write(
        kdump_dir.join("ranges.jsonl"),
        format!("{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"),
    )
    .unwrap();
    fs::write(
        kdump_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "schema": 2,
            "tool": "kerneldump",
            "artifact": "memory.lime",
            "ram_ranges": [[0u64, ram_len]],
            "source": {
                "node": "node-t2",
                "boot_id": "boot-t2",
                "kernel_release": "6.8.0-test",
                "page_offset_base": 0xffff_8880_0000_0000u64
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let isf_path = td.path.join("isf.json");
    fs::write(
        &isf_path,
        r#"{"symbols":{},"user_types":{},"base_types":{},"enums":{}}"#,
    )
    .unwrap();
    let case = Arc::new(DumpCase::open(&kdump_dir, false).unwrap());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = Arc::new(LinuxKernel {
        case: Arc::clone(&case),
        isf,
        layer: PageTable::new(case, 0),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: 0xffff_8880_0000_0000,
        vmemmap_base: 0xffff_ea00_0000_0000,
    });

    let key: [u8; 32] = *b"rrudrok-t2-aes256-canary-key-01!";
    let nonce: [u8; 12] = *b"nonce-012345";
    let plain = b"RRUDROK_CANARY_V1\nDisposable PVC-backed report for the forensic lab.\n";
    assert_eq!(plain.len(), 69);
    let ct_tag = seal_aes_gcm(&key, &nonce, &[], plain).unwrap();
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ct_tag);
    assert_eq!(sealed.len(), 97);
    let expected_sha = hex::encode(Sha256::digest(&sealed));

    // Build minimal ELF64 ET_CORE with one RW PT_LOAD segment containing the sealed ciphertext at 8-byte aligned 0x200
    let mut seg_data = vec![0u8; 2048];
    seg_data[0x200..0x200 + sealed.len()].copy_from_slice(&sealed);
    let seg_off = 128u64;
    let mut core_bytes = vec![0u8; seg_off as usize + seg_data.len()];
    core_bytes[0..4].copy_from_slice(b"\x7fELF");
    core_bytes[4] = 2;
    core_bytes[5] = 1;
    core_bytes[6] = 1;
    core_bytes[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    core_bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    core_bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    core_bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    core_bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    core_bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    core_bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    core_bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    core_bytes[68..72].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    core_bytes[72..80].copy_from_slice(&seg_off.to_le_bytes());
    core_bytes[80..88].copy_from_slice(&0x100_000u64.to_le_bytes());
    core_bytes[88..96].copy_from_slice(&0u64.to_le_bytes());
    core_bytes[96..104].copy_from_slice(&(seg_data.len() as u64).to_le_bytes());
    core_bytes[104..112].copy_from_slice(&(seg_data.len() as u64).to_le_bytes());
    core_bytes[112..120].copy_from_slice(&4096u64.to_le_bytes());
    core_bytes[seg_off as usize..].copy_from_slice(&seg_data);

    let core_path = td.path.join("100_10.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let manifest_path = td.path.join("pod_manifest.json");
    fs::write(&manifest_path, b"{}").unwrap();

    let pod_uid = "35f45153-efea-4f5f-9643-09f20499bd30".to_string();
    let pod_target = PodTarget {
        target_id: "100:10".into(),
        host_pid: 100,
        starttime_ticks: 10,
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("report-api-6b595c46ff-bs6n8".into()),
        pod_namespace: Some("forensics-lab".into()),
        container_id: Some("cid-target".into()),
        container_name: Some("report-api".into()),
        cgroup: None,
        executable: Some("/memfd:fixture-go-child".into()),
        args: vec!["/memfd:fixture-go-child".into()],
        capture_status: "complete".into(),
        core_sha256: Some("0000".into()),
        begin_ns: None,
        end_ns: None,
        core_path,
        manifest_path: manifest_path.clone(),
        manifest_mappings: vec![],
    };
    let manifest = PodManifestLoaded {
        manifest_path,
        manifest_sha256: "0000".into(),
        schema: Some(2),
        node: Some("node-t2".into()),
        boot_id: Some("boot-t2".into()),
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("report-api-6b595c46ff-bs6n8".into()),
        pod_namespace: Some("forensics-lab".into()),
        begin_ns: None,
        end_ns: None,
        status: Some("complete".into()),
        targets: vec![pod_target.clone()],
        warnings: vec![],
        memory_gaps: Default::default(),
    };

    let mut rt = TargetAnalysisResult {
        target_id: "100:10".into(),
        engine: "runtime".into(),
        runtime: "go".into(),
        status: "complete".into(),
        ..Default::default()
    };
    let key_hex = hex::encode(key);
    rt.records.push(EvidenceRecordItem {
        record_id: "runtime:core:100:10:object:carved_crypto:0".into(),
        target_id: "100:10".into(),
        input_id: "core:100:10".into(),
        kind: "carved_crypto_material".into(),
        detail_file: None,
        json_pointer: None,
        payload: json!({
            "kind": "carved_crypto_material",
            "category": "crypto",
            "type_name": "crypto.key_schedule.AES-256",
            "key_hex": key_hex,
        }),
    });
    rt.runtime_objects.push(RuntimeObjectRecord {
        object_id: "runtime:core:100:10:object:carved_crypto:0".into(),
        target_id: "100:10".into(),
        input_id: "core:100:10".into(),
        address: None,
        type_name: "crypto.key_schedule.AES-256".into(),
        object_kind: "carved_crypto_material".into(),
        status: "observed".into(),
    });

    let locked_path = "/var/lib/rancher/k3s/storage/pvc-1_forensics-lab/report-api-6b595c46ff-bs6n8/rrudrok-canary/report.txt.locked";
    let kp = ProcessRecord {
        process_key: "100:10".into(),
        task_address: "0xffff888000010000".into(),
        host_pid: 100,
        host_tgid: 100,
        ppid: 1,
        comm: "memfd:fixture-g".into(),
        starttime_ticks: 10,
        cgroup_path: Some(format!("/kubepods/pod{pod_uid}/cid-target")),
        pod_uid: Some(pod_uid),
        container_id: Some("cid-target".into()),
        mm_address: 0xffff_8880_0002_0000,
        mm_pgd_phys: None,
        exe_path: Some("/memfd:fixture-go-child".into()),
        exe_inode_addr: None,
        exe_unlinked: true,
        spoofed_comm: false,
        argv: vec!["/memfd:fixture-go-child".into()],
        environ: vec![],
        uts_nodename: Some("report-api-6b595c46ff-bs6n8".into()),
        netns_inum: Some(4000),
        mntns_inum: Some(4001),
        parent_comm: Some("fixture-loader".into()),
        is_shim_exec_child: false,
        delta_ticks_after_sandbox: None,
        host_mounts: vec![],
    };
    let kfd = KernelFdRecord {
        process_key: "100:10".into(),
        host_pid: 100,
        fd: 5,
        file_address: "0xffff888000030000".into(),
        kind: "file".into(),
        path: locked_path.into(),
        inode_address: Some("0xffff888000040000".into()),
        inode_number: Some("592317".into()),
        sk_address: None,
        filesystem_magic: None,
        unlinked: Some(0),
        superblock_address: None,
        mapping_address: None,
    };
    let kdc = DcacheFileRecord {
        file_id: "6608".into(),
        path: locked_path.into(),
        inode_address: "0xffff888000040000".into(),
        inode_number: "592317".into(),
        size_bytes: 97,
        cached_pages: 0,
        cached_bytes: 0,
        unlinked: 0,
        status: "cache_unavailable".into(),
        fs_type: "ext4".into(),
        issues: vec!["payload_not_captured".into()],
        extents: vec![],
    };
    let kernel_report = KernelAnalysisReport {
        kernel,
        node_name: "node-t2".into(),
        boot_id: "boot-t2".into(),
        kernel_release: "6.8.0-test".into(),
        capture_policy: "kernel-focused".into(),
        policy_summary: CapturePolicySummary::default(),
        root_pgt_physical: 0,
        kaslr_slide: 0,
        processes: vec![kp],
        fds: vec![kfd],
        threads: vec![],
        thread_activities: vec![],
        syscall_buffers: vec![],
        vmas: vec![],
        code_anomalies: vec![],
        dcache_files: vec![kdc],
        network: NetworkScanResult::default(),
        control_trace: ControlTrace::default(),
        slab: SlabScanResult::default(),
        tty_buffers: vec![],
        printk_events: vec![],
        carved_artifacts: vec![],
        isolation: IsolationSnapshot::default(),
        scan_warnings: vec![],
    };

    let skip_out_dir = td.path.join("out-skip-core-scan");
    rrudrok_storage::writer::write_analysis_outputs_with_progress_options(
        &WriteParams {
            out_dir: &skip_out_dir,
            run_id: "run-t2-core-cipher-skip",
            kernel_report: &kernel_report,
            isf_path: &isf_path,
            pod_manifests: std::slice::from_ref(&manifest),
            pod_targets: std::slice::from_ref(&pod_target),
            pod_core_dirs: &[],
            runtime_results: std::slice::from_ref(&rt),
            verify_hashes: false,
            started_at: "2026-11-19T00:00:00Z",
            finished_at: "2026-11-19T00:00:05Z",
        },
        &rrudrok_core::progress::Reporter::default(),
        true,
    )
    .unwrap();
    let skip_reader = AnalysisReader::open(&skip_out_dir).unwrap();
    let skip_drift = skip_reader
        .drift(&QueryFilter::default())
        .unwrap()
        .into_iter()
        .find(|d| d.path.ends_with("report.txt.locked"))
        .expect("locked drift entry in skipped scan");
    assert_eq!(
        skip_drift.decrypted_status.as_deref(),
        Some("not_attempted_policy")
    );
    assert!(!skip_drift
        .backing_source
        .contains("pod_core_verified_buffer"));
    let skip_result: serde_json::Value =
        serde_json::from_slice(&fs::read(skip_out_dir.join("details/result.json")).unwrap())
            .unwrap();
    assert_eq!(skip_result["aead_core_scan"], json!("skipped"));

    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-t2-core-cipher",
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: &[manifest],
        pod_targets: &[pod_target],
        pod_core_dirs: &[],
        runtime_results: &[rt],
        verify_hashes: false,
        started_at: "2026-11-19T00:00:00Z",
        finished_at: "2026-11-19T00:00:05Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let drifts = reader.drift(&QueryFilter::default()).unwrap();
    let locked = drifts
        .iter()
        .find(|d| d.path.ends_with("report.txt.locked"))
        .expect("locked drift entry");
    assert_eq!(locked.recovered_bytes, Some(97));
    assert_eq!(locked.sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(locked.backing_source, "open_fd+pod_core_verified_buffer");
    assert_eq!(locked.decrypted_status.as_deref(), Some("tag_verified"));
    assert!(!out_dir.join("observations.db").exists());
    let detached = td.path.join("detached");
    fs::create_dir(&detached).unwrap();
    fs::copy(out_dir.join("analysis.db"), detached.join("analysis.db")).unwrap();
    let stored = AnalysisReader::open(&detached).unwrap();
    let same = stored
        .drift(&QueryFilter::default())
        .unwrap()
        .into_iter()
        .find(|d| d.drift_id == locked.drift_id)
        .unwrap();
    assert_eq!(
        serde_json::to_value(same).unwrap(),
        serde_json::to_value(locked).unwrap()
    );
    for saved in [&reader, &stored] {
        assert!(saved
            .attack_mappings(&QueryFilter::default(), None)
            .is_err());
    }
    let full_result: serde_json::Value =
        serde_json::from_slice(&fs::read(out_dir.join("details/result.json")).unwrap()).unwrap();
    assert_eq!(full_result["aead_core_scan"], json!("enabled"));
    assert!(locked
        .decrypted_preview_utf8
        .as_deref()
        .unwrap_or("")
        .contains("RRUDROK_CANARY_V1"));
    assert_eq!(
        locked.basis.as_ref().unwrap()["core_vma_supplement_blobs"][0]["length"],
        json!(97)
    );
}

#[allow(clippy::arc_with_non_send_sync)]
#[test]
fn pass2_aead_core_scan_enforces_work_budget_for_large_blobs_and_decrypts_small_files() {
    use rrudrok_core::capture::DumpCase;
    use rrudrok_core::control_socket::ControlTrace;
    use rrudrok_core::elf_core::{PodManifestLoaded, PodTarget};
    use rrudrok_core::isf::Isf;
    use rrudrok_core::isolation::IsolationSnapshot;
    use rrudrok_core::linux::LinuxKernel;
    use rrudrok_core::paging::PageTable;
    use rrudrok_core::tls_crypto::seal_aes_gcm;
    use rrudrok_kernel::carve::CapturePolicySummary;
    use rrudrok_kernel::dcache::DcacheFileRecord;
    use rrudrok_kernel::network::NetworkScanResult;
    use rrudrok_kernel::processes::{KernelFdRecord, ProcessRecord};
    use rrudrok_kernel::slab::SlabScanResult;
    use rrudrok_kernel::KernelAnalysisReport;
    use rrudrok_runtime::{EvidenceRecordItem, RuntimeObjectRecord, TargetAnalysisResult};
    use rrudrok_storage::{write_analysis_outputs, WriteParams};
    use std::sync::Arc;
    use std::time::Instant;

    let td = TestDir::new("pass2_aead_budget");
    let kdump_dir = td.path.join("kdump");
    let out_dir = td.path.join("out");
    fs::create_dir_all(&kdump_dir).unwrap();

    let phys_ram = vec![0u8; 4096];
    let mut lime = vec![0u8; 32];
    lime[0..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime.extend_from_slice(&phys_ram);
    fs::write(kdump_dir.join("memory.lime"), &lime).unwrap();
    let ram_len = phys_ram.len() as u64;
    fs::write(
        kdump_dir.join("ranges.jsonl"),
        format!("{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"),
    )
    .unwrap();
    fs::write(
        kdump_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "schema": 2,
            "tool": "kerneldump",
            "artifact": "memory.lime",
            "ram_ranges": [[0u64, ram_len]],
            "source": {
                "node": "node-budget",
                "boot_id": "boot-budget",
                "kernel_release": "6.8.0-test",
                "page_offset_base": 0xffff_8880_0000_0000u64
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let isf_path = td.path.join("isf.json");
    fs::write(
        &isf_path,
        r#"{"symbols":{},"user_types":{},"base_types":{},"enums":{}}"#,
    )
    .unwrap();
    let case = Arc::new(DumpCase::open(&kdump_dir, false).unwrap());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = Arc::new(LinuxKernel {
        case: Arc::clone(&case),
        isf,
        layer: PageTable::new(case, 0),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: 0xffff_8880_0000_0000,
        vmemmap_base: 0xffff_ea00_0000_0000,
    });

    let key: [u8; 32] = *b"rrudrok-t2-aes256-canary-key-01!";
    let decoy_key: [u8; 32] = *b"rrudrok-decoy-aes256-key-0000002";
    let nonce: [u8; 12] = *b"nonce-012345";
    let plain = b"RRUDROK_CANARY_V1\nDisposable PVC-backed report for the forensic lab.\n";
    let ct_tag = seal_aes_gcm(&key, &nonce, &[], plain).unwrap();
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ct_tag);
    assert_eq!(sealed.len(), 97);

    // 512 KiB non-zero writable core segment with 2 keys:
    // - 97-byte file (stride 8) -> ~12.1 MiB est work <= 128 MiB -> decrypted
    // - 16384-byte file (stride 64) -> 256 MiB est work > 128 MiB -> skipped under budget
    let mut seg_data = vec![0xAAu8; 512 * 1024];
    seg_data[0x200..0x200 + sealed.len()].copy_from_slice(&sealed);
    let seg_off = 128u64;
    let mut core_bytes = vec![0u8; seg_off as usize + seg_data.len()];
    core_bytes[0..4].copy_from_slice(b"\x7fELF");
    core_bytes[4] = 2;
    core_bytes[5] = 1;
    core_bytes[6] = 1;
    core_bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
    core_bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    core_bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    core_bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    core_bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    core_bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    core_bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    core_bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    core_bytes[68..72].copy_from_slice(&6u32.to_le_bytes());
    core_bytes[72..80].copy_from_slice(&seg_off.to_le_bytes());
    core_bytes[80..88].copy_from_slice(&0x100_000u64.to_le_bytes());
    core_bytes[88..96].copy_from_slice(&0u64.to_le_bytes());
    core_bytes[96..104].copy_from_slice(&(seg_data.len() as u64).to_le_bytes());
    core_bytes[104..112].copy_from_slice(&(seg_data.len() as u64).to_le_bytes());
    core_bytes[112..120].copy_from_slice(&4096u64.to_le_bytes());
    core_bytes[seg_off as usize..].copy_from_slice(&seg_data);

    let core_path = td.path.join("100_10.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let manifest_path = td.path.join("pod_manifest.json");
    fs::write(&manifest_path, b"{}").unwrap();

    let pod_uid = "35f45153-efea-4f5f-9643-09f20499bd30".to_string();
    let pod_target = PodTarget {
        target_id: "100:10".into(),
        host_pid: 100,
        starttime_ticks: 10,
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("report-api".into()),
        pod_namespace: Some("forensics-lab".into()),
        container_id: Some("cid-target".into()),
        container_name: Some("report-api".into()),
        cgroup: None,
        executable: Some("/usr/local/bin/app".into()),
        args: vec!["/usr/local/bin/app".into()],
        capture_status: "complete".into(),
        core_sha256: Some("0000".into()),
        begin_ns: None,
        end_ns: None,
        core_path,
        manifest_path: manifest_path.clone(),
        manifest_mappings: vec![],
    };
    let manifest = PodManifestLoaded {
        manifest_path,
        manifest_sha256: "0000".into(),
        schema: Some(2),
        node: Some("node-budget".into()),
        boot_id: Some("boot-budget".into()),
        pod_uid: Some(pod_uid.clone()),
        pod_name: Some("report-api".into()),
        pod_namespace: Some("forensics-lab".into()),
        begin_ns: None,
        end_ns: None,
        status: Some("complete".into()),
        targets: vec![pod_target.clone()],
        warnings: vec![],
        memory_gaps: Default::default(),
    };

    let mut rt = TargetAnalysisResult {
        target_id: "100:10".into(),
        engine: "runtime".into(),
        runtime: "go".into(),
        status: "complete".into(),
        ..Default::default()
    };
    for (idx, k) in [key, decoy_key].iter().enumerate() {
        let rid = format!("runtime:core:100:10:object:carved_crypto:{idx}");
        rt.records.push(EvidenceRecordItem {
            record_id: rid.clone(),
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            kind: "carved_crypto_material".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "kind": "carved_crypto_material",
                "category": "crypto",
                "type_name": "crypto.key_schedule.AES-256",
                "key_hex": hex::encode(k),
            }),
        });
        rt.runtime_objects.push(RuntimeObjectRecord {
            object_id: rid,
            target_id: "100:10".into(),
            input_id: "core:100:10".into(),
            address: None,
            type_name: "crypto.key_schedule.AES-256".into(),
            object_kind: "carved_crypto_material".into(),
            status: "observed".into(),
        });
    }

    let locked_path = "/tmp/report.txt.locked";
    let large_path = "/tmp/large_uncached.dat";
    let kp = ProcessRecord {
        process_key: "100:10".into(),
        task_address: "0xffff888000010000".into(),
        host_pid: 100,
        host_tgid: 100,
        ppid: 1,
        comm: "app".into(),
        starttime_ticks: 10,
        cgroup_path: Some(format!("/kubepods/pod{pod_uid}/cid-target")),
        pod_uid: Some(pod_uid),
        container_id: Some("cid-target".into()),
        mm_address: 0xffff_8880_0002_0000,
        mm_pgd_phys: None,
        exe_path: Some("/usr/local/bin/app".into()),
        exe_inode_addr: None,
        exe_unlinked: false,
        spoofed_comm: false,
        argv: vec!["/usr/local/bin/app".into()],
        environ: vec![],
        uts_nodename: Some("report-api".into()),
        netns_inum: Some(4000),
        mntns_inum: Some(4001),
        parent_comm: None,
        is_shim_exec_child: false,
        delta_ticks_after_sandbox: None,
        host_mounts: vec![],
    };
    let kernel_report = KernelAnalysisReport {
        kernel,
        node_name: "node-budget".into(),
        boot_id: "boot-budget".into(),
        kernel_release: "6.8.0-test".into(),
        capture_policy: "kernel-focused".into(),
        policy_summary: CapturePolicySummary::default(),
        root_pgt_physical: 0,
        kaslr_slide: 0,
        processes: vec![kp],
        fds: vec![
            KernelFdRecord {
                process_key: "100:10".into(),
                host_pid: 100,
                fd: 5,
                file_address: "0xffff888000030000".into(),
                kind: "file".into(),
                path: locked_path.into(),
                inode_address: Some("0xffff888000040000".into()),
                inode_number: Some("592317".into()),
                sk_address: None,
                filesystem_magic: None,
                unlinked: Some(0),
                superblock_address: None,
                mapping_address: None,
            },
            KernelFdRecord {
                process_key: "100:10".into(),
                host_pid: 100,
                fd: 6,
                file_address: "0xffff888000031000".into(),
                kind: "file".into(),
                path: large_path.into(),
                inode_address: Some("0xffff888000041000".into()),
                inode_number: Some("592318".into()),
                sk_address: None,
                filesystem_magic: None,
                unlinked: Some(0),
                superblock_address: None,
                mapping_address: None,
            },
        ],
        threads: vec![],
        thread_activities: vec![],
        syscall_buffers: vec![],
        vmas: vec![],
        code_anomalies: vec![],
        dcache_files: vec![
            DcacheFileRecord {
                file_id: "6608".into(),
                path: locked_path.into(),
                inode_address: "0xffff888000040000".into(),
                inode_number: "592317".into(),
                size_bytes: 97,
                cached_pages: 0,
                cached_bytes: 0,
                unlinked: 0,
                status: "cache_unavailable".into(),
                fs_type: "ext4".into(),
                issues: vec!["payload_not_captured".into()],
                extents: vec![],
            },
            DcacheFileRecord {
                file_id: "6609".into(),
                path: large_path.into(),
                inode_address: "0xffff888000041000".into(),
                inode_number: "592318".into(),
                size_bytes: 16_384,
                cached_pages: 0,
                cached_bytes: 0,
                unlinked: 0,
                status: "cache_unavailable".into(),
                fs_type: "ext4".into(),
                issues: vec!["payload_not_captured".into()],
                extents: vec![],
            },
        ],
        network: NetworkScanResult::default(),
        control_trace: ControlTrace::default(),
        slab: SlabScanResult::default(),
        tty_buffers: vec![],
        printk_events: vec![],
        carved_artifacts: vec![],
        isolation: IsolationSnapshot::default(),
        scan_warnings: vec![],
    };

    let t0 = Instant::now();
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-budget",
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: &[manifest],
        pod_targets: &[pod_target],
        pod_core_dirs: &[],
        runtime_results: &[rt],
        verify_hashes: false,
        started_at: "2026-11-19T00:00:00Z",
        finished_at: "2026-11-19T00:00:05Z",
    })
    .unwrap();
    assert!(
        t0.elapsed().as_secs_f64() < 15.0,
        "Pass 2 work budget check should complete quickly, took {:?}",
        t0.elapsed()
    );

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let drifts = reader.drift(&QueryFilter::default()).unwrap();
    let locked = drifts
        .iter()
        .find(|d| d.path == locked_path)
        .expect("small locked file");
    assert_eq!(locked.decrypted_status.as_deref(), Some("tag_verified"));
    let large = drifts
        .iter()
        .find(|d| d.path == large_path)
        .expect("large uncached file");
    assert_eq!(
        large.decrypted_status.as_deref(),
        Some("not_attempted_policy")
    );
    let basis_val = large
        .decrypted_basis
        .as_ref()
        .expect("large decrypted_basis json");
    assert_eq!(basis_val["reason"], json!("aead_core_scan_budget_exceeded"));
}

#[test]
fn replica_diff_selects_clean_baseline_despite_vfs_residuals_and_carved_uid_suffix() {
    use rrudrok_storage::diff::{compute_diff, DiffOptions};

    assert_eq!(
        normalize_pod_uid(Some("35f45153-efea-4f5f-9643-09f20499bd30s")).as_deref(),
        Some("35f45153-efea-4f5f-9643-09f20499bd30")
    );
    assert_eq!(
        normalize_pod_uid(Some("1cd34be2-3366-4efe-b521-d93b81ca38a8\x02")).as_deref(),
        Some("1cd34be2-3366-4efe-b521-d93b81ca38a8")
    );

    let td = TestDir::new("diff_replica_baseline");
    let db_path = td.path.join("analysis.db");
    let conn = open_initialized_v4_db(&db_path);
    conn.execute_batch(
        "INSERT INTO analysis_runs VALUES ('run','0','1','complete','boot','node-1','6.8','{}',0,'summary.json');
         INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, state, live_proc_count, target_dump_count, confidence, basis_json) VALUES
           ('node-1', '84cde22e-9499-4a7f-b249-bafe3fb870d2', 'report-api-6b595c46ff-ptz7h', 'forensics-lab', 'target', 2, 2, 'HIGH', '{\"sources\":[\"poddump\"]}'),
           ('node-1', '35f45153-efea-4f5f-9643-09f20499bd30', 'report-api-6b595c46ff-bs6n8', 'forensics-lab', 'target', 4, 4, 'HIGH', '{\"sources\":[\"poddump\"]}'),
           ('node-1', 'aaaaaaaa-1111-2222-3333-444444444444', 'report-api-6b595c46ff-bs6n8', 'forensics-lab', 'dead', 0, 0, 'MEDIUM', '{\"sources\":[\"slab_path_hint\"]}');",
    )
    .unwrap();

    // Clean replica gets 15 benign vfs_residual gocache entries and 2 [vdso] anon_exec rows
    for i in 0..15 {
        conn.execute(
            "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, pod_namespace, drift_kind, backing_source, path, unlinked, is_executable)
             VALUES (?1, 'node-1', '84cde22e-9499-4a7f-b249-bafe3fb870d2', 'report-api-6b595c46ff-ptz7h', 'forensics-lab', 'unlinked_artifact', 'vfs_residual', ?2, 1, 0)",
            params![
                format!("clean_vfs_{i}"),
                format!("/var/lib/kubelet/pods/84cde22e-9499-4a7f-b249-bafe3fb870d2/volumes/empty-dir/gocache/{i}.a"),
            ],
        )
        .unwrap();
    }
    conn.execute_batch(
        "INSERT INTO container_drift_files(drift_id, node_name, pod_uid, pod_name, pod_namespace, drift_kind, backing_source, path, unlinked, is_executable) VALUES
           ('clean_vdso', 'node-1', '84cde22e-9499-4a7f-b249-bafe3fb870d2', 'report-api-6b595c46ff-ptz7h', 'forensics-lab', 'modified_exec_vma', 'task_vma', 'anon_exec:0x7ff000-0x7ff002', 0, 1),
           ('vic_memfd', 'node-1', '35f45153-efea-4f5f-9643-09f20499bd30', 'report-api-6b595c46ff-bs6n8', 'forensics-lab', 'memfd_fileless', 'task_vma', '/memfd:fixture-go-child (deleted)', 1, 1),
           ('vic_locked', 'node-1', '35f45153-efea-4f5f-9643-09f20499bd30', 'report-api-6b595c46ff-bs6n8', 'forensics-lab', 'writable_container_artifact', 'open_fd', '/data/rrudrok-canary/report.txt.locked', 0, 0);",
    )
    .unwrap();
    drop(conn);

    let reader = AnalysisReader::open(&td.path).unwrap();
    let auto_diff = compute_diff(&reader, &DiffOptions::default()).unwrap();
    assert_eq!(auto_diff.pairs.len(), 1);
    assert_eq!(
        auto_diff.pairs[0].baseline.pod_name.as_deref(),
        Some("report-api-6b595c46ff-ptz7h")
    );
    assert_eq!(
        auto_diff.pairs[0].target.pod_name.as_deref(),
        Some("report-api-6b595c46ff-bs6n8")
    );

    // Explicit comparison must succeed cleanly despite dead pod sharing bs6n8's pod_name
    let explicit = compute_diff(
        &reader,
        &DiffOptions {
            left: Some("report-api-6b595c46ff-ptz7h".into()),
            right: Some("report-api-6b595c46ff-bs6n8".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(explicit.pairs.len(), 1);
    assert_eq!(
        explicit.pairs[0].target.pod_uid,
        "35f45153-efea-4f5f-9643-09f20499bd30"
    );
}

#[test]
fn replica_diff_matches_own_pod_paths_and_flags_cross_pod_exe_paths() {
    use rrudrok_storage::diff::DiffOptions;

    let td = TestDir::new("diff_process_path_uids");
    let db_path = td.path.join("analysis.db");
    let conn = open_initialized_v4_db(&db_path);
    let uid_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let uid_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    conn.execute_batch(
        "INSERT INTO analysis_runs VALUES ('run','0','1','complete','boot','node-1','6.8','{}',0,'summary.json');
         INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('lime:primary', 'run', 'kernel_lime', '/tmp/memory.lime', '', 0, 'complete');",
    )
    .unwrap();
    for (uid, name) in [
        (uid_a, "report-api-6b595c46ff-ptz7h"),
        (uid_b, "report-api-6b595c46ff-bs6n8"),
    ] {
        conn.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, state, live_proc_count, target_dump_count, confidence, basis_json)
             VALUES ('node-1', ?1, ?2, 'forensics-lab', 'target', 1, 1, 'HIGH', '{}')",
            params![uid, name],
        )
        .unwrap();
    }

    let records = [
        (
            "100:1",
            100i64,
            "report-api",
            uid_a,
            format!(
                "/var/lib/kubelet/pods/{uid_a}/volumes/kubernetes.io~empty-dir/work/report-api"
            ),
        ),
        (
            "200:1",
            200i64,
            "report-api",
            uid_b,
            format!(
                "/var/lib/kubelet/pods/{uid_b}/volumes/kubernetes.io~empty-dir/work/report-api"
            ),
        ),
        (
            "201:1",
            201i64,
            "fixture-loader",
            uid_b,
            format!(
                "/var/lib/kubelet/pods/{uid_a}/volumes/kubernetes.io~empty-dir/work/fixture-loader"
            ),
        ),
    ];
    fs::create_dir_all(td.path.join("records")).unwrap();
    let mut bytes = Vec::new();
    for (key, pid, comm, uid, path) in &records {
        conn.execute(
            "INSERT INTO processes(process_key, host_pid, comm, pod_uid, match_status, node_name, detail_file, json_pointer)
             VALUES (?1, ?2, ?3, ?4, 'kernel_only', 'node-1', 'details/summary.json', '/processes/0')",
            params![key, pid, comm, uid],
        )
        .unwrap();
        let value = serde_json::to_vec(&json!({"exe_path": path})).unwrap();
        let offset = bytes.len() as i64;
        let length = value.len() as i64;
        bytes.extend_from_slice(&value);
        bytes.push(b'\n');
        conn.execute(
            "INSERT INTO record_refs(record_id, kind, engine, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
             VALUES (?1, 'identity', 'kernel', 'lime:primary', 'records/details.jsonl', ?2, ?3, '', 'records/details.jsonl', '/0', 2)",
            params![format!("kernel:proc:{key}:identity"), offset, length],
        )
        .unwrap();
    }
    fs::write(td.path.join("records/details.jsonl"), bytes).unwrap();
    drop(conn);

    store_fixture_views(&td.path, true);
    let reader = AnalysisReader::open(&td.path).unwrap();
    let result = reader
        .diff(&DiffOptions {
            left: Some("report-api-6b595c46ff-ptz7h".into()),
            right: Some("report-api-6b595c46ff-bs6n8".into()),
            ..Default::default()
        })
        .unwrap();
    let pair = &result.pairs[0];
    assert_eq!(pair.process_diffs.len(), 1);
    assert_eq!(pair.process_diffs[0].comm, "fixture-loader");
    assert_eq!(pair.process_diffs[0].side, "right_only");
    assert_eq!(pair.process_path_uid_conflicts.len(), 1);
    assert_eq!(pair.process_path_uid_conflicts[0].side, "target");
    assert_eq!(pair.process_path_uid_conflicts[0].assigned_pod_uid, uid_b);
    assert_eq!(pair.process_path_uid_conflicts[0].exe_path_pod_uid, uid_a);

    let auto = reader.diff(&DiffOptions::default()).unwrap();
    assert_eq!(auto.pairs[0].baseline.pod_uid, uid_a);
    assert_eq!(auto.pairs[0].target.pod_uid, uid_b);
    assert_eq!(auto.pairs[0].process_diffs.len(), 1);
    assert_eq!(auto.pairs[0].process_diffs[0].side, "right_only");
}

#[test]
fn schema_v9_precomputes_views_and_recovers_without_raw_dump() {
    use rrudrok_storage::diff::{compute_diff, DiffOptions};
    use rrudrok_storage::writer::{SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9};
    use rrudrok_storage::{materialize_schema_v9_views, save_file_with_limit};
    use sha2::{Digest, Sha256};

    let td = TestDir::new("schema_v9_views");
    let db_path = td.path.join("analysis.db");
    let mut conn = open_initialized_v4_db(&db_path);
    for schema in [SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9] {
        conn.execute_batch(schema).unwrap();
    }

    let uid_a = "11111111-1111-1111-1111-111111111111";
    let uid_b = "22222222-2222-2222-2222-222222222222";
    conn.execute_batch(
        "INSERT INTO analysis_runs VALUES ('run9','0','1','complete','boot9','node-1','6.8.0','{}',0,'summary.json');
         INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('lime:primary', 'run9', 'kernel_lime', '/nonexistent/missing.lime', '', 0, 'complete');",
    )
    .unwrap();

    for (uid, name, pid, comm) in [
        (uid_a, "worker-6b595c46ff-aaaaa", 100i64, "worker"),
        (uid_b, "worker-6b595c46ff-bbbbb", 200i64, "worker"),
    ] {
        conn.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, state, live_proc_count, target_dump_count, confidence, basis_json)
             VALUES ('node-1', ?1, ?2, 'work', 'target', 1, 1, 'HIGH', '{}')",
            params![uid, name],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO processes(process_key, target_id, host_pid, host_tgid, comm, starttime_ticks, pod_uid, pod_name, pod_namespace, match_status, node_name, detail_file, json_pointer)
             VALUES (?1, ?2, ?3, ?3, ?4, 1500, ?5, ?6, 'work', 'matched', 'node-1', 'records/details.jsonl', '/0')",
            params![format!("{pid}:1500"), format!("target_{pid}"), pid, comm, uid, name],
        )
        .unwrap();
    }

    let payload = b"recovered-page-cache-bytes-from-v9-blob";
    fs::create_dir_all(td.path.join("blobs")).unwrap();
    fs::write(td.path.join("blobs/captured.bin"), payload).unwrap();
    let poff = 0u64;
    let plen = payload.len() as u64;
    let psha = hex::encode(Sha256::digest(payload));

    fs::create_dir_all(td.path.join("records")).unwrap();
    let dcache_line = serde_json::to_vec(&json!({
        "file_id": "file:1",
        "path": "/tmp/recovered.bin",
        "extents": [{ "file_offset": 0, "phys_addr": 4096, "length": payload.len() }]
    }))
    .unwrap();
    let mut dcache_pack = dcache_line.clone();
    dcache_pack.push(b'\n');
    fs::write(td.path.join("records/dcache.jsonl"), &dcache_pack).unwrap();
    conn.execute(
        "INSERT INTO kernel_files_dcache(file_id, path, size_bytes, detail_file, line_number, byte_offset, byte_length, status)
         VALUES ('file:1', '/tmp/recovered.bin', ?1, 'records/dcache.jsonl', 1, 0, ?2, 'present')",
        params![payload.len() as i64, dcache_line.len() as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO container_drift_files(
            drift_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
            drift_kind, backing_source, path, file_id, unlinked, is_executable, size_bytes, recovered_bytes, sha256, basis_json
         ) VALUES ('drift:1', 'node-1', ?1, 'worker-6b595c46ff-bbbbb', 'work', 200, 'worker',
                   'writable_container_artifact', 'page_cache', '/tmp/recovered.bin', 'file:1', 0, 0, ?2, ?2, ?3, ?4)",
        params![
            uid_b,
            payload.len() as i64,
            hex::encode(Sha256::digest(payload)),
            json!({
                "page_cache_extent_blobs": [{
                    "file_offset": 0,
                    "length": payload.len(),
                    "pack_offset": poff,
                    "pack_length": plen,
                    "sha256": psha,
                }],
                "core_vma_supplement_blobs": []
            })
            .to_string(),
        ],
    )
    .unwrap();

    assert!(AnalysisReader::open(&td.path).is_err());
    // Fail after timeline insertion to exercise atomic rollback and a clean retry.
    conn.execute_batch(
        "CREATE TRIGGER fail_dossier BEFORE INSERT ON pod_dossiers
        BEGIN SELECT RAISE(ABORT, 'injected dossier write failure'); END;",
    )
    .unwrap();
    assert!(materialize_schema_v9_views(&td.path, &mut conn).is_err());
    assert_eq!(
        conn.query_row("SELECT count(*) FROM timeline_events", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(AnalysisReader::open(&td.path).is_err());
    conn.execute_batch("DROP TRIGGER fail_dossier").unwrap();
    materialize_schema_v9_views(&td.path, &mut conn).unwrap();

    let prof_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM pod_diff_profiles", [], |r| r.get(0))
        .unwrap();
    let tl_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM timeline_events", [], |r| r.get(0))
        .unwrap();
    let dossier_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM pod_dossiers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(prof_cnt, 2);
    assert!(tl_cnt >= 2);
    assert_eq!(dossier_cnt, 2);
    drop(conn);

    let reader = AnalysisReader::open(&td.path).unwrap();
    assert_eq!(reader.summary().unwrap().schema_version, 9);

    let auto = compute_diff(&reader, &DiffOptions::default()).unwrap();
    assert_eq!(auto.mode, "auto_replicas");
    assert_eq!(auto.pairs.len(), 1);
    assert_eq!(auto.pairs[0].drift_diffs.len(), 1);
    assert_eq!(auto.pairs[0].drift_diffs[0].path, "/tmp/recovered.bin");

    let explicit = compute_diff(
        &reader,
        &DiffOptions {
            left: Some("worker-6b595c46ff-aaaaa".into()),
            right: Some("worker-6b595c46ff-bbbbb".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(explicit.mode, "explicit");
    assert_eq!(explicit.pairs.len(), 1);

    let tl = reader
        .timeline(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert!(!tl.is_empty());
    let case_b = reader.pod_case("worker-6b595c46ff-bbbbb").unwrap();
    assert_eq!(case_b.pod.pod_uid, uid_b);
    let cases = reader
        .cases(&QueryFilter {
            all: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cases.len(), 2);

    assert!(reader
        .pod_case_on_node("worker-6b595c46ff-bbbbb", Some("wrong-node"))
        .is_err());
    assert!(reader.pod_case("worker-6b595").is_err());
    let write_conn = Connection::open(td.path.join("analysis.db")).unwrap();
    let other = serde_json::to_vec(&json!({"file_id":"other","extents":[]})).unwrap();
    // A stale byte offset and line index must never select another file's extents.
    let mut stale_index = dcache_pack;
    stale_index.extend_from_slice(&other);
    fs::write(td.path.join("records/other.jsonl"), &stale_index).unwrap();
    write_conn.execute("INSERT INTO kernel_files_dcache(file_id,path,size_bytes,detail_file,line_number,byte_offset,byte_length,status)
        VALUES('other','/tmp/recovered.bin',8192,'records/other.jsonl',1,0,?1,'cache_unavailable')",[dcache_line.len()]).unwrap();
    let no_bytes =
        save_file_with_limit(&td.path, "other", &td.path.join("other-export"), None, 1024).unwrap();
    assert_eq!(no_bytes.recovered_bytes, 0);
    assert!(no_bytes.written_files.is_empty());
    assert!(reader
        .resolve_export_target("/tmp/recovered.bin", false)
        .is_err());
    let export_dir = td.path.join("exported");
    let res = save_file_with_limit(&td.path, "file:1", &export_dir, None, 1024).unwrap();
    assert_eq!(res.status, "complete_content");
    assert!(res.kernel_dump_dir.starts_with("saved_blobs:"));
    assert_eq!(fs::read(export_dir.join("recovered.bin")).unwrap(), payload);
}

#[test]
fn target_scope_exact_chain_ids_and_historical_pids_use_stored_evidence() {
    let dir = TestDir::new("scoped_evidence");
    let db = open_initialized_v4_db(&dir.path.join("analysis.db"));
    db.execute_batch(r#"INSERT INTO analysis_runs VALUES ('run','0','1','complete','boot','node','6.8','{}',0,'summary.json');
      INSERT INTO processes(process_key,target_id,host_pid,pod_uid,match_status,detail_file,json_pointer,node_name)
      VALUES ('p','t',8,'pod-a','matched','detail.json','/0','node');
      INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,confidence,basis_json)
      VALUES ('node','pod-a','web','apps','live','HIGH','{}'),('node','pod-b','web','other','live','HIGH','{}');
      INSERT INTO cross_layer_chains(chain_id,scope,chain_kind,src_node,src_pod_uid,src_pod_name,src_pid,confidence,basis_json)
      VALUES ('chain:1','node','trace','node','pod-a','web',8,'HIGH','{}'),
             ('chain:10','node','audited_file_change','node',NULL,NULL,NULL,'HIGH','{"pid_at_event":8}'),
             ('chain:11','node','other','node','pod-b','web',16,'HIGH','{}');
      INSERT INTO container_drift_files(drift_id,node_name,pod_uid,host_pid,drift_kind,backing_source,path)
      VALUES ('d1','node','pod-a',8,'drift','file','/a'),('d2','node','pod-b',16,'drift','file','/b');"#).unwrap();
    drop(db);
    let reader = AnalysisReader::open(&dir.path).unwrap();
    let f = QueryFilter {
        target_id: Some("t".into()),
        ..Default::default()
    };
    assert_eq!(reader.pods(&f).unwrap()[0].pod_uid, "pod-a");
    assert_eq!(reader.drift(&f).unwrap().len(), 1);
    let rows = reader.chains(&f).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].chain_id, "chain:1");
    let missing = QueryFilter {
        target_id: Some("unknown".into()),
        ..Default::default()
    };
    assert!(
        reader.pods(&missing).unwrap().is_empty()
            && reader.drift(&missing).unwrap().is_empty()
            && reader.chains(&missing).unwrap().is_empty()
    );
    assert_eq!(
        reader
            .chains(&QueryFilter {
                query: Some("chain:1".into()),
                limit: 1,
                ..Default::default()
            })
            .unwrap()[0]
            .chain_id,
        "chain:1"
    );
    assert_eq!(
        reader
            .chains(&QueryFilter {
                pod: Some("other/web".into()),
                ..Default::default()
            })
            .unwrap()[0]
            .chain_id,
        "chain:11"
    );
    let historical = reader
        .chains(&QueryFilter {
            kind: Some("audited_file_change".into()),
            pid: Some(8),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(historical.len(), 1);
    assert!(historical[0].src_pid.is_none());
}

#[test]
fn dashboard_reader_opens_published_views_before_attack_evaluation() {
    use rrudrok_storage::writer::{SCHEMA_V10, SCHEMA_V9};
    let dir = TestDir::new("dashboard_views");
    let mut db = open_initialized_v4_db(&dir.path.join("analysis.db"));
    db.execute_batch(SCHEMA_V9).unwrap();
    db.execute_batch(SCHEMA_V10).unwrap();
    db.execute_batch(
        "INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name)
        VALUES('run','0','complete','boot','node')",
    )
    .unwrap();
    assert!(AnalysisReader::open_for_dashboard(&dir.path).is_err());
    rrudrok_storage::materialize_schema_v9_views(&dir.path, &mut db).unwrap();
    assert!(AnalysisReader::open_for_dashboard(&dir.path).is_ok());
    assert!(AnalysisReader::open(&dir.path).is_err());
    db.execute(
        "UPDATE storage_state SET value='building' WHERE key='dashboard_view_state'",
        [],
    )
    .unwrap();
    assert!(AnalysisReader::open_for_dashboard(&dir.path).is_err());
    db.execute(
        "UPDATE storage_state SET value='complete' WHERE key='dashboard_view_state'",
        [],
    )
    .unwrap();
    rrudrok_storage::attack::materialize_attack_results(&dir.path, &mut db, &[]).unwrap();
    assert!(AnalysisReader::open(&dir.path).is_ok());
}

#[test]
fn saved_attack_results_are_visible_only_after_publication() {
    let dir = TestDir::new("saved_attack");
    let path = dir.path.join("analysis.db");
    std::fs::File::create_new(&path).unwrap();
    assert!(AnalysisReader::open(&path).is_err());
    let db = open_initialized_v4_db(&path);
    db.execute_batch(rrudrok_storage::writer::SCHEMA_V10)
        .unwrap();
    db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('r','start','complete','boot','node-a');
        INSERT INTO attack_evaluations VALUES('r','v20',printf('%064d',0),'[]','building',NULL);
        INSERT INTO attack_techniques VALUES('T1613','Stored technique','1.1','https://attack.mitre.org/');
        INSERT INTO attack_findings(finding_id,analysis_run_id,technique_id,verdict,node_name,behavior,interpretation_limit)
        VALUES(1,'r','T1613','observed','node-a','Stored behavior','Stored limit'),
              (2,'r','T1613','insufficient_evidence','node-b','Unmet condition','Stored limit');
        INSERT INTO attack_finding_evidence VALUES(1,1,'second'),(1,0,'first');
        INSERT INTO attack_condition_checks VALUES(1,0,'uid','Compare Pod UID',1,'uid == recorded','evaluated','[]');").unwrap();
    assert!(AnalysisReader::open(&path).is_err());
    db.execute(
        "UPDATE attack_evaluations SET evaluation_status='complete'",
        [],
    )
    .unwrap();
    let reader = AnalysisReader::open(&path).unwrap();
    let findings = reader
        .attack_mappings(&QueryFilter::default(), None)
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].behavior, "Stored behavior");
    assert_eq!(findings[0].evidence_ids, ["first", "second"]);
    let historical_name: &'static str = findings[0].technique.name;
    assert_eq!(historical_name, "Stored technique");
    let details = QueryFilter {
        detail: true,
        ..Default::default()
    };
    assert_eq!(
        reader
            .attack_mappings(&details, Some("t1613"))
            .unwrap()
            .len(),
        2
    );
    let registry_digest = format!("sha256:{}", "a".repeat(64));
    assert!(reader
        .attack_mappings_with_images(&details, None, &[registry_digest])
        .is_err());
    assert!(reader.attack_chains(&details, &[]).unwrap().is_empty());
    assert_eq!(
        db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        0
    );
}

mod schema_v12_tests {
    use super::*;
    use rrudrok_core::capture::DumpCase;
    use rrudrok_core::control_socket::{CaptureScope, ControlTrace};
    use rrudrok_core::elf_core::{PodManifestLoaded, PodTarget};
    use rrudrok_core::isf::Isf;
    use rrudrok_core::isolation::IsolationSnapshot;
    use rrudrok_core::linux::LinuxKernel;
    use rrudrok_core::paging::PageTable;
    use rrudrok_kernel::carve::CapturePolicySummary;
    use rrudrok_kernel::network::{KernelSocketRecord, NetworkScanResult};
    use rrudrok_kernel::processes::{KernelFdRecord, ProcessRecord};
    use rrudrok_kernel::slab::SlabScanResult;
    use rrudrok_kernel::KernelAnalysisReport;
    use rrudrok_runtime::{EvidenceRecordItem, TargetAnalysisResult};
    use rrudrok_storage::{
        blob_compression_enabled, correlate_existing_node_dirs, set_blob_compression,
        write_analysis_outputs, WriteParams,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct CompressionGuard(bool);
    impl Drop for CompressionGuard {
        fn drop(&mut self) {
            set_blob_compression(self.0);
        }
    }

    fn write_lime_range(path: &std::path::Path, phys_start: u64, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&0x4c69_4d45u32.to_le_bytes()); // "EMiL" little-endian
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&phys_start.to_le_bytes());
        buf.extend_from_slice(&(phys_start + data.len() as u64 - 1).to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(data);
        fs::write(path, buf).unwrap();
    }

    fn build_minimal_elf64_core(load_va: u64, load_bytes: &[u8]) -> Vec<u8> {
        let ehdr_size = 64usize;
        let phdr_size = 56usize;
        let phnum = 2usize; // PT_LOAD + PT_NOTE
        let headers_end = ehdr_size + phnum * phdr_size;
        let note_offset = headers_end;
        // Single NT_FILE-like note (type 0x46494c45) with owner "CORE\0" + page_offset/count
        let mut note = Vec::new();
        note.extend_from_slice(&5u32.to_le_bytes()); // namesz "CORE\0"
        note.extend_from_slice(&16u32.to_le_bytes()); // descsz
        note.extend_from_slice(&0x4649_4c45u32.to_le_bytes()); // note type
        note.extend_from_slice(b"CORE\0\0\0\0");
        note.extend_from_slice(&0u64.to_le_bytes()); // count=0
        note.extend_from_slice(&4096u64.to_le_bytes()); // page_size=4096
        let load_offset = note_offset + note.len();

        let mut core = vec![0u8; load_offset + load_bytes.len()];
        core[0..4].copy_from_slice(b"\x7fELF");
        core[4] = 2; // ELFCLASS64
        core[5] = 1; // ELFDATA2LSB
        core[6] = 1; // EV_CURRENT
        core[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        core[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        core[20..24].copy_from_slice(&1u32.to_le_bytes());
        core[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes()); // e_phoff
        core[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
        core[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        core[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

        // PT_LOAD (type=1, flags=6 RW)
        let p0 = ehdr_size;
        core[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        core[p0 + 4..p0 + 8].copy_from_slice(&6u32.to_le_bytes());
        core[p0 + 8..p0 + 16].copy_from_slice(&(load_offset as u64).to_le_bytes());
        core[p0 + 16..p0 + 24].copy_from_slice(&load_va.to_le_bytes());
        core[p0 + 24..p0 + 32].copy_from_slice(&0u64.to_le_bytes());
        core[p0 + 32..p0 + 40].copy_from_slice(&(load_bytes.len() as u64).to_le_bytes());
        core[p0 + 40..p0 + 48].copy_from_slice(&(load_bytes.len() as u64).to_le_bytes());
        core[p0 + 48..p0 + 56].copy_from_slice(&4096u64.to_le_bytes());

        // PT_NOTE (type=4, flags=4 R)
        let p1 = ehdr_size + phdr_size;
        core[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes());
        core[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
        core[p1 + 8..p1 + 16].copy_from_slice(&(note_offset as u64).to_le_bytes());
        core[p1 + 32..p1 + 40].copy_from_slice(&(note.len() as u64).to_le_bytes());
        core[p1 + 40..p1 + 48].copy_from_slice(&(note.len() as u64).to_le_bytes());
        core[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes());

        core[note_offset..note_offset + note.len()].copy_from_slice(&note);
        core[load_offset..load_offset + load_bytes.len()].copy_from_slice(load_bytes);
        core
    }

    fn sha256_file(path: &std::path::Path) -> String {
        let data = fs::read(path).unwrap();
        hex::encode(Sha256::digest(&data))
    }

    #[allow(clippy::type_complexity)]
    fn make_v12_node_inputs(
        base: &std::path::Path,
        node_name: &str,
        boot_id: &str,
        starttime_ticks: i64,
        core_begin_ns: Option<i64>,
        lime_begin_iso: Option<&str>,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        Vec<PodManifestLoaded>,
        Vec<PodTarget>,
        Vec<TargetAnalysisResult>,
    ) {
        fs::create_dir_all(base).unwrap();
        let kdump_dir = base.join("kdump");
        fs::create_dir_all(&kdump_dir).unwrap();

        let mut ram = vec![0u8; 8192];
        ram[0..512].fill(0x5A);
        let sk_filter_va = 0xffff_8880_0000_1100u64;
        ram[0x1000..0x1008].copy_from_slice(&sk_filter_va.to_le_bytes());
        let bpf_prog_va = 0xffff_8880_0000_1200u64;
        ram[0x1100..0x1108].copy_from_slice(&bpf_prog_va.to_le_bytes());
        ram[0x1200] = 1; // jited=1
        ram[0x1204..0x1208].copy_from_slice(&1u32.to_le_bytes());
        ram[0x1208..0x120c].copy_from_slice(&64u32.to_le_bytes());
        ram[0x120c..0x1210].copy_from_slice(&1u32.to_le_bytes());
        ram[0x1210..0x1218].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44]);
        let orig_fprog_va = 0xffff_8880_0000_1300u64;
        ram[0x1218..0x1220].copy_from_slice(&orig_fprog_va.to_le_bytes());
        ram[0x1300..0x1302].copy_from_slice(&2u16.to_le_bytes());
        let orig_filter_va = 0xffff_8880_0000_1400u64;
        ram[0x1308..0x1310].copy_from_slice(&orig_filter_va.to_le_bytes());
        ram[0x1400..0x1402].copy_from_slice(&0x0015u16.to_le_bytes());
        ram[0x1402] = 0;
        ram[0x1403] = 1;
        ram[0x1404..0x1408].copy_from_slice(&0x5293u32.to_le_bytes());
        ram[0x1408..0x140a].copy_from_slice(&0x0006u16.to_le_bytes());
        ram[0x140c..0x1410].copy_from_slice(&0u32.to_le_bytes());

        let pipe_va = 0xffff_8880_0000_1600u64;
        ram[0x1508..0x1510].copy_from_slice(&pipe_va.to_le_bytes());
        ram[0x1600..0x1604].copy_from_slice(&1u32.to_le_bytes());
        ram[0x1604..0x1608].copy_from_slice(&1u32.to_le_bytes());
        ram[0x1608..0x160c].copy_from_slice(&16u32.to_le_bytes());

        write_lime_range(&kdump_dir.join("memory.lime"), 0, &ram);
        let ram_len = ram.len() as u64;
        fs::write(
            kdump_dir.join("ranges.jsonl"),
            format!("{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"),
        )
        .unwrap();
        let mut src_meta = serde_json::Map::new();
        src_meta.insert("node".into(), json!(node_name));
        src_meta.insert("boot_id".into(), json!(boot_id));
        src_meta.insert("kernel_release".into(), json!("6.8.0-test"));
        src_meta.insert("page_offset_base".into(), json!(0xffff_8880_0000_0000u64));
        let mut root_manifest = serde_json::Map::new();
        root_manifest.insert("schema".into(), json!(2));
        root_manifest.insert("tool".into(), json!("kerneldump"));
        root_manifest.insert("artifact".into(), json!("memory.lime"));
        root_manifest.insert("ram_ranges".into(), json!([[0u64, ram_len]]));
        root_manifest.insert("source".into(), Value::Object(src_meta));
        if let Some(ts) = lime_begin_iso {
            root_manifest.insert("started_at".into(), json!(ts));
        }
        fs::write(
            kdump_dir.join("manifest.json"),
            serde_json::to_vec(&Value::Object(root_manifest)).unwrap(),
        )
        .unwrap();

        let isf_path = base.join("isf.json");
        fs::write(
            &isf_path,
            serde_json::to_vec(&json!({
                "symbols": {},
                "enums": {},
                "base_types": {
                    "unsigned int": {"kind": "int", "size": 4, "signed": false, "endian": "little"},
                    "unsigned short": {"kind": "int", "size": 2, "signed": false, "endian": "little"},
                    "unsigned char": {"kind": "int", "size": 1, "signed": false, "endian": "little"},
                    "pointer": {"kind": "pointer", "size": 8}
                },
                "user_types": {
                    "sock": {
                        "kind": "struct", "size": 16,
                        "fields": {
                            "sk_filter": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "sk_filter"}}}
                        }
                    },
                    "sk_filter": {
                        "kind": "struct", "size": 8,
                        "fields": {
                            "prog": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "bpf_prog"}}}
                        }
                    },
                    "bpf_prog": {
                        "kind": "struct", "size": 32,
                        "fields": {
                            "jited": {"offset": 0, "type": {"kind": "base", "name": "unsigned int"}},
                            "len": {"offset": 4, "type": {"kind": "base", "name": "unsigned int"}},
                            "jited_len": {"offset": 8, "type": {"kind": "base", "name": "unsigned int"}},
                            "type": {"offset": 12, "type": {"kind": "base", "name": "unsigned int"}},
                            "tag": {"offset": 16, "type": {"kind": "array", "count": 8, "subtype": {"kind": "base", "name": "unsigned char"}}},
                            "orig_prog": {"offset": 24, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "sock_fprog_kern"}}}
                        }
                    },
                    "sock_fprog_kern": {
                        "kind": "struct", "size": 16,
                        "fields": {
                            "len": {"offset": 0, "type": {"kind": "base", "name": "unsigned short"}},
                            "filter": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "sock_filter"}}}
                        }
                    },
                    "sock_filter": {"kind": "struct", "size": 8, "fields": {}},
                    "file": {
                        "kind": "struct", "size": 16,
                        "fields": {
                            "f_op": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "file_operations"}}},
                            "private_data": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "base", "name": "unsigned int"}}}
                        }
                    },
                    "pipe_inode_info": {
                        "kind": "struct", "size": 16,
                        "fields": {
                            "head": {"offset": 0, "type": {"kind": "base", "name": "unsigned int"}},
                            "tail": {"offset": 4, "type": {"kind": "base", "name": "unsigned int"}},
                            "ring_size": {"offset": 8, "type": {"kind": "base", "name": "unsigned int"}}
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let target_id = format!("500:{starttime_ticks}");
        let input_id = format!("core:{target_id}");
        let core_bytes = build_minimal_elf64_core(0x40_0000, &[0x42u8; 4096]);
        let core_path = base.join(format!("core.500.{starttime_ticks}"));
        fs::write(&core_path, &core_bytes).unwrap();
        let pod_uid = "99999999-1111-2222-3333-444444444444".to_string();
        let manifest_path = base.join("pod_manifest.json");
        fs::write(&manifest_path, b"{}").unwrap();

        let target = PodTarget {
            target_id: target_id.clone(),
            host_pid: 500,
            starttime_ticks,
            pod_uid: Some(pod_uid.clone()),
            pod_name: Some("go-app".into()),
            pod_namespace: Some("prod".into()),
            container_id: Some("ctr-go-1".into()),
            container_name: Some("app".into()),
            cgroup: None,
            executable: Some("/app/server".into()),
            args: vec!["/app/server".into()],
            capture_status: "complete".into(),
            core_sha256: Some(sha256_file(&core_path)),
            begin_ns: core_begin_ns,
            end_ns: core_begin_ns.map(|v| v + 50_000_000),
            core_path: core_path.clone(),
            manifest_path: manifest_path.clone(),
            manifest_mappings: vec![],
        };
        let manifests = vec![PodManifestLoaded {
            manifest_path,
            manifest_sha256: "deadbeef".repeat(8),
            schema: Some(2),
            node: Some(node_name.into()),
            boot_id: Some(boot_id.into()),
            pod_uid: Some(pod_uid),
            pod_name: Some("go-app".into()),
            pod_namespace: Some("prod".into()),
            begin_ns: core_begin_ns,
            end_ns: core_begin_ns.map(|v| v + 50_000_000),
            status: Some("complete".into()),
            targets: vec![target.clone()],
            warnings: vec![],
            memory_gaps: Default::default(),
        }];
        let targets = vec![target];
        let results = vec![TargetAnalysisResult {
            target_id: target_id.clone(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.2".into()),
            status: "complete".into(),
            records: vec![EvidenceRecordItem {
                record_id: "obj:pipe".into(),
                target_id,
                input_id,
                kind: "runtime_object".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "type_name": "*os.File",
                    "fields": {"file": {"pfd": {"Sysfd": 3}, "name": "pipe:[777]"}}
                }),
            }],
            ..Default::default()
        }];
        (kdump_dir, isf_path, core_path, manifests, targets, results)
    }

    #[allow(clippy::arc_with_non_send_sync)]
    fn build_kernel_report_for_node(
        kdump_dir: &std::path::Path,
        isf_path: &std::path::Path,
        node_name: &str,
        boot_id: &str,
        shared_sock: bool,
    ) -> KernelAnalysisReport {
        let case = Arc::new(DumpCase::open(kdump_dir, false).unwrap());
        let isf = Arc::new(Isf::load(isf_path).unwrap());
        let kernel = Arc::new(LinuxKernel {
            case: Arc::clone(&case),
            isf,
            layer: PageTable::from_observations(
                Arc::clone(&case),
                0,
                BTreeMap::from([(0xffff_8880_0000_1000, 0x1000)]),
            ),
            relocation: 0,
            root_pgt_physical: 0,
            banner_physical: 0,
            direct_base: 0xffff_8880_0000_0000,
            vmemmap_base: 0xffff_ea00_0000_0000,
        });
        let pod_uid = "99999999-1111-2222-3333-444444444444".to_string();
        let p1 = ProcessRecord {
            process_key: "500:100".into(),
            task_address: "0xffff888000002000".into(),
            host_pid: 500,
            host_tgid: 500,
            ppid: 1,
            comm: "go-worker".into(),
            starttime_ticks: 100,
            cgroup_path: Some(format!("/kubepods/pod{pod_uid}/ctr-go-1")),
            pod_uid: Some(pod_uid.clone()),
            container_id: Some("ctr-go-1".into()),
            mm_address: 0xffff_8880_0000_3000,
            mm_pgd_phys: None,
            exe_path: Some("/app/server".into()),
            exe_inode_addr: None,
            exe_unlinked: false,
            spoofed_comm: false,
            argv: vec!["/app/server".into()],
            environ: vec![],
            uts_nodename: Some("go-app".into()),
            netns_inum: Some(4026531000),
            mntns_inum: Some(4026531001),
            parent_comm: None,
            is_shim_exec_child: false,
            delta_ticks_after_sandbox: None,
            host_mounts: vec![],
        };
        let mut processes = vec![p1];
        if shared_sock {
            let p2 = ProcessRecord {
                process_key: "501:200".into(),
                task_address: "0xffff888000002100".into(),
                host_pid: 501,
                host_tgid: 501,
                ppid: 500,
                comm: "go-child".into(),
                starttime_ticks: 200,
                cgroup_path: Some(format!("/kubepods/pod{pod_uid}/ctr-go-1")),
                pod_uid: Some(pod_uid),
                container_id: Some("ctr-go-1".into()),
                mm_address: 0xffff_8880_0000_3100,
                mm_pgd_phys: None,
                exe_path: Some("/app/server".into()),
                exe_inode_addr: None,
                exe_unlinked: false,
                spoofed_comm: false,
                argv: vec!["/app/server".into()],
                environ: vec![],
                uts_nodename: Some("go-app".into()),
                netns_inum: Some(4026531000),
                mntns_inum: Some(4026531001),
                parent_comm: Some("go-worker".into()),
                is_shim_exec_child: false,
                delta_ticks_after_sandbox: None,
                host_mounts: vec![],
            };
            processes.push(p2);
        }
        let mut fds = vec![
            KernelFdRecord {
                process_key: "500:100".into(),
                host_pid: 500,
                fd: 3,
                file_address: "0xffff888000001500".into(),
                kind: "pipe".into(),
                path: "pipe:[777]".into(),
                inode_address: None,
                inode_number: Some("777".into()),
                sk_address: None,
                filesystem_magic: Some(0x5049_5045),
                unlinked: Some(0),
                superblock_address: None,
                mapping_address: None,
            },
            KernelFdRecord {
                process_key: "500:100".into(),
                host_pid: 500,
                fd: 4,
                file_address: "0xffff888000001580".into(),
                kind: "socket".into(),
                path: "socket:[888]".into(),
                inode_address: None,
                inode_number: Some("888".into()),
                sk_address: Some("0xffff888000001000".into()),
                filesystem_magic: Some(0x534f_434b),
                unlinked: Some(0),
                superblock_address: None,
                mapping_address: None,
            },
        ];
        if shared_sock {
            fds.push(KernelFdRecord {
                process_key: "501:200".into(),
                host_pid: 501,
                fd: 4,
                file_address: "0xffff888000001580".into(),
                kind: "socket".into(),
                path: "socket:[888]".into(),
                inode_address: None,
                inode_number: Some("888".into()),
                sk_address: Some("0xffff888000001000".into()),
                filesystem_magic: Some(0x534f_434b),
                unlinked: Some(0),
                superblock_address: None,
                mapping_address: None,
            });
        }
        let mut knet = NetworkScanResult::default();
        knet.sockets.push(KernelSocketRecord {
            sock_address: "0xffff888000001000".into(),
            file_address: Some("0xffff888000001580".into()),
            inode_number: Some("888".into()),
            netns_inum: Some(4026531000),
            family: "AF_INET".into(),
            protocol: "TCP".into(),
            state: "LISTEN".into(),
            src_ip: Some("0.0.0.0".into()),
            src_port: Some(8080),
            owner_pids: if shared_sock {
                vec![500, 501]
            } else {
                vec![500]
            },
            ..Default::default()
        });
        knet.sockets.push(KernelSocketRecord {
            sock_address: "0xffff888000001080".into(),
            protocol: "UDP".into(),
            state: "UNCONN".into(),
            src_ip: Some("127.0.0.1".into()),
            src_port: Some(53),
            owner_pids: vec![500],
            ..Default::default()
        });

        KernelAnalysisReport {
            kernel,
            node_name: node_name.into(),
            boot_id: boot_id.into(),
            kernel_release: "6.8.0-test".into(),
            capture_policy: "targeted".into(),
            policy_summary: CapturePolicySummary::default(),
            root_pgt_physical: 0,
            kaslr_slide: 0,
            processes,
            fds,
            threads: vec![],
            thread_activities: vec![],
            syscall_buffers: vec![],
            vmas: vec![],
            code_anomalies: vec![],
            dcache_files: vec![],
            network: knet,
            control_trace: ControlTrace::default(),
            slab: SlabScanResult::default(),
            tty_buffers: vec![],
            printk_events: vec![],
            carved_artifacts: vec![],
            isolation: IsolationSnapshot {
                scope: CaptureScope {
                    node_name: node_name.into(),
                    boot_id: boot_id.into(),
                    capture_id: format!("cap-{node_name}"),
                },
                ..Default::default()
            },
            scan_warnings: vec![],
        }
    }

    fn assert_schema_v12_invariants(db_path: &std::path::Path) {
        let db = Connection::open(db_path).unwrap();
        let uv: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv, 12, "expected Schema v12 on {}", db_path.display());
        let table_count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(table_count, 49, "expected exactly 49 physical tables");
        let non_strict: i64 = db
            .query_row(
                "SELECT count(*) FROM pragma_table_list WHERE schema='main' AND type='table' AND name NOT LIKE 'sqlite_%' AND strict=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(non_strict, 0, "all 49 physical tables must be STRICT");
        let node_local: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'node_local_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(node_local, 0, "node_local_* cloned tables must not exist");
        let fk_violations: i64 = db
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_violations, 0, "PRAGMA foreign_key_check must be clean");
        for sql in [
            "SELECT key, value FROM storage_state",
            "SELECT node_name, pod_uid, dossier_json FROM pod_dossiers LIMIT 1",
            "SELECT indicator_evidence_id, indicator_kind, node_name, hash_coverage FROM indicator_candidates LIMIT 1",
            "SELECT sock_address, protocol, detail_file, json_pointer FROM kernel_sockets LIMIT 1",
            "SELECT sock_address, host_pid, fd, payload_status FROM kernel_socket_states LIMIT 1",
            "SELECT chain_index, node_name, account_namespace, service_account, capture_id, record_json FROM service_account_chains LIMIT 1",
            "SELECT fd_row_id, object_id, binding_id FROM memory_resource_objects LIMIT 1",
        ] {
            let mut stmt = db.prepare(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let _ = stmt.query([]).unwrap().next().unwrap();
        }
    }

    #[test]
    fn schema_v12_invariant_49_strict_tables_and_raw_vs_lz4_equivalence() {
        let prev = blob_compression_enabled();
        let _guard = CompressionGuard(prev);
        let td = TestDir::new("v12_inv_raw_lz4");
        let (kdump_dir, isf_path, _core_path, manifests, targets, results) = make_v12_node_inputs(
            &td.path.join("inputs"),
            "node-alpha",
            "boot-alpha",
            100,
            Some(1_700_000_000_000_000_000),
            Some("2023-11-14T22:13:20.250000000Z"),
        );
        let kreport =
            build_kernel_report_for_node(&kdump_dir, &isf_path, "node-alpha", "boot-alpha", true);

        let raw_dir = td.path.join("out_raw");
        let lz4_dir = td.path.join("out_lz4");
        let lz4_dir_r2 = td.path.join("out_lz4_r2");

        set_blob_compression(false);
        write_analysis_outputs(&WriteParams {
            out_dir: &raw_dir,
            run_id: "fixed-run",
            kernel_report: &kreport,
            isf_path: &isf_path,
            pod_manifests: &manifests,
            pod_targets: &targets,
            pod_core_dirs: &[],
            runtime_results: &results,
            verify_hashes: false,
            started_at: "2026-12-01T00:00:00Z",
            finished_at: "2026-12-01T00:00:05Z",
        })
        .unwrap();

        set_blob_compression(true);
        write_analysis_outputs(&WriteParams {
            out_dir: &lz4_dir,
            run_id: "fixed-run",
            kernel_report: &kreport,
            isf_path: &isf_path,
            pod_manifests: &manifests,
            pod_targets: &targets,
            pod_core_dirs: &[],
            runtime_results: &results,
            verify_hashes: false,
            started_at: "2026-12-01T00:00:00Z",
            finished_at: "2026-12-01T00:00:05Z",
        })
        .unwrap();
        write_analysis_outputs(&WriteParams {
            out_dir: &lz4_dir_r2,
            run_id: "fixed-run",
            kernel_report: &kreport,
            isf_path: &isf_path,
            pod_manifests: &manifests,
            pod_targets: &targets,
            pod_core_dirs: &[],
            runtime_results: &results,
            verify_hashes: false,
            started_at: "2026-12-01T00:00:00Z",
            finished_at: "2026-12-01T00:00:05Z",
        })
        .unwrap();

        assert_schema_v12_invariants(&raw_dir.join("analysis.db"));
        assert_schema_v12_invariants(&lz4_dir.join("analysis.db"));

        let raw_db = Connection::open(raw_dir.join("analysis.db")).unwrap();
        let lz4_db = Connection::open(lz4_dir.join("analysis.db")).unwrap();
        let lz4_ext: i64 = lz4_db
            .query_row(
                "SELECT count(*) FROM memory_extents WHERE encoding='lz4'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let raw_nonraw: i64 = raw_db
            .query_row(
                "SELECT count(*) FROM memory_extents WHERE encoding!='raw'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            lz4_ext > 0,
            "compressible extents must use lz4 in default mode"
        );
        assert_eq!(raw_nonraw, 0, "compression OFF must keep all extents raw");

        let cap_r1: String = lz4_db
            .query_row("SELECT capture_id FROM analysis_runs LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let cap_r2: String = Connection::open(lz4_dir_r2.join("analysis.db"))
            .unwrap()
            .query_row("SELECT capture_id FROM analysis_runs LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            cap_r1, cap_r2,
            "deterministic capture_id across repeat runs"
        );

        let solo_dir = td.path.join("standalone_db");
        fs::create_dir(&solo_dir).unwrap();
        let solo_db = solo_dir.join("analysis.db");
        fs::copy(lz4_dir.join("analysis.db"), &solo_db).unwrap();
        let hash_before = sha256_file(&solo_db);

        let r_raw = AnalysisReader::open(&raw_dir).unwrap();
        let r_lz4 = AnalysisReader::open(&solo_db).unwrap();
        let r_lz4_concurrent = AnalysisReader::open(&solo_db).unwrap();
        assert_eq!(
            r_raw
                .memory_bytes(None, "lime:primary", None, 0, 512)
                .unwrap(),
            r_lz4
                .memory_bytes(None, "lime:primary", None, 0, 512)
                .unwrap()
        );
        assert_eq!(
            r_raw
                .memory_bytes(None, "core:500:100", None, 0x40_0000, 128)
                .unwrap(),
            r_lz4
                .memory_bytes(None, "core:500:100", None, 0x40_0000, 128)
                .unwrap()
        );
        assert_eq!(
            r_raw
                .memory_note_bytes(None, "core:500:100", 1, 0, 16)
                .unwrap(),
            r_lz4
                .memory_note_bytes(None, "core:500:100", 1, 0, 16)
                .unwrap()
        );
        let (rel, skew): (String, i64) = lz4_db
            .query_row(
                "SELECT capture_time_relation, capture_skew_ns FROM memory_resource_files WHERE fd_number=3 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rel, "core_before_lime");
        assert_eq!(skew, 200_000_000);
        assert_eq!(
            r_raw
                .memory_socket_filters(None, None, None, None, 0, 50)
                .unwrap(),
            r_lz4_concurrent
                .memory_socket_filters(None, None, None, None, 0, 50)
                .unwrap()
        );
        assert_eq!(
            sha256_file(&solo_db),
            hash_before,
            "standalone analysis.db hash must remain identical after read-only queries"
        );

        let node2_inputs = td.path.join("inputs_node2");
        let (k2_dir, isf2_path, _, man2, tgt2, res2) =
            make_v12_node_inputs(&node2_inputs, "node-beta", "boot-beta", 100, None, None);
        let k2_report =
            build_kernel_report_for_node(&k2_dir, &isf2_path, "node-beta", "boot-beta", false);
        let node2_out = td.path.join("out_node2");
        write_analysis_outputs(&WriteParams {
            out_dir: &node2_out,
            run_id: "fixed-run-2",
            kernel_report: &k2_report,
            isf_path: &isf2_path,
            pod_manifests: &man2,
            pod_targets: &tgt2,
            pod_core_dirs: &[],
            runtime_results: &res2,
            verify_hashes: false,
            started_at: "2026-12-01T00:00:00Z",
            finished_at: "2026-12-01T00:00:05Z",
        })
        .unwrap();

        let cluster_dir = td.path.join("out_cluster");
        fs::create_dir_all(cluster_dir.join("details")).unwrap();
        correlate_existing_node_dirs(
            &cluster_dir,
            &[
                ("node-alpha".into(), lz4_dir),
                ("node-beta".into(), node2_out),
            ],
        )
        .unwrap();
        assert_schema_v12_invariants(&cluster_dir.join("analysis.db"));
        let r_cluster = AnalysisReader::open(&cluster_dir).unwrap();
        let f_a = r_cluster
            .memory_socket_filters(Some("node-alpha"), Some("attached"), None, None, 0, 20)
            .unwrap();
        assert_eq!(f_a.len(), 1);
        assert_eq!(f_a[0]["filter_kind"], "classic_cbpf");
        assert_eq!(f_a[0]["orig_insn_len"], 2);
        assert_eq!(f_a[0]["owner_count"], 2);
        assert!(f_a[0]["decoded_summary"]
            .as_str()
            .unwrap()
            .contains("0x5293"));
    }

    #[test]
    fn schema_v12_forensic_semantics_attribution_skew_filters_and_interrupted_db() {
        let prev = blob_compression_enabled();
        let _guard = CompressionGuard(prev);
        set_blob_compression(true);
        let td = TestDir::new("v12_semantics");
        let (kdump_dir, isf_path, _, manifests, targets, results) = make_v12_node_inputs(
            &td.path.join("inputs"),
            "node-sem",
            "boot-sem",
            0,
            Some(1_700_000_000_000_000_000),
            Some("2023-11-14T22:13:20.250000000Z"),
        );
        let kreport =
            build_kernel_report_for_node(&kdump_dir, &isf_path, "node-sem", "boot-sem", true);
        let out_dir = td.path.join("out_sem");
        write_analysis_outputs(&WriteParams {
            out_dir: &out_dir,
            run_id: "sem-run",
            kernel_report: &kreport,
            isf_path: &isf_path,
            pod_manifests: &manifests,
            pod_targets: &targets,
            pod_core_dirs: &[],
            runtime_results: &results,
            verify_hashes: false,
            started_at: "2026-12-01T00:00:00Z",
            finished_at: "2026-12-01T00:00:05Z",
        })
        .unwrap();

        let db = Connection::open(out_dir.join("analysis.db")).unwrap();
        let cand_status: String = db
            .query_row(
                "SELECT candidate_status FROM process_attribution_candidates WHERE target_id='500:0' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cand_status, "matched_pid_only_unique");

        let owner_statuses: Vec<String> = db
            .prepare("SELECT ownership_status FROM socket_process_owners WHERE socket_id=1 ORDER BY owner_key")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(owner_statuses, vec!["shared_socket", "shared_socket"]);

        let reader = AnalysisReader::open(&out_dir).unwrap();
        let all_filters = reader
            .memory_socket_filters(None, None, None, None, 0, 50)
            .unwrap();
        assert_eq!(all_filters.len(), 2);
        let attached: Vec<_> = all_filters
            .iter()
            .filter(|v| v["filter_presence"] == "attached")
            .collect();
        let unfiltered: Vec<_> = all_filters
            .iter()
            .filter(|v| v["filter_presence"] == "none")
            .collect();
        assert_eq!(attached.len(), 1);
        assert_eq!(unfiltered.len(), 1);
        assert_eq!(attached[0]["filter_kind"], "classic_cbpf");
        assert_eq!(attached[0]["orig_insn_len"], 2);
        assert!(attached[0]["orig_bytecode_source_offset"]
            .as_u64()
            .is_some());
        assert_eq!(unfiltered[0]["filter_kind"], "none");

        let unverified_fd_links: i64 = db
            .query_row(
                "SELECT count(*) FROM memory_resource_files WHERE fd_number=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(unverified_fd_links, 0);

        let zero_ptr: String = db
            .query_row(
                "SELECT status FROM kernel_field_reads WHERE owner_type='file' AND member='f_op' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(zero_ptr, "observed");
        drop(reader);

        db.execute("UPDATE analysis_runs SET view_state='building'", [])
            .unwrap();
        drop(db);
        assert!(AnalysisReader::open(&out_dir).is_err());
    }
}
