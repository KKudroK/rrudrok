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

#[test]
fn code_query_loads_primary_rust_source_without_changing_native_or_go_details() {
    let td=TestDir::new("rust_source_query");
    let conn=open_initialized_v4_db(&td.path.join("analysis.db"));
    conn.execute_batch("INSERT INTO analysis_runs VALUES ('run','0','1','complete','boot','node','6.8','{}',0,'summary.json');
        INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
        VALUES ('core','run','core','core','unused',0,'complete');").unwrap();
    let rust=json!({"text":"pub unsafe fn recovered() -> u64 { 7 }","primary":true,"language":"rust","status":{"complete":true}});
    let native=json!({"text":"native_entry() { return 7; }"});
    for (id,kind,payload) in [("rust_entry","rust_like",&rust),("native_entry","pseudocode",&native),("go_entry","pseudocode",&native)] {
        let bytes=serde_json::to_vec(payload).unwrap();
        fs::write(td.path.join(format!("{id}.json")),&bytes).unwrap();
        conn.execute("INSERT INTO record_refs(record_id,kind,engine,target_id,path,byte_offset,byte_length,sha256)
            VALUES (?1,?2,'runtime',?1,?3,0,?4,'unused')",params![id,kind,format!("{id}.json"),bytes.len() as i64]).unwrap();
        conn.execute("INSERT INTO code_units(unit_id,engine,target_id,input_id,module_id,name,kind,record_id)
            VALUES (?1,'runtime',?1,'core','main',?1,'function',?1)",params![id]).unwrap();
        conn.execute("INSERT INTO code_representations(representation_id,unit_id,kind,producer,producer_version,status,record_id)
            VALUES (?1,?1,?2,'test','1','complete',?1)",params![id,kind]).unwrap();
    }
    drop(conn);
    let reader=AnalysisReader::open(&td.path).unwrap();
    for id in ["rust_entry","native_entry","go_entry"] {
        let rows=reader.code(&QueryFilter{query:Some(id.into()),..Default::default()}).unwrap();
        assert_eq!(rows.len(),1);
        if id=="rust_entry" {
            assert_eq!(rows[0].detail.as_ref().unwrap()["rust_like"]["text"],rust["text"]);
        } else { assert!(rows[0].detail.is_none()); }
    }
    assert!(reader.code(&QueryFilter::default()).unwrap().iter().all(|r|r.detail.is_none()));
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
    let conn = Connection::open(td.path.join("analysis.db")).unwrap();
    conn.execute("INSERT INTO pod_inventory(node_name,pod_uid,state,confidence,basis_json) VALUES ('node-a','path-only-pod','dead','LOW','{}')", []).unwrap();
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
