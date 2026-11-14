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
            }],
            sockets: vec![SocketRow {
                protocol: "TCP".to_string(),
                state: "ESTABLISHED".to_string(),
                src_ip: "10.244.245.134".to_string(),
                src_port: 56614,
                dst_ip: "10.111.204.229".to_string(),
                dst_port: 18080,
                first_owner_pid: Some(1001),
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
            }],
            sockets: vec![],
            timewaits: vec![TimewaitRow {
                src_ip: "10.244.51.134".to_string(),
                src_port: 18080,
                dst_ip: "10.244.245.134".to_string(),
                dst_port: 56614,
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
