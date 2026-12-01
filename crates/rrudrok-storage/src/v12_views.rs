//! Read-only TEMP VIEW projection & static capability registry for Schema v12.
//! Allows `AnalysisReader`, sub-readers, and `kkudrok_gui` SQL queries written against legacy
//! tables (`processes`, `memory_sources`, `isolation_tasks`, `kernel_files_dcache`, etc.) to run
//! seamlessly on 49-table v12 catalogs without duplicating physical tables or running PRAGMA scans.

use crate::reader::DbCapabilities;
use anyhow::Result;
use rusqlite::Connection;

fn sql_esc(s: &str) -> String {
    s.replace('\'', "''")
}

/// Statically register all 49 physical v12 tables plus legacy compatibility TEMP VIEW names & columns.
/// Eliminates the `sqlite_master` + `PRAGMA table_info` query storm when opening a v12 catalog.
pub(crate) fn populate_v12_caps(caps: &mut DbCapabilities) {
    let reg = |caps: &mut DbCapabilities, table: &str, cols: &[&str]| {
        let col_set = cols.iter().map(|s| (*s).to_string()).collect();
        caps.tables.insert(table.to_string());
        caps.columns.insert(table.to_string(), col_set);
    };

    // Physical 49 tables
    reg(
        caps,
        "analysis_runs",
        &[
            "run_id",
            "capture_id",
            "started_at",
            "ended_at",
            "overall_status",
            "boot_id",
            "node_name",
            "kernel_release",
            "view_state",
            "dashboard_view_state",
            "catalog_complete",
            "cri_index_json",
            "engine_runs_json",
            "artifacts_json",
            "translation_json",
            "post_analysis_hash_verified",
            "summary_json_path",
        ],
    );
    reg(
        caps,
        "capture_nodes",
        &[
            "node_id",
            "node_name",
            "boot_id",
            "kernel_release",
            "capture_started_utc",
            "capture_finished_utc",
            "capture_started_ns",
            "capture_ended_ns",
            "capture_policy",
            "atomic",
            "poddump_count",
            "sub_output_dir",
            "policy_summary_json",
        ],
    );
    reg(
        caps,
        "inputs",
        &[
            "node_id",
            "input_id",
            "run_id",
            "input_kind",
            "file_path",
            "sha256",
            "size_bytes",
            "captured_started_at",
            "captured_ended_at",
            "capture_started_ns",
            "capture_ended_ns",
            "clock_domain",
            "capture_status",
            "address_space",
            "target_id",
            "inventory_status",
            "inventory_detail",
        ],
    );
    reg(
        caps,
        "diagnostics",
        &[
            "node_id",
            "id",
            "entry_kind",
            "engine_name",
            "severity",
            "code",
            "target_id",
            "address",
            "message",
            "detail_json",
        ],
    );
    reg(
        caps,
        "evidence_packs",
        &[
            "pack_path",
            "byte_offset",
            "encoding",
            "raw_byte_length",
            "sha256",
            "data",
        ],
    );
    reg(
        caps,
        "record_refs",
        &[
            "node_id",
            "record_id",
            "kind",
            "engine",
            "target_id",
            "input_id",
            "path",
            "byte_offset",
            "byte_length",
            "source_file_offset",
            "address_space",
            "address_be",
            "sha256",
            "source_file",
            "source_pointer",
            "schema_version",
        ],
    );
    reg(
        caps,
        "memory_regions",
        &[
            "node_id",
            "input_id",
            "region_index",
            "start_address",
            "end_address",
            "byte_length",
            "file_offset",
            "file_size",
            "flags",
            "region_kind",
            "parse_issue",
            // legacy aliases:
            "segment_index",
            "virtual_address",
            "memory_size",
        ],
    );
    reg(
        caps,
        "memory_manifest_gaps",
        &[
            "node_id",
            "input_id",
            "manifest_input_id",
            "entry_index",
            "start_address",
            "byte_length",
            "status",
            "reason",
            "errno",
        ],
    );
    reg(
        caps,
        "memory_extents",
        &[
            "node_id",
            "input_id",
            "region_index",
            "relative_offset",
            "byte_length",
            "status",
            "encoding",
            "source_offset",
            "data",
        ],
    );
    reg(
        caps,
        "elf_notes",
        &[
            "node_id",
            "note_id",
            "input_id",
            "segment_index",
            "ordinal",
            "header_offset",
            "owner",
            "note_type",
            "kind",
            "descriptor_offset",
            "descriptor_size",
            "decode_state",
            "fields_json",
        ],
    );
    reg(
        caps,
        "elf_file_mappings",
        &[
            "node_id",
            "note_id",
            "ordinal",
            "descriptor_offset",
            "start_va",
            "end_va",
            "page_offset",
            "path",
            "path_offset",
        ],
    );
    reg(
        caps,
        "elf_threads",
        &[
            "node_id",
            "note_id",
            "tid",
            "instruction_va",
            "stack_va",
            "links_json",
        ],
    );
    reg(
        caps,
        "kernel_type_layouts",
        &[
            "node_id",
            "layout_id",
            "type_key",
            "abi",
            "layout_digest",
            "size_bits",
            "byte_order",
            "members_json",
        ],
    );
    reg(
        caps,
        "kernel_structures",
        &[
            "node_id",
            "type_key",
            "address_be",
            "layout_id",
            "available_bytes",
            "encoding",
            "instance_bytes",
            "present_bits",
            "source_fragments_json",
        ],
    );
    reg(
        caps,
        "kernel_field_reads",
        &[
            "node_id",
            "owner_type",
            "owner_address",
            "member",
            "status",
            "field_address",
            "bit_offset",
            "bit_width",
            "value_kind",
            "value_text",
            "inline_bytes",
            "target_type",
            "target_address",
            "detail",
        ],
    );
    reg(
        caps,
        "kernel_field_spans",
        &[
            "node_id",
            "owner_type",
            "owner_address",
            "member",
            "relative_offset",
            "physical_address",
            "source_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "processes",
        &[
            "node_id",
            "process_key",
            "target_id",
            "task_address",
            "host_pid",
            "host_tgid",
            "ppid",
            "comm",
            "starttime_ticks",
            "pod_name",
            "pod_namespace",
            "pod_uid",
            "container_id",
            "container_name",
            "cgroup_path",
            "core_input_id",
            "match_status",
            "attribution_basis",
            "runtime_family",
            "runtime_version",
            "runtime_kind",
            "sections_json",
            "detail_file",
            "json_pointer",
            "node_name",
        ],
    );
    reg(
        caps,
        "process_attribution_candidates",
        &[
            "node_id",
            "target_id",
            "candidate_key",
            "host_pid",
            "core_starttime_ticks",
            "kernel_process_key",
            "kernel_starttime_ticks",
            "task_address",
            "candidate_status",
            "basis",
        ],
    );
    reg(
        caps,
        "kernel_threads",
        &[
            "node_id",
            "id",
            "process_key",
            "tid",
            "task_address",
            "comm",
            "rip",
            "rsp",
            "rbp",
            "syscall_name",
            "syscall_status",
            "vma_path",
            "vma_perms",
            "is_anonymous_exec",
            "exe_path",
            "exe_unlinked",
            "backing_status",
            "target_fd",
            "target_file_address",
            "syscall_buffers_json",
            "source",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_vmas",
        &[
            "node_id",
            "id",
            "process_key",
            "host_pid",
            "start_va",
            "end_va",
            "flags",
            "perms",
            "file_path",
            "inode_address",
            "unlinked",
            "is_anon_exec",
            "file_path_basis",
            "file_path_error",
            "anomaly_kind",
            "pod_uid",
            "comm",
            "modified_pages",
            "anomaly_preview_hex",
            "anomaly_detail_json",
        ],
    );
    reg(
        caps,
        "kernel_fds",
        &[
            "node_id",
            "id",
            "process_key",
            "observed_process_key",
            "host_pid",
            "fd",
            "file_address",
            "kind",
            "path",
            "inode_address",
            "inode_number",
            "sk_address",
            "filesystem_magic",
            "unlinked",
            "superblock_address",
            "mapping_address",
            "resource_id",
            "resource_kind",
            "detail_file",
            "json_pointer",
            "binding_pointer",
        ],
    );
    reg(
        caps,
        "kernel_files",
        &[
            "node_id",
            "file_id",
            "origin_kind",
            "path",
            "inode_address",
            "inode_number",
            "fs_kind",
            "nlink",
            "unlinked",
            "is_elf",
            "size_bytes",
            "cached_pages",
            "cached_bytes",
            "status",
            "preview",
            "record_id",
            "detail_file",
            "line_number",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "kernel_file_extents",
        &[
            "node_id",
            "file_id",
            "file_offset",
            "physical_address",
            "byte_length",
            "content_sha256",
            "read_error",
        ],
    );
    reg(
        caps,
        "kernel_socket_entries",
        &[
            "node_id",
            "id",
            "socket_lifecycle",
            "sock_address",
            "file_address",
            "inode_number",
            "netns_address",
            "netns_inum",
            "family",
            "protocol",
            "state",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "unix_path",
            "owner_pids_json",
            "receive_unread_bytes",
            "send_not_sent_bytes",
            "send_unacknowledged_bytes",
            "peer_receive_window_bytes",
            "queued_bytes",
            "copied_seq",
            "rcv_nxt",
            "write_seq",
            "snd_nxt",
            "snd_una",
            "snd_wnd",
            "packets_out",
            "tw_substate",
            "payload_recovered_bytes",
            "payload_status",
            "payload_preview_utf8",
            "payload_preview_hex",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "socket_process_owners",
        &[
            "node_id",
            "socket_id",
            "owner_key",
            "sock_address",
            "process_key",
            "host_pid",
            "starttime_ticks",
            "fd",
            "fd_row_id",
            "file_address",
            "pod_uid",
            "ownership_kind",
            "ownership_status",
            "basis",
        ],
    );
    reg(
        caps,
        "kernel_socket_filters",
        &[
            "node_id",
            "socket_id",
            "sock_address",
            "sk_filter_status",
            "filter_presence",
            "sk_filter_address",
            "bpf_prog_address",
            "filter_kind",
            "prog_type",
            "prog_id",
            "prog_tag_hex",
            "jited",
            "jited_len",
            "converted_insn_len",
            "orig_fprog_address",
            "orig_insn_len",
            "orig_filter_address",
            "orig_bytecode_byte_len",
            "orig_bytecode_pa",
            "orig_bytecode_source_offset",
            "orig_bytecode_hex",
            "orig_bytecode_sha256",
            "bytecode_status",
            "decoded_summary",
            "owner_count",
            "primary_process_key",
            "primary_host_pid",
            "primary_fd",
            "primary_pod_uid",
            "interpretation_limit",
        ],
    );
    reg(
        caps,
        "kernel_net_tables",
        &[
            "node_id",
            "entry_kind",
            "id",
            "address",
            "sock_address",
            "file_address",
            "netns_address",
            "zone",
            "status_bits",
            "protocol",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "reply_src_ip",
            "reply_src_port",
            "reply_dst_ip",
            "reply_dst_port",
            "mac_address",
            "nud_state",
            "interface_name",
            "net_device_address",
            "owner_pids_json",
            "peer_sk_addresses_json",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "slab_records",
        &[
            "node_id",
            "slab_kind",
            "object_address",
            "host_pid",
            "host_tgid",
            "comm",
            "state",
            "exit_code",
            "start_boottime_ns",
            "parent_comm",
            "pod_uid",
            "pod_name",
            "container_id",
            "cgroup_path",
            "spoofed_kthread",
            "nodename",
            "netns_inum",
            "mntns_inum",
            "status",
            "fields_or_owners_json",
        ],
    );
    reg(
        caps,
        "kernel_events",
        &[
            "node_id",
            "event_kind",
            "id",
            "ts_or_seq",
            "level",
            "facility",
            "caller_or_source",
            "address_or_path",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "host_pid",
            "message_or_preview",
            "detail_json",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "code_units",
        &[
            "node_id",
            "unit_id",
            "engine",
            "target_id",
            "input_id",
            "module_id",
            "name",
            "kind",
            "record_id",
            "source_file",
            "source_line",
            "dialect",
            "representations_json",
            "flow_json",
        ],
    );
    reg(
        caps,
        "code_ranges",
        &[
            "node_id",
            "unit_id",
            "ordinal",
            "address_space",
            "start_addr",
            "end_addr",
        ],
    );
    reg(
        caps,
        "goroutines",
        &[
            "node_id",
            "id",
            "target_id",
            "goid",
            "g_address",
            "atomicstatus",
            "status_label",
            "waitreason",
            "top_func_name",
            "top_pc",
            "stack_lo",
            "stack_hi",
            "frame_count",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "runtime_objects",
        &[
            "node_id",
            "object_id",
            "engine",
            "target_id",
            "input_id",
            "address",
            "type_name",
            "object_kind",
            "status",
            "record_id",
        ],
    );
    reg(
        caps,
        "runtime_roots",
        &[
            "node_id",
            "root_id",
            "engine",
            "target_id",
            "input_id",
            "kind",
            "goroutine_address",
            "frame_index",
            "slot_address",
            "value_address",
            "func_name",
            "raw_pc",
            "argp",
            "frame_identity",
            "status",
            "record_id",
            "root_kind",
            "symbol_name",
            "section_name",
            "target_object_id",
            "type_name",
            "detail_json",
        ],
    );
    reg(
        caps,
        "runtime_artifacts",
        &[
            "node_id",
            "item_kind",
            "item_id",
            "engine",
            "target_id",
            "input_id",
            "sub_kind",
            "section",
            "source_object_id",
            "status",
            "value_summary",
            "complete",
            "fd_number",
            "laddr",
            "raddr",
            "path",
            "url",
            "method",
            "record_id",
            // legacy runtime_artifacts aliases:
            "artifact_id",
            "artifact_kind",
        ],
    );
    reg(
        caps,
        "memory_resource_files",
        &[
            "node_id",
            "fd_row_id",
            "input_id",
            "fd_number",
            "file_key",
            "resource_id",
            "status",
            "target_type",
            "target_address",
            "f_op_symbol",
            "core_started_ns",
            "core_ended_ns",
            "lime_started_ns",
            "lime_ended_ns",
            "capture_time_relation",
            "capture_skew_ns",
        ],
    );
    reg(
        caps,
        "memory_resource_bindings",
        &[
            "node_id",
            "binding_id",
            "verified_fd_row_id",
            "engine",
            "target_id",
            "process_key",
            "resource_id",
            "fd_number",
            "binding_kind",
            "status",
            "confidence",
            "reason",
            "artifact_id",
            "object_id",
            "record_id",
        ],
    );
    reg(
        caps,
        "evidence_links",
        &[
            "node_id",
            "link_id",
            "engine",
            "source_id",
            "target_id",
            "relationship",
            "status",
            "record_id",
            "member_name",
            "element_index",
        ],
    );
    reg(
        caps,
        "pod_inventory",
        &[
            "scope_key",
            "node_name",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "pod_ip",
            "state",
            "sandbox_status",
            "pause_pid",
            "netns_inum",
            "mntns_inum",
            "live_proc_count",
            "dead_slab_count",
            "target_dump_count",
            "death_cause",
            "confidence",
            "basis_json",
            "workload_stem",
            "anomaly_score",
            "diff_profile_json",
            "dossier_json",
        ],
    );
    reg(
        caps,
        "control_plane_records",
        &[
            "scope_key",
            "record_kind",
            "record_id",
            "node_name",
            "capture_id",
            "boot_id",
            "connection_id",
            "sub_key",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "target_uid",
            "status",
            "score_or_pid",
            "detail_file",
            "byte_offset",
            "byte_length",
            "payload_json",
        ],
    );
    reg(
        caps,
        "isolation_records",
        &[
            "scope_key",
            "record_kind",
            "id",
            "scope_id",
            "node_name",
            "capture_id",
            "boot_id",
            "task_id",
            "process_key",
            "host_tid",
            "host_tgid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "secret_lineage",
        &[
            "scope_key",
            "secret_id",
            "secret_kind",
            "key_or_label",
            "sha256_prefix",
            "raw_value",
            "jwt_issuer",
            "jwt_namespace",
            "jwt_service_account",
            "jwt_pod_name",
            "jwt_pod_uid",
            "jwt_exp",
            "origin_node",
            "origin_pod_uid",
            "origin_pod_name",
            "origin_source",
            "sighting_count",
            "cross_pod_spread",
            "cross_node_spread",
            "basis_json",
        ],
    );
    reg(
        caps,
        "secret_sightings",
        &[
            "scope_key",
            "id",
            "secret_id",
            "node_name",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "host_pid",
            "comm",
            "location_kind",
            "address_or_path",
            "is_origin_pod",
            "context_preview",
        ],
    );
    reg(
        caps,
        "session_buffers",
        &[
            "scope_key",
            "session_id",
            "node_name",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "process_key",
            "target_id",
            "host_pid",
            "comm",
            "protocol",
            "direction",
            "source_kind",
            "fd",
            "sock_address",
            "local_endpoint",
            "remote_endpoint",
            "peer_node",
            "peer_pod_uid",
            "peer_pod_name",
            "method_or_status",
            "path_or_uri",
            "host_header",
            "correlation_ids_json",
            "byte_length",
            "address_or_offset",
            "preview_utf8",
            "preview_hex",
            "basis_json",
        ],
    );
    reg(
        caps,
        "container_drift_files",
        &[
            "scope_key",
            "drift_id",
            "node_name",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "host_pid",
            "comm",
            "drift_kind",
            "backing_source",
            "path",
            "file_id",
            "inode_address",
            "unlinked",
            "is_executable",
            "elf_classification",
            "size_bytes",
            "recovered_bytes",
            "sha256",
            "reconstructed_unit_count",
            "preview_text",
            "basis_json",
            "decrypted_status",
            "decrypted_preview_utf8",
            "decrypted_preview_hex",
            "decrypted_basis_json",
        ],
    );
    reg(
        caps,
        "horizontal_relations",
        &[
            "scope_key",
            "relation_id",
            "relation_kind",
            "tier",
            "src_node",
            "src_pod_uid",
            "src_pod_name",
            "src_pid",
            "src_endpoint",
            "dst_node",
            "dst_pod_uid",
            "dst_pod_name",
            "dst_pid",
            "dst_endpoint",
            "service_vip",
            "observed_clock_domain",
            "observed_at",
            "confidence",
            "basis_json",
            "flow_category",
        ],
    );
    reg(
        caps,
        "cross_layer_chains",
        &[
            "scope_key",
            "chain_id",
            "scope",
            "chain_kind",
            "src_node",
            "src_pod_uid",
            "src_pod_name",
            "src_pod_state",
            "src_pid",
            "src_comm",
            "src_runtime_actor",
            "src_fd",
            "src_endpoint",
            "service_vip",
            "dst_node",
            "dst_pod_uid",
            "dst_pod_name",
            "dst_pod_state",
            "dst_pid",
            "dst_comm",
            "dst_runtime_actor",
            "dst_fd",
            "dst_endpoint",
            "data_artifacts_json",
            "correlation_ids_json",
            "payload_summary",
            "confidence",
            "basis_json",
        ],
    );
    reg(
        caps,
        "timeline_events",
        &[
            "scope_key",
            "id",
            "clock_domain",
            "timestamp_raw",
            "timestamp_display",
            "node_name",
            "pod_uid",
            "pod_name",
            "host_pid",
            "host_tgid",
            "kind",
            "visibility_scope",
            "summary",
            "time_basis",
        ],
    );
    reg(
        caps,
        "indicator_evidence",
        &[
            "scope_key",
            "indicator_evidence_id",
            "indicator_kind",
            "indicator_value",
            "socket_id",
            "session_id",
            "drift_id",
        ],
    );

    // Legacy TEMP VIEW compatibility aliases exposed at reader open time
    reg(caps, "storage_state", &["key", "value"]);
    reg(
        caps,
        "capabilities",
        &[
            "engine",
            "feature",
            "target_id",
            "status",
            "completeness",
            "record_id",
        ],
    );
    reg(
        caps,
        "engine_runs",
        &[
            "engine_name",
            "run_id",
            "status",
            "started_at",
            "ended_at",
            "error_count",
            "warning_count",
            "detail_manifest_json",
        ],
    );
    reg(caps, "artifacts", &["path", "kind", "sha256", "size_bytes"]);
    reg(
        caps,
        "memory_sources",
        &[
            "input_id",
            "address_space",
            "target_id",
            "inventory_status",
            "detail",
        ],
    );
    reg(
        caps,
        "process_sections",
        &["process_key", "section", "engine", "record_id", "status"],
    );
    reg(
        caps,
        "target_observations",
        &["target_id", "section", "engine", "record_id", "status"],
    );
    reg(
        caps,
        "runtime_handles",
        &[
            "handle_id",
            "engine",
            "target_id",
            "input_id",
            "handle_kind",
            "object_id",
            "status",
            "complete",
            "fd_number",
            "laddr",
            "raddr",
            "path",
            "record_id",
        ],
    );
    reg(
        caps,
        "runtime_resource_bindings",
        &[
            "binding_id",
            "engine",
            "target_id",
            "process_key",
            "resource_id",
            "fd_number",
            "binding_kind",
            "status",
            "confidence",
            "reason",
            "artifact_id",
            "object_id",
            "record_id",
        ],
    );
    reg(
        caps,
        "memory_resource_objects",
        &["fd_row_id", "object_id", "binding_id"],
    );
    reg(
        caps,
        "resource_owners",
        &[
            "resource_id",
            "process_key",
            "host_pid",
            "fd",
            "file_address",
            "observation_pointer",
            "binding_pointer",
        ],
    );
    reg(
        caps,
        "socket_owners",
        &[
            "sock_address",
            "host_pid",
            "process_key",
            "fd",
            "pod_uid",
            "ownership_kind",
            "ownership_status",
        ],
    );
    reg(
        caps,
        "kernel_files_dcache",
        &[
            "file_id",
            "path",
            "inode_address",
            "inode_number",
            "size_bytes",
            "cached_pages",
            "cached_bytes",
            "status",
            "detail_file",
            "line_number",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(caps, "file_records", &["file_id", "record_id"]);
    reg(
        caps,
        "vfs_residual_files",
        &[
            "path",
            "inode_address",
            "inode_number",
            "fs_kind",
            "nlink",
            "unlinked",
            "is_elf",
            "size_bytes",
            "cached_pages",
            "preview",
        ],
    );
    reg(
        caps,
        "cached_file_extents",
        &[
            "file_id",
            "file_offset",
            "physical_address",
            "byte_length",
            "content_sha256",
            "read_error",
        ],
    );
    reg(
        caps,
        "kernel_sockets",
        &[
            "id",
            "sock_address",
            "file_address",
            "inode_number",
            "netns_inum",
            "family",
            "protocol",
            "state",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "unix_path",
            "owner_pids_json",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_socket_states",
        &[
            "sock_address",
            "host_pid",
            "fd",
            "receive_unread_bytes",
            "send_not_sent_bytes",
            "send_unacknowledged_bytes",
            "peer_receive_window_bytes",
            "queued_bytes",
            "copied_seq",
            "rcv_nxt",
            "write_seq",
            "snd_nxt",
            "snd_una",
            "snd_wnd",
            "packets_out",
            "payload_recovered_bytes",
            "payload_status",
            "payload_preview_utf8",
            "payload_preview_hex",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_timewait_sockets",
        &[
            "id",
            "sk_address",
            "netns_address",
            "netns_inum",
            "family",
            "state",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "tw_substate",
            "tw_rcv_nxt",
            "tw_snd_nxt",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_conntrack",
        &[
            "id",
            "ct_address",
            "sock_address",
            "file_address",
            "netns_address",
            "zone",
            "status_bits",
            "protocol",
            "orig_src_ip",
            "orig_src_port",
            "orig_dst_ip",
            "orig_dst_port",
            "reply_src_ip",
            "reply_src_port",
            "reply_dst_ip",
            "reply_dst_port",
            "owner_pids_json",
            "peer_sk_addresses_json",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_arp_neighbors",
        &[
            "id",
            "neighbour_address",
            "ip_address",
            "mac_address",
            "nud_state",
            "interface",
            "net_device_address",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_thread_activities",
        &[
            "process_key",
            "tid",
            "syscall_name",
            "syscall_status",
            "saved_rip",
            "saved_rsp",
            "vma_path",
            "is_anonymous_exec",
            "exe_path",
            "exe_unlinked",
            "backing_status",
            "target_fd",
            "target_file_address",
        ],
    );
    reg(
        caps,
        "kernel_syscall_buffers",
        &[
            "id",
            "process_key",
            "tid",
            "fd",
            "current_file_address",
            "argument",
            "role",
            "buffer_va",
            "requested_bytes",
            "recovered_bytes",
            "source",
            "preview_utf8",
            "preview_hex",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "kernel_code_anomalies",
        &[
            "id",
            "node_name",
            "process_key",
            "host_pid",
            "pod_uid",
            "comm",
            "kind",
            "vma_start",
            "vma_end",
            "perms",
            "backing_path",
            "modified_pages",
            "preview_hex",
            "detail_json",
        ],
    );
    reg(
        caps,
        "kernel_tty_buffers",
        &[
            "id",
            "node_name",
            "tty_address",
            "tty_name",
            "driver_name",
            "index_num",
            "pgrp_pid",
            "session_pid",
            "pod_uid",
            "owner_pids_json",
            "source",
            "read_buf_utf8",
            "echo_buf_utf8",
            "flip_active_utf8",
            "flip_free_residual_utf8",
            "recovered_bytes",
        ],
    );
    reg(
        caps,
        "carved_artifacts",
        &[
            "id",
            "node_name",
            "kind",
            "source",
            "address_or_path",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "host_pid",
            "text_preview",
            "detail_json",
        ],
    );
    reg(
        caps,
        "printk_events",
        &[
            "id",
            "seq",
            "ts_nsec",
            "level",
            "facility",
            "caller",
            "message",
            "detail_file",
            "json_pointer",
        ],
    );
    reg(
        caps,
        "slab_dead_tasks",
        &[
            "node_name",
            "task_address",
            "host_pid",
            "host_tgid",
            "comm",
            "state",
            "exit_code",
            "start_boottime_ns",
            "parent_comm",
            "pod_uid",
            "pod_name",
            "container_id",
            "cgroup_path",
            "spoofed_kthread",
            "fields_json",
        ],
    );
    reg(
        caps,
        "slab_namespaces",
        &[
            "node_name",
            "nsproxy_address",
            "nodename",
            "netns_inum",
            "mntns_inum",
            "status",
            "live_owners_json",
        ],
    );
    reg(
        caps,
        "elf_note_segments",
        &[
            "input_id",
            "segment_index",
            "file_offset",
            "declared_size",
            "stored_size",
            "parse_issue",
        ],
    );
    reg(
        caps,
        "elf_note_chunks",
        &["input_id", "segment_index", "relative_offset", "data"],
    );
    reg(
        caps,
        "elf_note_fields",
        &[
            "note_id",
            "descriptor_offset",
            "name",
            "encoding",
            "value",
            "byte_length",
        ],
    );
    reg(
        caps,
        "elf_thread_positions",
        &["note_id", "tid", "instruction_va", "stack_va"],
    );
    reg(
        caps,
        "elf_thread_files",
        &[
            "note_id",
            "register_name",
            "mapping_note_id",
            "mapping_ordinal",
        ],
    );
    reg(
        caps,
        "elf_thread_code",
        &["note_id", "unit_id", "range_ordinal"],
    );
    reg(caps, "elf_thread_go_stacks", &["note_id", "goroutine_id"]);
    reg(
        caps,
        "code_representations",
        &[
            "unit_id",
            "representation_id",
            "kind",
            "producer",
            "producer_version",
            "status",
            "record_id",
        ],
    );
    reg(caps, "function_flow_views", &["unit_id", "flow_json"]);
    reg(
        caps,
        "pod_diff_profiles",
        &[
            "node_name",
            "pod_uid",
            "workload_stem",
            "anomaly_score",
            "profile_json",
        ],
    );
    reg(
        caps,
        "pod_dossiers",
        &["node_name", "pod_uid", "dossier_json"],
    );
    reg(
        caps,
        "pod_comparisons",
        &[
            "baseline_node",
            "baseline_pod_uid",
            "target_node",
            "target_pod_uid",
            "comparison_json",
        ],
    );
    reg(
        caps,
        "control_socket_connections",
        &[
            "id",
            "node_name",
            "connection_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "control_socket_owners",
        &[
            "connection_id",
            "socket",
            "process_key",
            "host_pid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
        ],
    );
    reg(
        caps,
        "control_socket_evidence",
        &[
            "id",
            "node_name",
            "connection_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "control_socket_calls",
        &[
            "id",
            "node_name",
            "connection_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "cri_observations",
        &[
            "observation_id",
            "method",
            "message_type",
            "decode_status",
            "mapping_status",
            "detail_file",
            "json_pointer",
            "record_id",
        ],
    );
    reg(
        caps,
        "cri_pod_links",
        &["observation_id", "pod_uid", "status"],
    );
    reg(
        caps,
        "cri_pod_metadata",
        &["observation_id", "pod_uid", "pod_name", "pod_namespace"],
    );
    reg(
        caps,
        "api_usage_records",
        &[
            "id",
            "kind",
            "node_name",
            "capture_id",
            "boot_id",
            "payload",
        ],
    );
    reg(
        caps,
        "service_account_chains",
        &[
            "chain_index",
            "node_name",
            "account_namespace",
            "service_account",
            "capture_id",
            "record_json",
        ],
    );
    reg(
        caps,
        "workload_image_flows",
        &[
            "flow_index",
            "node_name",
            "pod_uid",
            "pod_name",
            "record_json",
        ],
    );
    reg(
        caps,
        "isolation_scopes",
        &[
            "id",
            "scope_id",
            "node_name",
            "capture_id",
            "boot_id",
            "task_id",
            "process_key",
            "host_tid",
            "host_tgid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "isolation_tasks",
        &[
            "id",
            "scope_id",
            "node_name",
            "capture_id",
            "boot_id",
            "task_id",
            "process_key",
            "host_tid",
            "host_tgid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "isolation_mounts",
        &[
            "id",
            "scope_id",
            "node_name",
            "capture_id",
            "boot_id",
            "task_id",
            "process_key",
            "host_tid",
            "host_tgid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "host_accesses",
        &[
            "id",
            "scope_id",
            "node_name",
            "capture_id",
            "boot_id",
            "task_id",
            "process_key",
            "host_tid",
            "host_tgid",
            "pod_uid",
            "pod_name",
            "pod_namespace",
            "container_id",
            "detail_file",
            "byte_offset",
            "byte_length",
        ],
    );
    reg(
        caps,
        "indicator_candidates",
        &[
            "indicator_evidence_id",
            "indicator_kind",
            "indicator_value",
            "socket_id",
            "session_id",
            "drift_id",
            "node_name",
            "pod_uid",
            "host_pid",
            "file_path",
            "recovered_bytes",
            "size_bytes",
            "hash_coverage",
        ],
    );
}

/// Bind read-only `TEMP VIEW` compatibility layer on `conn` for v12 catalogs.
/// When `is_cluster` is true and `node_scope` is None (cluster root reader), entity keys include
/// the `{node_id}:` prefix and file paths include `nodes/{node_id}/` matching v11 cluster readers.
/// When `node_scope` is Some(slug), queries are scoped strictly to that node (`node_id = slug`).
pub(crate) fn bind(
    conn: &Connection,
    caps: &mut DbCapabilities,
    node_scope: Option<&str>,
    is_cluster: bool,
) -> Result<()> {
    populate_v12_caps(caps);

    let default_node: String = if let Some(n) = node_scope {
        n.to_string()
    } else {
        conn.query_row(
            "SELECT node_id FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .unwrap_or_else(|_| "node".to_string())
    };
    let scoped_node_name: String = if let Some(n) = node_scope {
        conn.query_row(
            "SELECT node_name FROM main.capture_nodes WHERE node_id=?1 LIMIT 1",
            [n],
            |r| r.get::<_, String>(0),
        )
        .unwrap_or_else(|_| n.to_string())
    } else {
        default_node.clone()
    };

    let cluster_root = is_cluster && node_scope.is_none();
    let cluster_sub = is_cluster && node_scope.is_some();
    let pfx = |col: &str| -> String {
        if cluster_root {
            format!("(CASE WHEN {col} IS NULL OR {col} GLOB node_id||':*' THEN {col} ELSE node_id||':'||{col} END)")
        } else {
            col.to_string()
        }
    };
    let proc_key_expr = |col: &str| -> String {
        if cluster_sub {
            format!("(CASE WHEN {col} IS NULL THEN NULL WHEN {col} GLOB node_id||':*' THEN substr({col}, length(node_id)+2) ELSE {col} END)")
        } else if cluster_root {
            format!("(CASE WHEN {col} IS NULL OR {col} GLOB node_id||':*' THEN {col} ELSE node_id||':'||{col} END)")
        } else {
            col.to_string()
        }
    };
    let path_expr = |col: &str| -> String {
        if cluster_sub {
            format!("(CASE WHEN {col} IS NULL THEN NULL WHEN {col} GLOB 'nodes/'||node_id||'/*' THEN substr({col}, length('nodes/'||node_id||'/')+1) ELSE {col} END)")
        } else if is_cluster {
            format!("(CASE WHEN {col} IS NULL OR {col} GLOB 'nodes/*' OR {col} GLOB 'blobs/recovered/*' THEN {col} ELSE 'nodes/'||node_id||'/'||{col} END)")
        } else {
            col.to_string()
        }
    };
    let where_node = match node_scope {
        Some(n) => format!("WHERE node_id='{}'", sql_esc(n)),
        None => String::new(),
    };
    let and_node = match node_scope {
        Some(n) => format!("AND node_id='{}'", sql_esc(n)),
        None => String::new(),
    };
    let scope_val = if is_cluster {
        "__cluster__".to_string()
    } else {
        sql_esc(&default_node)
    };
    let op_and_node = if cluster_sub {
        format!("AND node_name='{}'", sql_esc(&scoped_node_name))
    } else {
        String::new()
    };
    let rel_and_node = if cluster_sub {
        let qn = sql_esc(&scoped_node_name);
        format!("AND (src_node='{qn}' OR dst_node='{qn}')")
    } else {
        String::new()
    };
    let iso_path = if cluster_sub {
        format!(
            "(CASE WHEN detail_file IS NULL THEN NULL WHEN detail_file GLOB 'nodes/'||'{}'||'/*' THEN substr(detail_file, length('nodes/{}/')+1) ELSE detail_file END)",
            sql_esc(&default_node),
            sql_esc(&default_node)
        )
    } else if is_cluster {
        format!(
            "(CASE WHEN detail_file IS NULL OR detail_file GLOB 'nodes/*' THEN detail_file ELSE 'nodes/'||COALESCE(node_name, '{}')||'/'||detail_file END)",
            sql_esc(&default_node)
        )
    } else {
        "detail_file".to_string()
    };

    let sql = format!(
        r#"
CREATE TEMP VIEW IF NOT EXISTS storage_state AS
  SELECT 'view_state' AS key, view_state AS value FROM main.analysis_runs
  UNION ALL
  SELECT 'dashboard_view_state', dashboard_view_state FROM main.analysis_runs
  UNION ALL
  SELECT 'catalog_complete', CAST(catalog_complete AS TEXT) FROM main.analysis_runs
  UNION ALL
  SELECT 'cri_index', cri_index_json FROM main.analysis_runs WHERE cri_index_json IS NOT NULL;

CREATE TEMP VIEW IF NOT EXISTS engine_runs AS
  SELECT json_extract(j.value,'$.engine_name') AS engine_name,
         json_extract(j.value,'$.run_id') AS run_id,
         json_extract(j.value,'$.status') AS status,
         json_extract(j.value,'$.started_at') AS started_at,
         json_extract(j.value,'$.ended_at') AS ended_at,
         json_extract(j.value,'$.error_count') AS error_count,
         json_extract(j.value,'$.warning_count') AS warning_count,
         json_extract(j.value,'$.detail_manifest_json') AS detail_manifest_json
  FROM main.analysis_runs r, json_each(r.engine_runs_json) j;

CREATE TEMP VIEW IF NOT EXISTS artifacts AS
  SELECT json_extract(j.value,'$.path') AS path,
         json_extract(j.value,'$.kind') AS kind,
         json_extract(j.value,'$.sha256') AS sha256,
         json_extract(j.value,'$.size_bytes') AS size_bytes
  FROM main.analysis_runs r, json_each(r.artifacts_json) j;

CREATE TEMP VIEW IF NOT EXISTS diagnostics AS
  SELECT id, engine_name, severity, code,
         {diag_tid} AS target_id, address, message, detail_json
  FROM main.diagnostics WHERE entry_kind='diagnostic' {and_node};

CREATE TEMP VIEW IF NOT EXISTS capabilities AS
  SELECT engine_name AS engine, code AS feature, {diag_tid} AS target_id,
         severity AS status, detail_json AS completeness,
         {m_rec} AS record_id
  FROM main.diagnostics WHERE entry_kind='capability' {and_node};

CREATE TEMP VIEW IF NOT EXISTS inputs AS
  SELECT {i_id} AS input_id, run_id, input_kind, file_path, sha256, size_bytes,
         captured_started_at, captured_ended_at, capture_status
  FROM main.inputs {where_node};

CREATE TEMP VIEW IF NOT EXISTS memory_sources AS
  SELECT {i_id} AS input_id, address_space, {t_id} AS target_id,
         inventory_status, inventory_detail AS detail
  FROM main.inputs WHERE address_space IS NOT NULL {and_node};

CREATE TEMP VIEW IF NOT EXISTS record_refs AS
  SELECT {r_id} AS record_id, kind, engine, {t_id} AS target_id, {i_id} AS input_id,
         {r_path} AS path, byte_offset, byte_length, source_file_offset, address_space,
         address_be, sha256, source_file, source_pointer, schema_version
  FROM main.record_refs {where_node};

CREATE TEMP VIEW IF NOT EXISTS processes AS
  SELECT node_id,
         {p_key} AS process_key, {p_tid} AS target_id, task_address, host_pid, host_tgid,
         ppid, comm, starttime_ticks, pod_name, pod_namespace, pod_uid,
         container_id, container_name, cgroup_path, {c_iid} AS core_input_id,
         match_status, attribution_basis, runtime_family, runtime_version,
         runtime_kind, sections_json, {p_df} AS detail_file, json_pointer,
         node_name
  FROM main.processes
  {where_node};

CREATE TEMP VIEW IF NOT EXISTS process_sections AS
  SELECT {p_key_raw} AS process_key,
         json_extract(j.value,'$.section') AS section,
         json_extract(j.value,'$.engine') AS engine,
         {s_rec} AS record_id,
         json_extract(j.value,'$.status') AS status
  FROM main.processes p, json_each(p.sections_json) j {p_where};

CREATE TEMP VIEW IF NOT EXISTS kernel_threads AS
  SELECT id, {p_key} AS process_key, tid, task_address, comm, rip, rsp, rbp, source,
         {df} AS detail_file, json_pointer
  FROM main.kernel_threads {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_thread_activities AS
  SELECT {p_key} AS process_key, tid, syscall_name, syscall_status, rip AS saved_rip,
         rsp AS saved_rsp, vma_path, is_anonymous_exec, exe_path, exe_unlinked,
         backing_status, target_fd, target_file_address
  FROM main.kernel_threads
  WHERE syscall_name IS NOT NULL OR syscall_status IS NOT NULL {and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_syscall_buffers AS
  SELECT (t.id * 1000 + j.key) AS id,
         {t_pk} AS process_key, t.tid,
         json_extract(j.value,'$.fd') AS fd,
         json_extract(j.value,'$.current_file_address') AS current_file_address,
         json_extract(j.value,'$.argument') AS argument,
         json_extract(j.value,'$.role') AS role,
         json_extract(j.value,'$.buffer_va') AS buffer_va,
         json_extract(j.value,'$.requested_bytes') AS requested_bytes,
         json_extract(j.value,'$.recovered_bytes') AS recovered_bytes,
         json_extract(j.value,'$.source') AS source,
         json_extract(j.value,'$.preview_utf8') AS preview_utf8,
         json_extract(j.value,'$.preview_hex') AS preview_hex,
         {t_df} AS detail_file,
         COALESCE(json_extract(j.value,'$.json_pointer'), t.json_pointer) AS json_pointer
  FROM main.kernel_threads t, json_each(t.syscall_buffers_json) j
  {t_where};

CREATE TEMP VIEW IF NOT EXISTS kernel_vmas AS
  SELECT id, {p_key} AS process_key, host_pid, start_va, end_va, flags, perms, file_path,
         inode_address, unlinked, is_anon_exec, file_path_basis, file_path_error
  FROM main.kernel_vmas {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_code_anomalies AS
  SELECT v.id,
         (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=v.node_id LIMIT 1) AS node_name,
         {v_pk} AS process_key, v.host_pid, v.pod_uid, v.comm, v.anomaly_kind AS kind,
         v.start_va AS vma_start, v.end_va AS vma_end, v.perms, v.file_path AS backing_path,
         v.modified_pages, v.anomaly_preview_hex AS preview_hex, v.anomaly_detail_json AS detail_json
  FROM main.kernel_vmas v WHERE v.anomaly_kind IS NOT NULL {v_and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_fds AS
  SELECT id, {p_key} AS process_key, {obs_pk} AS observed_process_key, host_pid, fd,
         file_address, kind, path, inode_address, inode_number, sk_address,
         filesystem_magic, unlinked, superblock_address, mapping_address,
         {df} AS detail_file, json_pointer, binding_pointer
  FROM main.kernel_fds {where_node};

CREATE TEMP VIEW IF NOT EXISTS socket_owners AS
  SELECT sock_address, host_pid, {p_key} AS process_key, fd, pod_uid,
         ownership_kind, ownership_status
  FROM main.socket_process_owners {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_files_dcache AS
  SELECT {f_id} AS file_id, path, inode_address, inode_number, size_bytes,
         cached_pages, cached_bytes, status, {df} AS detail_file,
         line_number, byte_offset, byte_length
  FROM main.kernel_files WHERE origin_kind='dcache' {and_node};

CREATE TEMP VIEW IF NOT EXISTS file_records AS
  SELECT {f_id} AS file_id, {r_id} AS record_id
  FROM main.kernel_files WHERE origin_kind='dcache' AND record_id IS NOT NULL {and_node};

CREATE TEMP VIEW IF NOT EXISTS vfs_residual_files AS
  SELECT (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=f.node_id LIMIT 1) AS node_name,
         f.path, f.inode_address, f.inode_number, f.fs_kind, f.nlink, f.unlinked, f.is_elf,
         f.size_bytes, f.cached_pages, f.status AS vfs_state, f.preview
  FROM main.kernel_files f WHERE f.origin_kind='vfs_residual' {f_and_node};

CREATE TEMP VIEW IF NOT EXISTS cached_file_extents AS
  SELECT {f_id} AS file_id, file_offset, physical_address, byte_length,
         content_sha256, read_error
  FROM main.kernel_file_extents {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_sockets AS
  SELECT id, sock_address, file_address, inode_number, netns_inum, family, protocol,
         state, src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json,
         {df} AS detail_file, json_pointer
  FROM main.kernel_socket_entries WHERE socket_lifecycle='live' {and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_socket_states AS
  SELECT s.sock_address,
         (SELECT o.host_pid FROM main.socket_process_owners o WHERE o.node_id=s.node_id AND o.socket_id=s.id ORDER BY o.fd LIMIT 1) AS host_pid,
         (SELECT o.fd FROM main.socket_process_owners o WHERE o.node_id=s.node_id AND o.socket_id=s.id ORDER BY o.fd LIMIT 1) AS fd,
         s.receive_unread_bytes, s.send_not_sent_bytes, s.send_unacknowledged_bytes,
         s.peer_receive_window_bytes, s.queued_bytes, s.copied_seq, s.rcv_nxt,
         s.write_seq, s.snd_nxt, s.snd_una, s.snd_wnd, s.packets_out,
         s.payload_recovered_bytes, s.payload_status, s.payload_preview_utf8,
         s.payload_preview_hex, {df} AS detail_file, s.json_pointer
  FROM main.kernel_socket_entries s WHERE s.socket_lifecycle='live' AND s.payload_status IS NOT NULL {s_and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_timewait_sockets AS
  SELECT id, sock_address AS sk_address, netns_address, netns_inum, family, state,
         src_ip, src_port, dst_ip, dst_port, tw_substate, rcv_nxt AS tw_rcv_nxt,
         snd_nxt AS tw_snd_nxt, {df} AS detail_file, json_pointer
  FROM main.kernel_socket_entries WHERE socket_lifecycle='timewait' {and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_conntrack AS
  SELECT id, address AS ct_address, sock_address, file_address, netns_address, zone,
         status_bits, protocol, src_ip AS orig_src_ip, src_port AS orig_src_port,
         dst_ip AS orig_dst_ip, dst_port AS orig_dst_port, reply_src_ip, reply_src_port,
         reply_dst_ip, reply_dst_port, owner_pids_json, peer_sk_addresses_json,
         {df} AS detail_file, json_pointer
  FROM main.kernel_net_tables WHERE entry_kind='conntrack' {and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_arp_neighbors AS
  SELECT id, address AS neighbour_address, src_ip AS ip_address, mac_address, nud_state,
         interface_name AS interface, net_device_address, {df} AS detail_file, json_pointer
  FROM main.kernel_net_tables WHERE entry_kind='arp' {and_node};

CREATE TEMP VIEW IF NOT EXISTS slab_dead_tasks AS
  SELECT (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=s.node_id LIMIT 1) AS node_name,
         s.object_address AS task_address, s.host_pid, s.host_tgid, s.comm, s.state, s.exit_code,
         s.start_boottime_ns, s.parent_comm, s.pod_uid, s.pod_name, s.container_id, s.cgroup_path,
         s.spoofed_kthread, s.fields_or_owners_json AS fields_json
  FROM main.slab_records s WHERE s.slab_kind='dead_task' {s_and_node};

CREATE TEMP VIEW IF NOT EXISTS slab_namespaces AS
  SELECT (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=s.node_id LIMIT 1) AS node_name,
         s.object_address AS nsproxy_address, s.nodename, s.netns_inum, s.mntns_inum, s.status,
         s.fields_or_owners_json AS live_owners_json
  FROM main.slab_records s WHERE s.slab_kind='nsproxy' {s_and_node};

CREATE TEMP VIEW IF NOT EXISTS printk_events AS
  SELECT id, ts_or_seq AS seq, json_extract(detail_json,'$.ts_nsec') AS ts_nsec,
         level, facility, caller_or_source AS caller, message_or_preview AS message,
         {df} AS detail_file, json_pointer
  FROM main.kernel_events WHERE event_kind='printk' {and_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_tty_buffers AS
  SELECT e.id,
         (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=e.node_id LIMIT 1) AS node_name,
         e.address_or_path AS tty_address,
         json_extract(e.detail_json,'$.tty_name') AS tty_name,
         json_extract(e.detail_json,'$.driver_name') AS driver_name,
         json_extract(e.detail_json,'$.index_num') AS index_num,
         e.host_pid AS pgrp_pid,
         json_extract(e.detail_json,'$.session_pid') AS session_pid,
         e.pod_uid,
         json_extract(e.detail_json,'$.owner_pids_json') AS owner_pids_json,
         e.caller_or_source AS source,
         e.message_or_preview AS read_buf_utf8,
         json_extract(e.detail_json,'$.echo_buf_utf8') AS echo_buf_utf8,
         json_extract(e.detail_json,'$.flip_active_utf8') AS flip_active_utf8,
         json_extract(e.detail_json,'$.flip_free_residual_utf8') AS flip_free_residual_utf8,
         json_extract(e.detail_json,'$.recovered_bytes') AS recovered_bytes
  FROM main.kernel_events e WHERE e.event_kind='tty' {e_and_node};

CREATE TEMP VIEW IF NOT EXISTS carved_artifacts AS
  SELECT e.id,
         (SELECT n.node_name FROM main.capture_nodes n WHERE n.node_id=e.node_id LIMIT 1) AS node_name,
         substr(e.caller_or_source, 1, instr(e.caller_or_source||':', ':')-1) AS kind,
         substr(e.caller_or_source, instr(e.caller_or_source, ':')+1) AS source,
         e.address_or_path, e.pod_uid, e.pod_name, e.pod_namespace, e.container_id, e.host_pid,
         e.message_or_preview AS text_preview, e.detail_json
  FROM main.kernel_events e WHERE e.event_kind='carved' {e_and_node};

CREATE TEMP VIEW IF NOT EXISTS apiserver_audit_events AS
  SELECT id, ts_or_seq AS event_ts, caller_or_source AS source, address_or_path AS pod_ip,
         pod_uid, pod_name, pod_namespace, message_or_preview AS verb, detail_json
  FROM main.kernel_events WHERE event_kind='apiserver_audit' {and_node};

CREATE TEMP VIEW IF NOT EXISTS elf_notes AS
  SELECT note_id, {i_id} AS input_id, segment_index, ordinal, header_offset, owner,
         note_type, kind, descriptor_offset, descriptor_size, decode_state, fields_json
  FROM main.elf_notes {where_node};

CREATE TEMP VIEW IF NOT EXISTS elf_file_mappings AS
  SELECT note_id, ordinal, descriptor_offset, start_va, end_va, page_offset, path, path_offset
  FROM main.elf_file_mappings {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_field_reads AS
  SELECT owner_type, owner_address, member, status, field_address, bit_offset, bit_width,
         value_kind, value_text, inline_bytes, target_type, target_address, detail
  FROM main.kernel_field_reads {where_node};

CREATE TEMP VIEW IF NOT EXISTS kernel_field_spans AS
  SELECT owner_type, owner_address, member, relative_offset, physical_address,
         source_offset, byte_length
  FROM main.kernel_field_spans {where_node};

CREATE TEMP VIEW IF NOT EXISTS elf_note_segments AS
  SELECT {i_id} AS input_id, region_index AS segment_index, file_offset,
         byte_length AS declared_size, COALESCE(file_size, 0) AS stored_size, parse_issue
  FROM main.memory_regions WHERE region_kind='elf_pt_note' {and_node};

CREATE TEMP VIEW IF NOT EXISTS elf_note_fields AS
  SELECT n.note_id,
         json_extract(j.value,'$.descriptor_offset') AS descriptor_offset,
         json_extract(j.value,'$.name') AS name,
         json_extract(j.value,'$.encoding') AS encoding,
         json_extract(j.value,'$.value') AS value,
         json_extract(j.value,'$.byte_length') AS byte_length
  FROM main.elf_notes n, json_each(n.fields_json) j {n_where};

CREATE TEMP VIEW IF NOT EXISTS elf_thread_positions AS
  SELECT note_id, tid, instruction_va, stack_va FROM main.elf_threads {where_node};

CREATE TEMP VIEW IF NOT EXISTS elf_thread_files AS
  SELECT t.note_id AS note_id,
         json_extract(j.value,'$.register_name') AS register_name,
         json_extract(j.value,'$.mapping_note_id') AS mapping_note_id,
         json_extract(j.value,'$.mapping_ordinal') AS mapping_ordinal
  FROM main.elf_threads t, json_each(json_extract(t.links_json,'$.files')) j {t_where};

CREATE TEMP VIEW IF NOT EXISTS elf_thread_code AS
  SELECT t.note_id AS note_id,
         json_extract(j.value,'$.unit_id') AS unit_id,
         json_extract(j.value,'$.range_ordinal') AS range_ordinal
  FROM main.elf_threads t, json_each(json_extract(t.links_json,'$.code')) j {t_where};

CREATE TEMP VIEW IF NOT EXISTS elf_thread_go_stacks AS
  SELECT t.note_id AS note_id, j.value AS goroutine_id
  FROM main.elf_threads t, json_each(json_extract(t.links_json,'$.go_stacks')) j {t_where};

CREATE TEMP VIEW IF NOT EXISTS code_units AS
  SELECT {u_id} AS unit_id, engine, {t_id} AS target_id, {i_id} AS input_id,
         module_id, name, kind, {r_id} AS record_id, source_file, source_line, dialect
  FROM main.code_units {where_node};

CREATE TEMP VIEW IF NOT EXISTS code_ranges AS
  SELECT {u_id} AS unit_id, ordinal, address_space, start_addr, end_addr
  FROM main.code_ranges {where_node};

CREATE TEMP VIEW IF NOT EXISTS code_representations AS
  SELECT {u_id_c} AS unit_id,
         json_extract(j.value,'$.representation_id') AS representation_id,
         json_extract(j.value,'$.kind') AS kind,
         json_extract(j.value,'$.producer') AS producer,
         json_extract(j.value,'$.producer_version') AS producer_version,
         json_extract(j.value,'$.status') AS status,
         json_extract(j.value,'$.record_id') AS record_id
  FROM main.code_units c, json_each(c.representations_json) j {c_where};

CREATE TEMP VIEW IF NOT EXISTS function_flow_views AS
  SELECT {u_id} AS unit_id, flow_json FROM main.code_units WHERE flow_json IS NOT NULL {and_node};

CREATE TEMP VIEW IF NOT EXISTS goroutines AS
  SELECT id, {t_id} AS target_id, goid, g_address, atomicstatus, status_label, waitreason,
         top_func_name, top_pc, stack_lo, stack_hi, frame_count, {df} AS detail_file, json_pointer
  FROM main.goroutines {where_node};

CREATE TEMP VIEW IF NOT EXISTS runtime_objects AS
  SELECT {o_id} AS object_id, engine, {t_id} AS target_id, {i_id} AS input_id,
         address, type_name, object_kind, status, {r_id} AS record_id
  FROM main.runtime_objects {where_node};

CREATE TEMP VIEW IF NOT EXISTS runtime_roots AS
  SELECT {rt_id} AS root_id, engine, {t_id} AS target_id, {i_id} AS input_id, kind,
         goroutine_address, frame_index, slot_address, value_address, func_name, raw_pc,
         argp, frame_identity, status, {r_id} AS record_id, root_kind, symbol_name,
         section_name, {to_id} AS target_object_id, type_name, detail_json
  FROM main.runtime_roots {where_node};

CREATE TEMP VIEW IF NOT EXISTS runtime_artifacts AS
  SELECT {it_id} AS artifact_id, engine, {t_id} AS target_id, {i_id} AS input_id,
         sub_kind AS artifact_kind, {so_id} AS source_object_id, status, value_summary,
         complete, fd_number, laddr, raddr, path, url, method, {r_id} AS record_id
  FROM main.runtime_artifacts WHERE item_kind='artifact' {and_node};

CREATE TEMP VIEW IF NOT EXISTS runtime_handles AS
  SELECT {it_id} AS handle_id, engine, {t_id} AS target_id, {i_id} AS input_id,
         sub_kind AS handle_kind, {so_id} AS object_id, status, complete,
         fd_number, laddr, raddr, path, {r_id} AS record_id
  FROM main.runtime_artifacts WHERE item_kind='handle' {and_node};

CREATE TEMP VIEW IF NOT EXISTS target_observations AS
  SELECT {t_id} AS target_id, section, engine, {r_id} AS record_id, status
  FROM main.runtime_artifacts WHERE item_kind='target_obs' {and_node};

CREATE TEMP VIEW IF NOT EXISTS memory_resource_files AS
  SELECT fd_row_id, {i_id} AS input_id, fd_number, file_key, resource_id, status,
         target_type, target_address, f_op_symbol, core_started_ns, core_ended_ns,
         lime_started_ns, lime_ended_ns, capture_time_relation, capture_skew_ns
  FROM main.memory_resource_files {where_node};

CREATE TEMP VIEW IF NOT EXISTS runtime_resource_bindings AS
  SELECT {b_id} AS binding_id, engine, {t_id} AS target_id, {p_key} AS process_key,
         resource_id, fd_number, binding_kind, status, confidence, reason,
         {a_id} AS artifact_id, {o_id} AS object_id, {r_id} AS record_id
  FROM main.memory_resource_bindings {where_node};

CREATE TEMP VIEW IF NOT EXISTS memory_resource_objects AS
  SELECT verified_fd_row_id AS fd_row_id, {o_id} AS object_id, {b_id} AS binding_id
  FROM main.memory_resource_bindings
  WHERE verified_fd_row_id IS NOT NULL AND object_id IS NOT NULL {and_node};

CREATE TEMP VIEW IF NOT EXISTS evidence_links AS
  SELECT {l_id} AS link_id, engine, {src_id} AS source_id, {tgt_id} AS target_id,
         relationship, status, {r_id} AS record_id, member_name, element_index
  FROM main.evidence_links {where_node};

CREATE TEMP VIEW IF NOT EXISTS resource_owners AS
  SELECT target_id AS resource_id, {p_key_from_src} AS process_key,
         NULL AS host_pid, element_index AS fd, NULL AS file_address,
         {r_id} AS observation_pointer, member_name AS binding_pointer
  FROM main.evidence_links WHERE relationship='resource_owner' {and_node};

CREATE TEMP VIEW IF NOT EXISTS pod_inventory AS
  SELECT node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status,
         pause_pid, netns_inum, mntns_inum, live_proc_count, dead_slab_count,
         target_dump_count, death_cause, confidence, basis_json
  FROM main.pod_inventory WHERE scope_key='{scope_val}' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS pod_diff_profiles AS
  SELECT node_name, pod_uid, workload_stem, anomaly_score, diff_profile_json AS profile_json
  FROM main.pod_inventory WHERE scope_key='{scope_val}' AND diff_profile_json IS NOT NULL {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS pod_dossiers AS
  SELECT node_name, pod_uid, dossier_json
  FROM main.pod_inventory WHERE scope_key='{scope_val}' AND dossier_json IS NOT NULL {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS pod_comparisons AS
  SELECT node_name AS baseline_node, pod_uid AS baseline_pod_uid,
         sub_key AS target_node, target_uid AS target_pod_uid, payload_json AS comparison_json
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='pod_comparison' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS control_socket_connections AS
  SELECT record_id AS id, node_name, connection_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cs_connection' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS control_socket_owners AS
  SELECT connection_id, sub_key AS socket, payload_json AS process_key,
         score_or_pid AS host_pid, pod_uid, pod_name, pod_namespace
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cs_owner';

CREATE TEMP VIEW IF NOT EXISTS control_socket_evidence AS
  SELECT record_id AS id, node_name, connection_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cs_evidence' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS control_socket_calls AS
  SELECT record_id AS id, node_name, connection_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cs_call' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS cri_observations AS
  SELECT record_id AS observation_id,
         substr(sub_key, 1, instr(sub_key, '|')-1) AS method,
         substr(sub_key, instr(sub_key, '|')+1) AS message_type,
         substr(status, 1, instr(status, '|')-1) AS decode_status,
         substr(status, instr(status, '|')+1) AS mapping_status,
         {iso_path} AS detail_file,
         json_extract(payload_json,'$.json_pointer') AS json_pointer,
         json_extract(payload_json,'$.record_id') AS record_id
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cri_obs';

CREATE TEMP VIEW IF NOT EXISTS cri_pod_links AS
  SELECT connection_id AS observation_id, pod_uid, status
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cri_pod_link';

CREATE TEMP VIEW IF NOT EXISTS cri_pod_metadata AS
  SELECT connection_id AS observation_id, pod_uid, pod_name, pod_namespace
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='cri_pod_meta';

CREATE TEMP VIEW IF NOT EXISTS api_usage_records AS
  SELECT record_id AS id, sub_key AS kind, node_name, capture_id, boot_id, payload_json AS payload
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='api_usage' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS service_account_chains AS
  SELECT CAST(record_id AS INTEGER) AS chain_index, node_name, pod_namespace AS account_namespace,
         sub_key AS service_account, capture_id, payload_json AS record_json
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='sa_chain' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS workload_image_flows AS
  SELECT CAST(record_id AS INTEGER) AS flow_index, node_name, pod_uid, pod_name,
         payload_json AS record_json
  FROM main.control_plane_records WHERE scope_key='{scope_val}' AND record_kind='image_flow' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS isolation_scopes AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.isolation_records WHERE scope_key='{scope_val}' AND record_kind='scope' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS isolation_tasks AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.isolation_records WHERE scope_key='{scope_val}' AND record_kind='task' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS isolation_mounts AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.isolation_records WHERE scope_key='{scope_val}' AND record_kind='mount' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS host_accesses AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, {iso_path} AS detail_file, byte_offset, byte_length
  FROM main.isolation_records WHERE scope_key='{scope_val}' AND record_kind='host_access' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS secret_lineage AS
  SELECT secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_issuer,
         jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_exp,
         origin_node, origin_pod_uid, origin_pod_name, origin_source, sighting_count,
         cross_pod_spread, cross_node_spread, basis_json
  FROM main.secret_lineage WHERE scope_key='{scope_val}';

CREATE TEMP VIEW IF NOT EXISTS secret_sightings AS
  SELECT id, secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
         location_kind, address_or_path, is_origin_pod, context_preview
  FROM main.secret_sightings WHERE scope_key='{scope_val}' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS session_buffers AS
  SELECT session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id,
         host_pid, comm, protocol, direction, source_kind, fd, sock_address,
         local_endpoint, remote_endpoint, peer_node, peer_pod_uid, peer_pod_name,
         method_or_status, path_or_uri, host_header, correlation_ids_json,
         byte_length, address_or_offset, preview_utf8, preview_hex, basis_json
  FROM main.session_buffers WHERE scope_key='{scope_val}' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS container_drift_files AS
  SELECT drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid,
         comm, drift_kind, backing_source, path, file_id, inode_address, unlinked,
         is_executable, elf_classification, size_bytes, recovered_bytes, sha256,
         reconstructed_unit_count, preview_text, basis_json, decrypted_status,
         decrypted_preview_utf8, decrypted_preview_hex, decrypted_basis_json
  FROM main.container_drift_files WHERE scope_key='{scope_val}' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS horizontal_relations AS
  SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid,
         src_endpoint, dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint,
         service_vip, observed_clock_domain, observed_at, confidence, basis_json, flow_category
  FROM main.horizontal_relations WHERE scope_key='{scope_val}' {rel_and_node};

CREATE TEMP VIEW IF NOT EXISTS cross_layer_chains AS
  SELECT chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
         src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
         dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
         dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
         payload_summary, confidence, basis_json
  FROM main.cross_layer_chains WHERE scope_key='{scope_val}' {rel_and_node};

CREATE TEMP VIEW IF NOT EXISTS timeline_events AS
  SELECT id, clock_domain, timestamp_raw, timestamp_display, node_name, pod_uid,
         pod_name, host_pid, host_tgid, kind, visibility_scope, summary, time_basis
  FROM main.timeline_events WHERE scope_key='{scope_val}' {op_and_node};

CREATE TEMP VIEW IF NOT EXISTS indicator_evidence AS
  SELECT indicator_evidence_id, indicator_kind, indicator_value, socket_id, session_id, drift_id
  FROM main.indicator_evidence WHERE scope_key='{scope_val}';

CREATE TEMP VIEW IF NOT EXISTS indicator_candidates AS
  SELECT i.indicator_evidence_id, i.indicator_kind, i.indicator_value, i.socket_id,
         i.session_id, i.drift_id,
         coalesce((SELECT n.node_name FROM main.kernel_socket_entries k JOIN main.capture_nodes n ON n.node_id=k.node_id WHERE k.id=i.socket_id AND k.socket_lifecycle='live' LIMIT 1), s.node_name, d.node_name) AS node_name,
         coalesce(s.pod_uid, d.pod_uid) AS pod_uid,
         coalesce(s.host_pid, d.host_pid) AS host_pid,
         d.path AS file_path, d.recovered_bytes, d.size_bytes,
         CASE WHEN i.drift_id IS NOT NULL THEN CASE WHEN d.recovered_bytes=d.size_bytes THEN 'complete' ELSE 'partial' END END AS hash_coverage
  FROM main.indicator_evidence i
  LEFT JOIN main.session_buffers s ON s.scope_key=i.scope_key AND s.session_id=i.session_id
  LEFT JOIN main.container_drift_files d ON d.scope_key=i.scope_key AND d.drift_id=i.drift_id
  WHERE i.scope_key='{scope_val}';
"#,
        where_node = where_node,
        and_node = and_node,
        scope_val = scope_val,
        op_and_node = op_and_node,
        rel_and_node = rel_and_node,
        iso_path = iso_path,
        p_where = match node_scope {
            Some(n) => format!("WHERE p.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        t_where = match node_scope {
            Some(n) => format!("WHERE t.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        n_where = match node_scope {
            Some(n) => format!("WHERE n.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        c_where = match node_scope {
            Some(n) => format!("WHERE c.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        s_and_node = match node_scope {
            Some(n) => format!("AND s.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        v_and_node = match node_scope {
            Some(n) => format!("AND v.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        f_and_node = match node_scope {
            Some(n) => format!("AND f.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        e_and_node = match node_scope {
            Some(n) => format!("AND e.node_id='{}'", sql_esc(n)),
            None => String::new(),
        },
        v_pk = proc_key_expr("v.process_key"),
        t_id = pfx("target_id"),
        diag_tid = proc_key_expr("target_id"),
        i_id = pfx("input_id"),
        r_id = pfx("record_id"),
        r_path = path_expr("path"),
        m_rec = pfx("message"),
        p_key = proc_key_expr("process_key"),
        p_key_raw = if cluster_sub {
            "(CASE WHEN p.process_key GLOB p.node_id||':*' THEN substr(p.process_key, length(p.node_id)+2) ELSE p.process_key END)"
        } else if cluster_root {
            "(CASE WHEN p.process_key GLOB p.node_id||':*' THEN p.process_key ELSE p.node_id||':'||p.process_key END)"
        } else {
            "p.process_key"
        },
        s_rec = if cluster_root {
            "p.node_id||':'||json_extract(j.value,'$.record_id')"
        } else {
            "json_extract(j.value,'$.record_id')"
        },
        p_tid = proc_key_expr("target_id"),
        c_iid = proc_key_expr("core_input_id"),
        p_df = path_expr("detail_file"),
        df = path_expr("detail_file"),
        t_pk = proc_key_expr("t.process_key"),
        t_df = path_expr("t.detail_file"),
        obs_pk = proc_key_expr("observed_process_key"),
        f_id = pfx("file_id"),
        u_id = pfx("unit_id"),
        u_id_c = if cluster_root {
            "c.node_id||':'||c.unit_id"
        } else {
            "c.unit_id"
        },
        o_id = pfx("object_id"),
        rt_id = pfx("root_id"),
        to_id = pfx("target_object_id"),
        it_id = pfx("item_id"),
        so_id = pfx("source_object_id"),
        b_id = pfx("binding_id"),
        a_id = pfx("artifact_id"),
        l_id = pfx("link_id"),
        src_id = pfx("source_id"),
        tgt_id = pfx("target_id"),
        p_key_from_src = pfx("source_id"),
    );

    conn.execute_batch(&sql)?;
    Ok(())
}
