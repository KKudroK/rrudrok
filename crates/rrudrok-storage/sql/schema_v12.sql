-- rrudrok Schema v12: unified 49-table STRICT forensic evidence catalog for single-node and multi-node clusters.
-- All capture-scoped tables carry explicit node_id / scope_key keys so multi-node merges NEVER duplicate or strip constraints.
PRAGMA foreign_keys = ON;
PRAGMA user_version = 12;

-- ============================================================================
-- Group 1: Run Metadata, Nodes, Inputs, Diagnostics & Self-Contained Packs (6)
-- ============================================================================

CREATE TABLE analysis_runs (
    run_id TEXT PRIMARY KEY,
    capture_id TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    overall_status TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    kernel_release TEXT,
    view_state TEXT NOT NULL DEFAULT 'building' CHECK(view_state IN ('building','complete','failed')),
    dashboard_view_state TEXT NOT NULL DEFAULT 'building' CHECK(dashboard_view_state IN ('building','complete','failed')),
    catalog_complete INTEGER NOT NULL DEFAULT 0 CHECK(catalog_complete IN (0,1)),
    cri_index_json TEXT,
    engine_runs_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(engine_runs_json)),
    artifacts_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(artifacts_json)),
    translation_json TEXT,
    post_analysis_hash_verified INTEGER NOT NULL DEFAULT 0 CHECK(post_analysis_hash_verified IN (0,1)),
    summary_json_path TEXT
) STRICT;

CREATE TABLE capture_nodes (
    node_id TEXT PRIMARY KEY,
    node_name TEXT NOT NULL,
    boot_id TEXT,
    kernel_release TEXT,
    capture_started_utc TEXT,
    capture_finished_utc TEXT,
    capture_started_ns INTEGER,
    capture_ended_ns INTEGER,
    capture_policy TEXT,
    atomic INTEGER NOT NULL DEFAULT 0 CHECK(atomic IN (0,1)),
    poddump_count INTEGER NOT NULL DEFAULT 0 CHECK(poddump_count>=0),
    sub_output_dir TEXT,
    policy_summary_json TEXT
) STRICT;
CREATE INDEX idx_capture_nodes_name ON capture_nodes(node_name, boot_id);

CREATE TABLE inputs (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    input_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id),
    input_kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK(size_bytes>=0),
    captured_started_at TEXT,
    captured_ended_at TEXT,
    capture_started_ns INTEGER,
    capture_ended_ns INTEGER,
    clock_domain TEXT NOT NULL DEFAULT 'wall_realtime_ns',
    capture_status TEXT NOT NULL,
    address_space TEXT CHECK(address_space IS NULL OR address_space IN ('process_virtual','physical')),
    target_id TEXT,
    inventory_status TEXT CHECK(inventory_status IS NULL OR inventory_status IN ('complete','partial','unavailable')),
    inventory_detail TEXT,
    CHECK((address_space IS NULL)=(inventory_status IS NULL)),
    CHECK(address_space IS NULL OR (address_space='process_virtual')=(target_id IS NOT NULL)),
    PRIMARY KEY(node_id, input_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_inputs_target ON inputs(node_id, target_id, input_id) WHERE target_id IS NOT NULL;

CREATE TABLE diagnostics (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    id INTEGER NOT NULL,
    entry_kind TEXT NOT NULL CHECK(entry_kind IN ('diagnostic','capability')),
    engine_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    code TEXT NOT NULL,
    target_id TEXT,
    address TEXT,
    message TEXT,
    detail_json TEXT,
    PRIMARY KEY(node_id, id)
) STRICT;
CREATE INDEX idx_diagnostics_kind ON diagnostics(node_id, entry_kind, engine_name, code);

CREATE TABLE evidence_packs (
    pack_path TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
    encoding TEXT NOT NULL DEFAULT 'raw' CHECK(encoding IN ('raw','lz4')),
    raw_byte_length INTEGER NOT NULL CHECK(raw_byte_length>=0),
    sha256 BLOB CHECK(sha256 IS NULL OR length(sha256)=32),
    data BLOB NOT NULL CHECK(length(data)<=262144),
    PRIMARY KEY(pack_path, byte_offset)
) STRICT, WITHOUT ROWID;

CREATE TABLE record_refs (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    record_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    engine TEXT NOT NULL,
    target_id TEXT,
    input_id TEXT,
    path TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    source_file_offset INTEGER CHECK(source_file_offset IS NULL OR source_file_offset>=0),
    address_space TEXT,
    address_be BLOB CHECK(address_be IS NULL OR length(address_be)=8),
    sha256 TEXT NOT NULL,
    source_file TEXT,
    source_pointer TEXT,
    schema_version INTEGER NOT NULL DEFAULT 12,
    PRIMARY KEY(node_id, record_id)
) STRICT;
CREATE INDEX idx_records_target ON record_refs(node_id, target_id, kind, record_id);

-- ============================================================================
-- Group 2: Raw Memory Regions, Extents & ELF Core Notes (6)
-- ============================================================================

CREATE TABLE memory_regions (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    region_index INTEGER NOT NULL CHECK(region_index>=0),
    start_address TEXT NOT NULL CHECK(length(start_address)=16 AND start_address NOT GLOB '*[^0123456789abcdef]*'),
    end_address TEXT NOT NULL CHECK(length(end_address)=16 AND end_address NOT GLOB '*[^0123456789abcdef]*' AND end_address>=start_address),
    byte_length INTEGER NOT NULL CHECK(byte_length>=0),
    file_offset INTEGER CHECK(file_offset>=0),
    file_size INTEGER CHECK(file_size>=0),
    flags INTEGER CHECK(flags>=0),
    region_kind TEXT NOT NULL,
    parse_issue TEXT,
    PRIMARY KEY(node_id, input_id, region_index),
    FOREIGN KEY(node_id, input_id) REFERENCES inputs(node_id, input_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_regions_bounds ON memory_regions(node_id, input_id, start_address, end_address, region_index);
CREATE INDEX memory_regions_kind ON memory_regions(node_id, input_id, region_kind, region_index);

CREATE TABLE memory_manifest_gaps (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    manifest_input_id TEXT NOT NULL,
    entry_index INTEGER NOT NULL CHECK(entry_index>=0),
    start_address TEXT NOT NULL CHECK(length(start_address)=16 AND start_address NOT GLOB '*[^0123456789abcdef]*'),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    status TEXT NOT NULL CHECK(status IN ('policy_excluded','read_error')),
    reason TEXT,
    errno INTEGER,
    PRIMARY KEY(node_id, input_id, manifest_input_id, entry_index),
    FOREIGN KEY(node_id, input_id) REFERENCES inputs(node_id, input_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_manifest_gap_address ON memory_manifest_gaps(node_id, input_id, start_address);

CREATE TABLE memory_extents (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    region_index INTEGER NOT NULL,
    relative_offset INTEGER NOT NULL CHECK(relative_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    status TEXT NOT NULL CHECK(status IN ('stored','zero','not_captured','truncated','read_error',
        'policy_excluded','unsafe_pfn','unmapped','unprocessed','unavailable')),
    encoding TEXT NOT NULL DEFAULT 'raw' CHECK(encoding IN ('raw','lz4')),
    source_offset INTEGER CHECK(source_offset>=0),
    data BLOB,
    PRIMARY KEY(node_id, input_id, region_index, relative_offset),
    FOREIGN KEY(node_id, input_id, region_index) REFERENCES memory_regions(node_id, input_id, region_index),
    CHECK((status='stored')=(data IS NOT NULL)),
    CHECK(status='stored' OR encoding='raw'),
    CHECK(data IS NULL OR (byte_length<=262144 AND ((encoding='raw' AND length(data)=byte_length) OR (encoding='lz4' AND length(data)<byte_length))))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER memory_extent_bounds BEFORE INSERT ON memory_extents BEGIN
    SELECT CASE WHEN (
        SELECT coalesce(file_size, byte_length) FROM memory_regions
        WHERE node_id=NEW.node_id AND input_id=NEW.input_id AND region_index=NEW.region_index
          AND region_kind='elf_pt_note'
    ) IS NULL AND NEW.byte_length > (
        SELECT byte_length - NEW.relative_offset FROM memory_regions
        WHERE node_id=NEW.node_id AND input_id=NEW.input_id AND region_index=NEW.region_index
    ) THEN RAISE(ABORT,'Memory extent outside region') END;
    SELECT CASE WHEN NEW.relative_offset < (
        SELECT relative_offset+byte_length FROM memory_extents
        WHERE node_id=NEW.node_id AND input_id=NEW.input_id AND region_index=NEW.region_index
          AND relative_offset<=NEW.relative_offset
        ORDER BY relative_offset DESC LIMIT 1
    ) OR NEW.relative_offset+NEW.byte_length > (
        SELECT relative_offset FROM memory_extents
        WHERE node_id=NEW.node_id AND input_id=NEW.input_id AND region_index=NEW.region_index
          AND relative_offset>NEW.relative_offset
        ORDER BY relative_offset LIMIT 1
    ) THEN RAISE(ABORT,'Overlapping memory extents') END;
END;

CREATE TABLE elf_notes (
    node_id TEXT NOT NULL,
    note_id INTEGER NOT NULL,
    input_id TEXT NOT NULL,
    segment_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    header_offset INTEGER NOT NULL CHECK(header_offset>=0),
    owner TEXT,
    note_type INTEGER NOT NULL,
    kind TEXT NOT NULL,
    descriptor_offset INTEGER NOT NULL CHECK(descriptor_offset>=0),
    descriptor_size INTEGER NOT NULL CHECK(descriptor_size>=0),
    decode_state TEXT NOT NULL CHECK(decode_state IN ('decoded','raw','partial')),
    fields_json TEXT NOT NULL DEFAULT '[]' CHECK(json_type(fields_json)='array'),
    PRIMARY KEY(node_id, note_id),
    UNIQUE(node_id, input_id, segment_index, ordinal),
    FOREIGN KEY(node_id, input_id, segment_index) REFERENCES memory_regions(node_id, input_id, region_index)
) STRICT;
CREATE INDEX idx_elf_notes_input ON elf_notes(node_id, input_id, kind, ordinal);

CREATE TABLE elf_file_mappings (
    node_id TEXT NOT NULL,
    note_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal>=0),
    descriptor_offset INTEGER NOT NULL CHECK(descriptor_offset>=0),
    start_va BLOB NOT NULL CHECK(length(start_va)=8),
    end_va BLOB NOT NULL CHECK(length(end_va)=8 AND end_va>start_va),
    page_offset TEXT NOT NULL,
    path BLOB NOT NULL,
    path_offset INTEGER NOT NULL CHECK(path_offset>=0),
    PRIMARY KEY(node_id, note_id, ordinal),
    FOREIGN KEY(node_id, note_id) REFERENCES elf_notes(node_id, note_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX elf_mapping_address ON elf_file_mappings(node_id, note_id, start_va, end_va);

CREATE TABLE elf_threads (
    node_id TEXT NOT NULL,
    note_id INTEGER NOT NULL,
    tid INTEGER NOT NULL,
    instruction_va BLOB NOT NULL CHECK(length(instruction_va)=8),
    stack_va BLOB NOT NULL CHECK(length(stack_va)=8),
    links_json TEXT NOT NULL DEFAULT '{}' CHECK(json_type(links_json)='object'),
    PRIMARY KEY(node_id, note_id),
    FOREIGN KEY(node_id, note_id) REFERENCES elf_notes(node_id, note_id)
) STRICT;

-- ============================================================================
-- Group 3: Kernel Structures, Field Provenance, Processes, Files & Sockets (17)
-- ============================================================================

CREATE TABLE kernel_type_layouts (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    layout_id INTEGER NOT NULL,
    type_key TEXT NOT NULL,
    abi TEXT NOT NULL,
    layout_digest BLOB NOT NULL CHECK(length(layout_digest)=32),
    size_bits INTEGER CHECK(size_bits IS NULL OR size_bits>=0),
    byte_order TEXT NOT NULL CHECK(byte_order IN ('little','big')),
    members_json TEXT NOT NULL DEFAULT '[]' CHECK(json_type(members_json)='array'),
    PRIMARY KEY(node_id, layout_id),
    UNIQUE(node_id, type_key, abi, layout_digest)
) STRICT;

CREATE TABLE kernel_structures (
    node_id TEXT NOT NULL,
    type_key TEXT NOT NULL,
    address_be BLOB NOT NULL CHECK(length(address_be)=8),
    layout_id INTEGER NOT NULL,
    available_bytes INTEGER NOT NULL CHECK(available_bytes>=0),
    encoding TEXT NOT NULL DEFAULT 'raw' CHECK(encoding IN ('raw','lz4')),
    instance_bytes BLOB NOT NULL,
    present_bits BLOB NOT NULL,
    source_fragments_json TEXT NOT NULL CHECK(json_type(source_fragments_json)='array'),
    PRIMARY KEY(node_id, type_key, address_be),
    FOREIGN KEY(node_id, layout_id) REFERENCES kernel_type_layouts(node_id, layout_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_kernel_structures_layout ON kernel_structures(node_id, layout_id, type_key, address_be);

CREATE TABLE kernel_field_reads (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    owner_type TEXT NOT NULL,
    owner_address TEXT NOT NULL,
    member TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('observed','partial','unreadable','layout_missing','unsupported_layout')),
    field_address TEXT,
    bit_offset INTEGER CHECK(bit_offset IS NULL OR bit_offset>=0),
    bit_width INTEGER CHECK(bit_width IS NULL OR bit_width>=0),
    value_kind TEXT,
    value_text TEXT,
    inline_bytes BLOB,
    target_type TEXT,
    target_address TEXT,
    detail TEXT,
    CHECK(length(owner_address)=16 AND owner_address NOT GLOB '*[^0123456789abcdef]*'),
    CHECK(field_address IS NULL OR (length(field_address)=16 AND field_address NOT GLOB '*[^0123456789abcdef]*')),
    CHECK(target_address IS NULL OR (length(target_address)=16 AND target_address NOT GLOB '*[^0123456789abcdef]*')),
    CHECK(inline_bytes IS NULL OR (status='observed' AND length(inline_bytes)<=4096)),
    CHECK(status='observed' OR (target_address IS NULL AND value_text IS NULL)),
    PRIMARY KEY(node_id, owner_type, owner_address, member)
) STRICT, WITHOUT ROWID;
CREATE INDEX kernel_fields_by_member ON kernel_field_reads(node_id, owner_type, member, status, owner_address);
CREATE INDEX kernel_fields_by_member_only ON kernel_field_reads(node_id, member, owner_type, owner_address);
CREATE INDEX kernel_fields_by_target ON kernel_field_reads(node_id, target_type, target_address) WHERE target_address IS NOT NULL;

CREATE TABLE kernel_field_spans (
    node_id TEXT NOT NULL,
    owner_type TEXT NOT NULL,
    owner_address TEXT NOT NULL,
    member TEXT NOT NULL,
    relative_offset INTEGER NOT NULL CHECK(relative_offset>=0),
    physical_address TEXT NOT NULL CHECK(length(physical_address)=16 AND physical_address NOT GLOB '*[^0123456789abcdef]*'),
    source_offset INTEGER NOT NULL CHECK(source_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    PRIMARY KEY(node_id, owner_type, owner_address, member, relative_offset),
    FOREIGN KEY(node_id, owner_type, owner_address, member) REFERENCES kernel_field_reads(node_id, owner_type, owner_address, member)
) STRICT, WITHOUT ROWID;

CREATE TABLE processes (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    process_key TEXT NOT NULL,
    target_id TEXT,
    task_address TEXT,
    host_pid INTEGER NOT NULL,
    host_tgid INTEGER,
    ppid INTEGER,
    comm TEXT,
    starttime_ticks INTEGER,
    pod_name TEXT,
    pod_namespace TEXT,
    pod_uid TEXT,
    container_id TEXT,
    container_name TEXT,
    cgroup_path TEXT,
    core_input_id TEXT,
    match_status TEXT NOT NULL,
    attribution_basis TEXT NOT NULL DEFAULT 'unspecified',
    runtime_family TEXT,
    runtime_version TEXT,
    runtime_kind TEXT,
    sections_json TEXT NOT NULL DEFAULT '[]' CHECK(json_type(sections_json)='array'),
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(node_id, process_key)
) STRICT;
CREATE INDEX idx_processes_pid ON processes(node_id, host_pid, starttime_ticks);
CREATE INDEX idx_processes_target ON processes(node_id, target_id);
CREATE INDEX idx_processes_core_input ON processes(node_id, core_input_id, process_key);
CREATE INDEX idx_processes_pod ON processes(node_id, pod_uid, container_id);

CREATE TABLE process_attribution_candidates (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    target_id TEXT NOT NULL,
    candidate_key TEXT NOT NULL,
    host_pid INTEGER NOT NULL,
    core_starttime_ticks INTEGER,
    kernel_process_key TEXT,
    kernel_starttime_ticks INTEGER,
    task_address TEXT,
    candidate_status TEXT NOT NULL CHECK(candidate_status IN (
        'matched_verified_ticks','matched_pid_only_unique','ambiguous_multiple_candidates',
        'rejected_tick_mismatch','rejected_identity_conflict','core_only_no_task'
    )),
    basis TEXT NOT NULL,
    PRIMARY KEY(node_id, target_id, candidate_key)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_proc_attr_pid ON process_attribution_candidates(node_id, host_pid, candidate_status);

CREATE TABLE kernel_threads (
    node_id TEXT NOT NULL,
    id INTEGER NOT NULL,
    process_key TEXT NOT NULL,
    tid INTEGER NOT NULL,
    task_address TEXT,
    comm TEXT,
    rip TEXT,
    rsp TEXT,
    rbp TEXT,
    syscall_name TEXT,
    syscall_status TEXT,
    vma_path TEXT,
    vma_perms TEXT,
    is_anonymous_exec INTEGER,
    exe_path TEXT,
    exe_unlinked INTEGER,
    backing_status TEXT,
    target_fd INTEGER,
    target_file_address TEXT,
    syscall_buffers_json TEXT NOT NULL DEFAULT '[]' CHECK(json_type(syscall_buffers_json)='array'),
    source TEXT NOT NULL,
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    PRIMARY KEY(node_id, id),
    FOREIGN KEY(node_id, process_key) REFERENCES processes(node_id, process_key)
) STRICT;
CREATE INDEX idx_threads_process ON kernel_threads(node_id, process_key, tid);

CREATE TABLE kernel_vmas (
    node_id TEXT NOT NULL,
    id INTEGER NOT NULL,
    process_key TEXT NOT NULL,
    host_pid INTEGER NOT NULL,
    start_va TEXT NOT NULL,
    end_va TEXT NOT NULL,
    flags INTEGER NOT NULL,
    perms TEXT NOT NULL,
    file_path TEXT,
    inode_address TEXT,
    unlinked INTEGER NOT NULL DEFAULT 0,
    is_anon_exec INTEGER NOT NULL DEFAULT 0,
    file_path_basis TEXT,
    file_path_error TEXT,
    anomaly_kind TEXT,
    pod_uid TEXT,
    comm TEXT,
    modified_pages INTEGER NOT NULL DEFAULT 0,
    anomaly_preview_hex TEXT,
    anomaly_detail_json TEXT,
    PRIMARY KEY(node_id, id),
    FOREIGN KEY(node_id, process_key) REFERENCES processes(node_id, process_key)
) STRICT;
CREATE INDEX idx_kernel_vmas_proc ON kernel_vmas(node_id, process_key);
CREATE INDEX idx_code_anomalies_pod ON kernel_vmas(node_id, pod_uid, host_pid) WHERE anomaly_kind IS NOT NULL;

CREATE TABLE kernel_fds (
    node_id TEXT NOT NULL,
    id INTEGER NOT NULL,
    process_key TEXT NOT NULL,
    observed_process_key TEXT,
    host_pid INTEGER NOT NULL,
    fd INTEGER NOT NULL,
    file_address TEXT NOT NULL,
    kind TEXT,
    path TEXT,
    inode_address TEXT,
    inode_number TEXT,
    sk_address TEXT,
    filesystem_magic INTEGER,
    unlinked INTEGER,
    superblock_address TEXT,
    mapping_address TEXT,
    resource_id TEXT,
    resource_kind TEXT,
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    binding_pointer TEXT NOT NULL,
    PRIMARY KEY(node_id, id),
    FOREIGN KEY(node_id, process_key) REFERENCES processes(node_id, process_key)
) STRICT;
CREATE INDEX idx_fds_pid ON kernel_fds(node_id, host_pid, fd);
CREATE INDEX idx_fds_owner ON kernel_fds(node_id, process_key, fd, id);
CREATE INDEX kernel_fds_observed_owner ON kernel_fds(node_id, observed_process_key, process_key, fd, file_address);
CREATE INDEX idx_fds_sk_addr ON kernel_fds(node_id, sk_address, process_key, fd);
CREATE INDEX idx_fds_file_addr ON kernel_fds(node_id, file_address, process_key, fd);
CREATE INDEX idx_fds_inode_addr ON kernel_fds(node_id, inode_address, process_key, fd);
CREATE INDEX idx_fds_resource ON kernel_fds(node_id, resource_id);

CREATE TABLE kernel_files (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    file_id TEXT NOT NULL,
    origin_kind TEXT NOT NULL CHECK(origin_kind IN ('dcache','vfs_residual')),
    path TEXT,
    inode_address TEXT,
    inode_number TEXT,
    fs_kind TEXT,
    nlink INTEGER,
    unlinked INTEGER,
    is_elf INTEGER,
    size_bytes INTEGER,
    cached_pages INTEGER,
    cached_bytes INTEGER,
    status TEXT,
    preview TEXT,
    record_id TEXT,
    detail_file TEXT,
    line_number INTEGER,
    byte_offset INTEGER,
    byte_length INTEGER,
    PRIMARY KEY(node_id, file_id)
) STRICT;
CREATE INDEX idx_files_path ON kernel_files(node_id, path);
CREATE INDEX idx_files_inode ON kernel_files(node_id, inode_address);

CREATE TABLE kernel_file_extents (
    node_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    file_offset INTEGER NOT NULL CHECK(file_offset>=0),
    physical_address INTEGER NOT NULL CHECK(physical_address>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    content_sha256 BLOB CHECK(content_sha256 IS NULL OR length(content_sha256)=32),
    read_error TEXT,
    CHECK((content_sha256 IS NULL)=(read_error IS NOT NULL)),
    PRIMARY KEY(node_id, file_id, file_offset, physical_address),
    FOREIGN KEY(node_id, file_id) REFERENCES kernel_files(node_id, file_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX cached_file_physical ON kernel_file_extents(node_id, file_id, physical_address);

CREATE TABLE kernel_socket_entries (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    id INTEGER NOT NULL,
    socket_lifecycle TEXT NOT NULL CHECK(socket_lifecycle IN ('live','timewait')),
    sock_address TEXT,
    file_address TEXT,
    inode_number TEXT,
    netns_address TEXT,
    netns_inum INTEGER,
    family TEXT,
    protocol TEXT,
    state TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    unix_path TEXT,
    owner_pids_json TEXT,
    receive_unread_bytes INTEGER,
    send_not_sent_bytes INTEGER,
    send_unacknowledged_bytes INTEGER,
    peer_receive_window_bytes INTEGER,
    queued_bytes INTEGER,
    copied_seq INTEGER,
    rcv_nxt INTEGER,
    write_seq INTEGER,
    snd_nxt INTEGER,
    snd_una INTEGER,
    snd_wnd INTEGER,
    packets_out INTEGER,
    tw_substate INTEGER,
    payload_recovered_bytes INTEGER,
    payload_status TEXT,
    payload_preview_utf8 TEXT,
    payload_preview_hex TEXT,
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    PRIMARY KEY(node_id, id)
) STRICT;
CREATE INDEX idx_sockets_addr ON kernel_socket_entries(node_id, sock_address, socket_lifecycle);
CREATE INDEX idx_sockets_endpoint ON kernel_socket_entries(node_id, src_port, dst_ip, dst_port);
CREATE INDEX idx_sockets_file ON kernel_socket_entries(node_id, file_address);

CREATE TABLE socket_process_owners (
    node_id TEXT NOT NULL,
    socket_id INTEGER NOT NULL,
    owner_key TEXT NOT NULL,
    sock_address TEXT NOT NULL,
    process_key TEXT,
    host_pid INTEGER NOT NULL,
    starttime_ticks INTEGER,
    fd INTEGER,
    fd_row_id INTEGER,
    file_address TEXT,
    pod_uid TEXT,
    ownership_kind TEXT NOT NULL CHECK(ownership_kind IN ('fd_table','pid_list_fallback')),
    ownership_status TEXT NOT NULL CHECK(ownership_status IN ('exclusive','shared_socket','pid_candidate_only')),
    basis TEXT NOT NULL,
    PRIMARY KEY(node_id, socket_id, owner_key),
    FOREIGN KEY(node_id, socket_id) REFERENCES kernel_socket_entries(node_id, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_socket_proc_owners_addr ON socket_process_owners(node_id, sock_address, host_pid);
CREATE INDEX idx_socket_proc_owners_pid ON socket_process_owners(node_id, host_pid, socket_id);
CREATE INDEX idx_socket_proc_owners_proc ON socket_process_owners(node_id, process_key, fd);

CREATE TABLE kernel_socket_filters (
    node_id TEXT NOT NULL,
    socket_id INTEGER NOT NULL,
    sock_address TEXT NOT NULL,
    sk_filter_status TEXT NOT NULL CHECK(sk_filter_status IN ('observed','partial','unreadable','layout_missing','unsupported_layout')),
    filter_presence TEXT NOT NULL CHECK(filter_presence IN ('attached','none','unreadable','layout_missing','invalid_pointer')),
    sk_filter_address TEXT,
    bpf_prog_address TEXT,
    filter_kind TEXT NOT NULL CHECK(filter_kind IN ('none','classic_cbpf','ebpf','unknown')),
    prog_type INTEGER,
    prog_id INTEGER,
    prog_tag_hex TEXT,
    jited INTEGER,
    jited_len INTEGER,
    converted_insn_len INTEGER,
    orig_fprog_address TEXT,
    orig_insn_len INTEGER,
    orig_filter_address TEXT,
    orig_bytecode_byte_len INTEGER,
    orig_bytecode_pa TEXT,
    orig_bytecode_source_offset INTEGER,
    orig_bytecode_hex TEXT,
    orig_bytecode_sha256 TEXT,
    bytecode_status TEXT NOT NULL CHECK(bytecode_status IN ('not_applicable','complete','partial','unreadable','layout_missing')),
    decoded_summary TEXT,
    owner_count INTEGER NOT NULL DEFAULT 0 CHECK(owner_count>=0),
    primary_process_key TEXT,
    primary_host_pid INTEGER,
    primary_fd INTEGER,
    primary_pod_uid TEXT,
    interpretation_limit TEXT NOT NULL,
    PRIMARY KEY(node_id, socket_id),
    FOREIGN KEY(node_id, socket_id) REFERENCES kernel_socket_entries(node_id, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_socket_filters_presence ON kernel_socket_filters(node_id, filter_presence, filter_kind, socket_id);
CREATE INDEX idx_socket_filters_sock ON kernel_socket_filters(node_id, sock_address);

CREATE TABLE kernel_net_tables (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    entry_kind TEXT NOT NULL CHECK(entry_kind IN ('conntrack','arp')),
    id INTEGER NOT NULL,
    address TEXT,
    sock_address TEXT,
    file_address TEXT,
    netns_address TEXT,
    zone INTEGER,
    status_bits INTEGER,
    protocol TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    reply_src_ip TEXT,
    reply_src_port INTEGER,
    reply_dst_ip TEXT,
    reply_dst_port INTEGER,
    mac_address TEXT,
    nud_state TEXT,
    interface_name TEXT,
    net_device_address TEXT,
    owner_pids_json TEXT,
    peer_sk_addresses_json TEXT,
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    PRIMARY KEY(node_id, entry_kind, id)
) STRICT;
CREATE INDEX idx_net_tables_sock ON kernel_net_tables(node_id, sock_address) WHERE sock_address IS NOT NULL;
CREATE INDEX idx_net_tables_src ON kernel_net_tables(node_id, entry_kind, src_ip, src_port, dst_ip, dst_port);
CREATE INDEX idx_net_tables_reply ON kernel_net_tables(node_id, entry_kind, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port);

CREATE TABLE slab_records (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    slab_kind TEXT NOT NULL CHECK(slab_kind IN ('dead_task','nsproxy')),
    object_address TEXT NOT NULL,
    host_pid INTEGER,
    host_tgid INTEGER,
    comm TEXT,
    state TEXT,
    exit_code INTEGER,
    start_boottime_ns INTEGER,
    parent_comm TEXT,
    pod_uid TEXT,
    pod_name TEXT,
    container_id TEXT,
    cgroup_path TEXT,
    spoofed_kthread INTEGER NOT NULL DEFAULT 0,
    nodename TEXT,
    netns_inum INTEGER,
    mntns_inum INTEGER,
    status TEXT,
    fields_or_owners_json TEXT,
    PRIMARY KEY(node_id, slab_kind, object_address)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_slab_pod ON slab_records(node_id, slab_kind, pod_uid, host_pid);

CREATE TABLE kernel_events (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    event_kind TEXT NOT NULL CHECK(event_kind IN ('printk','tty','carved','apiserver_audit')),
    id INTEGER NOT NULL,
    ts_or_seq TEXT,
    level INTEGER,
    facility INTEGER,
    caller_or_source TEXT,
    address_or_path TEXT,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    container_id TEXT,
    host_pid INTEGER,
    message_or_preview TEXT,
    detail_json TEXT,
    detail_file TEXT,
    json_pointer TEXT,
    PRIMARY KEY(node_id, event_kind, id)
) STRICT;
CREATE INDEX idx_kernel_events_pod ON kernel_events(node_id, event_kind, pod_uid, host_pid);

-- ============================================================================
-- Group 4: Process Runtime Code, Flows, Goroutines & Objects (6)
-- ============================================================================

CREATE TABLE code_units (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    unit_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    target_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    record_id TEXT,
    source_file TEXT,
    source_line INTEGER,
    dialect TEXT,
    representations_json TEXT NOT NULL DEFAULT '[]' CHECK(json_type(representations_json)='array'),
    flow_json TEXT,
    PRIMARY KEY(node_id, unit_id)
) STRICT;
CREATE INDEX idx_code_target ON code_units(node_id, target_id, name, unit_id);

CREATE TABLE code_ranges (
    node_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal>=0),
    address_space TEXT NOT NULL,
    start_addr BLOB NOT NULL CHECK(length(start_addr)=8),
    end_addr BLOB NOT NULL CHECK(length(end_addr)=8 AND end_addr>=start_addr),
    PRIMARY KEY(node_id, unit_id, ordinal),
    FOREIGN KEY(node_id, unit_id) REFERENCES code_units(node_id, unit_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_code_ranges_address ON code_ranges(node_id, address_space, start_addr, end_addr);

CREATE TABLE goroutines (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    id INTEGER NOT NULL,
    target_id TEXT NOT NULL,
    goid TEXT NOT NULL,
    g_address TEXT,
    atomicstatus INTEGER,
    status_label TEXT,
    waitreason TEXT,
    top_func_name TEXT,
    top_pc TEXT,
    stack_lo TEXT,
    stack_hi TEXT,
    frame_count INTEGER NOT NULL DEFAULT 0,
    detail_file TEXT NOT NULL,
    json_pointer TEXT NOT NULL,
    PRIMARY KEY(node_id, id)
) STRICT;
CREATE INDEX idx_goroutines_target ON goroutines(node_id, target_id, status_label);

CREATE TABLE runtime_objects (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    object_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    target_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    address BLOB NOT NULL CHECK(length(address)=8),
    type_name TEXT,
    object_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    record_id TEXT NOT NULL,
    PRIMARY KEY(node_id, object_id)
) STRICT;
CREATE INDEX idx_runtime_objects_target ON runtime_objects(node_id, target_id, type_name, object_id);

CREATE TABLE runtime_roots (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    root_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    target_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    goroutine_address TEXT,
    frame_index INTEGER,
    slot_address BLOB NOT NULL CHECK(length(slot_address)=8),
    value_address BLOB CHECK(value_address IS NULL OR length(value_address)=8),
    func_name TEXT,
    raw_pc BLOB CHECK(raw_pc IS NULL OR length(raw_pc)=8),
    argp BLOB CHECK(argp IS NULL OR length(argp)=8),
    frame_identity TEXT,
    status TEXT NOT NULL,
    record_id TEXT NOT NULL,
    root_kind TEXT,
    symbol_name TEXT,
    section_name TEXT,
    target_object_id TEXT,
    type_name TEXT,
    detail_json TEXT,
    PRIMARY KEY(node_id, root_id)
) STRICT;
CREATE INDEX idx_runtime_roots_target ON runtime_roots(node_id, target_id, goroutine_address);
CREATE INDEX idx_runtime_roots_val ON runtime_roots(node_id, target_id, value_address);
CREATE INDEX idx_runtime_roots_obj ON runtime_roots(node_id, target_id, target_object_id);

CREATE TABLE runtime_artifacts (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    item_kind TEXT NOT NULL CHECK(item_kind IN ('artifact','handle','target_obs')),
    item_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    target_id TEXT NOT NULL,
    input_id TEXT,
    sub_kind TEXT NOT NULL,
    section TEXT,
    source_object_id TEXT,
    status TEXT NOT NULL,
    value_summary TEXT,
    complete INTEGER,
    fd_number INTEGER,
    laddr TEXT,
    raddr TEXT,
    path TEXT,
    url TEXT,
    method TEXT,
    record_id TEXT NOT NULL,
    PRIMARY KEY(node_id, item_kind, item_id)
) STRICT;
CREATE INDEX idx_runtime_artifacts_target ON runtime_artifacts(node_id, item_kind, target_id, sub_kind);
CREATE INDEX idx_runtime_artifacts_obj ON runtime_artifacts(node_id, source_object_id) WHERE source_object_id IS NOT NULL;

-- ============================================================================
-- Group 5: Cross-Layer Bridges, Pods, Control Plane, Isolation, Secrets & Relations (14)
-- ============================================================================

CREATE TABLE memory_resource_files (
    node_id TEXT NOT NULL,
    fd_row_id INTEGER NOT NULL,
    input_id TEXT NOT NULL,
    fd_number INTEGER NOT NULL,
    file_key TEXT NOT NULL,
    resource_id TEXT,
    status TEXT NOT NULL CHECK(status IN ('typed_private_data','file_observed','ambiguous_fd')),
    target_type TEXT,
    target_address TEXT,
    f_op_symbol TEXT,
    core_started_ns INTEGER,
    core_ended_ns INTEGER,
    lime_started_ns INTEGER,
    lime_ended_ns INTEGER,
    capture_time_relation TEXT NOT NULL DEFAULT 'timestamp_missing'
        CHECK(capture_time_relation IN ('overlapping','core_before_lime','lime_before_core','timestamp_missing')),
    capture_skew_ns INTEGER,
    CHECK((status='typed_private_data')=(target_type IS NOT NULL)),
    CHECK((target_type IS NULL)=(target_address IS NULL)),
    CHECK((target_type IS NULL)=(f_op_symbol IS NULL)),
    PRIMARY KEY(node_id, fd_row_id),
    FOREIGN KEY(node_id, fd_row_id) REFERENCES kernel_fds(node_id, id),
    FOREIGN KEY(node_id, input_id) REFERENCES inputs(node_id, input_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_resource_file_input ON memory_resource_files(node_id, input_id, fd_number, fd_row_id);
CREATE INDEX memory_resource_file_target ON memory_resource_files(node_id, target_type, target_address) WHERE target_address IS NOT NULL;

CREATE TABLE memory_resource_bindings (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    binding_id TEXT NOT NULL,
    verified_fd_row_id INTEGER,
    engine TEXT NOT NULL,
    target_id TEXT NOT NULL,
    process_key TEXT NOT NULL,
    resource_id TEXT,
    fd_number INTEGER,
    binding_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence TEXT,
    reason TEXT,
    artifact_id TEXT,
    object_id TEXT,
    record_id TEXT NOT NULL,
    PRIMARY KEY(node_id, binding_id),
    FOREIGN KEY(node_id, process_key) REFERENCES processes(node_id, process_key)
) STRICT;
CREATE INDEX idx_mrb_fd ON memory_resource_bindings(node_id, verified_fd_row_id, binding_id) WHERE verified_fd_row_id IS NOT NULL;
CREATE INDEX idx_mrb_object ON memory_resource_bindings(node_id, object_id, verified_fd_row_id);
CREATE INDEX idx_mrb_target ON memory_resource_bindings(node_id, target_id, fd_number, status);
CREATE INDEX idx_mrb_proc ON memory_resource_bindings(node_id, process_key, resource_id);

CREATE TABLE evidence_links (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id),
    link_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relationship TEXT NOT NULL,
    status TEXT NOT NULL,
    record_id TEXT NOT NULL,
    member_name TEXT,
    element_index INTEGER,
    PRIMARY KEY(node_id, link_id)
) STRICT;
CREATE INDEX idx_links_source ON evidence_links(node_id, source_id, relationship);
CREATE INDEX idx_links_target ON evidence_links(node_id, target_id, relationship);

CREATE TABLE pod_inventory (
    scope_key TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT NOT NULL,
    pod_name TEXT,
    pod_namespace TEXT,
    pod_ip TEXT,
    state TEXT NOT NULL,
    sandbox_status TEXT,
    pause_pid INTEGER,
    netns_inum INTEGER,
    mntns_inum INTEGER,
    live_proc_count INTEGER NOT NULL DEFAULT 0,
    dead_slab_count INTEGER NOT NULL DEFAULT 0,
    target_dump_count INTEGER NOT NULL DEFAULT 0,
    death_cause TEXT,
    confidence TEXT NOT NULL,
    basis_json TEXT NOT NULL,
    workload_stem TEXT,
    anomaly_score INTEGER NOT NULL DEFAULT 0,
    diff_profile_json TEXT,
    dossier_json TEXT,
    PRIMARY KEY(scope_key, node_name, pod_uid)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_pod_inventory_uid ON pod_inventory(scope_key, pod_uid, state);

CREATE TABLE control_plane_records (
    scope_key TEXT NOT NULL,
    record_kind TEXT NOT NULL CHECK(record_kind IN (
        'cs_connection','cs_owner','cs_evidence','cs_call',
        'cri_obs','cri_pod_link','cri_pod_meta',
        'api_usage','pod_comparison','sa_chain','image_flow'
    )),
    record_id TEXT NOT NULL,
    node_name TEXT,
    capture_id TEXT,
    boot_id TEXT,
    connection_id TEXT,
    sub_key TEXT,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    target_uid TEXT,
    status TEXT,
    score_or_pid INTEGER,
    detail_file TEXT,
    byte_offset INTEGER,
    byte_length INTEGER,
    payload_json TEXT,
    PRIMARY KEY(scope_key, record_kind, record_id)
) STRICT;
CREATE INDEX idx_ctrl_plane_lookup ON control_plane_records(scope_key, record_kind, node_name, capture_id, boot_id);
CREATE INDEX idx_ctrl_plane_conn ON control_plane_records(scope_key, record_kind, connection_id) WHERE connection_id IS NOT NULL;
CREATE INDEX idx_ctrl_plane_pod ON control_plane_records(scope_key, record_kind, pod_uid) WHERE pod_uid IS NOT NULL;

CREATE TABLE isolation_records (
    scope_key TEXT NOT NULL,
    record_kind TEXT NOT NULL CHECK(record_kind IN ('scope','task','mount','host_access')),
    id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    capture_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    task_id TEXT,
    process_key TEXT,
    host_tid INTEGER,
    host_tgid INTEGER,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    container_id TEXT,
    detail_file TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    PRIMARY KEY(scope_key, record_kind, id)
) STRICT;
CREATE INDEX isolation_records_scope ON isolation_records(scope_key, record_kind, node_name, capture_id, boot_id, scope_id);
CREATE INDEX isolation_records_filter ON isolation_records(scope_key, record_kind, pod_uid, host_tgid, process_key);
CREATE INDEX isolation_records_task ON isolation_records(scope_key, record_kind, task_id);

CREATE TABLE secret_lineage (
    scope_key TEXT NOT NULL,
    secret_id TEXT NOT NULL,
    secret_kind TEXT NOT NULL,
    key_or_label TEXT NOT NULL,
    sha256_prefix TEXT NOT NULL,
    raw_value TEXT,
    jwt_issuer TEXT,
    jwt_namespace TEXT,
    jwt_service_account TEXT,
    jwt_pod_name TEXT,
    jwt_pod_uid TEXT,
    jwt_exp INTEGER,
    origin_node TEXT,
    origin_pod_uid TEXT,
    origin_pod_name TEXT,
    origin_source TEXT,
    sighting_count INTEGER NOT NULL DEFAULT 0,
    cross_pod_spread INTEGER NOT NULL DEFAULT 0,
    cross_node_spread INTEGER NOT NULL DEFAULT 0,
    basis_json TEXT,
    PRIMARY KEY(scope_key, secret_id)
) STRICT;

CREATE TABLE secret_sightings (
    scope_key TEXT NOT NULL,
    id INTEGER NOT NULL,
    secret_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    host_pid INTEGER,
    comm TEXT,
    location_kind TEXT NOT NULL,
    address_or_path TEXT,
    is_origin_pod INTEGER NOT NULL DEFAULT 0,
    context_preview TEXT,
    PRIMARY KEY(scope_key, id),
    FOREIGN KEY(scope_key, secret_id) REFERENCES secret_lineage(scope_key, secret_id)
) STRICT;
CREATE INDEX idx_secret_sightings_secret ON secret_sightings(scope_key, secret_id, is_origin_pod DESC, id);
CREATE INDEX idx_secret_sightings_pod ON secret_sightings(scope_key, pod_uid, secret_id);

CREATE TABLE session_buffers (
    scope_key TEXT NOT NULL,
    session_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    process_key TEXT,
    target_id TEXT,
    host_pid INTEGER,
    comm TEXT,
    protocol TEXT NOT NULL,
    direction TEXT,
    source_kind TEXT NOT NULL,
    fd INTEGER,
    sock_address TEXT,
    local_endpoint TEXT,
    remote_endpoint TEXT,
    peer_node TEXT,
    peer_pod_uid TEXT,
    peer_pod_name TEXT,
    method_or_status TEXT,
    path_or_uri TEXT,
    host_header TEXT,
    correlation_ids_json TEXT,
    byte_length INTEGER NOT NULL DEFAULT 0,
    address_or_offset TEXT,
    preview_utf8 TEXT,
    preview_hex TEXT,
    basis_json TEXT,
    PRIMARY KEY(scope_key, session_id)
) STRICT;
CREATE INDEX idx_session_pod ON session_buffers(scope_key, pod_uid, protocol);

CREATE TABLE container_drift_files (
    scope_key TEXT NOT NULL,
    drift_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    container_id TEXT,
    host_pid INTEGER,
    comm TEXT,
    drift_kind TEXT NOT NULL,
    backing_source TEXT NOT NULL,
    path TEXT NOT NULL,
    file_id TEXT,
    inode_address TEXT,
    unlinked INTEGER NOT NULL DEFAULT 0,
    is_executable INTEGER NOT NULL DEFAULT 0,
    elf_classification TEXT,
    size_bytes INTEGER,
    recovered_bytes INTEGER,
    sha256 TEXT,
    reconstructed_unit_count INTEGER NOT NULL DEFAULT 0,
    preview_text TEXT,
    basis_json TEXT,
    decrypted_status TEXT,
    decrypted_preview_utf8 TEXT,
    decrypted_preview_hex TEXT,
    decrypted_basis_json TEXT,
    PRIMARY KEY(scope_key, drift_id)
) STRICT;
CREATE INDEX idx_drift_pod ON container_drift_files(scope_key, pod_uid, drift_kind);

CREATE TABLE horizontal_relations (
    scope_key TEXT NOT NULL,
    relation_id TEXT NOT NULL,
    relation_kind TEXT NOT NULL,
    tier TEXT,
    src_node TEXT,
    src_pod_uid TEXT,
    src_pod_name TEXT,
    src_pid INTEGER,
    src_endpoint TEXT,
    dst_node TEXT,
    dst_pod_uid TEXT,
    dst_pod_name TEXT,
    dst_pid INTEGER,
    dst_endpoint TEXT,
    service_vip TEXT,
    observed_clock_domain TEXT,
    observed_at TEXT,
    confidence TEXT NOT NULL,
    basis_json TEXT NOT NULL,
    flow_category TEXT DEFAULT 'workload',
    PRIMARY KEY(scope_key, relation_id)
) STRICT;
CREATE INDEX idx_horiz_src_pod ON horizontal_relations(scope_key, src_pod_uid, dst_pod_uid);
CREATE INDEX idx_horiz_dst_pod ON horizontal_relations(scope_key, dst_pod_uid, src_pod_uid);

CREATE TABLE cross_layer_chains (
    scope_key TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    chain_kind TEXT NOT NULL,
    src_node TEXT,
    src_pod_uid TEXT,
    src_pod_name TEXT,
    src_pod_state TEXT,
    src_pid INTEGER,
    src_comm TEXT,
    src_runtime_actor TEXT,
    src_fd INTEGER,
    src_endpoint TEXT,
    service_vip TEXT,
    dst_node TEXT,
    dst_pod_uid TEXT,
    dst_pod_name TEXT,
    dst_pod_state TEXT,
    dst_pid INTEGER,
    dst_comm TEXT,
    dst_runtime_actor TEXT,
    dst_fd INTEGER,
    dst_endpoint TEXT,
    data_artifacts_json TEXT,
    correlation_ids_json TEXT,
    payload_summary TEXT,
    confidence TEXT NOT NULL,
    basis_json TEXT,
    PRIMARY KEY(scope_key, chain_id)
) STRICT;
CREATE INDEX idx_chains_src_pod ON cross_layer_chains(scope_key, src_pod_uid, dst_pod_uid);
CREATE INDEX idx_chains_dst_pod ON cross_layer_chains(scope_key, dst_pod_uid, src_pod_uid);
CREATE INDEX idx_chains_kind ON cross_layer_chains(scope_key, chain_kind, chain_id);

CREATE TABLE timeline_events (
    scope_key TEXT NOT NULL,
    id INTEGER NOT NULL,
    clock_domain TEXT NOT NULL,
    timestamp_raw TEXT NOT NULL,
    timestamp_display TEXT NOT NULL,
    node_name TEXT NOT NULL,
    pod_uid TEXT,
    pod_name TEXT,
    host_pid INTEGER,
    host_tgid INTEGER,
    kind TEXT NOT NULL,
    visibility_scope TEXT NOT NULL DEFAULT 'default',
    summary TEXT NOT NULL,
    time_basis TEXT NOT NULL,
    PRIMARY KEY(scope_key, id)
) STRICT;
CREATE INDEX idx_timeline_domain_node ON timeline_events(scope_key, clock_domain, node_name);

CREATE TABLE indicator_evidence (
    scope_key TEXT NOT NULL,
    indicator_evidence_id INTEGER NOT NULL,
    indicator_kind TEXT NOT NULL CHECK(indicator_kind IN ('ip','domain','url','sha256')),
    indicator_value TEXT NOT NULL,
    socket_id INTEGER,
    session_id TEXT,
    drift_id TEXT,
    CHECK((socket_id IS NOT NULL)+(session_id IS NOT NULL)+(drift_id IS NOT NULL)=1),
    PRIMARY KEY(scope_key, indicator_evidence_id)
) STRICT;
CREATE INDEX indicator_lookup ON indicator_evidence(scope_key, indicator_kind, indicator_value);

-- ============================================================================
-- Permanent Read-Only Compatibility Views (0 extra physical tables)
-- Allows legacy SQL/Dashboard readers (including kkudrok_GUI main / rev a910bec)
-- to query single-node and merged v12 catalogs without modifying those readers.
-- ============================================================================

CREATE VIEW IF NOT EXISTS storage_state AS
  SELECT 'view_state' AS key, view_state AS value FROM analysis_runs
  UNION ALL
  SELECT 'dashboard_view_state', dashboard_view_state FROM analysis_runs
  UNION ALL
  SELECT 'catalog_complete', CAST(catalog_complete AS TEXT) FROM analysis_runs
  UNION ALL
  SELECT 'cri_index', cri_index_json FROM analysis_runs WHERE cri_index_json IS NOT NULL;

CREATE VIEW IF NOT EXISTS engine_runs AS
  SELECT json_extract(j.value,'$.engine_name') AS engine_name,
         json_extract(j.value,'$.run_id') AS run_id,
         json_extract(j.value,'$.status') AS status,
         json_extract(j.value,'$.started_at') AS started_at,
         json_extract(j.value,'$.ended_at') AS ended_at,
         json_extract(j.value,'$.error_count') AS error_count,
         json_extract(j.value,'$.warning_count') AS warning_count,
         json_extract(j.value,'$.detail_manifest_json') AS detail_manifest_json
  FROM analysis_runs r, json_each(r.engine_runs_json) j;

CREATE VIEW IF NOT EXISTS artifacts AS
  SELECT json_extract(j.value,'$.path') AS path,
         json_extract(j.value,'$.kind') AS kind,
         json_extract(j.value,'$.sha256') AS sha256,
         json_extract(j.value,'$.size_bytes') AS size_bytes
  FROM analysis_runs r, json_each(r.artifacts_json) j;

CREATE VIEW IF NOT EXISTS capabilities AS
  SELECT engine_name AS engine, code AS feature, target_id, severity AS status,
         detail_json AS completeness, message AS record_id
  FROM diagnostics WHERE entry_kind='capability';

CREATE VIEW IF NOT EXISTS process_sections AS
  SELECT p.process_key,
         json_extract(j.value,'$.section') AS section,
         json_extract(j.value,'$.engine') AS engine,
         json_extract(j.value,'$.record_id') AS record_id,
         json_extract(j.value,'$.status') AS status
  FROM processes p, json_each(p.sections_json) j;

CREATE VIEW IF NOT EXISTS blob_refs AS
  SELECT substr(record_id,6) AS blob_id, engine, input_id, path, byte_offset, byte_length,
         source_file_offset, address_space, address_be AS address, sha256
  FROM record_refs WHERE kind='blob_ref';

CREATE VIEW IF NOT EXISTS memory_sources AS
  SELECT input_id, address_space, target_id, inventory_status, inventory_detail AS detail
  FROM inputs WHERE address_space IS NOT NULL;

CREATE VIEW IF NOT EXISTS elf_note_segments AS
  SELECT input_id, region_index AS segment_index, file_offset,
         byte_length AS declared_size, COALESCE(file_size, 0) AS stored_size, parse_issue
  FROM memory_regions WHERE region_kind='elf_pt_note';

CREATE VIEW IF NOT EXISTS elf_note_fields AS
  SELECT n.note_id,
         json_extract(j.value,'$.descriptor_offset') AS descriptor_offset,
         json_extract(j.value,'$.name') AS name,
         json_extract(j.value,'$.encoding') AS encoding,
         json_extract(j.value,'$.value') AS value,
         json_extract(j.value,'$.byte_length') AS byte_length
  FROM elf_notes n, json_each(n.fields_json) j;

CREATE VIEW IF NOT EXISTS elf_thread_positions AS
  SELECT note_id, tid, instruction_va, stack_va FROM elf_threads;

CREATE VIEW IF NOT EXISTS elf_thread_files AS
  SELECT t.note_id AS note_id,
         json_extract(j.value,'$.register_name') AS register_name,
         json_extract(j.value,'$.mapping_note_id') AS mapping_note_id,
         json_extract(j.value,'$.mapping_ordinal') AS mapping_ordinal
  FROM elf_threads t, json_each(json_extract(t.links_json,'$.files')) j;

CREATE VIEW IF NOT EXISTS elf_thread_code AS
  SELECT t.note_id AS note_id,
         json_extract(j.value,'$.unit_id') AS unit_id,
         json_extract(j.value,'$.range_ordinal') AS range_ordinal
  FROM elf_threads t, json_each(json_extract(t.links_json,'$.code')) j;

CREATE VIEW IF NOT EXISTS elf_thread_go_stacks AS
  SELECT t.note_id AS note_id, j.value AS goroutine_id
  FROM elf_threads t, json_each(json_extract(t.links_json,'$.go_stacks')) j;

CREATE VIEW IF NOT EXISTS evidence_pack_chunks AS
  SELECT e.pack_path, e.byte_offset, e.data
  FROM evidence_packs e
  WHERE e.encoding='raw'
    AND NOT EXISTS (SELECT 1 FROM evidence_packs e2 WHERE e2.pack_path=e.pack_path AND e2.encoding<>'raw');

CREATE VIEW IF NOT EXISTS pod_diff_profiles AS
  SELECT node_name, pod_uid, workload_stem, anomaly_score, diff_profile_json AS profile_json
  FROM pod_inventory WHERE diff_profile_json IS NOT NULL;

CREATE VIEW IF NOT EXISTS pod_dossiers AS
  SELECT node_name, pod_uid, dossier_json
  FROM pod_inventory WHERE dossier_json IS NOT NULL;

CREATE VIEW IF NOT EXISTS pod_comparisons AS
  SELECT node_name AS baseline_node, pod_uid AS baseline_pod_uid,
         sub_key AS target_node, target_uid AS target_pod_uid, payload_json AS comparison_json
  FROM control_plane_records WHERE record_kind='pod_comparison';

CREATE VIEW IF NOT EXISTS kernel_thread_activities AS
  SELECT process_key, tid, syscall_name, syscall_status, rip AS saved_rip, rsp AS saved_rsp,
         vma_path, is_anonymous_exec, exe_path, exe_unlinked, backing_status, target_fd, target_file_address
  FROM kernel_threads WHERE syscall_name IS NOT NULL OR syscall_status IS NOT NULL;

CREATE VIEW IF NOT EXISTS kernel_syscall_buffers AS
  SELECT (t.id * 1000 + j.key) AS id, t.process_key, t.tid,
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
         COALESCE(json_extract(j.value,'$.detail_file'), t.detail_file) AS detail_file,
         COALESCE(json_extract(j.value,'$.json_pointer'), t.json_pointer) AS json_pointer
  FROM kernel_threads t, json_each(t.syscall_buffers_json) j;

CREATE VIEW IF NOT EXISTS kernel_code_anomalies AS
  SELECT v.id,
         (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=v.node_id LIMIT 1) AS node_name,
         v.process_key, v.host_pid, v.pod_uid, v.comm, v.anomaly_kind AS kind,
         v.start_va AS vma_start, v.end_va AS vma_end, v.perms, v.file_path AS backing_path,
         v.modified_pages, v.anomaly_preview_hex AS preview_hex, v.anomaly_detail_json AS detail_json
  FROM kernel_vmas v WHERE v.anomaly_kind IS NOT NULL;

CREATE VIEW IF NOT EXISTS socket_owners AS
  SELECT sock_address, host_pid, process_key, fd, pod_uid, ownership_kind, ownership_status
  FROM socket_process_owners;

CREATE VIEW IF NOT EXISTS kernel_files_dcache AS
  SELECT file_id, path, inode_address, inode_number, size_bytes, cached_pages, cached_bytes,
         status, detail_file, line_number, byte_offset, byte_length
  FROM kernel_files WHERE origin_kind='dcache';

CREATE VIEW IF NOT EXISTS file_records AS
  SELECT file_id, record_id FROM kernel_files WHERE origin_kind='dcache' AND record_id IS NOT NULL;

CREATE VIEW IF NOT EXISTS vfs_residual_files AS
  SELECT (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=f.node_id LIMIT 1) AS node_name,
         f.path, f.inode_address, f.inode_number, f.fs_kind, f.nlink, f.unlinked, f.is_elf,
         f.size_bytes, f.cached_pages, f.status AS vfs_state, f.preview
  FROM kernel_files f WHERE f.origin_kind='vfs_residual';

CREATE VIEW IF NOT EXISTS cached_file_extents AS
  SELECT file_id, file_offset, physical_address, byte_length, content_sha256, read_error
  FROM kernel_file_extents;

CREATE VIEW IF NOT EXISTS kernel_sockets AS
  SELECT id, sock_address, file_address, inode_number, netns_inum, family, protocol,
         state, src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json,
         detail_file, json_pointer
  FROM kernel_socket_entries WHERE socket_lifecycle='live';

CREATE VIEW IF NOT EXISTS kernel_socket_states AS
  SELECT s.sock_address,
         (SELECT o.host_pid FROM socket_process_owners o WHERE o.node_id=s.node_id AND o.socket_id=s.id ORDER BY o.fd LIMIT 1) AS host_pid,
         (SELECT o.fd FROM socket_process_owners o WHERE o.node_id=s.node_id AND o.socket_id=s.id ORDER BY o.fd LIMIT 1) AS fd,
         s.receive_unread_bytes, s.send_not_sent_bytes, s.send_unacknowledged_bytes,
         s.peer_receive_window_bytes, s.queued_bytes, s.copied_seq, s.rcv_nxt,
         s.write_seq, s.snd_nxt, s.snd_una, s.snd_wnd, s.packets_out,
         s.payload_recovered_bytes, s.payload_status, s.payload_preview_utf8,
         s.payload_preview_hex, s.detail_file, s.json_pointer
  FROM kernel_socket_entries s WHERE s.socket_lifecycle='live' AND s.payload_status IS NOT NULL;

CREATE VIEW IF NOT EXISTS kernel_timewait_sockets AS
  SELECT id, sock_address AS sk_address, netns_address, netns_inum, family, state,
         src_ip, src_port, dst_ip, dst_port, tw_substate, rcv_nxt AS tw_rcv_nxt,
         snd_nxt AS tw_snd_nxt, detail_file, json_pointer
  FROM kernel_socket_entries WHERE socket_lifecycle='timewait';

CREATE VIEW IF NOT EXISTS kernel_conntrack AS
  SELECT id, address AS ct_address, sock_address, file_address, netns_address, zone,
         status_bits, protocol, src_ip AS orig_src_ip, src_port AS orig_src_port,
         dst_ip AS orig_dst_ip, dst_port AS orig_dst_port, reply_src_ip, reply_src_port,
         reply_dst_ip, reply_dst_port, owner_pids_json, peer_sk_addresses_json, detail_file, json_pointer
  FROM kernel_net_tables WHERE entry_kind='conntrack';

CREATE VIEW IF NOT EXISTS kernel_arp_neighbors AS
  SELECT id, address AS neighbour_address, src_ip AS ip_address, mac_address, nud_state,
         interface_name AS interface, net_device_address, detail_file, json_pointer
  FROM kernel_net_tables WHERE entry_kind='arp';

CREATE VIEW IF NOT EXISTS slab_dead_tasks AS
  SELECT (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=s.node_id LIMIT 1) AS node_name,
         s.object_address AS task_address, s.host_pid, s.host_tgid, s.comm, s.state, s.exit_code,
         s.start_boottime_ns, s.parent_comm, s.pod_uid, s.pod_name, s.container_id, s.cgroup_path,
         s.spoofed_kthread, s.fields_or_owners_json AS fields_json
  FROM slab_records s WHERE s.slab_kind='dead_task';

CREATE VIEW IF NOT EXISTS slab_namespaces AS
  SELECT (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=s.node_id LIMIT 1) AS node_name,
         s.object_address AS nsproxy_address, s.nodename, s.netns_inum, s.mntns_inum, s.status,
         s.fields_or_owners_json AS live_owners_json
  FROM slab_records s WHERE s.slab_kind='nsproxy';

CREATE VIEW IF NOT EXISTS printk_events AS
  SELECT id, ts_or_seq AS seq, json_extract(detail_json,'$.ts_nsec') AS ts_nsec,
         level, facility, caller_or_source AS caller, message_or_preview AS message, detail_file, json_pointer
  FROM kernel_events WHERE event_kind='printk';

CREATE VIEW IF NOT EXISTS kernel_tty_buffers AS
  SELECT e.id,
         (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=e.node_id LIMIT 1) AS node_name,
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
  FROM kernel_events e WHERE e.event_kind='tty';

CREATE VIEW IF NOT EXISTS carved_artifacts AS
  SELECT e.id,
         (SELECT n.node_name FROM capture_nodes n WHERE n.node_id=e.node_id LIMIT 1) AS node_name,
         substr(e.caller_or_source, 1, instr(e.caller_or_source||':', ':')-1) AS kind,
         substr(e.caller_or_source, instr(e.caller_or_source, ':')+1) AS source,
         e.address_or_path, e.pod_uid, e.pod_name, e.pod_namespace, e.container_id, e.host_pid,
         e.message_or_preview AS text_preview, e.detail_json
  FROM kernel_events e WHERE e.event_kind='carved';

CREATE VIEW IF NOT EXISTS apiserver_audit_events AS
  SELECT id, ts_or_seq AS event_ts, caller_or_source AS source, address_or_path AS pod_ip,
         pod_uid, pod_name, pod_namespace, message_or_preview AS verb, detail_json
  FROM kernel_events WHERE event_kind='apiserver_audit';

CREATE VIEW IF NOT EXISTS code_representations AS
  SELECT c.unit_id,
         json_extract(j.value,'$.representation_id') AS representation_id,
         json_extract(j.value,'$.kind') AS kind,
         json_extract(j.value,'$.producer') AS producer,
         json_extract(j.value,'$.producer_version') AS producer_version,
         json_extract(j.value,'$.status') AS status,
         json_extract(j.value,'$.record_id') AS record_id
  FROM code_units c, json_each(c.representations_json) j;

CREATE VIEW IF NOT EXISTS function_flow_views AS
  SELECT unit_id, flow_json FROM code_units WHERE flow_json IS NOT NULL;

CREATE VIEW IF NOT EXISTS runtime_handles AS
  SELECT item_id AS handle_id, engine, target_id, input_id, sub_kind AS handle_kind,
         source_object_id AS object_id, status, complete, fd_number, laddr, raddr, path, record_id
  FROM runtime_artifacts WHERE item_kind='handle';

CREATE VIEW IF NOT EXISTS target_observations AS
  SELECT target_id, section, engine, record_id, status
  FROM runtime_artifacts WHERE item_kind='target_obs';

CREATE VIEW IF NOT EXISTS runtime_resource_bindings AS
  SELECT binding_id, engine, target_id, process_key, resource_id, fd_number, binding_kind,
         status, confidence, reason, artifact_id, object_id, record_id
  FROM memory_resource_bindings;

CREATE VIEW IF NOT EXISTS memory_resource_objects AS
  SELECT verified_fd_row_id AS fd_row_id, object_id, binding_id
  FROM memory_resource_bindings WHERE verified_fd_row_id IS NOT NULL AND object_id IS NOT NULL;

CREATE VIEW IF NOT EXISTS resource_owners AS
  SELECT target_id AS resource_id, source_id AS process_key, NULL AS host_pid,
         element_index AS fd, NULL AS file_address, record_id AS observation_pointer,
         member_name AS binding_pointer
  FROM evidence_links WHERE relationship='resource_owner';

CREATE VIEW IF NOT EXISTS control_socket_connections AS
  SELECT record_id AS id, node_name, connection_id, detail_file, byte_offset, byte_length
  FROM control_plane_records WHERE record_kind='cs_connection';

CREATE VIEW IF NOT EXISTS control_socket_owners AS
  SELECT connection_id, sub_key AS socket, payload_json AS process_key,
         score_or_pid AS host_pid, pod_uid, pod_name, pod_namespace
  FROM control_plane_records WHERE record_kind='cs_owner';

CREATE VIEW IF NOT EXISTS control_socket_evidence AS
  SELECT record_id AS id, node_name, connection_id, detail_file, byte_offset, byte_length
  FROM control_plane_records WHERE record_kind='cs_evidence';

CREATE VIEW IF NOT EXISTS control_socket_calls AS
  SELECT record_id AS id, node_name, connection_id, detail_file, byte_offset, byte_length
  FROM control_plane_records WHERE record_kind='cs_call';

CREATE VIEW IF NOT EXISTS cri_observations AS
  SELECT record_id AS observation_id,
         substr(sub_key, 1, instr(sub_key, '|')-1) AS method,
         substr(sub_key, instr(sub_key, '|')+1) AS message_type,
         substr(status, 1, instr(status, '|')-1) AS decode_status,
         substr(status, instr(status, '|')+1) AS mapping_status,
         detail_file,
         json_extract(payload_json,'$.json_pointer') AS json_pointer,
         json_extract(payload_json,'$.record_id') AS record_id
  FROM control_plane_records WHERE record_kind='cri_obs';

CREATE VIEW IF NOT EXISTS cri_pod_links AS
  SELECT connection_id AS observation_id, pod_uid, status
  FROM control_plane_records WHERE record_kind='cri_pod_link';

CREATE VIEW IF NOT EXISTS cri_pod_metadata AS
  SELECT connection_id AS observation_id, pod_uid, pod_name, pod_namespace
  FROM control_plane_records WHERE record_kind='cri_pod_meta';

CREATE VIEW IF NOT EXISTS api_usage_records AS
  SELECT record_id AS id, sub_key AS kind, node_name, capture_id, boot_id, payload_json AS payload
  FROM control_plane_records WHERE record_kind='api_usage';

CREATE VIEW IF NOT EXISTS service_account_chains AS
  SELECT CAST(record_id AS INTEGER) AS chain_index, node_name, pod_namespace AS account_namespace,
         sub_key AS service_account, capture_id, payload_json AS record_json
  FROM control_plane_records WHERE record_kind='sa_chain';

CREATE VIEW IF NOT EXISTS workload_image_flows AS
  SELECT CAST(record_id AS INTEGER) AS flow_index, node_name, pod_uid, pod_name,
         payload_json AS record_json
  FROM control_plane_records WHERE record_kind='image_flow';

CREATE VIEW IF NOT EXISTS isolation_scopes AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, detail_file, byte_offset, byte_length
  FROM isolation_records WHERE record_kind='scope';

CREATE VIEW IF NOT EXISTS isolation_tasks AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, detail_file, byte_offset, byte_length
  FROM isolation_records WHERE record_kind='task';

CREATE VIEW IF NOT EXISTS isolation_mounts AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, detail_file, byte_offset, byte_length
  FROM isolation_records WHERE record_kind='mount';

CREATE VIEW IF NOT EXISTS host_accesses AS
  SELECT id, scope_id, node_name, capture_id, boot_id, task_id, process_key, host_tid,
         host_tgid, pod_uid, pod_name, pod_namespace, container_id, detail_file, byte_offset, byte_length
  FROM isolation_records WHERE record_kind='host_access';

CREATE VIEW IF NOT EXISTS indicator_candidates AS
  SELECT i.indicator_evidence_id, i.indicator_kind, i.indicator_value, i.socket_id,
         i.session_id, i.drift_id,
         coalesce((SELECT n.node_name FROM kernel_socket_entries k JOIN capture_nodes n ON n.node_id=k.node_id WHERE k.id=i.socket_id AND k.socket_lifecycle='live' LIMIT 1), s.node_name, d.node_name) AS node_name,
         coalesce(s.pod_uid, d.pod_uid) AS pod_uid,
         coalesce(s.host_pid, d.host_pid) AS host_pid,
         d.path AS file_path, d.recovered_bytes, d.size_bytes,
         CASE WHEN i.drift_id IS NOT NULL THEN CASE WHEN d.recovered_bytes=d.size_bytes THEN 'complete' ELSE 'partial' END END AS hash_coverage
  FROM indicator_evidence i
  LEFT JOIN session_buffers s ON s.scope_key=i.scope_key AND s.session_id=i.session_id
  LEFT JOIN container_drift_files d ON d.scope_key=i.scope_key AND d.drift_id=i.drift_id;
