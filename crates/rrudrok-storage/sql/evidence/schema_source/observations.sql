-- Populated at build time from the dedicated observation tables.
CREATE TABLE fact_kind (kind TEXT NOT NULL PRIMARY KEY) STRICT;
CREATE TABLE fact_set (
    fact_set_id INTEGER PRIMARY KEY,
    generation_key TEXT NOT NULL,
    engine_manifest TEXT NOT NULL CHECK (json_valid(engine_manifest)),
    config_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('building','ready','failed')),
    input_mode TEXT NOT NULL CHECK(input_mode IN ('native','partial','legacy','validation')),
    failure_reason TEXT,
    CHECK ((state='failed')=(failure_reason IS NOT NULL) AND (failure_reason IS NULL OR length(trim(failure_reason))>0))
) STRICT;
CREATE UNIQUE INDEX fact_live_key ON fact_set(generation_key) WHERE state<>'failed';
CREATE TABLE fact_capture (
    fact_set_id INTEGER NOT NULL REFERENCES fact_set,
    capture_id INTEGER NOT NULL REFERENCES capture,
    PRIMARY KEY (fact_set_id,capture_id)
) STRICT;
-- A scope can describe a failed read even if it yielded zero objects.
CREATE TABLE fact_input (
    fact_set_id INTEGER NOT NULL, capture_id INTEGER NOT NULL, input_id INTEGER NOT NULL,
    PRIMARY KEY(fact_set_id,capture_id,input_id),
    FOREIGN KEY(fact_set_id,capture_id) REFERENCES fact_capture,
    FOREIGN KEY(capture_id,input_id) REFERENCES source_input(capture_id,input_id)
) STRICT;
CREATE TABLE core_binding (
    fact_set_id INTEGER NOT NULL, capture_id INTEGER NOT NULL,
    core_input INTEGER NOT NULL, pod_manifest INTEGER NOT NULL, target_key TEXT NOT NULL,
    PRIMARY KEY(fact_set_id,capture_id,core_input),
    FOREIGN KEY(fact_set_id,capture_id,core_input) REFERENCES fact_input,
    FOREIGN KEY(fact_set_id,capture_id,pod_manifest) REFERENCES fact_input
) STRICT;
CREATE TABLE read_coverage (
    coverage_id INTEGER PRIMARY KEY,
    fact_set_id INTEGER NOT NULL, capture_id INTEGER NOT NULL,
    subject_key TEXT NOT NULL, family TEXT NOT NULL, scope_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('complete','partial','not_collected','unsupported','read_error','parse_error','budget_skipped','unknown')),
    reason TEXT, attempted INTEGER CHECK (attempted >= 0), recovered INTEGER CHECK (recovered >= 0),
    count_unit TEXT, budget_json TEXT CHECK (json_valid(budget_json)),
    CHECK ((attempted IS NULL AND recovered IS NULL) OR length(coalesce(count_unit,''))>0),
    CHECK (attempted IS NULL OR recovered IS NULL OR recovered<=attempted),
    UNIQUE (fact_set_id,capture_id,subject_key,family,scope_key),
    UNIQUE (fact_set_id,capture_id,coverage_id),
    FOREIGN KEY (fact_set_id,capture_id) REFERENCES fact_capture
) STRICT;
CREATE TABLE fact (
    fact_id INTEGER PRIMARY KEY,
    fact_set_id INTEGER NOT NULL, capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL REFERENCES fact_kind,
    natural_key TEXT NOT NULL,
    primary_span INTEGER NOT NULL, coverage_id INTEGER NOT NULL,
    certainty TEXT NOT NULL CHECK (certainty IN ('observed','candidate','legacy_summary')),
    decoder TEXT NOT NULL, decoder_version TEXT NOT NULL,
    time_value INTEGER, clock_id TEXT, time_unit TEXT,
    detail_json TEXT CHECK (json_valid(detail_json)),
    CHECK ((time_value IS NULL AND clock_id IS NULL AND time_unit IS NULL)
        OR (time_value IS NOT NULL AND clock_id IS NOT NULL AND time_unit IN ('ns','us','ms','s','ticks') AND time_unit IS NOT NULL)),
    UNIQUE (fact_set_id,capture_id,kind,natural_key),
    UNIQUE (fact_id,kind), UNIQUE (fact_set_id,fact_id), UNIQUE (fact_id,capture_id),
    FOREIGN KEY (capture_id,primary_span) REFERENCES source_span(capture_id,span_id),
    FOREIGN KEY (fact_set_id,capture_id,coverage_id) REFERENCES read_coverage(fact_set_id,capture_id,coverage_id)
) STRICT;
CREATE TABLE fact_proof (
    fact_id INTEGER NOT NULL, capture_id INTEGER NOT NULL, span_id INTEGER NOT NULL,
    role TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    PRIMARY KEY (fact_id,role,ordinal),
    FOREIGN KEY (fact_id,capture_id) REFERENCES fact(fact_id,capture_id),
    FOREIGN KEY (capture_id,span_id) REFERENCES source_span(capture_id,span_id)
) STRICT;
CREATE TABLE field_gap (
    fact_id INTEGER NOT NULL REFERENCES fact, field_path TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('not_collected','unsupported','read_error','parse_error','budget_skipped','not_applicable','unknown')),
    detail TEXT, PRIMARY KEY (fact_id,field_path)
) STRICT;
-- A large decoded record or original excerpt can use the same immutable pack store.
CREATE TABLE fact_payload (
    fact_id INTEGER NOT NULL REFERENCES fact, role TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK (ordinal>=0),
    format TEXT NOT NULL, format_version TEXT NOT NULL, digest BLOB NOT NULL REFERENCES stored_blob,
    PRIMARY KEY (fact_id,role,ordinal)
) STRICT;
CREATE INDEX fact_by_scope ON fact(fact_set_id,capture_id,kind,fact_id);
CREATE INDEX fact_by_proof ON fact_proof(span_id,fact_id);
CREATE INDEX fact_by_time ON fact(fact_set_id,capture_id,clock_id,time_unit,time_value);

CREATE TABLE task_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'task' CHECK (kind='task'),
    pid INTEGER NOT NULL CHECK (pid >= 0), tid INTEGER, ppid INTEGER, start_ticks INTEGER CHECK (start_ticks >= 0),
    task_addr BLOB CHECK (length(task_addr)=8), comm TEXT, exe_path TEXT, cgroup_path TEXT, container_id TEXT, pod_uid TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE core_task_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'core_task' CHECK (kind='core_task'),
    target_key TEXT NOT NULL, pid INTEGER, start_ticks INTEGER, pod_uid TEXT, container_id TEXT, runtime_name TEXT, runtime_version TEXT, arch TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE fd_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'fd' CHECK (kind='fd'),
    process_ref TEXT NOT NULL, fd INTEGER NOT NULL CHECK (fd >= 0), file_addr BLOB CHECK (length(file_addr)=8),
    inode_addr BLOB CHECK (length(inode_addr)=8), socket_addr BLOB CHECK (length(socket_addr)=8), path TEXT, unlinked INTEGER CHECK (unlinked IN (0,1)),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE file_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'file' CHECK (kind='file'),
    inode_addr BLOB CHECK (length(inode_addr)=8), inode_no TEXT, mount_ref TEXT, path TEXT,
    size_bytes INTEGER CHECK (size_bytes >= 0), link_count INTEGER CHECK (link_count >= 0), file_addr BLOB CHECK (length(file_addr)=8),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE socket_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'socket' CHECK (kind='socket'),
    socket_addr BLOB CHECK (length(socket_addr)=8), netns_ref TEXT, family TEXT, protocol TEXT,
    state TEXT, local_addr TEXT, local_port INTEGER CHECK (local_port BETWEEN 0 AND 65535),
    remote_addr TEXT, remote_port INTEGER CHECK (remote_port BETWEEN 0 AND 65535),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE byte_extent_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'byte_extent' CHECK (kind='byte_extent'),
    owner_ref TEXT NOT NULL, stream_kind TEXT NOT NULL, direction TEXT, logical_offset INTEGER CHECK (logical_offset>=0),
    seq_no INTEGER, observed_length INTEGER NOT NULL CHECK (observed_length>0), buffer_ref TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE task_state_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'task_state' CHECK (kind='task_state'),
    task_ref TEXT NOT NULL, state_family TEXT NOT NULL, member TEXT NOT NULL, value_ref TEXT,
    uid INTEGER, euid INTEGER, gid INTEGER, mnt_ref TEXT, root_mnt_ref TEXT, root_dentry_ref TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE code_unit_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'code_unit' CHECK (kind='code_unit'),
    target_ref TEXT NOT NULL, module_ref TEXT, symbol TEXT, unit_kind TEXT NOT NULL, address_space TEXT,
    start_be BLOB CHECK (length(start_be)=8), end_exclusive_be BLOB CHECK (length(end_exclusive_be)=8),
    CHECK (end_exclusive_be IS NULL OR start_be IS NULL OR end_exclusive_be>start_be),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE runtime_unit_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'runtime_unit' CHECK (kind='runtime_unit'),
    target_ref TEXT NOT NULL, runtime_name TEXT NOT NULL, unit_ref TEXT NOT NULL, unit_kind TEXT NOT NULL, state TEXT, current_func TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE stack_frame_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'stack_frame' CHECK (kind='stack_frame'),
    target_ref TEXT NOT NULL, unit_ref TEXT NOT NULL, frame_no INTEGER NOT NULL CHECK (frame_no>=0), pc_be BLOB CHECK (length(pc_be)=8), symbol TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE object_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'object' CHECK (kind='object'),
    target_ref TEXT NOT NULL, address_space TEXT NOT NULL, address_be BLOB NOT NULL CHECK (length(address_be)=8), type_name TEXT, object_kind TEXT NOT NULL,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE reference_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'reference' CHECK (kind='reference'),
    target_ref TEXT NOT NULL, origin_ref TEXT NOT NULL, member_path TEXT NOT NULL, ref_kind TEXT NOT NULL,
    slot_be BLOB CHECK (length(slot_be)=8), value_be BLOB CHECK (length(value_be)=8), fd_value INTEGER CHECK (fd_value>=0),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE pod_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'pod' CHECK (kind='pod'),
    source_kind TEXT NOT NULL, object_kind TEXT NOT NULL, object_uid TEXT, namespace TEXT, object_name TEXT, container_id TEXT, image_ref TEXT, pod_ip TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE api_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'api' CHECK (kind='api'),
    audit_id TEXT, stage TEXT, verb TEXT, request_uri TEXT, api_group TEXT, resource TEXT, subresource TEXT,
    namespace TEXT, object_name TEXT, object_uid TEXT, authenticated_user TEXT, effective_user TEXT, bound_pod_uid TEXT, response_code INTEGER CHECK (response_code BETWEEN 100 AND 599),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE message_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'message' CHECK (kind='message'),
    process_ref TEXT, channel_ref TEXT, protocol TEXT NOT NULL, direction TEXT, message_type TEXT NOT NULL,
    request_id TEXT, job_ref TEXT, method TEXT, uri TEXT, status_code INTEGER,
    result_json TEXT CHECK (json_valid(result_json)), error_json TEXT CHECK (json_valid(error_json)),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE auth_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'auth' CHECK (kind='auth'),
    source_ref TEXT NOT NULL, event_kind TEXT NOT NULL, account_ref TEXT, account_uid TEXT, service TEXT,
    peer_ip TEXT, credential_ref TEXT, success INTEGER CHECK (success IN (0,1)),
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE secret_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'secret' CHECK (kind='secret'),
    holder_ref TEXT, occurrence_kind TEXT NOT NULL, field_path TEXT, fingerprint BLOB, token_ref TEXT, subject TEXT, bound_pod_uid TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE image_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'image' CHECK (kind='image'),
    source_kind TEXT NOT NULL, image_ref TEXT, digest_role TEXT, digest TEXT, container_id TEXT, repo TEXT, request_id TEXT, status_code INTEGER,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE system_event_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'system_event' CHECK (kind='system_event'),
    source_kind TEXT NOT NULL, event_kind TEXT NOT NULL, event_ref TEXT, actor_ref TEXT, object_ref TEXT,
    operation TEXT, result TEXT, sequence_no TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE network_sample_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'network_sample' CHECK (kind='network_sample'),
    source_ref TEXT NOT NULL, interface_ref TEXT, sample_kind TEXT NOT NULL, sequence_no INTEGER,
    speed_bps TEXT, octets TEXT, drops TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;
CREATE TABLE memory_range_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'memory_range' CHECK (kind='memory_range'),
    owner_ref TEXT NOT NULL, address_space TEXT NOT NULL, start_be BLOB NOT NULL CHECK (length(start_be)=8),
    byte_length INTEGER NOT NULL CHECK (byte_length>0), range_kind TEXT NOT NULL, permissions TEXT, backing_ref TEXT,
    FOREIGN KEY (fact_id,kind) REFERENCES fact(fact_id,kind)
) STRICT;

-- One verified type layout and its named members, shared by all instances in a capture.
CREATE TABLE type_layout (
    layout_id INTEGER PRIMARY KEY, capture_id INTEGER NOT NULL, input_id INTEGER NOT NULL,
    format TEXT NOT NULL, type_key TEXT NOT NULL, abi TEXT NOT NULL,
    layout_digest BLOB NOT NULL CHECK(length(layout_digest)=32),
    size_bits INTEGER CHECK(size_bits>=0), byte_order TEXT NOT NULL CHECK(byte_order IN ('little','big')),
    UNIQUE(capture_id,input_id,format,type_key,abi,layout_digest), UNIQUE(capture_id,layout_id),
    FOREIGN KEY(capture_id,input_id) REFERENCES source_input(capture_id,input_id)
) STRICT;
CREATE TABLE layout_member (
    layout_id INTEGER NOT NULL REFERENCES type_layout, member_key TEXT NOT NULL,
    type_name TEXT NOT NULL, bit_offset INTEGER CHECK(bit_offset>=0), bit_width INTEGER CHECK(bit_width>=0),
    PRIMARY KEY(layout_id,member_key)
) STRICT;
CREATE TRIGGER bound_layout_member BEFORE INSERT ON layout_member
WHEN EXISTS (SELECT 1 FROM type_layout t WHERE t.layout_id=NEW.layout_id AND t.size_bits IS NOT NULL
             AND (NEW.bit_offset>t.size_bits OR NEW.bit_width>t.size_bits-NEW.bit_offset))
BEGIN SELECT RAISE(ABORT,'member outside fixed layout'); END;
CREATE TABLE structure_obs (
    fact_id INTEGER PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'structure' CHECK(kind='structure'),
    capture_id INTEGER NOT NULL, layout_id INTEGER NOT NULL, address_space TEXT NOT NULL,
    owner_key TEXT NOT NULL, address_be BLOB NOT NULL CHECK(length(address_be)=8),
    UNIQUE(fact_id,capture_id,layout_id),
    FOREIGN KEY(fact_id,kind) REFERENCES fact(fact_id,kind),
    FOREIGN KEY(fact_id,capture_id) REFERENCES fact(fact_id,capture_id),
    FOREIGN KEY(capture_id,layout_id) REFERENCES type_layout(capture_id,layout_id)
) STRICT;
-- A repeated member has a separate path per array element. Missing bytes carry a reason.
CREATE TABLE decoded_structure_fields (
    fact_id INTEGER PRIMARY KEY REFERENCES structure_obs(fact_id),
    available_bytes INTEGER NOT NULL CHECK(available_bytes>=0),
    source_fragments_json TEXT NOT NULL CHECK(json_type(source_fragments_json)='array'),
    field_values_json TEXT NOT NULL CHECK(json_type(field_values_json)='object')
) STRICT;

CREATE TABLE member_value (
    fact_id INTEGER NOT NULL, capture_id INTEGER NOT NULL, layout_id INTEGER NOT NULL,
    member_key TEXT NOT NULL, element_path TEXT NOT NULL DEFAULT '',
    encoding TEXT NOT NULL CHECK(encoding IN ('json','u64be','address_be','bytes','pack','unavailable')),
    json_value TEXT CHECK(json_valid(json_value)), binary_value BLOB, digest BLOB REFERENCES stored_blob,
    missing_reason TEXT CHECK(missing_reason IN ('not_collected','unsupported','read_error','parse_error','budget_skipped','not_applicable','unknown')),
    span_id INTEGER,
    CHECK ((json_value IS NOT NULL)+(binary_value IS NOT NULL)+(digest IS NOT NULL)+(missing_reason IS NOT NULL)=1),
    CHECK (CASE encoding WHEN 'json' THEN json_value IS NOT NULL WHEN 'pack' THEN digest IS NOT NULL
           WHEN 'unavailable' THEN missing_reason IS NOT NULL WHEN 'bytes' THEN binary_value IS NOT NULL
           ELSE binary_value IS NOT NULL AND length(binary_value)=8 END),
    CHECK (encoding='unavailable' OR span_id IS NOT NULL),
    PRIMARY KEY(fact_id,member_key,element_path),
    FOREIGN KEY(fact_id,capture_id,layout_id) REFERENCES structure_obs(fact_id,capture_id,layout_id),
    FOREIGN KEY(layout_id,member_key) REFERENCES layout_member,
    FOREIGN KEY(capture_id,span_id) REFERENCES source_span(capture_id,span_id)
) STRICT;
CREATE INDEX structure_address ON structure_obs(capture_id,address_space,owner_key,address_be,layout_id);
CREATE INDEX structure_layout ON structure_obs(layout_id);
CREATE INDEX member_span ON member_value(span_id);
CREATE INDEX primary_fact_span ON fact(primary_span);
-- Position in the recovered logical stream. Physical pieces are recorded separately.
CREATE TABLE record_position (
    fact_id INTEGER PRIMARY KEY REFERENCES fact, stream_key TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset>=0), byte_length INTEGER NOT NULL CHECK(byte_length>0)
) STRICT;
CREATE INDEX position_by_stream ON record_position(stream_key,byte_offset,fact_id);

CREATE INDEX fd_lookup ON fd_obs(process_ref,fd);
CREATE INDEX task_lookup ON task_obs(pid,start_ticks);
CREATE INDEX sock_lookup ON socket_obs(socket_addr,netns_ref);
CREATE INDEX object_lookup ON object_obs(target_ref,address_space,address_be,type_name);
CREATE INDEX api_lookup ON api_obs(audit_id,stage);
CREATE INDEX pod_lookup ON pod_obs(object_uid);
CREATE INDEX message_lookup ON message_obs(channel_ref,protocol,request_id);
CREATE INDEX auth_lookup ON auth_obs(service,peer_ip,account_ref);
CREATE INDEX secret_lookup ON secret_obs(fingerprint);
