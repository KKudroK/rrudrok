# rrudrok Schema v12 전체 테이블 카탈로그

v12 결과 파일(`analysis.db`)은 **물리 STRICT 테이블 49개**와 **읽기 전용 호환 뷰 58개**로 구성된다. 단일 노드 DB와 다중 노드 통합 DB가 `node_id`·`scope_key` 복합 키를 사용해 같은 49개 테이블 구조를 그대로 공유하므로, 노드가 늘어나도 `node_local_*` 복제 테이블이 생기지 않는다.

모든 물리 테이블에는 SQLite `STRICT` 규칙이 적용되어 정수·문자열·바이너리(`BLOB`) 열에 다른 자료형 값이 몰래 들어갈 수 없다. 복합 키 조회가 많은 관계·원문 테이블 14개에는 숨은 `rowid`를 없앤 `WITHOUT ROWID` 구조를 적용했다. [원문과 관계의 연결 규칙](memory_inventory.md)

## 테이블 그룹과 연결 구조

```mermaid
flowchart TD
  subgraph G1["1. 실행·수집·증거 팩 (6)"]
    CN["capture_nodes (node_id)"]
    AR["analysis_runs (run_id)"]
    IN["inputs (node_id, input_id)"]
    DG["diagnostics (node_id, id)"]
    RR["record_refs (node_id, record_id)"]
    EP["evidence_packs (pack_path, byte_offset)"]
  end

  subgraph G2["2. 메모리 원문·영역·ELF 노트 (6)"]
    MR["memory_regions (node_id, input_id, region_index)"]
    MG["memory_manifest_gaps (node_id, input_id, manifest_input_id, entry_index)"]
    ME["memory_extents (node_id, input_id, region_index, relative_offset)"]
    EN["elf_notes (node_id, note_id)"]
    EFM["elf_file_mappings (node_id, note_id, ordinal)"]
    ET["elf_threads (node_id, note_id)"]
  end

  subgraph G3["3. 커널 자료형·필드 출처·구조체 (4)"]
    KTL["kernel_type_layouts (node_id, layout_id)"]
    KS["kernel_structures (node_id, type_key, address_be)"]
    KFR["kernel_field_reads (node_id, owner_type, owner_address, member)"]
    KFS["kernel_field_spans (node_id, owner_type, owner_address, member, relative_offset)"]
  end

  subgraph G4["4. 프로세스·FD·소켓·파일·이벤트 (13)"]
    PR["processes (node_id, process_key)"]
    PAC["process_attribution_candidates (node_id, target_id, candidate_key)"]
    KFD["kernel_fds (node_id, id)"]
    KSE["kernel_socket_entries (node_id, id)"]
    SPO["socket_process_owners (node_id, socket_id, owner_key)"]
    KSF["kernel_socket_filters (node_id, socket_id)"]
    KF["kernel_files (node_id, file_id)"]
    KFE["kernel_file_extents (node_id, file_id, file_offset, physical_address)"]
    KT["kernel_threads / kernel_vmas / kernel_net_tables / slab_records / kernel_events"]
  end

  subgraph G5["5. 코드·고루틴·런타임 객체 (6)"]
    CU["code_units / code_ranges"]
    GR["goroutines (node_id, id)"]
    RO["runtime_objects / runtime_roots / runtime_artifacts"]
  end

  subgraph G6["6. 교차 계층 자원·파드·세션·관계 (14)"]
    MRF["memory_resource_files (node_id, fd_row_id)"]
    MRB["memory_resource_bindings (node_id, binding_id)"]
    POD["pod_inventory (scope_key, node_name, pod_uid)"]
    OP["control_plane_records / isolation_records / secret_lineage / secret_sightings / session_buffers / container_drift_files / horizontal_relations / cross_layer_chains / timeline_events / indicator_evidence / evidence_links"]
  end

  AR --> IN
  CN --> IN
  CN --> PR
  CN --> PAC
  IN --> MR --> ME
  IN --> MG
  MR --> EN
  EN --> EFM
  EN --> ET
  KTL --> KS
  KFR --> KFS
  PR --> KFD --> MRF
  RO --> MRB --> MRF
  KSE --> SPO
  KSE --> KSF
  KF --> KFE
  POD -. "pod_uid" .-> PR
  MRF -. "target_type, target_address" .-> KFR
  SPO -. "process_key, fd" .-> PR
```

## 자주 쓰는 정방향·역방향 조회와 인덱스

조회 엔진과 외부 GUI는 아래 경로를 통해 원본 바이트에서 파드·프로세스까지 양방향으로 탐색한다. 실제 4개 수집본의 `EXPLAIN QUERY PLAN` 검사에서 모든 경로가 기본 키 또는 보조 인덱스를 사용했다.

- **정방향(파드 → 프로세스 → Go 객체 → FD → 커널 자원 → 원본 바이트)**:
  1. `pod_inventory` (`PRIMARY KEY(scope_key, node_name, pod_uid)`) → `processes` (`idx_processes_pod(node_id, pod_uid)`)
  2. `processes` → `runtime_objects` / `memory_resource_bindings` (`idx_mrb_object(node_id, object_id)`)
  3. `memory_resource_bindings.verified_fd_row_id` → `memory_resource_files` (`PRIMARY KEY(node_id, fd_row_id)`) → `kernel_fds` (`PRIMARY KEY(node_id, id)`)
  4. `kernel_field_reads` (`PRIMARY KEY(node_id, owner_type, owner_address, member)`) → `kernel_field_spans` (`PRIMARY KEY(..., relative_offset)`) → `memory_regions` (`memory_regions_bounds`) → `memory_extents` (`PRIMARY KEY(node_id, input_id, region_index, relative_offset)`)
- **역방향(소켓/커널 포인터/물리 주소 → 소유 프로세스·파드)**:
  - 소켓·패킷 필터 역추적: `kernel_socket_filters` (`PRIMARY KEY(node_id, socket_id)`) → `socket_process_owners` (`PRIMARY KEY(node_id, socket_id, owner_key)`) → `processes` (`PRIMARY KEY(node_id, process_key)`)
  - 커널 포인터 역추적: `kernel_field_reads` (`kernel_fields_by_target(node_id, target_type, target_address) WHERE target_address IS NOT NULL`)
  - 물리 주소 범위 검색: `memory_regions` (`memory_regions_bounds(node_id, input_id, start_address, end_address)`) → `memory_extents` (`PRIMARY KEY`)

## 1. 실행·수집·증거 팩 (Group 1, 6개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `analysis_runs` | `run_id` | 없음 | 분석 실행 상태(`view_state`), 매니페스트 인덱스, 요약 경로 | `run_id` TEXT, `capture_id` TEXT, `started_at` TEXT, `ended_at` TEXT, `overall_status` TEXT, `boot_id` TEXT, `node_name` TEXT, `kernel_release` TEXT, `view_state` TEXT, `dashboard_view_state` TEXT, `catalog_complete` INTEGER, `cri_index_json` TEXT, `engine_runs_json` TEXT, `artifacts_json` TEXT, `translation_json` TEXT, `post_analysis_hash_verified` INTEGER, `summary_json_path` TEXT |
| `capture_nodes` | `node_id` | 없음 | 노드별 부팅 ID, 수집 시각(`ns`), 정책·원자성 여부 | `node_id` TEXT, `node_name` TEXT, `boot_id` TEXT, `kernel_release` TEXT, `capture_started_utc` TEXT, `capture_finished_utc` TEXT, `capture_started_ns` INTEGER, `capture_ended_ns` INTEGER, `capture_policy` TEXT, `atomic` INTEGER, `poddump_count` INTEGER, `sub_output_dir` TEXT, `policy_summary_json` TEXT |
| `diagnostics` | `node_id`, `id` | `capture_nodes`(node_id->node_id) | 엔진 경고·경계·오류(`entry_kind='diagnostic'|'boundary'|'gap'`) | `node_id` TEXT, `id` INTEGER, `entry_kind` TEXT, `engine_name` TEXT, `severity` TEXT, `code` TEXT, `target_id` TEXT, `address` TEXT, `message` TEXT, `detail_json` TEXT |
| `evidence_packs` | `pack_path`, `byte_offset` | 없음 | 상세 JSON/복구 파일 원본 조각(`raw`/`lz4`, SHA-256) | `pack_path` TEXT, `byte_offset` INTEGER, `encoding` TEXT, `raw_byte_length` INTEGER, `sha256` BLOB, `data` BLOB |
| `inputs` | `node_id`, `input_id` | `analysis_runs`(run_id->run_id); `capture_nodes`(node_id->node_id) | LiME·Core·ISF·manifest 입력 메타, 수집 상태, 인벤토리 상태 | `node_id` TEXT, `input_id` TEXT, `run_id` TEXT, `input_kind` TEXT, `file_path` TEXT, `sha256` TEXT, `size_bytes` INTEGER, `captured_started_at` TEXT, `captured_ended_at` TEXT, `capture_started_ns` INTEGER, `capture_ended_ns` INTEGER, `clock_domain` TEXT, `capture_status` TEXT, `address_space` TEXT, `target_id` TEXT, `inventory_status` TEXT, `inventory_detail` TEXT |
| `record_refs` | `node_id`, `record_id` | `capture_nodes`(node_id->node_id) | 상세 JSON 레코드 위치와 `source_file_offset` 추적 표 | `node_id` TEXT, `record_id` TEXT, `kind` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `path` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER, `source_file_offset` INTEGER, `address_space` TEXT, `address_be` BLOB, `sha256` TEXT, `source_file` TEXT, `source_pointer` TEXT, `schema_version` INTEGER |

## 2. 메모리 원문·영역·ELF 노트 (Group 2, 6개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `elf_file_mappings` | `node_id`, `note_id`, `ordinal` | `elf_notes`(node_id->node_id, note_id->note_id) | Core `NT_FILE` 매핑 구간과 파일 경로 | `node_id` TEXT, `note_id` INTEGER, `ordinal` INTEGER, `descriptor_offset` INTEGER, `start_va` BLOB, `end_va` BLOB, `page_offset` TEXT, `path` BLOB, `path_offset` INTEGER |
| `elf_notes` | `node_id`, `note_id` | `memory_regions`(node_id->node_id, input_id->input_id, segment_index->region_index) | Core `PT_NOTE` 헤더·원문 범위·해석 상태 | `node_id` TEXT, `note_id` INTEGER, `input_id` TEXT, `segment_index` INTEGER, `ordinal` INTEGER, `header_offset` INTEGER, `owner` TEXT, `note_type` INTEGER, `kind` TEXT, `descriptor_offset` INTEGER, `descriptor_size` INTEGER, `decode_state` TEXT, `fields_json` TEXT |
| `elf_threads` | `node_id`, `note_id` | `elf_notes`(node_id->node_id, note_id->note_id) | `NT_PRSTATUS` 스레드별 RIP·RSP 및 레지스터 링크 | `node_id` TEXT, `note_id` INTEGER, `tid` INTEGER, `instruction_va` BLOB, `stack_va` BLOB, `links_json` TEXT |
| `memory_extents` | `node_id`, `input_id`, `region_index`, `relative_offset` | `memory_regions`(node_id->node_id, input_id->input_id, region_index->region_index) | 256 KiB 청크 단위 원본 바이트(`stored`/`zero`/`policy_excluded`/`truncated`) | `node_id` TEXT, `input_id` TEXT, `region_index` INTEGER, `relative_offset` INTEGER, `byte_length` INTEGER, `status` TEXT, `encoding` TEXT, `source_offset` INTEGER, `data` BLOB |
| `memory_manifest_gaps` | `node_id`, `input_id`, `manifest_input_id`, `entry_index` | `inputs`(node_id->node_id, input_id->input_id) | 수집 매니페스트가 기록한 수집 제외·오류 구간 | `node_id` TEXT, `input_id` TEXT, `manifest_input_id` TEXT, `entry_index` INTEGER, `start_address` TEXT, `byte_length` INTEGER, `status` TEXT, `reason` TEXT, `errno` INTEGER |
| `memory_regions` | `node_id`, `input_id`, `region_index` | `inputs`(node_id->node_id, input_id->input_id) | LiME·Core `PT_LOAD`·`PT_NOTE` 주소 구간 지도 | `node_id` TEXT, `input_id` TEXT, `region_index` INTEGER, `start_address` TEXT, `end_address` TEXT, `byte_length` INTEGER, `file_offset` INTEGER, `file_size` INTEGER, `flags` INTEGER, `region_kind` TEXT, `parse_issue` TEXT |

## 3. 커널 자료형·필드 출처·구조체 (Group 3, 4개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `kernel_field_reads` | `node_id`, `owner_type`, `owner_address`, `member` | `capture_nodes`(node_id->node_id) | 구조체 멤버별 읽기 결과·상태(`observed`/`layout_missing` 등)·포인터 대상 | `node_id` TEXT, `owner_type` TEXT, `owner_address` TEXT, `member` TEXT, `status` TEXT, `field_address` TEXT, `bit_offset` INTEGER, `bit_width` INTEGER, `value_kind` TEXT, `value_text` TEXT, `inline_bytes` BLOB, `target_type` TEXT, `target_address` TEXT, `detail` TEXT |
| `kernel_field_spans` | `node_id`, `owner_type`, `owner_address`, `member`, `relative_offset` | `kernel_field_reads`(node_id->node_id, owner_type->owner_type, owner_address->owner_address, member->member) | 각 필드가 나온 물리 주소·LiME `source_offset`·바이트 길이 | `node_id` TEXT, `owner_type` TEXT, `owner_address` TEXT, `member` TEXT, `relative_offset` INTEGER, `physical_address` TEXT, `source_offset` INTEGER, `byte_length` INTEGER |
| `kernel_structures` | `node_id`, `type_key`, `address_be` | `kernel_type_layouts`(node_id->node_id, layout_id->layout_id) | 커널 구조체 인스턴스 원문 바이트(`raw`/`lz4`)와 유효 비트 | `node_id` TEXT, `type_key` TEXT, `address_be` BLOB, `layout_id` INTEGER, `available_bytes` INTEGER, `encoding` TEXT, `instance_bytes` BLOB, `present_bits` BLOB, `source_fragments_json` TEXT |
| `kernel_type_layouts` | `node_id`, `layout_id` | `capture_nodes`(node_id->node_id) | ISF에서 읽어 중복 제거한 커널 구조체 레이아웃 사전 | `node_id` TEXT, `layout_id` INTEGER, `type_key` TEXT, `abi` TEXT, `layout_digest` BLOB, `size_bits` INTEGER, `byte_order` TEXT, `members_json` TEXT |

## 4. 프로세스·VMAs·FD·소켓·커널 이벤트 (Group 4, 13개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `kernel_events` | `node_id`, `event_kind`, `id` | `capture_nodes`(node_id->node_id) | `printk` 커널 로그 및 TTY 버퍼(`event_kind='printk'|'tty'`) | `node_id` TEXT, `event_kind` TEXT, `id` INTEGER, `ts_or_seq` TEXT, `level` INTEGER, `facility` INTEGER, `caller_or_source` TEXT, `address_or_path` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `host_pid` INTEGER, `message_or_preview` TEXT, `detail_json` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_fds` | `node_id`, `id` | `processes`(node_id->node_id, process_key->process_key) | 프로세스별 열린 FD, `file`·`inode`·`sk` 커널 주소 | `node_id` TEXT, `id` INTEGER, `process_key` TEXT, `observed_process_key` TEXT, `host_pid` INTEGER, `fd` INTEGER, `file_address` TEXT, `kind` TEXT, `path` TEXT, `inode_address` TEXT, `inode_number` TEXT, `sk_address` TEXT, `filesystem_magic` INTEGER, `unlinked` INTEGER, `superblock_address` TEXT, `mapping_address` TEXT, `resource_id` TEXT, `resource_kind` TEXT, `detail_file` TEXT, `json_pointer` TEXT, `binding_pointer` TEXT |
| `kernel_file_extents` | `node_id`, `file_id`, `file_offset`, `physical_address` | `kernel_files`(node_id->node_id, file_id->file_id) | 페이지 캐시 파일의 물리 주소·SHA-256 목록 | `node_id` TEXT, `file_id` TEXT, `file_offset` INTEGER, `physical_address` INTEGER, `byte_length` INTEGER, `content_sha256` BLOB, `read_error` TEXT |
| `kernel_files` | `node_id`, `file_id` | `capture_nodes`(node_id->node_id) | `dcache` 파일 및 VFS 잔존 파일(`origin_kind`) | `node_id` TEXT, `file_id` TEXT, `origin_kind` TEXT, `path` TEXT, `inode_address` TEXT, `inode_number` TEXT, `fs_kind` TEXT, `nlink` INTEGER, `unlinked` INTEGER, `is_elf` INTEGER, `size_bytes` INTEGER, `cached_pages` INTEGER, `cached_bytes` INTEGER, `status` TEXT, `preview` TEXT, `record_id` TEXT, `detail_file` TEXT, `line_number` INTEGER, `byte_offset` INTEGER, `byte_length` INTEGER |
| `kernel_net_tables` | `node_id`, `entry_kind`, `id` | `capture_nodes`(node_id->node_id) | `conntrack` 연결 추적표와 ARP 이웃 테이블 | `node_id` TEXT, `entry_kind` TEXT, `id` INTEGER, `address` TEXT, `sock_address` TEXT, `file_address` TEXT, `netns_address` TEXT, `zone` INTEGER, `status_bits` INTEGER, `protocol` TEXT, `src_ip` TEXT, `src_port` INTEGER, `dst_ip` TEXT, `dst_port` INTEGER, `reply_src_ip` TEXT, `reply_src_port` INTEGER, `reply_dst_ip` TEXT, `reply_dst_port` INTEGER, `mac_address` TEXT, `nud_state` TEXT, `interface_name` TEXT, `net_device_address` TEXT, `owner_pids_json` TEXT, `peer_sk_addresses_json` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_socket_entries` | `node_id`, `id` | `capture_nodes`(node_id->node_id) | 활성 소켓(`live`)과 `TIME_WAIT` 소켓, 큐·시퀀스·페이로드 요약 (`kernel_sockets` 뷰는 `live`만 노출) | `node_id` TEXT, `id` INTEGER, `socket_lifecycle` TEXT, `sock_address` TEXT, `file_address` TEXT, `inode_number` TEXT, `netns_address` TEXT, `netns_inum` INTEGER, `family` TEXT, `protocol` TEXT, `state` TEXT, `src_ip` TEXT, `src_port` INTEGER, `dst_ip` TEXT, `dst_port` INTEGER, `unix_path` TEXT, `owner_pids_json` TEXT, `receive_unread_bytes` INTEGER, `send_not_sent_bytes` INTEGER, `send_unacknowledged_bytes` INTEGER, `peer_receive_window_bytes` INTEGER, `queued_bytes` INTEGER, `copied_seq` INTEGER, `rcv_nxt` INTEGER, `write_seq` INTEGER, `snd_nxt` INTEGER, `snd_una` INTEGER, `snd_wnd` INTEGER, `packets_out` INTEGER, `tw_substate` INTEGER, `payload_recovered_bytes` INTEGER, `payload_status` TEXT, `payload_preview_utf8` TEXT, `payload_preview_hex` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_socket_filters` | `node_id`, `socket_id` | `kernel_socket_entries`(node_id->node_id, socket_id->id) | 소켓 `sk_filter` → `bpf_prog` → `sock_fprog_kern` 원본 cBPF 바이트코드·SHA-256·해석 한계 | `node_id` TEXT, `socket_id` INTEGER, `sock_address` TEXT, `sk_filter_status` TEXT, `filter_presence` TEXT, `sk_filter_address` TEXT, `bpf_prog_address` TEXT, `filter_kind` TEXT, `prog_type` INTEGER, `prog_id` INTEGER, `prog_tag_hex` TEXT, `jited` INTEGER, `jited_len` INTEGER, `converted_insn_len` INTEGER, `orig_fprog_address` TEXT, `orig_insn_len` INTEGER, `orig_filter_address` TEXT, `orig_bytecode_byte_len` INTEGER, `orig_bytecode_pa` TEXT, `orig_bytecode_source_offset` INTEGER, `orig_bytecode_hex` TEXT, `orig_bytecode_sha256` TEXT, `bytecode_status` TEXT, `decoded_summary` TEXT, `owner_count` INTEGER, `primary_process_key` TEXT, `primary_host_pid` INTEGER, `primary_fd` INTEGER, `primary_pod_uid` TEXT, `interpretation_limit` TEXT |
| `kernel_threads` | `node_id`, `id` | `processes`(node_id->node_id, process_key->process_key) | 커널 `task_struct` 스레드, 시스템 콜·스택 포인터·실행 경로 | `node_id` TEXT, `id` INTEGER, `process_key` TEXT, `tid` INTEGER, `task_address` TEXT, `comm` TEXT, `rip` TEXT, `rsp` TEXT, `rbp` TEXT, `syscall_name` TEXT, `syscall_status` TEXT, `vma_path` TEXT, `vma_perms` TEXT, `is_anonymous_exec` INTEGER, `exe_path` TEXT, `exe_unlinked` INTEGER, `backing_status` TEXT, `target_fd` INTEGER, `target_file_address` TEXT, `syscall_buffers_json` TEXT, `source` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_vmas` | `node_id`, `id` | `processes`(node_id->node_id, process_key->process_key) | 프로세스 VMA 맵과 코드 이상(`anomaly_kind`) 통합 기록 | `node_id` TEXT, `id` INTEGER, `process_key` TEXT, `host_pid` INTEGER, `start_va` TEXT, `end_va` TEXT, `flags` INTEGER, `perms` TEXT, `file_path` TEXT, `inode_address` TEXT, `unlinked` INTEGER, `is_anon_exec` INTEGER, `file_path_basis` TEXT, `file_path_error` TEXT, `anomaly_kind` TEXT, `pod_uid` TEXT, `comm` TEXT, `modified_pages` INTEGER, `anomaly_preview_hex` TEXT, `anomaly_detail_json` TEXT |
| `process_attribution_candidates` | `node_id`, `target_id`, `candidate_key` | `capture_nodes`(node_id->node_id) | Core와 커널 프로세스 대조 후보 및 PID 재사용 판정(`matched_verified_ticks`/`ambiguous_pid_reuse` 등) | `node_id` TEXT, `target_id` TEXT, `candidate_key` TEXT, `host_pid` INTEGER, `core_starttime_ticks` INTEGER, `kernel_process_key` TEXT, `kernel_starttime_ticks` INTEGER, `task_address` TEXT, `candidate_status` TEXT, `basis` TEXT |
| `processes` | `node_id`, `process_key` | `capture_nodes`(node_id->node_id) | 확정 프로세스 목록, 파드/컨테이너 매핑, 런타임 버전(`starttime_ticks` 기반 키) | `node_id` TEXT, `process_key` TEXT, `target_id` TEXT, `task_address` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `ppid` INTEGER, `comm` TEXT, `starttime_ticks` INTEGER, `pod_name` TEXT, `pod_namespace` TEXT, `pod_uid` TEXT, `container_id` TEXT, `container_name` TEXT, `cgroup_path` TEXT, `core_input_id` TEXT, `match_status` TEXT, `attribution_basis` TEXT, `runtime_family` TEXT, `runtime_version` TEXT, `runtime_kind` TEXT, `sections_json` TEXT, `detail_file` TEXT, `json_pointer` TEXT, `node_name` TEXT |
| `slab_records` | `node_id`, `slab_kind`, `object_address` | `capture_nodes`(node_id->node_id) | 종료 프로세스(`dead_task`)와 네임스페이스 프록시(`nsproxy`) 슬랩 객체 | `node_id` TEXT, `slab_kind` TEXT, `object_address` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `comm` TEXT, `state` TEXT, `exit_code` INTEGER, `start_boottime_ns` INTEGER, `parent_comm` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `container_id` TEXT, `cgroup_path` TEXT, `spoofed_kthread` INTEGER, `nodename` TEXT, `netns_inum` INTEGER, `mntns_inum` INTEGER, `status` TEXT, `fields_or_owners_json` TEXT |
| `socket_process_owners` | `node_id`, `socket_id`, `owner_key` | `kernel_socket_entries`(node_id->node_id, socket_id->id) | 1:N 소켓 소유자 테이블(`exclusive`/`shared_socket`/`pid_candidate_only`) | `node_id` TEXT, `socket_id` INTEGER, `owner_key` TEXT, `sock_address` TEXT, `process_key` TEXT, `host_pid` INTEGER, `starttime_ticks` INTEGER, `fd` INTEGER, `fd_row_id` INTEGER, `file_address` TEXT, `pod_uid` TEXT, `ownership_kind` TEXT, `ownership_status` TEXT, `basis` TEXT |

## 5. 코드·런타임·고루틴 (Group 5, 6개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `code_ranges` | `node_id`, `unit_id`, `ordinal` | `code_units`(node_id->node_id, unit_id->unit_id) | 함수별 주소 구간(`BLOB` 시작·끝 주소) | `node_id` TEXT, `unit_id` TEXT, `ordinal` INTEGER, `address_space` TEXT, `start_addr` BLOB, `end_addr` BLOB |
| `code_units` | `node_id`, `unit_id` | `capture_nodes`(node_id->node_id) | 복원된 함수 단위, 역어셈블/의사코드, 호출 흐름 JSON | `node_id` TEXT, `unit_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `module_id` TEXT, `name` TEXT, `kind` TEXT, `record_id` TEXT, `source_file` TEXT, `source_line` INTEGER, `dialect` TEXT, `representations_json` TEXT, `flow_json` TEXT |
| `goroutines` | `node_id`, `id` | `capture_nodes`(node_id->node_id) | Go 고루틴 ID(`goid`), 상태, `top_pc`, 스택 `[stack_lo, stack_hi)` | `node_id` TEXT, `id` INTEGER, `target_id` TEXT, `goid` TEXT, `g_address` TEXT, `atomicstatus` INTEGER, `status_label` TEXT, `waitreason` TEXT, `top_func_name` TEXT, `top_pc` TEXT, `stack_lo` TEXT, `stack_hi` TEXT, `frame_count` INTEGER, `detail_file` TEXT, `json_pointer` TEXT |
| `runtime_artifacts` | `node_id`, `item_kind`, `item_id` | `capture_nodes`(node_id->node_id) | 런타임 핸들, 대상 관찰 요약, 섹션 상태 통합 | `node_id` TEXT, `item_kind` TEXT, `item_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `sub_kind` TEXT, `section` TEXT, `source_object_id` TEXT, `status` TEXT, `value_summary` TEXT, `complete` INTEGER, `fd_number` INTEGER, `laddr` TEXT, `raddr` TEXT, `path` TEXT, `url` TEXT, `method` TEXT, `record_id` TEXT |
| `runtime_objects` | `node_id`, `object_id` | `capture_nodes`(node_id->node_id) | Go `abi.Type`으로 해석한 힙/스택/전역 객체 | `node_id` TEXT, `object_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `address` BLOB, `type_name` TEXT, `object_kind` TEXT, `status` TEXT, `record_id` TEXT |
| `runtime_roots` | `node_id`, `root_id` | `capture_nodes`(node_id->node_id) | 고루틴 스택 프레임과 전역 섹션 루트 포인터 | `node_id` TEXT, `root_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `kind` TEXT, `goroutine_address` TEXT, `frame_index` INTEGER, `slot_address` BLOB, `value_address` BLOB, `func_name` TEXT, `raw_pc` BLOB, `argp` BLOB, `frame_identity` TEXT, `status` TEXT, `record_id` TEXT, `root_kind` TEXT, `symbol_name` TEXT, `section_name` TEXT, `target_object_id` TEXT, `type_name` TEXT, `detail_json` TEXT |

## 6. 교차 계층 자원·파드·격리·비밀·세션·관계 (Group 6, 14개)

| 테이블 | 기본 키 | 외래 키 | 주요 역할 | 전체 열 |
|---|---|---|---|---|
| `container_drift_files` | `scope_key`, `drift_id` | 없음 | 파일리스 실행(`memfd`), 삭제 후 잔존 파일, 복호화 상태 | `scope_key` TEXT, `drift_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `host_pid` INTEGER, `comm` TEXT, `drift_kind` TEXT, `backing_source` TEXT, `path` TEXT, `file_id` TEXT, `inode_address` TEXT, `unlinked` INTEGER, `is_executable` INTEGER, `elf_classification` TEXT, `size_bytes` INTEGER, `recovered_bytes` INTEGER, `sha256` TEXT, `reconstructed_unit_count` INTEGER, `preview_text` TEXT, `basis_json` TEXT, `decrypted_status` TEXT, `decrypted_preview_utf8` TEXT, `decrypted_preview_hex` TEXT, `decrypted_basis_json` TEXT |
| `control_plane_records` | `scope_key`, `record_kind`, `record_id` | 없음 | CRI·제어 소켓·API 사용·SA 체인·이미지 흐름 정규화 기록 | `scope_key` TEXT, `record_kind` TEXT, `record_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `connection_id` TEXT, `sub_key` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `target_uid` TEXT, `status` TEXT, `score_or_pid` INTEGER, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER, `payload_json` TEXT |
| `cross_layer_chains` | `scope_key`, `chain_id` | 없음 | 런타임 액터 → FD → 소켓/파일 → 피어 교차 계층 연쇄 | `scope_key` TEXT, `chain_id` TEXT, `scope` TEXT, `chain_kind` TEXT, `src_node` TEXT, `src_pod_uid` TEXT, `src_pod_name` TEXT, `src_pod_state` TEXT, `src_pid` INTEGER, `src_comm` TEXT, `src_runtime_actor` TEXT, `src_fd` INTEGER, `src_endpoint` TEXT, `service_vip` TEXT, `dst_node` TEXT, `dst_pod_uid` TEXT, `dst_pod_name` TEXT, `dst_pod_state` TEXT, `dst_pid` INTEGER, `dst_comm` TEXT, `dst_runtime_actor` TEXT, `dst_fd` INTEGER, `dst_endpoint` TEXT, `data_artifacts_json` TEXT, `correlation_ids_json` TEXT, `payload_summary` TEXT, `confidence` TEXT, `basis_json` TEXT |
| `evidence_links` | `node_id`, `link_id` | `capture_nodes`(node_id->node_id) | 런타임 객체·코드·자원 사이 참조 간선(`relationship`) | `node_id` TEXT, `link_id` TEXT, `engine` TEXT, `source_id` TEXT, `target_id` TEXT, `relationship` TEXT, `status` TEXT, `record_id` TEXT, `member_name` TEXT, `element_index` INTEGER |
| `horizontal_relations` | `scope_key`, `relation_id` | 없음 | 파드·노드 간 통신 관계, Service VIP·시퀀스 근거 | `scope_key` TEXT, `relation_id` TEXT, `relation_kind` TEXT, `tier` TEXT, `src_node` TEXT, `src_pod_uid` TEXT, `src_pod_name` TEXT, `src_pid` INTEGER, `src_endpoint` TEXT, `dst_node` TEXT, `dst_pod_uid` TEXT, `dst_pod_name` TEXT, `dst_pid` INTEGER, `dst_endpoint` TEXT, `service_vip` TEXT, `observed_clock_domain` TEXT, `observed_at` TEXT, `confidence` TEXT, `basis_json` TEXT, `flow_category` TEXT |
| `indicator_evidence` | `scope_key`, `indicator_evidence_id` | 없음 | IP·도메인·URL·SHA-256 지표 근거 연결 | `scope_key` TEXT, `indicator_evidence_id` INTEGER, `indicator_kind` TEXT, `indicator_value` TEXT, `socket_id` INTEGER, `session_id` TEXT, `drift_id` TEXT |
| `isolation_records` | `scope_key`, `record_kind`, `id` | 없음 | 태스크 격리(`scope`/`task`/`mount`/`host_access`) 기록 | `scope_key` TEXT, `record_kind` TEXT, `id` TEXT, `scope_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `task_id` TEXT, `process_key` TEXT, `host_tid` INTEGER, `host_tgid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `memory_resource_bindings` | `node_id`, `binding_id` | `processes`(node_id->node_id, process_key->process_key); `capture_nodes`(node_id->node_id) | Go 객체/핸들과 실제 커널 `fd_row_id` 바인딩(`confidence`/`reason`) | `node_id` TEXT, `binding_id` TEXT, `verified_fd_row_id` INTEGER, `engine` TEXT, `target_id` TEXT, `process_key` TEXT, `resource_id` TEXT, `fd_number` INTEGER, `binding_kind` TEXT, `status` TEXT, `confidence` TEXT, `reason` TEXT, `artifact_id` TEXT, `object_id` TEXT, `record_id` TEXT |
| `memory_resource_files` | `node_id`, `fd_row_id` | `inputs`(node_id->node_id, input_id->input_id); `kernel_fds`(node_id->node_id, fd_row_id->id) | Core FD → 커널 `file`/`private_data`(`pipe_inode_info`/`eventfd_ctx`) 및 Core–LiME 수집 시차 | `node_id` TEXT, `fd_row_id` INTEGER, `input_id` TEXT, `fd_number` INTEGER, `file_key` TEXT, `resource_id` TEXT, `status` TEXT, `target_type` TEXT, `target_address` TEXT, `f_op_symbol` TEXT, `core_started_ns` INTEGER, `core_ended_ns` INTEGER, `lime_started_ns` INTEGER, `lime_ended_ns` INTEGER, `capture_time_relation` TEXT, `capture_skew_ns` INTEGER |
| `pod_inventory` | `scope_key`, `node_name`, `pod_uid` | 없음 | 파드 상태, 네임스페이스, 레플리카 차이, 요약 JSON(`dossier_json`) | `scope_key` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `pod_ip` TEXT, `state` TEXT, `sandbox_status` TEXT, `pause_pid` INTEGER, `netns_inum` INTEGER, `mntns_inum` INTEGER, `live_proc_count` INTEGER, `dead_slab_count` INTEGER, `target_dump_count` INTEGER, `death_cause` TEXT, `confidence` TEXT, `basis_json` TEXT, `workload_stem` TEXT, `anomaly_score` INTEGER, `diff_profile_json` TEXT, `dossier_json` TEXT |
| `secret_lineage` | `scope_key`, `secret_id` | 없음 | 시크릿·SA JWT 메타데이터 및 최초 출처 파드 | `scope_key` TEXT, `secret_id` TEXT, `secret_kind` TEXT, `key_or_label` TEXT, `sha256_prefix` TEXT, `raw_value` TEXT, `jwt_issuer` TEXT, `jwt_namespace` TEXT, `jwt_service_account` TEXT, `jwt_pod_name` TEXT, `jwt_pod_uid` TEXT, `jwt_exp` INTEGER, `origin_node` TEXT, `origin_pod_uid` TEXT, `origin_pod_name` TEXT, `origin_source` TEXT, `sighting_count` INTEGER, `cross_pod_spread` INTEGER, `cross_node_spread` INTEGER, `basis_json` TEXT |
| `secret_sightings` | `scope_key`, `id` | `secret_lineage`(scope_key->scope_key, secret_id->secret_id) | 시크릿이 발견된 프로세스·위치·문맥 미리보기 | `scope_key` TEXT, `id` INTEGER, `secret_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `host_pid` INTEGER, `comm` TEXT, `location_kind` TEXT, `address_or_path` TEXT, `is_origin_pod` INTEGER, `context_preview` TEXT |
| `session_buffers` | `scope_key`, `session_id` | 없음 | 복호화된 TLS/AEAD·평문 HTTP/gRPC/CRI 세션 버퍼 | `scope_key` TEXT, `session_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `process_key` TEXT, `target_id` TEXT, `host_pid` INTEGER, `comm` TEXT, `protocol` TEXT, `direction` TEXT, `source_kind` TEXT, `fd` INTEGER, `sock_address` TEXT, `local_endpoint` TEXT, `remote_endpoint` TEXT, `peer_node` TEXT, `peer_pod_uid` TEXT, `peer_pod_name` TEXT, `method_or_status` TEXT, `path_or_uri` TEXT, `host_header` TEXT, `correlation_ids_json` TEXT, `byte_length` INTEGER, `address_or_offset` TEXT, `preview_utf8` TEXT, `preview_hex` TEXT, `basis_json` TEXT |
| `timeline_events` | `scope_key`, `id` | 없음 | 시계 도메인(`KERN_BOOT_NS`/`CAPTURE_UTC`/`UNKNOWN_TIME`)별 타임라인 | `scope_key` TEXT, `id` INTEGER, `clock_domain` TEXT, `timestamp_raw` TEXT, `timestamp_display` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `kind` TEXT, `visibility_scope` TEXT, `summary` TEXT, `time_basis` TEXT |

## 호환용 읽기 전용 뷰 (Permanent Views, 58개)

v12는 기존 조회 코드와 `kkudrok_GUI`(`main`)를 수정하지 않고 읽을 수 있도록 58개 영구 뷰를 DB에 함께 만든다. 예를 들어 `kernel_sockets` 뷰는 `kernel_socket_entries`에서 `socket_lifecycle='live'` 행만 걸러내어 `TIME_WAIT` 행의 `NULL protocol`이 기존 리더와 충돌하지 않게 한다.

| 뷰 | 열 목록 |
|---|---|
| `api_usage_records` | `id`, `kind`, `node_name`, `capture_id`, `boot_id`, `payload` |
| `apiserver_audit_events` | `id`, `event_ts`, `source`, `pod_ip`, `pod_uid`, `pod_name`, `pod_namespace`, `verb`, `detail_json` |
| `artifacts` | `path`, `kind`, `sha256`, `size_bytes` |
| `blob_refs` | `blob_id`, `engine`, `input_id`, `path`, `byte_offset`, `byte_length`, `source_file_offset`, `address_space`, `address`, `sha256` |
| `cached_file_extents` | `file_id`, `file_offset`, `physical_address`, `byte_length`, `content_sha256`, `read_error` |
| `capabilities` | `engine`, `feature`, `target_id`, `status`, `completeness`, `record_id` |
| `carved_artifacts` | `id`, `node_name`, `kind`, `source`, `address_or_path`, `pod_uid`, `pod_name`, `pod_namespace`, `container_id`, `host_pid`, `text_preview`, `detail_json` |
| `code_representations` | `unit_id`, `representation_id`, `kind`, `producer`, `producer_version`, `status`, `record_id` |
| `control_socket_calls` | `id`, `node_name`, `connection_id`, `detail_file`, `byte_offset`, `byte_length` |
| `control_socket_connections` | `id`, `node_name`, `connection_id`, `detail_file`, `byte_offset`, `byte_length` |
| `control_socket_evidence` | `id`, `node_name`, `connection_id`, `detail_file`, `byte_offset`, `byte_length` |
| `control_socket_owners` | `connection_id`, `socket`, `process_key`, `host_pid`, `pod_uid`, `pod_name`, `pod_namespace` |
| `cri_observations` | `observation_id`, `method`, `message_type`, `decode_status`, `mapping_status`, `detail_file`, `json_pointer`, `record_id` |
| `cri_pod_links` | `observation_id`, `pod_uid`, `status` |
| `cri_pod_metadata` | `observation_id`, `pod_uid`, `pod_name`, `pod_namespace` |
| `elf_note_fields` | `note_id`, `descriptor_offset`, `name`, `encoding`, `value`, `byte_length` |
| `elf_note_segments` | `input_id`, `segment_index`, `file_offset`, `declared_size`, `stored_size`, `parse_issue` |
| `elf_thread_code` | `note_id`, `unit_id`, `range_ordinal` |
| `elf_thread_files` | `note_id`, `register_name`, `mapping_note_id`, `mapping_ordinal` |
| `elf_thread_go_stacks` | `note_id`, `goroutine_id` |
| `elf_thread_positions` | `note_id`, `tid`, `instruction_va`, `stack_va` |
| `engine_runs` | `engine_name`, `run_id`, `status`, `started_at`, `ended_at`, `error_count`, `warning_count`, `detail_manifest_json` |
| `evidence_pack_chunks` | `pack_path`, `byte_offset`, `data` |
| `file_records` | `file_id`, `record_id` |
| `function_flow_views` | `unit_id`, `flow_json` |
| `host_accesses` | `id`, `scope_id`, `node_name`, `capture_id`, `boot_id`, `task_id`, `process_key`, `host_tid`, `host_tgid`, `pod_uid`, `pod_name`, `pod_namespace`, `container_id`, `detail_file`, `byte_offset`, `byte_length` |
| `indicator_candidates` | `indicator_evidence_id`, `indicator_kind`, `indicator_value`, `socket_id`, `session_id`, `drift_id`, `node_name`, `pod_uid`, `host_pid`, `file_path`, `recovered_bytes`, `size_bytes`, `hash_coverage` |
| `isolation_mounts` | `id`, `scope_id`, `node_name`, `capture_id`, `boot_id`, `task_id`, `process_key`, `host_tid`, `host_tgid`, `pod_uid`, `pod_name`, `pod_namespace`, `container_id`, `detail_file`, `byte_offset`, `byte_length` |
| `isolation_scopes` | `id`, `scope_id`, `node_name`, `capture_id`, `boot_id`, `task_id`, `process_key`, `host_tid`, `host_tgid`, `pod_uid`, `pod_name`, `pod_namespace`, `container_id`, `detail_file`, `byte_offset`, `byte_length` |
| `isolation_tasks` | `id`, `scope_id`, `node_name`, `capture_id`, `boot_id`, `task_id`, `process_key`, `host_tid`, `host_tgid`, `pod_uid`, `pod_name`, `pod_namespace`, `container_id`, `detail_file`, `byte_offset`, `byte_length` |
| `kernel_arp_neighbors` | `id`, `neighbour_address`, `ip_address`, `mac_address`, `nud_state`, `interface`, `net_device_address`, `detail_file`, `json_pointer` |
| `kernel_code_anomalies` | `id`, `node_name`, `process_key`, `host_pid`, `pod_uid`, `comm`, `kind`, `vma_start`, `vma_end`, `perms`, `backing_path`, `modified_pages`, `preview_hex`, `detail_json` |
| `kernel_conntrack` | `id`, `ct_address`, `sock_address`, `file_address`, `netns_address`, `zone`, `status_bits`, `protocol`, `orig_src_ip`, `orig_src_port`, `orig_dst_ip`, `orig_dst_port`, `reply_src_ip`, `reply_src_port`, `reply_dst_ip`, `reply_dst_port`, `owner_pids_json`, `peer_sk_addresses_json`, `detail_file`, `json_pointer` |
| `kernel_files_dcache` | `file_id`, `path`, `inode_address`, `inode_number`, `size_bytes`, `cached_pages`, `cached_bytes`, `status`, `detail_file`, `line_number`, `byte_offset`, `byte_length` |
| `kernel_socket_states` | `sock_address`, `host_pid`, `fd`, `receive_unread_bytes`, `send_not_sent_bytes`, `send_unacknowledged_bytes`, `peer_receive_window_bytes`, `queued_bytes`, `copied_seq`, `rcv_nxt`, `write_seq`, `snd_nxt`, `snd_una`, `snd_wnd`, `packets_out`, `payload_recovered_bytes`, `payload_status`, `payload_preview_utf8`, `payload_preview_hex`, `detail_file`, `json_pointer` |
| `kernel_sockets` | `id`, `sock_address`, `file_address`, `inode_number`, `netns_inum`, `family`, `protocol`, `state`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `unix_path`, `owner_pids_json`, `detail_file`, `json_pointer` |
| `kernel_syscall_buffers` | `id`, `process_key`, `tid`, `fd`, `current_file_address`, `argument`, `role`, `buffer_va`, `requested_bytes`, `recovered_bytes`, `source`, `preview_utf8`, `preview_hex`, `detail_file`, `json_pointer` |
| `kernel_thread_activities` | `process_key`, `tid`, `syscall_name`, `syscall_status`, `saved_rip`, `saved_rsp`, `vma_path`, `is_anonymous_exec`, `exe_path`, `exe_unlinked`, `backing_status`, `target_fd`, `target_file_address` |
| `kernel_timewait_sockets` | `id`, `sk_address`, `netns_address`, `netns_inum`, `family`, `state`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `tw_substate`, `tw_rcv_nxt`, `tw_snd_nxt`, `detail_file`, `json_pointer` |
| `kernel_tty_buffers` | `id`, `node_name`, `tty_address`, `tty_name`, `driver_name`, `index_num`, `pgrp_pid`, `session_pid`, `pod_uid`, `owner_pids_json`, `source`, `read_buf_utf8`, `echo_buf_utf8`, `flip_active_utf8`, `flip_free_residual_utf8`, `recovered_bytes` |
| `memory_resource_objects` | `fd_row_id`, `object_id`, `binding_id` |
| `memory_sources` | `input_id`, `address_space`, `target_id`, `inventory_status`, `detail` |
| `pod_comparisons` | `baseline_node`, `baseline_pod_uid`, `target_node`, `target_pod_uid`, `comparison_json` |
| `pod_diff_profiles` | `node_name`, `pod_uid`, `workload_stem`, `anomaly_score`, `profile_json` |
| `pod_dossiers` | `node_name`, `pod_uid`, `dossier_json` |
| `printk_events` | `id`, `seq`, `ts_nsec`, `level`, `facility`, `caller`, `message`, `detail_file`, `json_pointer` |
| `process_sections` | `process_key`, `section`, `engine`, `record_id`, `status` |
| `resource_owners` | `resource_id`, `process_key`, `host_pid`, `fd`, `file_address`, `observation_pointer`, `binding_pointer` |
| `runtime_handles` | `handle_id`, `engine`, `target_id`, `input_id`, `handle_kind`, `object_id`, `status`, `complete`, `fd_number`, `laddr`, `raddr`, `path`, `record_id` |
| `runtime_resource_bindings` | `binding_id`, `engine`, `target_id`, `process_key`, `resource_id`, `fd_number`, `binding_kind`, `status`, `confidence`, `reason`, `artifact_id`, `object_id`, `record_id` |
| `service_account_chains` | `chain_index`, `node_name`, `account_namespace`, `service_account`, `capture_id`, `record_json` |
| `slab_dead_tasks` | `node_name`, `task_address`, `host_pid`, `host_tgid`, `comm`, `state`, `exit_code`, `start_boottime_ns`, `parent_comm`, `pod_uid`, `pod_name`, `container_id`, `cgroup_path`, `spoofed_kthread`, `fields_json` |
| `slab_namespaces` | `node_name`, `nsproxy_address`, `nodename`, `netns_inum`, `mntns_inum`, `status`, `live_owners_json` |
| `socket_owners` | `sock_address`, `host_pid`, `process_key`, `fd`, `pod_uid`, `ownership_kind`, `ownership_status` |
| `storage_state` | `key`, `value` |
| `target_observations` | `target_id`, `section`, `engine`, `record_id`, `status` |
| `vfs_residual_files` | `node_name`, `path`, `inode_address`, `inode_number`, `fs_kind`, `nlink`, `unlinked`, `is_elf`, `size_bytes`, `cached_pages`, `vfs_state`, `preview` |
| `workload_image_flows` | `flow_index`, `node_name`, `pod_uid`, `pod_name`, `record_json` |
