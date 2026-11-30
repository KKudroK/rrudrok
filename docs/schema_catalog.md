# 실제 DB의 전체 테이블과 열

단일 노드 v11 결과 파일에서 읽은 표 143개다. 각 행에는 한 표의 전체 열을 저장 순서대로 적었다. 기본 키는 한 행을 구별하는 열이며, 여러 개면 묶어서 사용한다. 별도 기본 키가 없는 일반 표는 SQLite의 행 번호를 쓸 수 있다. 여러 노드를 합친 DB는 노드별 표 이름을 추가로 구분한다. 노드별 조회는 CLI의 `--node` 또는 Reader를 사용한다. [값과 관계가 연결되는 방법](memory_inventory.md)

## 실행·수집·출처

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `analysis_runs` | `run_id` | `run_id` TEXT, `started_at` TEXT, `ended_at` TEXT, `overall_status` TEXT, `boot_id` TEXT, `node_name` TEXT, `kernel_release` TEXT, `translation_json` TEXT, `post_analysis_hash_verified` INTEGER, `summary_json_path` TEXT |
| `artifacts` | `path` | `path` TEXT, `kind` TEXT, `sha256` TEXT, `size_bytes` INTEGER |
| `blob_refs` | `blob_id` | `blob_id` TEXT, `engine` TEXT, `input_id` TEXT, `address_space` TEXT, `address` BLOB, `source_file_offset` INTEGER, `path` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER, `sha256` TEXT |
| `capabilities` | `engine`, `feature`, `target_id` | `engine` TEXT, `feature` TEXT, `target_id` TEXT, `status` TEXT, `record_id` TEXT, `completeness` TEXT |
| `capture` | `capture_id` | `capture_id` INTEGER, `case_slot` INTEGER, `capture_key` TEXT, `node_key` TEXT, `boot_id` TEXT, `started_utc` TEXT, `ended_utc` TEXT |
| `capture_nodes` | `node_id` | `node_id` TEXT, `node_name` TEXT, `boot_id` TEXT, `kernel_release` TEXT, `capture_started_utc` TEXT, `capture_finished_utc` TEXT, `capture_policy` TEXT, `atomic` INTEGER, `poddump_count` INTEGER, `sub_output_dir` TEXT, `policy_summary_json` TEXT |
| `case_info` | `singleton` | `singleton` INTEGER, `case_key` TEXT, `design_version` INTEGER |
| `diagnostics` | `id` | `id` INTEGER, `engine_name` TEXT, `severity` TEXT, `code` TEXT, `target_id` TEXT, `address` TEXT, `message` TEXT, `detail_json` TEXT |
| `engine_runs` | `engine_name` | `engine_name` TEXT, `run_id` TEXT, `status` TEXT, `started_at` TEXT, `ended_at` TEXT, `error_count` INTEGER, `warning_count` INTEGER, `detail_manifest_json` TEXT |
| `evidence_links` | `link_id` | `link_id` TEXT, `engine` TEXT, `source_id` TEXT, `target_id` TEXT, `relationship` TEXT, `status` TEXT, `record_id` TEXT, `member_name` TEXT, `element_index` INTEGER |
| `evidence_pack_chunks` | `pack_path`, `byte_offset` | `pack_path` TEXT, `byte_offset` INTEGER, `data` BLOB |
| `inputs` | `input_id` | `input_id` TEXT, `run_id` TEXT, `input_kind` TEXT, `file_path` TEXT, `sha256` TEXT, `size_bytes` INTEGER, `captured_started_at` TEXT, `captured_ended_at` TEXT, `capture_status` TEXT |
| `node_reader_tables` | `node_id`, `table_name` | `node_id` TEXT, `table_name` TEXT, `column_names_json` TEXT, `source_schema_version` INTEGER |
| `published` | `slot` | `slot` INTEGER, `relation_set_id` INTEGER, `fact_set_id` INTEGER |
| `read_coverage` | `coverage_id` | `coverage_id` INTEGER, `fact_set_id` INTEGER, `capture_id` INTEGER, `subject_key` TEXT, `family` TEXT, `scope_key` TEXT, `state` TEXT, `reason` TEXT, `attempted` INTEGER, `recovered` INTEGER, `count_unit` TEXT, `budget_json` TEXT |
| `record_position` | `fact_id` | `fact_id` INTEGER, `stream_key` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `record_refs` | `record_id` | `record_id` TEXT, `kind` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `path` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER, `sha256` TEXT, `source_file` TEXT, `source_pointer` TEXT, `schema_version` INTEGER |
| `source_input` | `input_id` | `input_id` INTEGER, `capture_id` INTEGER, `input_key` TEXT, `role` TEXT, `relative_locator` TEXT, `byte_size` INTEGER, `sha256` BLOB, `availability` TEXT, `started_utc` TEXT, `ended_utc` TEXT |
| `source_span` | `span_id` | `span_id` INTEGER, `capture_id` INTEGER, `input_id` INTEGER, `span_key` TEXT, `form` TEXT, `file_offset` INTEGER, `byte_length` INTEGER, `record_locator` TEXT, `address_space` TEXT, `address_be` BLOB |
| `span_piece` | `span_id`, `relative_offset` | `span_id` INTEGER, `relative_offset` INTEGER, `digest` BLOB, `blob_offset` INTEGER, `byte_length` INTEGER |
| `storage_state` | `key` | `key` TEXT, `value` TEXT |
| `stored_blob` | `digest` | `digest` BLOB, `pack_path` TEXT, `pack_offset` INTEGER, `byte_length` INTEGER |

## 원문·주소·자료형

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `core_binding` | `fact_set_id`, `capture_id`, `core_input` | `fact_set_id` INTEGER, `capture_id` INTEGER, `core_input` INTEGER, `pod_manifest` INTEGER, `target_key` TEXT |
| `decoded_structure_fields` | `fact_id` | `fact_id` INTEGER, `available_bytes` INTEGER, `source_fragments_json` TEXT, `field_values_json` TEXT |
| `field_gap` | `fact_id`, `field_path` | `fact_id` INTEGER, `field_path` TEXT, `reason` TEXT, `detail` TEXT |
| `kernel_field_reads` | `owner_type`, `owner_address`, `member` | `owner_type` TEXT, `owner_address` TEXT, `member` TEXT, `status` TEXT, `field_address` TEXT, `bit_offset` INTEGER, `bit_width` INTEGER, `value_kind` TEXT, `value_text` TEXT, `inline_bytes` BLOB, `target_type` TEXT, `target_address` TEXT, `detail` TEXT |
| `kernel_field_spans` | `owner_type`, `owner_address`, `member`, `relative_offset` | `owner_type` TEXT, `owner_address` TEXT, `member` TEXT, `relative_offset` INTEGER, `physical_address` TEXT, `source_offset` INTEGER, `byte_length` INTEGER |
| `layout_member` | `layout_id`, `member_key` | `layout_id` INTEGER, `member_key` TEXT, `type_name` TEXT, `bit_offset` INTEGER, `bit_width` INTEGER |
| `member_value` | `fact_id`, `member_key`, `element_path` | `fact_id` INTEGER, `capture_id` INTEGER, `layout_id` INTEGER, `member_key` TEXT, `element_path` TEXT, `encoding` TEXT, `json_value` TEXT, `binary_value` BLOB, `digest` BLOB, `missing_reason` TEXT, `span_id` INTEGER |
| `memory_extents` | `input_id`, `region_index`, `relative_offset` | `input_id` TEXT, `region_index` INTEGER, `relative_offset` INTEGER, `byte_length` INTEGER, `status` TEXT, `source_offset` INTEGER, `data` BLOB |
| `memory_manifest_gaps` | `input_id`, `manifest_input_id`, `entry_index` | `input_id` TEXT, `manifest_input_id` TEXT, `entry_index` INTEGER, `start_address` TEXT, `byte_length` INTEGER, `status` TEXT, `reason` TEXT, `errno` INTEGER |
| `memory_reads` | `id` | `id` INTEGER, `input_id` TEXT, `address_space` TEXT, `address` TEXT, `length` INTEGER, `status` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `memory_regions` | `input_id`, `region_index` | `input_id` TEXT, `region_index` INTEGER, `start_address` TEXT, `byte_length` INTEGER, `file_offset` INTEGER, `file_size` INTEGER, `flags` INTEGER, `region_kind` TEXT |
| `memory_sources` | `input_id` | `input_id` TEXT, `address_space` TEXT, `target_id` TEXT, `inventory_status` TEXT, `detail` TEXT |
| `type_layout` | `layout_id` | `layout_id` INTEGER, `capture_id` INTEGER, `input_id` INTEGER, `format` TEXT, `type_key` TEXT, `abi` TEXT, `layout_digest` BLOB, `size_bits` INTEGER, `byte_order` TEXT |

## 프로세스·런타임·함수

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `code_ranges` | `unit_id`, `ordinal` | `unit_id` TEXT, `ordinal` INTEGER, `address_space` TEXT, `start_addr` BLOB, `end_addr` BLOB |
| `code_representations` | `representation_id` | `representation_id` TEXT, `unit_id` TEXT, `kind` TEXT, `producer` TEXT, `producer_version` TEXT, `status` TEXT, `record_id` TEXT |
| `code_units` | `unit_id` | `unit_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `module_id` TEXT, `name` TEXT, `kind` TEXT, `record_id` TEXT, `source_file` TEXT, `source_line` INTEGER, `dialect` TEXT |
| `function_flow_views` | `unit_id` | `unit_id` TEXT, `flow_json` TEXT |
| `goroutines` | `id` | `id` INTEGER, `target_id` TEXT, `goid` TEXT, `g_address` TEXT, `atomicstatus` INTEGER, `status_label` TEXT, `waitreason` TEXT, `top_func_name` TEXT, `top_pc` TEXT, `stack_lo` TEXT, `stack_hi` TEXT, `frame_count` INTEGER, `detail_file` TEXT, `json_pointer` TEXT |
| `process_sections` | `process_key`, `section`, `engine` | `process_key` TEXT, `section` TEXT, `engine` TEXT, `record_id` TEXT, `status` TEXT |
| `processes` | `process_key` | `process_key` TEXT, `target_id` TEXT, `task_address` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `ppid` INTEGER, `comm` TEXT, `starttime_ticks` INTEGER, `pod_name` TEXT, `pod_namespace` TEXT, `pod_uid` TEXT, `container_id` TEXT, `container_name` TEXT, `cgroup_path` TEXT, `core_input_id` TEXT, `match_status` TEXT, `runtime_family` TEXT, `runtime_version` TEXT, `detail_file` TEXT, `json_pointer` TEXT, `node_name` TEXT, `runtime_kind` TEXT |
| `runtime_artifacts` | `artifact_id` | `artifact_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `artifact_kind` TEXT, `source_object_id` TEXT, `status` TEXT, `value_summary` TEXT, `complete` INTEGER, `fd_number` INTEGER, `laddr` TEXT, `raddr` TEXT, `path` TEXT, `url` TEXT, `method` TEXT, `record_id` TEXT |
| `runtime_handles` | `handle_id` | `handle_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `handle_kind` TEXT, `fd_number` INTEGER, `path` TEXT, `laddr` TEXT, `raddr` TEXT, `status` TEXT, `complete` INTEGER, `object_id` TEXT, `record_id` TEXT |
| `runtime_objects` | `object_id` | `object_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `address` BLOB, `type_name` TEXT, `object_kind` TEXT, `status` TEXT, `record_id` TEXT |
| `runtime_roots` | `root_id` | `root_id` TEXT, `engine` TEXT, `target_id` TEXT, `input_id` TEXT, `kind` TEXT, `goroutine_address` TEXT, `frame_index` INTEGER, `slot_address` BLOB, `value_address` BLOB, `func_name` TEXT, `raw_pc` BLOB, `argp` BLOB, `frame_identity` TEXT, `status` TEXT, `record_id` TEXT, `root_kind` TEXT, `symbol_name` TEXT, `section_name` TEXT, `target_object_id` TEXT, `type_name` TEXT, `detail_json` TEXT |
| `target_observations` | `target_id`, `section`, `engine`, `record_id` | `target_id` TEXT, `section` TEXT, `engine` TEXT, `record_id` TEXT, `status` TEXT |

## Core 기록과 CPU 위치

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `elf_file_mappings` | `note_id`, `ordinal` | `note_id` INTEGER, `ordinal` INTEGER, `descriptor_offset` INTEGER, `start_va` BLOB, `end_va` BLOB, `page_offset` TEXT, `path` BLOB, `path_offset` INTEGER |
| `elf_note_chunks` | `input_id`, `segment_index`, `relative_offset` | `input_id` TEXT, `segment_index` INTEGER, `relative_offset` INTEGER, `data` BLOB |
| `elf_note_fields` | `note_id`, `descriptor_offset` | `note_id` INTEGER, `descriptor_offset` INTEGER, `name` TEXT, `encoding` TEXT, `value` TEXT, `byte_length` INTEGER |
| `elf_note_segments` | `input_id`, `segment_index` | `input_id` TEXT, `segment_index` INTEGER, `file_offset` INTEGER, `declared_size` INTEGER, `stored_size` INTEGER, `parse_issue` TEXT |
| `elf_notes` | `note_id` | `note_id` INTEGER, `input_id` TEXT, `segment_index` INTEGER, `ordinal` INTEGER, `header_offset` INTEGER, `owner` TEXT, `note_type` INTEGER, `kind` TEXT, `descriptor_offset` INTEGER, `descriptor_size` INTEGER, `decode_state` TEXT |
| `elf_thread_code` | `note_id`, `unit_id`, `range_ordinal` | `note_id` INTEGER, `unit_id` TEXT, `range_ordinal` INTEGER |
| `elf_thread_files` | `note_id`, `register_name`, `mapping_note_id`, `mapping_ordinal` | `note_id` INTEGER, `register_name` TEXT, `mapping_note_id` INTEGER, `mapping_ordinal` INTEGER |
| `elf_thread_go_stacks` | `note_id`, `goroutine_id` | `note_id` INTEGER, `goroutine_id` INTEGER |
| `elf_thread_positions` | `note_id` | `note_id` INTEGER, `tid` INTEGER, `instruction_va` BLOB, `stack_va` BLOB |

## 커널 자원·파일·네트워크

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `cached_file_extents` | `file_id`, `file_offset`, `physical_address` | `file_id` TEXT, `file_offset` INTEGER, `physical_address` INTEGER, `byte_length` INTEGER, `content_sha256` BLOB, `read_error` TEXT |
| `carved_artifacts` | `id` | `id` INTEGER, `node_name` TEXT, `kind` TEXT, `source` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `host_pid` INTEGER, `address_or_path` TEXT, `text_preview` TEXT, `detail_json` TEXT |
| `file_records` | `file_id` | `file_id` TEXT, `record_id` TEXT |
| `kernel_arp_neighbors` | `id` | `id` INTEGER, `neighbour_address` TEXT, `ip_address` TEXT, `mac_address` TEXT, `nud_state` TEXT, `interface` TEXT, `net_device_address` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_code_anomalies` | `id` | `id` INTEGER, `node_name` TEXT, `process_key` TEXT, `host_pid` INTEGER, `comm` TEXT, `pod_uid` TEXT, `kind` TEXT, `vma_start` TEXT, `vma_end` TEXT, `perms` TEXT, `backing_path` TEXT, `modified_pages` INTEGER, `preview_hex` TEXT, `detail_json` TEXT |
| `kernel_conntrack` | `id` | `id` INTEGER, `sock_address` TEXT, `file_address` TEXT, `ct_address` TEXT, `netns_address` TEXT, `zone` INTEGER, `status_bits` INTEGER, `protocol` TEXT, `orig_src_ip` TEXT, `orig_src_port` INTEGER, `orig_dst_ip` TEXT, `orig_dst_port` INTEGER, `reply_src_ip` TEXT, `reply_src_port` INTEGER, `reply_dst_ip` TEXT, `reply_dst_port` INTEGER, `owner_pids_json` TEXT, `peer_sk_addresses_json` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_fds` | `id` | `id` INTEGER, `process_key` TEXT, `host_pid` INTEGER, `fd` INTEGER, `file_address` TEXT, `kind` TEXT, `path` TEXT, `inode_address` TEXT, `inode_number` TEXT, `sk_address` TEXT, `detail_file` TEXT, `json_pointer` TEXT, `binding_pointer` TEXT, `filesystem_magic` INTEGER, `unlinked` INTEGER, `superblock_address` TEXT, `mapping_address` TEXT, `observed_process_key` TEXT |
| `kernel_files_dcache` | `file_id` | `file_id` TEXT, `path` TEXT, `inode_address` TEXT, `inode_number` TEXT, `size_bytes` INTEGER, `cached_pages` INTEGER, `cached_bytes` INTEGER, `status` TEXT, `detail_file` TEXT, `line_number` INTEGER, `byte_offset` INTEGER, `byte_length` INTEGER |
| `kernel_socket_states` | `id` | `id` INTEGER, `sock_address` TEXT, `file_address` TEXT, `protocol` TEXT, `state` TEXT, `netns_inum` INTEGER, `src_ip` TEXT, `src_port` INTEGER, `dst_ip` TEXT, `dst_port` INTEGER, `receive_unread_bytes` INTEGER, `send_not_sent_bytes` INTEGER, `send_unacknowledged_bytes` INTEGER, `peer_receive_window_bytes` INTEGER, `queued_bytes` INTEGER, `copied_seq` INTEGER, `rcv_nxt` INTEGER, `write_seq` INTEGER, `snd_nxt` INTEGER, `snd_una` INTEGER, `snd_wnd` INTEGER, `packets_out` INTEGER, `payload_recovered_bytes` INTEGER, `payload_status` TEXT, `payload_preview_utf8` TEXT, `payload_preview_hex` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_sockets` | `id` | `id` INTEGER, `sock_address` TEXT, `file_address` TEXT, `inode_number` TEXT, `netns_inum` INTEGER, `family` TEXT, `protocol` TEXT, `state` TEXT, `src_ip` TEXT, `src_port` INTEGER, `dst_ip` TEXT, `dst_port` INTEGER, `unix_path` TEXT, `owner_pids_json` TEXT, `detail_file` TEXT, `json_pointer` TEXT, `capture_node_id` TEXT |
| `kernel_syscall_buffers` | `id` | `id` INTEGER, `process_key` TEXT, `tid` INTEGER, `fd` INTEGER, `current_file_address` TEXT, `argument` TEXT, `role` TEXT, `buffer_va` TEXT, `requested_bytes` INTEGER, `recovered_bytes` INTEGER, `source` TEXT, `preview_utf8` TEXT, `preview_hex` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_thread_activities` | `id` | `id` INTEGER, `process_key` TEXT, `tid` INTEGER, `task_address` TEXT, `syscall_name` TEXT, `syscall_status` TEXT, `saved_rip` TEXT, `saved_rsp` TEXT, `vma_path` TEXT, `vma_perms` TEXT, `is_anonymous_exec` INTEGER, `exe_path` TEXT, `exe_unlinked` INTEGER, `backing_status` TEXT, `target_fd` INTEGER, `target_file_address` TEXT, `source` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_threads` | `id` | `id` INTEGER, `process_key` TEXT, `tid` INTEGER, `task_address` TEXT, `comm` TEXT, `rip` TEXT, `rsp` TEXT, `rbp` TEXT, `source` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_timewait_sockets` | `id` | `id` INTEGER, `sk_address` TEXT, `family` TEXT, `state` TEXT, `src_ip` TEXT, `src_port` INTEGER, `dst_ip` TEXT, `dst_port` INTEGER, `netns_address` TEXT, `netns_inum` INTEGER, `tw_substate` INTEGER, `tw_rcv_nxt` INTEGER, `tw_snd_nxt` INTEGER, `detail_file` TEXT, `json_pointer` TEXT |
| `kernel_tty_buffers` | `id` | `id` INTEGER, `node_name` TEXT, `tty_address` TEXT, `tty_name` TEXT, `driver_name` TEXT, `index_num` INTEGER, `pgrp_pid` INTEGER, `session_pid` INTEGER, `owner_pids_json` TEXT, `pod_uid` TEXT, `source` TEXT, `read_buf_utf8` TEXT, `echo_buf_utf8` TEXT, `flip_active_utf8` TEXT, `flip_free_residual_utf8` TEXT, `recovered_bytes` INTEGER |
| `kernel_vmas` | `id` | `id` INTEGER, `node_name` TEXT, `process_key` TEXT, `host_pid` INTEGER, `start_va` TEXT, `end_va` TEXT, `flags` INTEGER, `perms` TEXT, `file_path` TEXT, `inode_address` TEXT, `unlinked` INTEGER, `is_anon_exec` INTEGER, `file_path_basis` TEXT, `file_path_error` TEXT |
| `printk_events` | `id` | `id` INTEGER, `seq` TEXT, `ts_nsec` TEXT, `level` INTEGER, `facility` INTEGER, `caller` TEXT, `message` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `recovered_content` | `sha256` | `sha256` BLOB, `content_bytes` BLOB |
| `resources` | `resource_id` | `resource_id` TEXT, `engine` TEXT, `kind` TEXT, `label` TEXT, `file_address` TEXT, `inode_address` TEXT, `sock_address` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `slab_dead_tasks` | `node_name`, `task_address` | `node_name` TEXT, `task_address` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `comm` TEXT, `state` TEXT, `exit_code` INTEGER, `start_boottime_ns` INTEGER, `parent_comm` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `container_id` TEXT, `cgroup_path` TEXT, `spoofed_kthread` INTEGER, `fields_json` TEXT |
| `slab_namespaces` | `node_name`, `nsproxy_address` | `node_name` TEXT, `nsproxy_address` TEXT, `nodename` TEXT, `netns_inum` INTEGER, `mntns_inum` INTEGER, `status` TEXT, `live_owners_json` TEXT |
| `vfs_residual_files` | `node_name`, `inode_address` | `node_name` TEXT, `inode_address` TEXT, `inode_number` TEXT, `fs_kind` TEXT, `path` TEXT, `nlink` INTEGER, `unlinked` INTEGER, `size_bytes` INTEGER, `cached_pages` INTEGER, `is_elf` INTEGER, `vfs_state` TEXT, `preview` TEXT |

## 소유·통신·파드 조사

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `api_usage_records` | `id` | `id` TEXT, `kind` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `payload` TEXT |
| `container_drift_files` | `drift_id` | `drift_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `host_pid` INTEGER, `comm` TEXT, `drift_kind` TEXT, `backing_source` TEXT, `path` TEXT, `file_id` TEXT, `inode_address` TEXT, `unlinked` INTEGER, `is_executable` INTEGER, `elf_classification` TEXT, `size_bytes` INTEGER, `recovered_bytes` INTEGER, `sha256` TEXT, `reconstructed_unit_count` INTEGER, `preview_text` TEXT, `basis_json` TEXT, `decrypted_status` TEXT, `decrypted_preview_utf8` TEXT, `decrypted_preview_hex` TEXT, `decrypted_basis_json` TEXT |
| `control_socket_calls` | `id` | `id` TEXT, `connection_id` TEXT, `node_name` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `control_socket_connections` | `id` | `id` TEXT, `connection_id` TEXT, `node_name` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `control_socket_evidence` | `id` | `id` TEXT, `connection_id` TEXT, `node_name` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `control_socket_owners` | `connection_id`, `socket`, `process_key` | `connection_id` TEXT, `socket` TEXT, `process_key` TEXT, `host_pid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT |
| `cri_observations` | `observation_id` | `observation_id` TEXT, `method` TEXT, `message_type` TEXT, `decode_status` TEXT, `mapping_status` TEXT, `record_id` TEXT, `detail_file` TEXT, `json_pointer` TEXT |
| `cri_pod_links` | `observation_id`, `pod_uid` | `observation_id` TEXT, `pod_uid` TEXT, `status` TEXT |
| `cri_pod_metadata` | 별도 지정 없음 | `observation_id` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT |
| `cross_layer_chains` | `chain_id` | `chain_id` TEXT, `scope` TEXT, `chain_kind` TEXT, `src_node` TEXT, `src_pod_uid` TEXT, `src_pod_name` TEXT, `src_pod_state` TEXT, `src_pid` INTEGER, `src_comm` TEXT, `src_runtime_actor` TEXT, `src_fd` INTEGER, `src_endpoint` TEXT, `service_vip` TEXT, `dst_node` TEXT, `dst_pod_uid` TEXT, `dst_pod_name` TEXT, `dst_pod_state` TEXT, `dst_pid` INTEGER, `dst_comm` TEXT, `dst_runtime_actor` TEXT, `dst_fd` INTEGER, `dst_endpoint` TEXT, `data_artifacts_json` TEXT, `correlation_ids_json` TEXT, `payload_summary` TEXT, `confidence` TEXT, `basis_json` TEXT |
| `horizontal_relations` | `relation_id` | `relation_id` TEXT, `relation_kind` TEXT, `tier` TEXT, `src_node` TEXT, `src_pod_uid` TEXT, `src_pod_name` TEXT, `src_pid` INTEGER, `src_endpoint` TEXT, `dst_node` TEXT, `dst_pod_uid` TEXT, `dst_pod_name` TEXT, `dst_pid` INTEGER, `dst_endpoint` TEXT, `service_vip` TEXT, `observed_clock_domain` TEXT, `observed_at` TEXT, `confidence` TEXT, `basis_json` TEXT, `flow_category` TEXT |
| `host_accesses` | `id` | `id` TEXT, `scope_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `task_id` TEXT, `process_key` TEXT, `host_tid` INTEGER, `host_tgid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `indicator_evidence` | `indicator_evidence_id` | `indicator_evidence_id` INTEGER, `indicator_kind` TEXT, `indicator_value` TEXT, `socket_id` INTEGER, `session_id` TEXT, `drift_id` TEXT |
| `isolation_mounts` | `id` | `id` TEXT, `scope_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `task_id` TEXT, `process_key` TEXT, `host_tid` INTEGER, `host_tgid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `isolation_scopes` | `id` | `id` TEXT, `scope_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `task_id` TEXT, `process_key` TEXT, `host_tid` INTEGER, `host_tgid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `isolation_tasks` | `id` | `id` TEXT, `scope_id` TEXT, `node_name` TEXT, `capture_id` TEXT, `boot_id` TEXT, `task_id` TEXT, `process_key` TEXT, `host_tid` INTEGER, `host_tgid` INTEGER, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `container_id` TEXT, `detail_file` TEXT, `byte_offset` INTEGER, `byte_length` INTEGER |
| `memory_resource_files` | `fd_row_id` | `fd_row_id` INTEGER, `input_id` TEXT, `fd_number` INTEGER, `file_key` TEXT, `resource_id` TEXT, `status` TEXT, `target_type` TEXT, `target_address` TEXT, `f_op_symbol` TEXT |
| `memory_resource_objects` | `fd_row_id`, `binding_id` | `fd_row_id` INTEGER, `binding_id` TEXT, `object_id` TEXT |
| `pod_comparisons` | `baseline_node`, `baseline_pod_uid`, `target_node`, `target_pod_uid` | `baseline_node` TEXT, `baseline_pod_uid` TEXT, `target_node` TEXT, `target_pod_uid` TEXT, `comparison_json` TEXT |
| `pod_diff_profiles` | `node_name`, `pod_uid` | `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `state` TEXT, `workload_stem` TEXT, `anomaly_score` INTEGER, `profile_json` TEXT |
| `pod_dossiers` | `node_name`, `pod_uid` | `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `dossier_json` TEXT |
| `pod_inventory` | `node_name`, `pod_uid` | `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `pod_ip` TEXT, `state` TEXT, `sandbox_status` TEXT, `pause_pid` INTEGER, `netns_inum` INTEGER, `mntns_inum` INTEGER, `live_proc_count` INTEGER, `dead_slab_count` INTEGER, `target_dump_count` INTEGER, `death_cause` TEXT, `confidence` TEXT, `basis_json` TEXT |
| `resource_owners` | `resource_id`, `process_key`, `fd`, `observation_pointer` | `resource_id` TEXT, `process_key` TEXT, `fd` INTEGER, `binding_pointer` TEXT, `observation_pointer` TEXT |
| `runtime_resource_bindings` | `binding_id` | `binding_id` TEXT, `engine` TEXT, `target_id` TEXT, `process_key` TEXT, `resource_id` TEXT, `fd_number` INTEGER, `binding_kind` TEXT, `status` TEXT, `confidence` TEXT, `reason` TEXT, `artifact_id` TEXT, `object_id` TEXT, `record_id` TEXT |
| `secret_lineage` | `secret_id` | `secret_id` TEXT, `secret_kind` TEXT, `key_or_label` TEXT, `sha256_prefix` TEXT, `raw_value` TEXT, `jwt_issuer` TEXT, `jwt_namespace` TEXT, `jwt_service_account` TEXT, `jwt_pod_name` TEXT, `jwt_pod_uid` TEXT, `jwt_exp` INTEGER, `origin_node` TEXT, `origin_pod_uid` TEXT, `origin_pod_name` TEXT, `origin_source` TEXT, `sighting_count` INTEGER, `cross_pod_spread` INTEGER, `cross_node_spread` INTEGER, `basis_json` TEXT |
| `secret_sightings` | `id` | `id` INTEGER, `secret_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `host_pid` INTEGER, `comm` TEXT, `location_kind` TEXT, `address_or_path` TEXT, `is_origin_pod` INTEGER, `context_preview` TEXT |
| `service_account_chains` | `chain_index` | `chain_index` INTEGER, `node_name` TEXT, `account_namespace` TEXT, `service_account` TEXT, `capture_id` TEXT, `record_json` TEXT |
| `session_buffers` | `session_id` | `session_id` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `pod_namespace` TEXT, `process_key` TEXT, `target_id` TEXT, `host_pid` INTEGER, `comm` TEXT, `protocol` TEXT, `direction` TEXT, `source_kind` TEXT, `fd` INTEGER, `sock_address` TEXT, `local_endpoint` TEXT, `remote_endpoint` TEXT, `peer_node` TEXT, `peer_pod_uid` TEXT, `peer_pod_name` TEXT, `method_or_status` TEXT, `path_or_uri` TEXT, `host_header` TEXT, `correlation_ids_json` TEXT, `byte_length` INTEGER, `address_or_offset` TEXT, `preview_utf8` TEXT, `preview_hex` TEXT, `basis_json` TEXT |
| `socket_owners` | `socket_id`, `host_pid` | `socket_id` INTEGER, `host_pid` INTEGER |
| `timeline_events` | `id` | `id` INTEGER, `clock_domain` TEXT, `timestamp_raw` TEXT, `timestamp_display` TEXT, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `host_pid` INTEGER, `host_tgid` INTEGER, `kind` TEXT, `visibility_scope` TEXT, `summary` TEXT, `time_basis` TEXT |
| `workload_image_flows` | `flow_index` | `flow_index` INTEGER, `node_name` TEXT, `pod_uid` TEXT, `pod_name` TEXT, `record_json` TEXT |

## 관측·관계의 공통 저장

| 테이블 | 기본 키 | 전체 열 |
|---|---|---|
| `api_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `audit_id` TEXT, `stage` TEXT, `verb` TEXT, `request_uri` TEXT, `api_group` TEXT, `resource` TEXT, `subresource` TEXT, `namespace` TEXT, `object_name` TEXT, `object_uid` TEXT, `authenticated_user` TEXT, `effective_user` TEXT, `bound_pod_uid` TEXT, `response_code` INTEGER |
| `auth_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `source_ref` TEXT, `event_kind` TEXT, `account_ref` TEXT, `account_uid` TEXT, `service` TEXT, `peer_ip` TEXT, `credential_ref` TEXT, `success` INTEGER |
| `byte_extent_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `owner_ref` TEXT, `stream_kind` TEXT, `direction` TEXT, `logical_offset` INTEGER, `seq_no` INTEGER, `observed_length` INTEGER, `buffer_ref` TEXT |
| `code_unit_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_ref` TEXT, `module_ref` TEXT, `symbol` TEXT, `unit_kind` TEXT, `address_space` TEXT, `start_be` BLOB, `end_exclusive_be` BLOB |
| `core_task_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_key` TEXT, `pid` INTEGER, `start_ticks` INTEGER, `pod_uid` TEXT, `container_id` TEXT, `runtime_name` TEXT, `runtime_version` TEXT, `arch` TEXT |
| `fact` | `fact_id` | `fact_id` INTEGER, `fact_set_id` INTEGER, `capture_id` INTEGER, `kind` TEXT, `natural_key` TEXT, `primary_span` INTEGER, `coverage_id` INTEGER, `certainty` TEXT, `decoder` TEXT, `decoder_version` TEXT, `time_value` INTEGER, `clock_id` TEXT, `time_unit` TEXT, `detail_json` TEXT |
| `fact_capture` | `fact_set_id`, `capture_id` | `fact_set_id` INTEGER, `capture_id` INTEGER |
| `fact_input` | `fact_set_id`, `capture_id`, `input_id` | `fact_set_id` INTEGER, `capture_id` INTEGER, `input_id` INTEGER |
| `fact_kind` | `kind` | `kind` TEXT |
| `fact_payload` | `fact_id`, `role`, `ordinal` | `fact_id` INTEGER, `role` TEXT, `ordinal` INTEGER, `format` TEXT, `format_version` TEXT, `digest` BLOB |
| `fact_proof` | `fact_id`, `role`, `ordinal` | `fact_id` INTEGER, `capture_id` INTEGER, `span_id` INTEGER, `role` TEXT, `ordinal` INTEGER |
| `fact_set` | `fact_set_id` | `fact_set_id` INTEGER, `generation_key` TEXT, `engine_manifest` TEXT, `config_digest` TEXT, `state` TEXT, `input_mode` TEXT, `failure_reason` TEXT |
| `fd_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `process_ref` TEXT, `fd` INTEGER, `file_addr` BLOB, `inode_addr` BLOB, `socket_addr` BLOB, `path` TEXT, `unlinked` INTEGER |
| `file_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `inode_addr` BLOB, `inode_no` TEXT, `mount_ref` TEXT, `path` TEXT, `size_bytes` INTEGER, `link_count` INTEGER, `file_addr` BLOB |
| `image_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `source_kind` TEXT, `image_ref` TEXT, `digest_role` TEXT, `digest` TEXT, `container_id` TEXT, `repo` TEXT, `request_id` TEXT, `status_code` INTEGER |
| `memory_range_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `owner_ref` TEXT, `address_space` TEXT, `start_be` BLOB, `byte_length` INTEGER, `range_kind` TEXT, `permissions` TEXT, `backing_ref` TEXT |
| `message_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `process_ref` TEXT, `channel_ref` TEXT, `protocol` TEXT, `direction` TEXT, `message_type` TEXT, `request_id` TEXT, `job_ref` TEXT, `method` TEXT, `uri` TEXT, `status_code` INTEGER, `result_json` TEXT, `error_json` TEXT |
| `network_sample_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `source_ref` TEXT, `interface_ref` TEXT, `sample_kind` TEXT, `sequence_no` INTEGER, `speed_bps` TEXT, `octets` TEXT, `drops` TEXT, `src_ip` TEXT, `dst_ip` TEXT, `src_port` INTEGER, `dst_port` INTEGER |
| `object_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_ref` TEXT, `address_space` TEXT, `address_be` BLOB, `type_name` TEXT, `object_kind` TEXT |
| `pod_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `source_kind` TEXT, `object_kind` TEXT, `object_uid` TEXT, `namespace` TEXT, `object_name` TEXT, `container_id` TEXT, `image_ref` TEXT, `pod_ip` TEXT |
| `reference_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_ref` TEXT, `origin_ref` TEXT, `member_path` TEXT, `ref_kind` TEXT, `slot_be` BLOB, `value_be` BLOB, `fd_value` INTEGER |
| `relation` | `relation_id` | `relation_id` INTEGER, `relation_set_id` INTEGER, `fact_set_id` INTEGER, `name` TEXT, `instance_key` TEXT, `status` TEXT, `time_order` TEXT, `reason` TEXT |
| `relation_member` | `relation_id`, `role`, `ordinal` | `relation_id` INTEGER, `relation_set_id` INTEGER, `fact_set_id` INTEGER, `name` TEXT, `role` TEXT, `ordinal` INTEGER, `fact_id` INTEGER |
| `relation_role` | `relation_set_id`, `name`, `role` | `relation_set_id` INTEGER, `name` TEXT, `role` TEXT, `required_kind` TEXT, `min_count` INTEGER, `max_count` INTEGER |
| `relation_set` | `relation_set_id` | `relation_set_id` INTEGER, `fact_set_id` INTEGER, `recipe_digest` TEXT, `scope_digest` TEXT, `state` TEXT, `failure_reason` TEXT |
| `relation_type` | `relation_set_id`, `name` | `relation_set_id` INTEGER, `name` TEXT, `scope_policy` TEXT |
| `runtime_unit_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_ref` TEXT, `runtime_name` TEXT, `unit_ref` TEXT, `unit_kind` TEXT, `state` TEXT, `current_func` TEXT |
| `secret_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `holder_ref` TEXT, `occurrence_kind` TEXT, `field_path` TEXT, `fingerprint` BLOB, `token_ref` TEXT, `subject` TEXT, `bound_pod_uid` TEXT |
| `socket_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `socket_addr` BLOB, `netns_ref` TEXT, `family` TEXT, `protocol` TEXT, `state` TEXT, `local_addr` TEXT, `local_port` INTEGER, `remote_addr` TEXT, `remote_port` INTEGER |
| `stack_frame_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `target_ref` TEXT, `unit_ref` TEXT, `frame_no` INTEGER, `pc_be` BLOB, `symbol` TEXT |
| `structure_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `capture_id` INTEGER, `layout_id` INTEGER, `address_space` TEXT, `owner_key` TEXT, `address_be` BLOB |
| `system_event_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `source_kind` TEXT, `event_kind` TEXT, `event_ref` TEXT, `actor_ref` TEXT, `object_ref` TEXT, `operation` TEXT, `result` TEXT, `sequence_no` TEXT |
| `task_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `pid` INTEGER, `tid` INTEGER, `ppid` INTEGER, `start_ticks` INTEGER, `task_addr` BLOB, `comm` TEXT, `exe_path` TEXT, `cgroup_path` TEXT, `container_id` TEXT, `pod_uid` TEXT |
| `task_state_obs` | `fact_id` | `fact_id` INTEGER, `kind` TEXT, `task_ref` TEXT, `state_family` TEXT, `member` TEXT, `value_ref` TEXT, `uid` INTEGER, `euid` INTEGER, `gid` INTEGER, `mnt_ref` TEXT, `root_mnt_ref` TEXT, `root_dentry_ref` TEXT |
