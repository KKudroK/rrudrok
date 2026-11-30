"""Document all user tables, their actual columns and key order from a published single-node database."""

import argparse
from pathlib import Path
import sqlite3


GROUPS = {
    "실행·수집·출처": """analysis_runs artifacts blob_refs capabilities capture capture_nodes case_info
        diagnostics engine_runs evidence_links evidence_pack_chunks inputs node_reader_tables published
        read_coverage record_position record_refs source_input source_span span_piece storage_state stored_blob""",
    "원문·주소·자료형": """core_binding decoded_structure_fields field_gap kernel_field_reads kernel_field_spans
        layout_member member_value memory_extents memory_manifest_gaps memory_reads memory_regions memory_sources type_layout""",
    "프로세스·런타임·함수": """code_ranges code_representations code_units function_flow_views goroutines
        process_sections processes runtime_artifacts runtime_handles runtime_objects runtime_roots target_observations""",
    "Core 기록과 CPU 위치": """elf_file_mappings elf_note_chunks elf_note_fields elf_note_segments elf_notes
        elf_thread_code elf_thread_files elf_thread_go_stacks elf_thread_positions""",
    "커널 자원·파일·네트워크": """cached_file_extents carved_artifacts file_records kernel_arp_neighbors
        kernel_code_anomalies kernel_conntrack kernel_fds kernel_files_dcache kernel_socket_states kernel_sockets
        kernel_syscall_buffers kernel_thread_activities kernel_threads kernel_timewait_sockets kernel_tty_buffers
        kernel_vmas printk_events recovered_content resources slab_dead_tasks slab_namespaces vfs_residual_files""",
    "소유·통신·파드 조사": """api_usage_records container_drift_files control_socket_calls control_socket_connections
        control_socket_evidence control_socket_owners cri_observations cri_pod_links cri_pod_metadata cross_layer_chains
        horizontal_relations host_accesses indicator_evidence isolation_mounts isolation_scopes isolation_tasks
        memory_resource_files memory_resource_objects pod_comparisons pod_diff_profiles pod_dossiers pod_inventory
        resource_owners runtime_resource_bindings secret_lineage secret_sightings service_account_chains session_buffers
        socket_owners timeline_events workload_image_flows""",
}


def catalog(database):
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        version = db.execute("pragma user_version").fetchone()[0]
        if version != 11 or db.execute("select count(*) from sqlite_schema where name GLOB 'node_local_*'").fetchone()[0]:
            raise ValueError("Select a single-node v11 analysis.db.")
        names = {r[0] for r in db.execute("select name from sqlite_schema where type='table' and name not glob 'sqlite_*'")}
        lines = ["# 실제 DB의 전체 테이블과 열", "",
                 f"단일 노드 v{version} 결과 파일에서 읽은 표 {len(names)}개다. "
                 "각 행에는 한 표의 전체 열을 저장 순서대로 적었다. 기본 키는 한 행을 구별하는 열이며, 여러 개면 묶어서 사용한다. "
                 "별도 기본 키가 없는 일반 표는 SQLite의 행 번호를 쓸 수 있다. 여러 노드를 합친 DB는 노드별 표 이름을 "
                 "추가로 구분한다. 노드별 조회는 CLI의 `--node` 또는 Reader를 사용한다. [값과 관계가 연결되는 방법](memory_inventory.md)", ""]
        assigned = set()
        for title, group in [*GROUPS.items(), ("관측·관계의 공통 저장", "")]:
            tables = sorted(set(group.split()) & names if group else names - assigned)
            assigned.update(tables)
            lines.extend([f"## {title}", "", "| 테이블 | 기본 키 | 전체 열 |", "|---|---|---|"])
            for name in tables:
                columns = list(db.execute("select name, type, pk from pragma_table_info(?) order by cid", (name,)))
                keys = ", ".join(f"`{col}`" for col, _, pk in sorted(columns, key=lambda row: row[2]) if pk)
                fields = ", ".join(f"`{col}` {kind}" for col, kind, _ in columns)
                lines.append(f"| `{name}` | {keys or '별도 지정 없음'} | {fields} |")
            lines.append("")
        return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(catalog(args.database), encoding="utf-8")
