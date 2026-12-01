"""Document all user tables, their actual columns and key order from a published single-node database."""

import argparse
from pathlib import Path
import sqlite3


GROUPS = {
    "1. 실행·수집·증거 팩 (Group 1)": """analysis_runs capture_nodes inputs diagnostics evidence_packs record_refs""",
    "2. 메모리 원문·영역·ELF 노트 (Group 2)": """memory_regions memory_manifest_gaps memory_extents elf_notes elf_file_mappings elf_threads""",
    "3. 커널 자료형·필드 출처·객체 (Group 3)": """kernel_type_layouts kernel_structures kernel_field_reads kernel_field_spans""",
    "4. 프로세스·VMAs·FD·소켓·커널 이벤트 (Group 4)": """processes process_attribution_candidates kernel_threads kernel_vmas kernel_fds
        kernel_files kernel_file_extents kernel_socket_entries socket_process_owners kernel_socket_filters
        kernel_net_tables slab_records kernel_events""",
    "5. 코드·런타임·고루틴 (Group 5)": """code_units code_ranges goroutines runtime_objects runtime_roots runtime_artifacts""",
    "6. 교차 계층 자원·파드·격리·비밀·세션·관계 (Group 6)": """memory_resource_files memory_resource_bindings evidence_links pod_inventory
        control_plane_records isolation_records secret_lineage secret_sightings session_buffers
        container_drift_files horizontal_relations cross_layer_chains timeline_events indicator_evidence""",
}


def catalog(database):
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        version = db.execute("pragma user_version").fetchone()[0]
        if version != 12 or db.execute("select count(*) from sqlite_schema where type='table' and name GLOB 'node_local_*'").fetchone()[0]:
            raise ValueError("Select a v12 analysis.db (single-node or cluster).")
        names = {r[0] for r in db.execute("select name from sqlite_schema where type='table' and name not glob 'sqlite_*'")}
        views = sorted(r[0] for r in db.execute("select name from sqlite_schema where type='view' and name not glob 'sqlite_*'"))
        lines = ["# 실제 DB의 전체 테이블과 열", "",
                 f"v{version} 결과 파일의 물리 STRICT 테이블 {len(names)}개와 읽기 전용 호환 뷰 {len(views)}개다. "
                 "단일 노드 DB와 다중 노드 통합 DB 모두 `node_id` / `scope_key` 복합 키로 같은 49개 물리 테이블을 공유한다. "
                 "각 행에는 표의 전체 열과 기본 키(FK 포함)를 저장 순서대로 적었다. [값과 관계가 연결되는 방법](memory_inventory.md)", ""]
        assigned = set()
        for title, group in [*GROUPS.items(), ("기타 물리 테이블", "")]:
            tables = sorted(set(group.split()) & names if group else names - assigned)
            if not tables:
                continue
            assigned.update(tables)
            lines.extend([f"## {title}", "", "| 테이블 | 기본 키 | 외래 키 | 전체 열 |", "|---|---|---|---|"])
            for name in tables:
                columns = list(db.execute("select name, type, pk from pragma_table_info(?) order by cid", (name,)))
                fks = list(db.execute("select \"table\", group_concat(\"from\" || '->' || \"to\", ', ') from pragma_foreign_key_list(?) group by id", (name,)))
                keys = ", ".join(f"`{col}`" for col, _, pk in sorted(columns, key=lambda row: row[2]) if pk)
                fk_text = "; ".join(f"`{tbl}`({cols})" for tbl, cols in fks) or "없음"
                fields = ", ".join(f"`{col}` {kind}" for col, kind, _ in columns)
                lines.append(f"| `{name}` | {keys or 'rowid'} | {fk_text} | {fields} |")
            lines.append("")
        if views:
            lines.extend(["## 호환용 읽기 전용 뷰 (Permanent Views)", "", "| 뷰 | 열 목록 |", "|---|---|"])
            for v in views:
                cols = ", ".join(f"`{r[1]}`" for r in db.execute("select cid, name from pragma_table_info(?) order by cid", (v,)))
                lines.append(f"| `{v}` | {cols} |")
            lines.append("")
        return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(catalog(args.database), encoding="utf-8")
