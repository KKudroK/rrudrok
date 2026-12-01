# 확보된 메모리와 원문·관계 분리 구조 (Schema v12)

`rrudrok analyze`가 끝나면 원본 덤프(`PodDump` Core·manifest, `KernelDump` LiME·ISF)에 들어 있던 바이트와 해석 결과, 근거 위치, 실패·미수집 사유가 결과 폴더의 `analysis.db` 한 곳에 모인다. 이후 `show`와 GUI는 원본 덤프가 없는 환경에서도 완성된 DB만 읽기 전용으로 열어 같은 질문에 답한다. [전체 테이블과 열 목록](schema_catalog.md)

## 1. 원문, 읽은 값, 확인된 관계의 3단계 분리

Schema v12는 증거의 성격을 섞지 않도록 세 층으로 나누어 저장한다.

1. **원본 바이트(관찰 근거)**: `memory_regions`, `memory_manifest_gaps`, `memory_extents`, `elf_notes`, `evidence_packs`에 LiME 물리 메모리 구간, Core 가상 메모리(`PT_LOAD`)·노트(`PT_NOTE`), 매니페스트 누락 구간, 상세 증거 바이트를 원래 파일 오프셋(`source_offset`)과 함께 저장한다.
2. **해석한 값(단일 구조 디코딩)**: `kernel_type_layouts`, `kernel_structures`, `kernel_field_reads`, `kernel_field_spans`, `elf_threads`, `elf_file_mappings`, `runtime_objects`, `goroutines`에 ISF·런타임 메타데이터로 읽은 값과 그 값이 나온 물리 주소·파일 오프셋을 남긴다.
3. **확인된 관계(교차 비교·귀속)**: `memory_resource_files`, `memory_resource_bindings`, `socket_process_owners`, `kernel_socket_filters`, `process_attribution_candidates`, `evidence_links`에 여러 계층을 대조해 확인한 연결과 근거(`basis`), 신뢰도(`confidence`), 한계(`interpretation_limit`)를 기록한다.

## 2. 상태 구분: 진짜 0, 없음, 수집 제외, 읽기/해석 실패, 미지원

조회자는 값이 비어 있는 이유를 혼동하지 않고 구별할 수 있어야 한다. Schema v12는 각 층에 명시적 상태 열을 둔다.

- **메모리 바이트(`memory_extents.status`)**:
  - `stored`: 실제 바이트가 저장됨 (`encoding`은 `raw` 또는 `lz4`).
  - `zero`: 구간 전체의 바이트가 실제로 `0`임을 확인해 본문 `BLOB` 없이 0으로 기록함.
  - `policy_excluded`: 수집기 매니페스트(`memory_manifest_gaps`)에서 정책상 제외된 영역.
  - `truncated`: 파일 끝 도달 등으로 선언 길이보다 적게 읽힘.
- **범위 밖 요청(`show memory`)**: 기록된 `memory_regions` 밖에 있는 주소를 읽으려 하면 `outside_indexed_regions`로 구분한다.
- **커널 필드(`kernel_field_reads.status`, `kernel_socket_filters.*_status`)**: `observed`(관찰됨), `partial`(일부만 읽힘), `unreadable`(페이지/물리 매핑 없음), `layout_missing`(ISF 자료형 부재), `unsupported_layout`(미지원 커널 배치)로 구분한다. 소켓에 `sk_filter`가 없는 정상 상태는 `filter_presence='none'`으로 남긴다.

## 3. 소유자 식별과 수집 시차(`capture_skew_ns`)

- **프로세스 귀속(`process_attribution_candidates`, `processes`)**: PID는 프로세스가 종료된 뒤 재사용될 수 있으므로 `process_key`는 `<host_pid>:<starttime_ticks>` 형태를 사용하고, 후보 비교 상태(`matched_verified_ticks`, `ambiguous_pid_reuse`, `candidate_only`)를 DB에 남긴다.
- **소켓 1:N 소유(`socket_process_owners`)**: 하나의 소켓을 여러 프로세스가 동시에 여는 경우(예: 부모·자식 또는 공유 FD) `ownership_status='shared_socket'`으로 모든 소유자를 `(node_id, socket_id, owner_key)` 복합 키 아래 함께 저장한다. FD 테이블 없이 PID 목록만 있으면 `ownership_kind='pid_list_fallback'`, `ownership_status='pid_candidate_only'`로 내린다.
- **순차 수집 시차**: Core와 LiME는 동시에 정지해 찍은 단일 스냅샷이 아니므로 `memory_resource_files`와 `inputs`에 `core_started_ns`, `core_ended_ns`, `lime_started_ns`, `lime_ended_ns`, `capture_time_relation`, `capture_skew_ns`를 기록한다. 타임스탬프가 빠진 구형 매니페스트에서는 `timestamp_missing`과 `NULL` 시차를 그대로 남긴다.

## 4. 내부 압축과 단일/다중 노드 분리

- **사용자 옵션 없는 자동 LZ4 압축**: `memory_extents`, `kernel_structures`, `evidence_packs`는 내부적으로 256 KiB 단위 블록에 대해 `LZ4` 압축이 실제로 크기 이득을 줄 때만 `encoding='lz4'`로 저장하고, 그렇지 않으면 `encoding='raw'`로 둔다. CLI 조회와 SQL 뷰는 자동으로 압축을 풀어 원문을 반환하므로 사용자가 선택할 압축 옵션은 없다.
- **다중 노드 통합**: 단일 노드 DB와 2개 이상 노드를 합친 클러스터 DB 모두 같은 물리 49개 테이블을 사용한다. `node_id`와 `scope_key`로 노드를 구분하므로 `--node` 옵션이 없으면 두 노드에 같은 물리 주소가 있어도 충돌 없이 노드를 명시하도록 요구한다.

## 5. 중단 안전성과 호환성

- `analyze`는 임시 스테이징 DB에서 분석을 마친 뒤 트랜잭션으로 `analysis.db`를 생성하고 마지막에 `view_state='complete'`, `catalog_complete=1`을 확정한다. 중간에 중단되어 `building` 상태인 DB는 `show`가 열기를 거부하고 명확한 오류를 반환한다.
- 조회 명령은 파일을 쓰기 모드로 열지 않으며(`query_only=ON`, `-wal`/`-shm` 파일도 열지 않음) 조회 전후 DB 파일의 SHA-256 해시가 변하지 않는다.
- 58개 읽기 전용 호환 뷰가 DB 내부에 영구 정의되어 `kkudrok_GUI`(`main`)는 별도 코드 수정 없이 v12 결과 디렉터리를 바로 열 수 있다.
