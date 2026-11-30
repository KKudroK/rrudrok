# rrudrok v11 메모리 저장 구조

`analysis.db` 한 파일에서 원본 바이트, 그 바이트에서 읽은 값, 값 사이의 관계를 조회한다. 예를 들어 `eventfd_ctx.count`가 0이면 이 값의 상태는 `observed`이고 원본 위치가 있다. 포인터가 가리키는 페이지가 덤프에서 빠지면 필드의 상태와 읽을 수 있었던 구간만 남는다.

자료형과 전체 열 이름이 필요하면 [실제 DB의 전체 테이블과 열](schema_catalog.md)에서 찾을 수 있다.

## 주소와 소유자

프로세스 안의 주소에는 Core 입력 번호가 붙는다. 커널의 물리 주소에는 LiME 입력 번호가 붙는다. 각 입력은 하나의 실행과 노드에서 왔다. 클러스터 DB의 `node_local_*` 표에는 `source_node_id`가 추가된다. Reader가 이 번호로 노드를 고른 뒤 아래 표를 조회한다. 64비트 주소를 8바이트 또는 16자리 16진수로 저장해, 가장 높은 주소도 부호 있는 정수로 바뀌지 않는다.

| 표 | 한 행의 뜻 | 주요 필드 |
|---|---|---|
| `analysis_runs`, `inputs` | 분석 실행과 사용한 입력 파일 | `run_id`, `node_name`, `boot_id`, `input_id`, `input_kind`, 파일 크기, 수집 시작·종료 시각, 수집 상태 |
| `processes` | 수집 시점의 프로세스 | `process_key`, 호스트 PID, 시작값 `starttime_ticks`, Pod UID, 컨테이너 ID, `core_input_id`, 연결 상태 |
| `memory_sources` | 주소를 조회할 수 있는 입력 | `input_id`, 주소 종류 `address_space`, 대상 프로세스 `target_id`, 저장 상태와 이유 |
| `memory_regions` | Core가 선언한 메모리 구간, LiME 범위 또는 수집 기록이 설명하는 구간 | `input_id` + `region_index`, 시작 주소 `start_address`, 메모리 길이, 원본 파일 위치·길이, 접근 권한, 구간 종류 |
| `memory_extents` | 한 구간에서 실제 읽은 연속 바이트 또는 빈 부분 | 입력 번호 + 구간 번호 + 구간 안의 위치가 키다. `byte_length`, `source_offset`, `status`, `data`를 담는다. 직접 읽은 바이트가 모두 0이면 `zero`와 길이만 저장해 원문을 복원한다. |
| `memory_manifest_gaps` | PodDump가 남긴 제외·실패 설명 | Core 및 manifest 입력 번호, 시작 주소, 길이, 제외 이유, 운영체제 오류 번호. 수집 기록의 설명과 Core 자체에서 읽은 바이트를 모두 확인할 수 있다. |

입력 번호와 주소로 구간을 찾는 인덱스, 구간 안에서 조각을 찾는 복합 기본 키를 사용한다. 한 번의 바이트 조회는 65,536바이트까지다. 다음 주소를 지정해 계속 읽을 수 있다. 구간이 겹쳐 주소 하나가 여러 원본을 가리키면 구간 번호를 지정한다. [메모리 구간 SQL](../crates/rrudrok-storage/sql/core_inventory.sql)

## 커널에서 읽은 값

| 표 | 한 행의 뜻 | 주요 필드 |
|---|---|---|
| `kernel_field_reads` | 커널 메모리 안의 특정 자료에서 읽은 필드 하나 | 자료형 `owner_type`, 시작 주소 `owner_address`, 이름 `member`가 키다. 필드 주소, 비트 위치·길이, 값 또는 포인터, 보존한 짧은 바이트, 해석 상태와 이유가 붙는다. |
| `kernel_field_spans` | 그 필드를 실제로 뒷받침하는 연속 바이트 | 자료형 + 주소 + 필드 이름, 필드 안에서의 위치, 물리 주소, LiME 파일 위치, 길이. 필드가 두 페이지에 걸치면 여러 행이 생긴다. |
| `kernel_fds`, `resources`, `resource_owners` | 프로세스가 열어 둔 파일 번호와 커널 자원 | 프로세스 키, 파일 번호, 파일·소켓·inode 주소, 자원 ID와 소유 근거. v11은 FD를 읽을 때의 프로세스 키도 기록한다. |
| `memory_resource_files` | 한 Core의 프로세스 FD에서 확인한 커널 파일과 대상 | 원래 FD 행 `fd_row_id`, `input_id`, `fd_number`, 파일 키, 자원 ID, 해석 상태, 대상의 자료형·주소, 파일 연산을 식별한 커널 심볼 |
| `memory_resource_objects` | 위 FD와 같은 자원에 실제로 연결된 런타임 객체 | `fd_row_id`, `binding_id`, `object_id`. 한 FD를 참조하는 객체가 여럿이면 각각 보존한다. |

분석기는 Linux 커널의 자료 배치를 적은 파일(ISF)과 수집본의 메모리를 함께 사용한다. 예를 들어 `file.private_data`는 용도에 따라 뜻이 달라진다. 파일 연산을 가리키는 `f_op` 주소가 이 커널의 `eventfd_fops`와 일치할 때 해당 메모리를 `eventfd_ctx`로 해석한다. 수집한 소켓에서 `sk_filter`가 비어 있는 경우와 필터 주소를 읽을 수 없는 경우도 구별한다. [필드 정의](../crates/rrudrok-storage/sql/kernel_inventory.sql) · [자원 연결 정의](../crates/rrudrok-storage/sql/memory_resources.sql)

## 프로세스 Core에 기록된 실행 상태

| 표 | 한 행의 뜻 | 주요 필드 |
|---|---|---|
| `elf_note_segments`, `elf_note_chunks` | Core에 붙은 실행 기록 전체와 원본 조각 | 입력 + 헤더 번호, 원본 위치, 선언 길이, 저장 길이, 파싱 문제, 구간 안의 위치와 원본 바이트 |
| `elf_notes` | 개별 기록 | `note_id`, 입력, 헤더 번호, 순서, 작성자 표기, 기록 종류, 원본 파일에서 기록 본문의 위치·길이, 해석 상태 |
| `elf_note_fields` | 기록에서 읽은 값 | `note_id` + 기록 본문 안의 위치, 필드 이름, 바이트 폭, 읽는 방식, 값. 수치의 문자열 표현은 64비트 전체 범위를 보존한다. |
| `elf_file_mappings` | 프로세스가 주소에 연결한 파일 구간 | 기록 번호 + 구간 순서, 시작 주소, 끝 주소(미포함), 파일 안의 페이지 위치, 경로 바이트, 원본 경로 위치 |
| `elf_thread_positions` | 한 스레드에서 수집된 CPU 위치 | 상태 기록 번호, 스레드 번호, 명령 주소 `instruction_va`, 스택 주소 `stack_va` |
| `elf_thread_files` | 명령 또는 스택 주소를 포함한 파일 구간 | 상태 기록 번호, 레지스터 이름, 파일 매핑 기록 번호·순서 |
| `elf_thread_code` | 명령 주소를 포함한 복원 함수 구간 | 상태 기록 번호, 함수 번호, 함수 구간 순서 |
| `elf_thread_go_stacks` | 스택 주소를 포함한 Go 고루틴의 스택 구간 | 상태 기록 번호, 고루틴 행 번호. 같은 Core에서 확인한 주소 포함 관계다. |

알 수 없는 기록도 원본을 보관한다. x86-64의 일반 레지스터, 부동소수점·벡터 상태 일부, 프로세스 정보, 시작 시 받은 보조 값, 파일 매핑에 별도 해석기가 있다. 확장 CPU 상태에서 해석하지 않은 부분도 원본 구간에서 읽을 수 있다. [Core 표 정의](../crates/rrudrok-storage/sql/schema_v11.sql) · [Linux Core 기록 구조](https://github.com/torvalds/linux/blob/master/include/linux/elfcore.h) · [x86 레지스터 순서](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/elf.h)

## 기존 분석과의 연결

| 조사 질문 | 조회할 저장 자료 |
|---|---|
| 어느 파드에서 어느 프로세스가 실행됐나? | `pod_inventory`, `processes`, `capture_nodes` |
| 이 Go 작업에서 어느 파일이나 소켓이 보이나? | `goroutines`, `runtime_roots`, `runtime_objects`, `runtime_resource_bindings`, `memory_resource_files`, `memory_resource_objects` |
| 이 프로세스가 어느 상대와 통신했나? | `kernel_sockets`, `socket_owners`, `session_buffers`, `horizontal_relations`. 커널 주소·포트, 수신 또는 송신 자료, 상대 파드 귀속은 각각 근거가 있는 범위에서 읽는다. |
| 함수에서 어떤 값과 호출을 확인할 수 있나? | `code_units`, `code_ranges`, `code_representations`, `function_flow_views`. 수집 당시 CPU 위치는 `elf_thread_positions`에서 별도로 확인한다. |
| 분석기가 당시 확보한 원문을 다시 확인할 수 있나? | `memory_extents`, `elf_note_chunks`, 기존 `record_refs` 및 `evidence_pack_chunks`. 파일 내보내기에는 `cached_file_extents`와 `recovered_content`도 사용한다. |

`analyze`가 값을 읽고 관계와 조회용 결과를 저장한다. 쓰기가 끝나야 완성된 결과로 열린다. `show`는 읽기 전용으로 열어 해당 행을 선택한다. MCP에서도 같은 공개 `AnalysisReader`를 호출할 수 있다. 새 값을 읽으려면 원래 덤프를 새 출력 경로에 다시 분석한다.
