# rrudrok · 쿠버네티스 메모리에서 파드가 사용한 자원까지 확인하기

## 요약

rrudrok은 파드 프로세스의 메모리와 그 파드가 실행된 노드의 커널 메모리를 함께 읽는 분석 도구다. 분석가가 알고 싶은 것은 파일 번호 하나가 발견됐다는 사실 다음에 있다. **어느 파드의 어떤 프로그램이 그 번호를 갖고 있었고, 실제로 어떤 커널 자원을 가리켰으며, 그 자원에는 어떤 값이 남았는가?** v11은 확인한 연결과 원본 바이트를 한 파일에 저장한다. 관계를 확인할 수 없는 메모리도 입력과 주소로 열 수 있다.

이전 `main`에도 파드 귀속, Go 객체와 파일 번호 연결, 세션, 노드 사이 통신 분석이 있었다. 이 브랜치에서는 파이프·이벤트 카운터의 내부 상태까지 연결하고, 처음 분석할 때 개별 이름을 붙이지 못한 주소도 나중에 조회할 수 있게 했다. 사용자는 `analyze` 한 번으로 결과를 만들고 `show`에서 읽는다. 공개 Rust API인 `AnalysisReader`는 같은 DB를 읽는다.

## 프로젝트에서 풀려는 문제

| 조사자가 가진 자료 | 답할 수 있는 질문 | 더 필요한 근거 |
|---|---|---|
| 실행 파일 | 프로그램이 어느 함수를 호출할 수 있는가? | 수집 순간 어느 작업이 그 위치에 있었는지 알려면 CPU와 스택 기록이 필요하다. |
| 파드 프로세스 Core | Go 객체는 어떤 값을 가리키고 스레드는 어느 주소에 있었는가? | 파일 번호가 그때 가리킨 운영체제 자원을 확인하려면 같은 프로세스의 커널 기록이 필요하다. |
| 노드 커널 메모리 | 어느 프로세스가 파일·소켓을 열었고 어떤 값이 남았는가? | 그 자원을 사용하는 Go 객체나 파드를 찾으려면 프로세스 시작 정보·Pod UID·런타임 근거가 필요하다. |
| v11 결과 DB | 한 파드의 런타임 값에서 커널 자원과 원본 바이트까지 이어지는가? | 연결이 끊기는 곳에서는 마지막으로 확인한 값, 읽은 위치와 수집 누락을 조회한다. |

## 입력과 분석 방법

**수집**에는 PodDump의 프로세스 Core와 manifest, KernelDump의 LiME와 그 커널 빌드에 맞는 ISF를 사용한다. manifest에는 대상, 시간, 수집 범위와 실패 기록이 들어 있다. ISF는 해당 커널에서 자료형의 어느 위치에 어떤 필드가 있는지 설명한다. 여러 노드의 입력은 노드별로 지정한다. 이번 브랜치는 분석기를 변경했다. 같은 수집본을 두 버전에 공급하면 취득한 물리 메모리의 범위는 같다.

**원문 보존**은 프로세스의 주소 구간과 커널의 물리 주소 구간을 각각 순회한다. 원본의 위치·길이와 읽은 값을 저장한다. 실제로 전부 0인 구간은 길이로 복원한다. 수집 정책에서 제외된 주소, 실제 읽기에 실패한 주소, 선언한 길이보다 짧은 Core는 이유가 남는다. 파일 크기 전체에는 헤더와 기록도 들어 있으므로 실제 메모리 보존율의 분모에는 Core의 메모리 구간과 LiME의 메모리 본문을 쓴다.

**값 해석**은 근거가 있는 주소에서 시작한다. 커널에서 확인한 프로세스, 열린 파일, 소켓 등에서 자료형을 따라간다. 프로세스 Core에서는 CPU 기록, 프로그램 시작 때 받은 값, 파일 매핑, Go 런타임과 기존 Native·Rust 분석 결과를 함께 보관한다. Go 버전 판별, 전용 Go 해석, 문자열 발견은 각각 다른 결과로 표시한다.

**관계 확인**에는 같은 노드의 프로세스 실행 식별값, 파일 번호를 실제로 읽은 소유자, 메모리 주소와 자료형이 쓰인다. `file.private_data`의 주소 하나로 자원의 종류를 확정할 수 없다. 같은 파일의 `f_op`가 해당 커널에서 확인된 파일 연산과 일치해야 파이프나 이벤트 카운터로 해석한다. 수집 순간의 CPU 명령 주소와 복원된 함수가 겹치는지도 분석 때 기록한다. 실행을 멈춘 위치 한 곳으로 이전의 호출 횟수나 통신 순서를 복원할 수는 없다.

## 스키마 구조

| 저장 단위 | 대표 테이블과 주요 필드 | 조회 예 |
|---|---|---|
| 실행·노드·입력 | `analysis_runs(run_id, boot_id, node_name)`, `inputs(input_id, input_kind, size_bytes)`, `processes(process_key, starttime_ticks, pod_uid, core_input_id)` | 같은 PID가 재사용돼도 어떤 실행의 Core인지 확인한다. |
| 메모리와 누락 | `memory_sources(input_id, address_space, target_id, inventory_status)`, `memory_regions(input_id, region_index, start_address, byte_length)`, `memory_extents(relative_offset, status, source_offset, data)`, `memory_manifest_gaps` | 한 주소에서 실제 바이트와 누락 구간을 읽는다. |
| 커널의 값과 출처 | `kernel_field_reads(owner_type, owner_address, member, status, value_text)`, `kernel_field_spans(physical_address, source_offset, byte_length)` | 값이 0인 필드와 읽지 못한 필드를 구별한다. |
| 프로세스 실행 기록 | `elf_note_segments`, `elf_note_chunks`, `elf_notes`, `elf_note_fields`, `elf_file_mappings`, `elf_thread_positions` | CPU 위치, 열린 주소 공간의 파일 경로, 아직 해석하지 않은 기록의 원문을 확인한다. |
| 근거가 있는 연결 | `elf_thread_files`, `elf_thread_code`, `elf_thread_go_stacks`, `memory_resource_files`, `memory_resource_objects` | 명령 주소가 들어 있는 파일, 같은 Go 객체가 가리키는 FD와 커널 자원을 찾는다. |
| 기존 분석 | `goroutines`, `runtime_objects`, `runtime_resource_bindings`, `kernel_sockets`, `session_buffers`, `horizontal_relations`, `function_flow_views`, `pod_dossiers` | 고루틴·요청·소켓·파드 간 통신, 함수 호출과 인자, 파드별 조사 결과를 읽는다. |

메모리 구간은 **입력 번호 + 구간 번호**, 커널 필드는 **자료형 + 주소 + 필드 이름**으로 찾는다. 노드가 여러 개면 노드 번호까지 지정한다. 주소 조회용 인덱스와 파일 번호 조회용 인덱스를 별도로 둔다. 원문에서 읽은 주소와 그 주소에서 해석한 관계는 각각 저장되므로, 관계 결과가 0건이어도 바이트를 확인할 수 있다. MITRE 매핑은 v11 생성 대상에서 제외했다. [필드별 설명과 SQL](docs/memory_inventory.md) · [143개 테이블의 전체 열과 기본 키](docs/schema_catalog.md)

## 실험 방법과 결과

### 무엇을 같은 조건으로 비교했나

원격 `main`의 `9d9883c`와 이 브랜치의 분석기 `ea6b3f9`에 **같은 원본 파일**을 입력했다. 네 언어(Go·C·C++·Rust)가 든 수집본, RS01, RS09 worker1, 두 노드로 구성된 RS02를 사용했다. 매 실행 전 입력 파일의 SHA-256을 다시 읽고 빈 결과 폴더에서 시작했다. 수집기와 수집 시점은 같다. 따라서 아래 보존량은 과거 수집본에서 이번 분석기가 검증 가능하게 저장한 바이트 수다.

| 실험 | 노드 · 프로세스 Core 수 | 원본과 일치한 메모리 본문 | 검증한 차이 |
|---|---|---:|---|
| 네 언어 | 1 · 5 | 774,205,440 B | Go 객체와 파이프, 이벤트 카운터의 출처, Native·Rust 함수 조회 |
| RS09 worker1 | 1 · 4 | 380,477,440 B | 패킷 소켓 87개 중 연결된 필터 하나에서 프로그램 길이와 원본 바이트 확인 |
| RS01 | 1 · 7 | 715,452,416 B | 프로세스별 자원 연결과 Core 기록, 많은 커널 필드가 있는 단일 노드 |
| RS02 | 2 · 4 | 1,023,332,352 B | 동일한 입력 ID와 물리 주소가 노드마다 다른 값을 반환하는지 확인 |
| **합계** | **노드별 시료 5 · Core 20** | **2,893,467,648 B** | **비교한 전체 메모리 본문 일치** |

비교기는 분석기와 별도로 원본 Core의 `PT_LOAD`와 LiME 구간을 해석했다. 주소, 파일에서의 시작 위치, 길이, 내용이 모두 일치해야 통과한다. Core에 별도로 담긴 CPU·파일 기록의 원문도 대조했다. 수집에서 빠진 주소는 비교한 바이트 수에 들어가지 않는다. 구형 결과만 입력한 별도 `replay`에서는 커널 1개·프로세스 7개가 모두 부분 보존으로 표시됐다. 원본 헤더와 기록이 없는 입력에서 새 수집이 성공한 것처럼 보이지 않는다. [원본 대조 결과](evaluation/memory_evidence_checks.json) · [검증 코드](evaluation/verify_memory_bytes.py)

### 분석과 조회 비용

두 실행 파일은 Rust 1.93.1과 같은 릴리스 설정으로 빌드했다. WSL2 Linux 6.18, Intel Core Ultra 7 255H, 사용 가능 CPU 16개와 메모리 15.3 GiB 환경에서 분석기 작업 스레드는 2개로 맞췄다. 결과는 D 드라이브의 ext4에 기록했다. 네 언어·RS09 원본은 D 드라이브를 WSL에서 직접 열었고 RS01·RS02 원본은 ext4에서 열었다. 한 번에 분석기 한 개씩 총 14회 실행했다. 두 번 측정한 시료는 두 번째에 실행 순서를 바꿨다. 아래 각 칸은 **main → v11** 순서다.

| 시료 | 반복 쌍 | 전체 분석 시간(초, 회차 순서) | CPU 사용 시간(초, 중앙값) | 최대 메모리(MiB, 중앙값) | 결과 DB(MiB, 중앙값) | 입력 처리량(MiB/s, 중앙값) |
|---|---:|---|---|---|---|---|
| four_lang | 2 | 47.1 / 113.4 → 66.1 / 78.5 | 62.6 → 58.9 | 1432.0 → 1735.1 | 316.6 → 984.0 | 11.5 → 10.7 |
| RS09_S3 | 1 | 34.0 → 42.8 | 30.4 → 32.0 | 1213.9 → 1303.0 | 313.7 → 620.5 | 11.4 → 9.1 |
| RS01 | 2 | 45.5 / 40.5 → 69.4 / 51.9 | 43.4 → 48.0 | 2011.3 → 2056.8 | 492.9 → 916.4 | 16.6 → 12.0 |
| RS02 | 2 | 107.2 / 89.5 → 178.7 / 130.7 | 97.0 → 108.8 | 2493.9 → 2531.4 | 769.5 → 1515.6 | 10.4 → 6.7 |

처리량은 명시한 모든 입력 파일 크기를 전체 분석 시간으로 나눈 값이다. 네 언어 시료에서는 두 번째 실행에서 시간의 우열이 뒤집혔다. 입력을 매번 읽어도 운영체제의 파일 캐시와 다른 검증 작업의 영향을 없애지 못했다. CPU 시간·읽기량·DB 크기도 함께 공개한다. 반복이 1~2회여서 이 수치로 다른 시스템의 속도를 예측할 수는 없다. [회차별 시간·DB 크기·입출력·테이블 건수](evaluation/analyze_results.json) · [측정 코드](evaluation/compare_captures.py)

조회는 별도 검사로 진행했다. 아래는 조회 전후 DB 해시를 확인한 최종 측정에서 프로세스를 새로 띄워 JSON 결과를 받을 때까지의 시간이다. 한 번 예열하고 7회 측정했다. 각 수치는 **중앙값 / 상위 95% 경계, 밀리초**다. SQL만의 시간은 같은 읽기 전용 연결에서 101회 측정했다.

| 시료 | 기존 요약 main → v11 | 파드 간 통신 main → v11 | v11 물리 바이트 | v11 파일 번호와 자원 |
|---|---|---|---|---|
| four_lang | 13.2 / 13.6 → 13.2 / 13.8 | 6.2 / 7.1 → 6.6 / 7.4 | 7.1 / 7.7 | 6.3 / 6.7 |
| RS09_S3 | 11.2 / 14.0 → 11.0 / 12.0 | 6.1 / 6.5 → 6.1 / 6.4 | 7.2 / 7.6 | 6.2 / 7.0 |
| RS01 | 12.0 / 19.4 → 11.4 / 12.4 | 6.4 / 7.7 → 6.6 / 8.4 | 7.1 / 7.3 | 7.1 / 11.4 |
| RS02 | 34.0 / 36.4 → 35.9 / 36.9 | 17.0 / 19.7 → 18.8 / 20.0 | 18.9 / 26.0 | 21.9 / 26.1 |

네 언어 시료의 SQL에서 파일 번호 한 건은 전용 인덱스 `memory_resource_file_input`을 사용해 중앙값 0.0014 ms에 반환했다. 두 노드의 같은 질의는 노드 ID가 첫 열인 인덱스를 사용해 0.0016 ms였다. 이 값은 연결을 열어 둔 SQL 조회 시간이다. 위 표의 CLI 시간에는 프로그램을 열고 결과를 JSON으로 출력하는 시간도 포함된다. 기존 조회와 새 전용 조회는 답하는 질문이 달라 속도 향상률을 서로 나누지 않았다. 기존 CLI 결과 비교, 호환성, SQL의 중앙값·상위 95%와 실제 사용 인덱스는 상세 표에 있다. [조회 성능과 기능 비교](evaluation/query_results.md)

새 CLI가 같은 v10 DB를 읽었을 때 기존 CLI와 88개 응답이 모두 일치했다. 같은 원본을 각각 분석한 v10·v11에서는 핵심 테이블 13개의 지정 열을 전체 행에 걸쳐 대조한 52건이 모두 일치했다. 전체 JSON 비교에서는 88개 중 70개가 같았다. 서로 다른 18개는 컨테이너 제어 소켓, 호스트 접근과 공유, 일부 자격 증명의 세부 근거였다. 두 번 분석한 시료에서 달랐던 14개 조합은 main끼리 비교해도, v11끼리 비교해도 달랐다. 소켓·격리 기록의 정렬 키에는 실행마다 달라지는 분석 ID가 들어가 첫 페이지의 순서나 대상을 바꿀 수 있다. 원래 소켓과 프로세스 신원에 맞춰 다시 비교한 결과, 제어 소켓 연결 33건, 격리 태스크 466건, 호스트 접근의 파일·경로 근거 54,686건에서 비교한 필드의 추가·누락은 0건이었다. 자격 증명의 출처는 자동 생성 행 번호를 제외하고 주소·경로·주변 값까지 전체 행을 대조했다. RS01의 45건과 RS02의 109건이 양쪽에 모두 있었고 나열 순서가 달랐다. 구형 CLI가 새 v11 DB를 여는 역방향 조합은 네 시료 모두 지원되지 않았다.

WSL에서 Rust 작업공간 테스트 417개와 코드 형식 검사를 통과했다. Windows 릴리스도 빌드했고 전체 대상 정적 검사(`cargo clippy --workspace --all-targets --release -- -D warnings`)를 통과했다. Windows 실행 파일로 같은 DB의 Go 객체·FD, 이벤트 카운터 필드와 원본 바이트를 읽어 WSL JSON과 일치하는지 확인했다. 검사는 잘린 Core 기록, 알 수 없는 기록 종류, 겹치는 바이트 구간, PID·FD 귀속 모호성, 같은 주소를 가진 서로 다른 노드, 복사한 DB에서의 독립 조회, 기존 파일 복구와 Go·Native·Rust 분석을 포함한다. 실제 원본 대조, 합성 실패 조건, ISF 파일만의 비교는 서로 다른 검증이다.

실제 보관 DB 두 개에서 파드 밖 컨테이너의 프로세스를 각각 2건씩 읽었고 기존 CLI와 결과가 일치했다. 서비스 계정 연결과 워크로드 이미지 흐름은 합성 입력에서 연결 조건을 검증했다. 확인한 보관 DB에는 두 관계가 성립한 사례가 없었다. [보관 DB 검증 결과](evaluation/archived_view_results.json)

### 같은 입력에서 새로 답할 수 있는 질문

| 질문 | 기존 main | v11에서 같은 수집본으로 확인한 답 |
|---|---|---|
| 수집 위치가 어디까지였는가? | 같은 PodDump·KernelDump를 사용했다. 일부 결과에 원본 위치와 증거 조각이 있었다. | 각 Core·LiME별 주소 구간, 저장된 바이트, 실제 0인 구간, 수집 정책상 제외되거나 읽지 못한 범위를 구별한다. |
| 프로그램에 남은 파일 번호는 어떤 자원인가? | Go 객체에서 파일 번호로 가는 연결과 프로세스의 열린 자원을 보여 줬다. | 네 언어 시료의 Go 프로세스에서 FD 1을 참조한 Go 객체 3개와 커널 파이프를 연결했다. 당시 파이프의 생산 위치와 소비 위치는 각각 1이었다. 과거 쓰기 횟수는 이 숫자로 정할 수 없다. |
| 이벤트를 기다리는 자원의 값이 있었나? | 같은 프로세스에서 이벤트 파일 번호를 확인할 수 있었다. | FD 6의 커널 자료형은 `eventfd_ctx`, ID는 15, 카운터는 0이었다. 원본 물리 주소 `0x1041555a0`, LiME 파일 위치 403,255,008에서 8바이트가 모두 0이었다. 이 FD를 직접 참조한 Go 객체는 확인되지 않았다. |
| 패킷을 받던 소켓에 어떤 필터가 있었나? | RS09 worker1의 소켓 87개를 찾았다. 해당 소켓에 0이 아닌 필터 주소가 있었다. | 해당 파드의 PID 2200, FD 3에서 소켓 → 필터 → 프로그램을 따라가 길이 필드 28을 읽었다. LiME 위치 175,320,684의 원본 4바이트는 `1c 00 00 00`이었다. 87개 소켓을 별도로 대조했을 때 86개의 필터 주소는 0이었다. |
| 수집 당시 어느 스레드가 어디에 있었나? | 함수·고루틴과 일부 근거 바이트를 저장했다. | 네 언어 시료에서 CPU 위치 9건, Core 기록 42건, 파일 매핑 77건을 구분했다. RS09에서는 한 스레드의 스택 주소가 복원된 Go 고루틴의 스택 구간 안에 있었다. |
| 런타임과 운영체제의 연결이 없어도 쓸 수 있나? | 해석 규칙이 저장한 객체와 필드부터 검색했다. | 네 언어 시료에서 커널 필드 관측 68,822건 중 68,596건을 읽었고 226건은 지원하지 않는 필드 배치로 남겼다. 원문과 출처를 독립적으로 열 수 있다. |

대조한 다른 시료에서 읽은 필터 주소는 네 언어 소켓 322개, RS01 소켓 395개, RS02 두 노드의 소켓 401개와 103개에서 모두 0이었다. 이 수치는 이 수집본에서 관측된 분포다. 네 언어 시료의 고루틴 7개는 두 버전에서 같았다. 새 브랜치가 저장한 함수 흐름 932개에는 이전 작업에서 구현한 호출·인자 근거도 포함된다. 자료형 배치 파일 23개를 별도로 대조한 결과, `sock.sk_filter`는 23개에 모두 있었지만 위치는 네 가지였다. `eventfd_ctx.id`는 22개, `bpf_prog.tag`는 18개, `pipe_inode_info.head`라는 직접 필드는 17개에 있었다. 이 검사는 프로필에 이름과 위치가 있는지를 본 실험이다. [배치 비교 코드](evaluation/compare_isf_layouts.py)

## 관련 연구와 채택한 설계

- Ali·Case·Ahmed의 Go 메모리 연구는 타입 정보, 문자열, 고루틴의 스택과 실제 실행 문맥을 복원했다. rrudrok도 실행 파일의 정적 호출 정보와 수집 중 읽은 실행 상태를 구별한다. 이 프로젝트가 비교한 추가 범위는 Go에서 읽은 자원이 어느 파드에 속하고 커널에서 무엇을 가리키는지다. [DFRWS USA 2026 연구](https://arxiv.org/abs/2605.14020)
- Oliveri 등의 연구는 운영체제 프로필 2,298개와 Linux 커널 소스를 조사해 빌드 옵션에 따라 필드 위치가 달라지는 문제를 확인했다. rrudrok은 입력의 ISF와 재배치된 실제 커널 심볼을 사용하고 배치가 없을 때 상태를 기록한다. [DFRWS EU 2025 논문](https://dfrws.org/wp-content/uploads/2025/03/A-study-on-the-evolution-of-kernel-data-types-us_2025_Forensic-Science-Inter.pdf)
- 메모리 수집의 정확성과 시간 일관성을 따로 평가한 실험을 따라, 저장한 바이트의 일치 여부와 두 덤프의 수집 시각을 따로 다룬다. 바이트가 일치해도 여러 노드와 파드의 상태가 한순간에 수집됐다고 단정할 수 없다. [수집 평가 연구](https://dfrws.org/presentation/an-evaluation-platform-for-forensic-memory-acquisition-software/) · [시간 일관성 실험](https://www.sciencedirect.com/science/article/pii/S1742287616000049)
- Containerd 기반 Kubernetes 워크로드가 종료된 뒤 메모리·디스크에 남는 자료를 비교한 사례는 조사 시점에 따라 자료의 수명이 달라진다는 점을 보여 준다. rrudrok에서 확인하지 못한 값에는 수집 누락·읽기 실패·해석 범위를 함께 표시한다. [원 연구 보고서](https://www.sans.org/white-papers/forensic-study-of-artifact-persistence-containerd-based-kubernetes-workloads)
- W3C PROV의 자료·처리·출처 구분을 참고해 원본 위치, 그 위치에서 읽은 값, 여러 값에서 도출한 연결을 구별했다. SQLite 조회 계획으로 실제 인덱스 사용 여부를 확인한다. 표준과의 아이디어 비교이며 별도 호환성 인증은 받지 않았다. [PROV-DM](https://www.w3.org/TR/prov-dm/) · [SQLite 조회 계획](https://www.sqlite.org/eqp.html)

## 기존 도구와의 차이

Volatility 3의 Linux 소켓 분석도 프로세스별 연결, 소켓의 주소·상태와 필터 정보를 제공한다. MemProcFS는 메모리와 주소 매핑을 탐색할 수 있게 한다. Hubble의 서비스 지도는 쿠버네티스 워크로드 사이에서 관측한 네트워크 흐름을 탐색하는 데 쓰인다. 여기서 비교한 것은 각 프로젝트가 문서화한 기능이다. 같은 덤프로 이 도구들의 탐지율이나 속도까지 평가한 실험은 별도로 필요하다. [Volatility Linux 소켓 분석](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.sockstat.html) · [MemProcFS 메모리 지도](https://github.com/ufrisk/MemProcFS/wiki/FS_Process_MemMap) · [Hubble UI](https://docs.cilium.io/en/stable/observability/hubble/hubble-ui/)

rrudrok의 발표 시연은 하나의 구체적인 질문에서 출발한다. 파드에서 프로그램이 표준 출력으로 사용한 파일 번호를 고르면, 같은 파일을 참조한 Go 객체와 커널의 파이프를 찾는다. 이어서 당시 파이프에 남은 읽기·쓰기 위치와 그 숫자를 가져온 바이트를 연다. 프로그램 자료, 운영체제 자원, 파드 신원을 같은 결과 파일에서 다시 확인하는 과정이다.

## 실행과 재현

```bash
cargo build --release --locked -p rrudrok-cli
rrudrok init case.json
# case.json에 노드별 Core · Pod manifest · LiME · ISF 경로를 지정한다.
rrudrok analyze --case case.json --check-inputs
rrudrok analyze --case case.json -o result
rrudrok show pods -o result
rrudrok show memory -o result
```

`show memory`에서 얻은 입력 번호를 아래의 `CORE_ID` 자리에 넣는다.

```bash
rrudrok show memory --input CORE_ID --resources --fd 1 -o result
rrudrok show memory --input CORE_ID --threads -o result
rrudrok show memory --input CORE_ID --gaps -o result
rrudrok show memory --fields --type sock --field sk_filter -o result
rrudrok show requests --all -o result
rrudrok show between -o result
```

저장된 결과만 전달할 때는 `analysis.db`를 복사해서 열 수 있다. 여러 노드의 커널 주소를 조회할 때는 `--node`로 해당 노드의 ID를 선택한다. CLI의 `--json`과 공개 Reader는 같은 자료를 제공한다. [전체 CLI 명세](docs/cli_design_and_reference.md) · [기존 분석 기능](docs/analysis_logic.md) · [파일 복구](docs/recovery_and_views.md)

## MCP에서 결과를 조회하기

로컬 MCP 서버에 한 개의 분석 DB를 지정한다. 클라이언트는 파드·통신을 찾는 `case_view`, 메모리 입력을 찾는 `memory_sources`, 파일 번호와 Go 객체를 읽는 `input_records`, 커널 값을 찾는 `kernel_fields`, 그 주소의 원문을 여는 `memory_bytes`를 호출할 수 있다. 목록은 한 번에 1~50행을 반환하며 `offset`으로 다음 행을 읽는다. 질문에 답할 때 노드, 입력, 주소, 값의 상태를 함께 표시하면 어느 지점까지 확인됐는지 알 수 있다.

```bash
python -m pip install -r mcp_server/requirements.txt
python mcp_server/server.py --rrudrok /path/to/rrudrok --db /path/to/analysis.db
```

MCP 클라이언트의 표준 입출력 서버 설정에는 위 Python 실행 파일과 인자를 등록한다. 네 언어 수집본으로 공식 Python SDK 1.30.0 클라이언트를 연결해 도구 다섯 개의 응답을 동일한 CLI 조회와 대조했다. 파이프 FD, 이벤트 카운터 값과 바이트를 포함해 다섯 응답이 일치했고 조회 전후 DB의 SHA-256도 같았다. 두 노드의 RS02에서는 같은 물리 주소를 노드별로 열어 각 LiME의 다른 값과 일치하는지 확인했다. 노드 생략, 범위를 넘는 읽기, 잘못된 입력 등 10개 검사를 통과했다. [MCP 도구 명세](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) · [대조 코드](evaluation/verify_mcp.py)

## 프로젝트 발표에서 열 수 있는 GUI

별도 GUI 브랜치 `feature/dashboard-memory-evidence`는 이 DB를 읽는다. 첫 화면의 **Go 객체 연결**에서 실제로 연결된 파일 번호를 선택하면 Go 객체의 Core 입력과 객체 ID, 커널 자원의 값, 파일 내 원본 위치를 차례로 확인할 수 있다. RS09에서는 **Network → 패킷 필터**에서 프로세스와 FD, 프로그램 길이, 원본 4바이트를 확인한다. 같은 DB를 CLI, MCP, GUI에서 열어 같은 값과 위치를 재확인했다. [GUI 저장소](https://github.com/KKudroK/kkudrok_gui)

## 적용 범위

분석 대상은 수집기가 실제로 확보한 메모리다. 빠진 페이지, 덤프에 남지 않은 과거 사건, 지원하는 자료형이 없는 바이트에서 뜻을 자동으로 알아낼 수는 없다. 원문을 남겨 이후에 다른 해석을 검토할 수 있다. 소켓에 필터가 붙은 사실은 필터의 용도와 별개다. 기존 v10 DB는 당시 저장된 결과를 읽을 수 있으며, 전체 주소 조회와 자원 내부 상태를 추가하려면 원본 입력으로 다시 분석해야 한다. MCP 검증은 로컬 표준 입출력 연결에서 수행했다.
