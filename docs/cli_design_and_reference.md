# rrudrok CLI 설계 기준과 명령어 명세

`rrudrok`은 수집된 커널 메모리(`LiME` + `ISF`)와 프로세스 메모리(`PodDump` ELF Core + `manifest.json`)에서 분석가가 답을 얻는 데 필요한 명령만 노출한다. 도구 내부 저장 구조나 디버깅용 조회는 CLI에서 제외하고, 분석가의 조사 순서에 맞춰 3단계 명령 체계와 직교 필터 옵션을 사용한다.

---

## 1. CLI 설계 기준

### 1.1 포함 대상과 제외 대상

- **포함 대상**:
  - 수집 입력 묶음 생성과 검증(`init`, `analyze --check-inputs`)
  - 단일 노드·다중 노드 메모리 분석 실행(`analyze`)
  - 파드·프로세스·네트워크·파일·자격증명·런타임 객체·시간순 근거 조회(`use`, `show`)
  - 원본 메모리 바이트 직접 읽기와 캐시된 파일 복구(`read-memory`, `show files/drift --save-to`)
- **제외 대상**:
  - 내부 JSONL·바이너리 저장 오프셋, 내부 아티팩트 해시 목록, `read-memory` 임시 저장 목록, 엔진 내부 진단 테이블 조회는 별도 명령으로 두지 않는다.
  - 분석 범위 일부가 제한된 경우(`partial`)에는 `show summary`(상세 내용은 `--detail`)와 각 파드·프로세스 화면에서 그 이유를 바로 안내한다.

### 1.2 새 기능을 추가할 때의 규칙

1. **공격 기법 이름 대신 고정된 대상을 명령어로 쓴다**
   - `memfd`, `cri_exec`, `host_socket_mount`, `TOKEN_POD_UID_MISMATCH`처럼 새로운 분석 항목이 생길 때마다 하위 명령을 늘리지 않는다.
   - 명령어는 변하지 않는 대상(`pods`, `diff`, `drift`, `secrets`, `chains`, `sessions`, `requests`, `timeline`, `process`, `net`, `files`, `objects`)으로 고정하고, 세부 유형은 `--kind`, `--scope`, `--category`, `--protocol` 필터 값으로 확장한다.
2. **새 하위 명령 허용 조건**
   - 출력 1행의 주체가 기존 어떤 명령과도 다를 때만 새 명령을 만든다(예: `diff`의 1행은 비교 파드 쌍, `timeline`의 1행은 시간순 이벤트).
3. **기본 화면 출력 원칙**
   - 기본 화면에는 이상 징후, 레플리카 간 차이, 실제 연결된 근거만 먼저 보여 준다.
   - 정상 시스템 파드, 일반 `kubelet` 볼륨 마운트, Go·Rust 표준 라이브러리 내부 타입, ASLR(실행할 때마다 무작위로 바뀌는 메모리 주소) 차이는 기본 화면에서 숨기고 개수 요약만 남긴다. 전체 목록은 `--all` 또는 `--detail`로 확인한다.
   - 긴 원문 값(`secrets`의 토큰 원문 등)이 있을 때는 소유 파드와 실제 보유 프로세스 표를 먼저 보여 주고, 가리지 않은 원문 값을 그 아래에 출력한다.

---

## 2. 최상위 명령어 (5개)

| 명령어 | 역할 | 주요 옵션 |
|---|---|---|
| `rrudrok init [PATH]` | 노드별 입력 경로를 적는 `case.json` 템플릿 생성 (기본 `case.json`, 기존 파일 보존) | - |
| `rrudrok analyze` | 단일·다중 노드 메모리 덤프 분석 실행 (`--daemon-core` 호스트 CRI 데몬 Go 런타임 코어 및 커널 상주 데몬 VMA 분석 포함) | `--case <FILE>`, `-o/--out <DIR>`, `--check-inputs`, `--verify-hashes`, `--skip-aead-core-scan`, `--timeout <SEC>`, `--kernel-dump`, `--isf`, `--pod-manifest`, `--pod-core-dir`, `--daemon-core`, `--control-socket-path` |
| `rrudrok use <OUT_DIR>` | 현재 작업 폴더에 기본 결과 디렉터리(`.rrudrok.json`) 저장 | - |
| `rrudrok show [SUBCOMMAND]` | 분석 결과 조회 (하위 명령 생략 시 `summary`) | 아래 공통 옵션 및 단계별 명령 참고 |
| `rrudrok read-memory` | `LiME` 물리/가상 주소 또는 ELF Core 가상 주소 바이트 직접 읽기 | `--address <ADDR>`, `--size/--length <BYTES>`, `--space <virtual\|physical>`, `--input-id`, `--node <NODE>`, `--pid`, `--target-id`, `--pgd`, `-o/--out`, `--save` |

전역 출력 옵션(모든 명령 공통): `--json`, `--quiet`, `--color <auto|always|never>`, `--width <40..500>`
`--skip-aead-core-scan`은 Pod Core 전체의 정렬 간격 AEAD 암호문 탐색만 생략한다. 페이지 캐시와 정확한 포인터 참조로 찾은 암호문 검사, 세션, 자격 증명, 증거 연결 분석은 계속 수행한다. 건너뛴 후보는 `decrypted_status=not_attempted_policy`로 남으며, `details/result.json`에 선택한 정책을 기록한다. 이 옵션을 생략하면 기존 전체 탐색을 수행한다.
참고: 기존 사용법 호환을 위해 `rrudrok inspect <ID>`와 `rrudrok show cases`는 숨김 호환 명령(`--help` 기본 목록 제외)으로 유지한다.

---

## 3. `show` 하위 명령어와 옵션

### 3.1 `show` 공통 옵션

- **대상 범위 필터**: `-o/--out <DIR>`, `--node <NODE>`, `--pod <POD>`, `--pid <PID>`, `--target-id <ID>` (저장된 PodDump `target_id` 정확 일치; 여러 노드에서 ID가 겹치면 `--node` 또는 `<node>:<target_id>` 형식으로 구분하며, PodDump가 없는 커널 전용 프로세스는 `--pid` 사용)
- **행 개수·상세 제어**: `--limit <N>`(기본 `50`), `--offset <N>`(기본 `0`), `--all`(개수 제한·기본 축약 해제), `--detail`(숨긴 근거·표준 라이브러리·경계 메모 펼치기)

### 3.2 1단계 — 현황 파악 · 레플리카 비교 (`Overview & Diff`)

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show [summary]` | 노드·파드 수, 증거 항목별 개수, `partial` 상태 요약(`--detail` 시 수집 시간창·엔진 경계 메모 포함) | - |
| `show nodes` | 노드별 파드 수, PodDump 수, 노드 간 연결 상태 | - |
| `show pods` | 복원된 파드 목록, 네임스페이스, IP, 상태(`target`/`active`/`dead`) | - |
| `show diff [BASE] [TARGET]` | 같은 워크로드 레플리카 중 가장 깨끗한 파드를 기준으로 자동 비교하거나, 지정한 두 파드를 직접 비교 | `--namespace <NS>` |
| `show pod <POD>` / `show pod --all` | 단일 파드(또는 `--all` 지정 시 전체 파드)의 `[01]`~`[16]` 종합 조사 보고서 | `--section <01..16 또는 별칭>` (`control`, `share-host`, `host-access`, `api` 포함) |

### 3.3 2단계 — 핵심 증거 · 교차 계층 분석 (`Key Findings`)

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show drift [SELECTOR]` | 파일리스 실행(`memfd_fileless`), 프로세스 정체성 불일치(`identity_mismatch`), 호스트 런타임 소켓 마운트(`host_socket_mount`), 실행 메모리 이상(`modified_exec_vma`), 하이브리드(`KernelDump` 페이지 캐시 + 비가변 `PodDump` VMA) ELF 바이트·함수 복원 커버리지, 메모리 회수 키로 128비트 AEAD 태그 검증을 통과한 암호화 파일(`.enc`) 복호화 평문 조회 및 파일 추출 | `--kind <KIND>`, `--file-id <ID>`, `--save-to <DIR>`, `--max-bytes <N>`, `--kernel-dump <DIR>` |
| `show secrets [QUERY]` | 복구된 Kubernetes ServiceAccount JWT와 환경변수·힙 비밀정보 계보, 소유 파드와 실제 보유 파드 비교 및 `--detail` 시 연결된 API 요청·응답 조회(별칭 `lineage`) | `--kind <k8s_sa_jwt\|env_secret\|runtime_credential>`, `--mismatch-only`, `--service-account <NS/NAME>`, `--token <ID>` |
| `show chains [QUERY]` | CRI 실행·발신자 엄격 귀속·자손(`shim` -> `memfd` 자식)·3단계 파일 피해(`cri_exec_chain`: 와이어 확인 `cri_wire_confirmed` `HIGH`와 `W1` 단일 시점 `containerd` 고루틴 기반 `server_runtime_inferred` 3단계 분리 및 `host_kubelet`/`sender_unknown`/`sender_ambiguous`/`ambiguous_concurrent_exec` 구분), 사이드카 루프백·유닉스 소켓(`intra_pod_loopback`, `intra_pod_unix`), 호스트 SNAT 외부 통신(`conntrack_snat_egress`), TLS SNI(`tls_egress_chain`), 토큰 불일치(`credential_pod_mismatch`) 등 교차 계층 연쇄 근거(별칭 `chain`) | `--kind <KIND>`, `--scope <single_node\|intra_node\|cross_node\|cluster>` |
| `show sessions [QUERY]` | 메모리·소켓·파이프 버퍼·노드 간 프레임에서 복구한 평문 HTTP, 복호화 검증된 TLS 세션(Go `crypto/tls`·OpenSSL 3·`rustls`·`kTLS`), 대칭 AEAD 태그 검증 세션(`aead`), CRI gRPC/HTTP2 세션 조각 | `--protocol <http\|tls\|aead\|cri_grpc\|http2>`, `--source <SOURCE>` |
| `show requests [QUERY]` | 타입이 확인된 Go HTTP/1 서버 요청 객체와 활성 고루틴 스택, 커널 소켓 FD, 상대 파드 연결 | - |
| `show control-sockets` | 런타임 UNIX 제어 소켓 피어 연결, FD 보유자, 복원된 HTTP/2 gRPC CRI 요청·응답 조회 | - |
| `show timeline [QUERY]` | 노드 부팅 기준 시각(`KERN_BOOT_NS`), 수집 시각, 시각 미상 잔존물(`UNKNOWN_TIME`)을 분리한 시간순 이벤트 표 | `--kind <sandbox\|process\|shim_exec\|exited\|printk\|capture\|residual>` |

### 3.4 3단계 — 세부 추적 (`Drill-Down`) 및 저수준 커널 조회

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show processes` | Core 수집 프로세스와 커널 전용 프로세스 목록 | `--tree` (부모→자식 트리) |
| `show process <SEL>` | 단일 프로세스(`PID`, `process_key`, `target_id`, `comm`)의 위장 여부, 초기 스택 `argv`, Go 모듈, 호스트 마운트, 열린 FD 및 호스트 데몬 수집 provenance·VMA 가용 범위(`vma_availability`) 상세 | - |
| `show between` | 노드 간·파드 간 확인된 통신 관계와 미연결 파드 수 요약(별칭 `relations`) | - |
| `show net` | 커널 소켓, 소켓 큐 데이터, `TIME_WAIT`, `conntrack`(NAT 변환), ARP 이웃 | `--protocol <tcp\|udp\|unix>`, `--external-only` |
| `show share-host` | 태스크별 호스트 네임스페이스·자격 정보 공유(`sharing`)와 마운트·보유 FD 기반 호스트 자원 접근 경로(`access`) 통합 조회(생략 시 둘 다 출력) | `--kind <sharing\|access>` |
| `show files [SELECTOR]` | 커널 페이지 캐시 파일 목록 조회 및 확보된 구간 추출(빈 구간을 0으로 채우지 않음) | `--file-id <ID>`, `--save-to <DIR>`, `--max-bytes <N>`, `--kernel-dump <DIR>` |
| `show objects [QUERY]` | 복구된 Go·Rust·C++ 런타임 `.bss`/`.data` 전역 변수 루트·소형 힙 객체 및 자식 `*os.File` 파이프·소켓 FD 연결(`ROOT_AND_BINDING`) | `--category <tls\|crypto\|net\|cri\|config\|runtime>` |
| `show goroutines [QUERY]` | Go 고루틴 상태·호출 프레임 수·상위 함수·검색(`QUERY`)·호출 프레임 상세(`--detail`) 및 미지원 런타임 안내 | - |
| `show code [QUERY]` | 복구된 함수·코드 구간, 언어별 코드 형식(`DIALECT`: Go/Rust/C/C++), 소스 파일·줄 번호(`SOURCE`), `--detail`·`inspect <UNIT_ID>` 의사코드·제어 흐름·역어셈블 조회 | - |
| `show find <QUERY>` | 파드·프로세스·파일·코드 통합 검색 | - |
| 저수준 커널 보조 명령 | `show fds [QUERY]`, `show threads`, `show vfs`, `show slab`, `show printk [QUERY]` (`show --help` 하단 `Low-Level Kernel`에 요약 표기) | - |

---

## 4. 런타임별 분석 지원 범위 (`show requests`와 타 런타임 비교)

`rrudrok`은 문자열 검색 결과와 런타임 자료형 해석 결과를 섞어 표현하지 않는다.

| 런타임 | 현재 지원 수준 | `show requests` 수준 연결 가능 여부와 이유 |
|---|---|---|
| **Go (`1.26` / `1.27`, `-buildmode=exe\|pie`, `CGO_ENABLED=0\|1`)** | `requests`, `objects`(`.bss`/`.data` 전역 변수 루트, 소형 힙 객체, `*os.File` 파이프·`*net.TCPConn` FD 승격 포함), `goroutines`, `sessions`(자동 TLS 및 대칭 AEAD `AES-128/192/256-GCM`·`ChaCha20-Poly1305` 태그 검증 복호화 포함), `drift`(컨테이너/OverlayFS `.enc` 암호화 파일 태그 검증 복호화), `secrets --detail`, `code`(`go` ABI·스택·다중 반환 형식), 호스트 CRI 데몬(`--daemon-core` 및 커널 상주 VMA)의 `ExecSync` 서버 고루틴·스트림 분석 전용 지원 (`1.22` 등 미지원 버전이나 `runtime.g` ABI 불일치는 명시적으로 `unsupported` 처리) | **지원됨**. Go 실행 파일은 심볼을 제거(`strip`)해도 가비지 컬렉션과 리플렉션을 위해 구조체 필드 이름·오프셋(`abi.Type`), `_func` GC 스택맵, 고루틴 스택 경계(`[sp, hi)`)를 읽기 전용 영역에 남긴다. 또한 `.bss`/`.data` 전역 심볼과 `moduledata` 포인터 영역에서 실행 중 함수 스택이 더 이상 인자로 쥐고 있지 않은 전역 상태(`var state *T`, `any` 인터페이스 전역 변수)까지 회수해 자식 파일/소켓 핸들과 대칭 키를 함께 복원한다. `mspan`(`<=512B` `heapBitsInSpan`, `>512B` `mallocHeader`) 생존 여부와 `crypto/tls.Conn`·대칭 AEAD 키·논스 복구는 모두 128비트 인증 태그 검증(`tag=VERIFIED (128-bit)`)을 통과한 평문만 출력한다(수집 시점 전에 이미 덮어써진 자료는 복구할 수 없다). |
| **Rust / Tokio, C / C++** | `objects`(`.bss`/`.data` 전역 루트, `String`, `Vec`, `HashMap`, `Tokio` 태스크 상태, C++ vtable 객체), `code`(`rust` 이름 복원·`Result`/`Option`·슬라이스, `c`/`cpp` SysV ABI·`this` 포인터·vtable 호출 및 ELF DWARF `.debug_line` 소스 위치 표시), `sessions`(OpenSSL 3/`rustls`/AES 라운드 키·ChaCha20 후보·커널 큐/재전송 큐/해제 `sk_buff` TLS 및 AEAD 자동 복호화 포함), `drift`(메모리 회수 키 기반 `.enc` AEAD 복호화) 지원 | **배포용 스트립 바이너리에서는 타입 기반 `requests` 불가**. C/C++와 `#[repr(Rust)]` 구조체는 컴파일러가 필드 순서를 재배치하고 제네릭·비동기 상태 기계를 단형화(monomorphization)하며, 디버그 심볼(`DWARF`)이 없으면 메모리에 필드 오프셋 표가 남지 않는다. DWARF `.debug_line`이 있으면 코드 복원에 소스 파일과 줄 번호를 함께 표시하며, 스트립된 바이너리도 함수 경계·호출 규약·문자열·소켓·AEAD 검증 평문 세션을 복원한다. |
| **CPython, Node.js(V8), JVM** | 런타임 식별 후 전용 힙 해석은 `unsupported`로 구분 (프로세스·커널·`sessions`·`secrets` 원문 검사는 동작) | **전용 VM 디코더 추가 시 확장 가능**. 가상머신 기반 런타임은 디버그 심볼이 없어도 힙 안에 타입·클래스 기술자(`PyTypeObject`, V8 `Map`, JVM `Klass`)와 프레임 스택을 유지하므로, 버전별 VM 구조체 해석기를 구현하면 Go처럼 요청 객체→실행 프레임→FD 연결을 확장할 수 있다. |

---

## 5. `show timeline` 동작 원리

`show timeline`은 시나리오 규칙을 하드코딩하지 않고, 커널 구조체와 수집 메타데이터에 실제로 남아 있는 시각만 시계 영역별로 분리해 정렬한다.

1. **`KERN_BOOT_NS` (노드 부팅 이후 경과 시간, 같은 노드 안에서만 순서 비교)**:
   - `sandbox_start` / `process_start` / `shim_exec_start`: 살아 있는 프로세스의 `task_struct.start_boottime`(100 Hz 틱, 10 ms 단위)을 읽는다. 파드 샌드박스(`pause`) 이후 몇 초 뒤에 실행됐는지(`+Δs after sandbox`)를 함께 계산하며, `containerd-shim`이 나중에 띄운 자식 프로세스는 `shim_exec_start`와 실제 `exe` 경로로 구분한다.
   - `exited_proc_start`: 이미 종료되어 커널 SLAB 캐시에만 남은 프로세스(`host_pid == host_tgid`)라도 `task_struct.start_boottime`이 남아 있으면 **시작 시각**을 부팅 기준 시간축에 배치한다(종료 시각은 커널에 남지 않으므로 추정하지 않는다). 기본 화면에서는 파드에 속하거나 분석 대상 파드가 뜬 이후 실행된 프로세스만 보여 준다.
   - `exited_threads_start`: SLAB에 남은 종료 스레드(`host_pid != host_tgid`)를 `(파드, 리더 PID, 스레드 comm)` 단위로 묶어 가장 이른 시작 시각을 표시한다. 기본 화면에서는 살아 있는 리더 프로세스의 현재 `comm`과 종료된 스레드의 `comm`이 다를 때(예: 실행 직후 원래 이름이 `memfd:stage2`였다가 리더가 `kworker/u4:2`로 이름을 바꾼 경우) 또는 리더가 이미 종료된 파드 스레드만 표시해 스레드 노이즈를 막는다.
   - `printk` / `printk_net`: 커널 `printk` 링버퍼의 나노초 타임스탬프 중 강제 종료·메모리 부족·오류(`killed`, `oom`, `taint`, `segfault`)와 CNI 가상 인터페이스 활성화(`entered forwarding state`)를 표시한다.
   - `capture_start` / `capture_finish`: 수집기가 기록한 실제 수집 시작·종료 시각이다.
2. **`UNKNOWN_TIME` (시각을 알 수 없는 잔존 증거)**:
   - `start_boottime`이 남아 있지 않은 SLAB 태스크(`slab_dead_task`)와 살아 있는 프로세스 없이 흔적만 복원된 종료 파드(`pod_residual`)는 메모리 주소를 시간으로 오인하지 않도록 `UNKNOWN_TIME` 영역에 별도로 둔다.
