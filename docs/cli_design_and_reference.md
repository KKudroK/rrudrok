# rrudrok CLI 설계 기준과 명령어 명세

`rrudrok`은 수집된 커널 메모리(`LiME` + `ISF`)와 프로세스 메모리(`PodDump` ELF Core + `manifest.json`)에서 **쿠버네티스(Kubernetes) 환경 특화 분석 결과**를 얻는 데 필요한 명령만 제공합니다. 커널 단독 원자료 조회나 런타임 단독 리버싱 조회, 내부 저장 오프셋 확인 명령은 CLI에서 제외했습니다.

---

분석과 판정은 `analyze`에서 끝납니다. `show`는 저장된 결과를 선택하고 정렬해 출력합니다. 오래된 결과에 필요한 분석값이 없으면 새 출력 폴더에서 `analyze`를 실행합니다.

## 1. CLI 설계 기준

### 1.1 포함 대상과 제외 대상

- **포함 대상 (최상위 4개 + `show` 14개)**:
  - 수집 입력 묶음 생성·검증 및 분석 실행(`init`, `analyze`, `use`)
  - 클러스터·파드 현황과 레플리카 비교(`show summary`, `nodes`, `pods`, `diff`, `pod`)
  - K8s 제어 평면·자격증명·컨테이너 격리(`show secrets`, `control-sockets`, `share-host`)
  - 교차 계층 파드 통신·요청·세션 복호화·컨테이너 변조 복구·타임라인(`show between`, `chains`, `requests`, `sessions`, `drift`, `timeline`)
- **제외 대상 (단독 커널·단독 런타임 조회 16개 명령)**:
  - **커널 단독 원자료 조회**: `fds`, `threads`, `printk`, `slab`, `vfs`, `files`, `net`, `processes`, `process` (내부 커널 엔진은 계속 동작해 K8s 교차 분석의 근거로 쓰이지만, 일반 OS 목록 조회 명령은 노출하지 않음. 파일 추출은 `show drift --save-to`로 일원화)
  - **런타임·리버싱·원시 메모리 단독 조회**: `code`, `goroutines`, `objects`, `read-memory`, `inspect` (내부 런타임 엔진이 추출한 고루틴·객체·키 정보는 `chains`·`requests`·`sessions`·`secrets`·`diff`의 근거로만 사용)
  - **혼합·중복 호환 명령**: `find`, `cases`(`show pod --all`과 중복)
- 분석 범위 일부가 제한된 경우(`partial`)에는 `show summary`(상세 내용은 `--detail`)와 `show pod`의 `[10] gaps` 섹션에서 그 이유를 바로 안내합니다.

### 1.2 새 기능을 추가할 때의 규칙

1. **공격 기법 이름 대신 고정된 대상을 명령어로 쓴다**: `memfd`, `cri_exec`, `host_socket_mount` 같은 세부 유형이 늘어날 때 하위 명령을 만들지 않고 `drift`, `secrets`, `chains`, `sessions`, `requests`, `timeline`의 `--kind`, `--scope`, `--protocol`, `--source` 필터로 확장합니다.
2. **출력 1행의 주체가 K8s 대상과 다를 때만 새 명령을 검토한다**: 기존 명령으로 설명할 수 있는 결과는 기존 명령의 섹션이나 필터에 넣습니다.
3. **기본 화면 출력 원칙**:
   - 기본 화면에는 이상 징후, 레플리카 간 차이, 실제 연결된 근거만 먼저 보여 줍니다.
   - 표준 라이브러리 내부 객체, 자기 자신의 정상 `kubelet` 볼륨 마운트, 실행 때마다 바뀌는 무작위 메모리 주소(ASLR) 차이는 기본 비교에서 제외합니다.
   - 환경변수·인자·토큰 원문은 자동으로 가리지 않고 출력하되, 제어 문자가 터미널을 조작하지 못하게 안전한 문자열로 바꿉니다.

---

## 2. 최상위 명령어 (4개)

| 명령어 | 역할 | 주요 옵션 |
|---|---|---|
| `rrudrok init [PATH]` | 노드별 입력 경로를 적는 `case.json` 템플릿 생성 (기본 `case.json`, 기존 파일 보존) | - |
| `rrudrok analyze` | 단일 및 다중 노드 메모리 덤프 분석 실행 (`--daemon-core` 호스트 CRI 데몬 Go 런타임 및 커널 상주 VMA 분석 포함) | `--case <FILE>`, `-o/--out <DIR>`, `--check-inputs`, `--verify-hashes`, `--skip-aead-core-scan`, `--timeout <SEC>`, `--kernel-dump`, `--isf`, `--pod-manifest`, `--pod-core-dir`, `--daemon-core`, `--control-socket-path` |
| `rrudrok use <OUT_DIR>` | 현재 작업 폴더에 기본 결과 디렉터리(`.rrudrok.json`) 저장 | - |
| `rrudrok show [SUBCOMMAND]` | 저장된 K8s 분석 결과 조회 (하위 명령 생략 시 `summary`) | 아래 공통 옵션 및 단계별 명령 참고 |

전역 출력 옵션(모든 명령 공통): `--json`, `--quiet`, `--color <auto|always|never>`, `--width <40..500>`
`--skip-aead-core-scan`은 Pod Core 전체의 정렬 간격 AEAD 암호문 탐색만 생략한다. 페이지 캐시와 정확한 포인터 참조로 찾은 암호문 검사, 세션, 자격 증명, 증거 연결 분석은 계속 수행한다. 건너뛴 후보는 `decrypted_status=not_attempted_policy`로 남으며, `details/result.json`에 선택한 정책을 기록한다. 이 옵션을 생략하면 기존 전체 탐색을 수행한다.
참고: 기존 사용법 호환을 위해 `rrudrok inspect <ID>`와 `rrudrok show cases`는 숨김 호환 명령(`--help` 기본 목록 제외)으로 유지한다.

---

## 3. `show` 하위 명령어와 옵션 (14개)

### 3.1 `show` 공통 옵션

- **대상 범위 필터**: `-o/--out <DIR>`, `--node <NODE>`, `--pod <POD>`, `--pid <PID>`, `--target-id <ID>` (저장된 `PodDump`의 `target_id` 정확 일치. 여러 노드에서 ID가 겹치면 `--node` 또는 `<node>:<target_id>` 형식으로 구분하며, `PodDump`가 없는 커널 전용 프로세스는 `--pid` 사용)
- **행 개수·상세 제어**: `--limit <N>`(일반 화면은 목록별 8건, JSON 목록은 50건), `--offset <N>`(기본 `0`), `--all`(개수 제한·기본 인프라 필터 해제), `--detail`(긴 근거·경계 메모·API 요청 상세 펼치기)

### 3.2 1단계 — 클러스터·파드 현황 및 레플리카 비교 (`Cluster & Pod Overview`)

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show [summary]` | 노드·파드·레플리카 관계·체인·시크릿·세션·드리프트 건수와 `partial` 상태 요약(`--detail` 시 수집 시간창·경계 메모 포함) | - |
| `show nodes` | 노드별 파드 수, `PodDump` 수, 노드 간 연결 상태 | - |
| `show pods` | 복원된 활성·종료 쿠버네티스 파드 목록, 네임스페이스, IP, 상태(`SANDBOX_ALIVE`, `OOM_KILL_CANDIDATE`, `SANDBOX_DEAD_RESIDUAL`, `POLICY_BOUNDARY_ONLY`) | - |
| `show pods --controllers` | 메모리에서 찾은 CronJob·Job 등 관리 설정을 보여 줍니다. 연결된 파드가 없어도 이름과 예약 시간을 확인할 수 있습니다. | `--node`, `--pid`, `--detail`, `--json` |
| `show diff [BASE] [TARGET]` | 같은 워크로드 레플리카 중 이상 징후가 가장 적은 파드를 기준으로 자동 비교하거나, 지정한 두 파드를 직접 비교 (EXE 경로 파드 UID 충돌 포함) | `--namespace <NS>` |
| `show pod <POD>` / `show pod --all` | 단일 파드 또는 전체 파드의 요약. 항목을 선택하면 해당 근거를 표시 | `--section <01..10 또는 별칭>` |

#### 파드의 함수와 호출 보기

`show flow`는 Go, Rust, C, C++에서 복원한 함수를 같은 형식으로 보여 줍니다. 함수 이름이나 시작 주소를 고르면 코드가 부를 수 있는 함수와 전달값, 갈림길을 볼 수 있습니다. 파일 이름이나 자료의 길이를 확인할 수 있는 곳에는 해당 값을 표시합니다. 호출 순간의 값을 알 수 없는 곳은 미확인으로 표시합니다.

```shell
rrudrok show flow --pod web-app-0
rrudrok show flow main.handle --pod web-app-0 --calls-only
rrudrok show flow main.handle --pod web-app-0 --callee tls
rrudrok show flow main.handle --pod web-app-0 --callee tls --detail
rrudrok show flow read_sample --language c --detail
rrudrok show flow read_sample --depth 2
rrudrok show flow read_sample --representation both --json
```

- `--calls-only`는 호출과 전달값을 코드 순서로 보여 줍니다. 같은 이름의 호출이 여러 곳에 있으면 번호를 붙여 어느 호출에서 값을 받는지 표시합니다. 다른 갈림길에 있는 호출이 함께 나올 수 있습니다.
- `incoming filename`은 이 함수가 받은 `filename`을 그대로 전달한다는 뜻입니다. `incoming value 2`의 숫자는 실행 파일에서 값을 전달하는 자리의 번호입니다. 전달값을 알 수 없으면 `?`, 함수 안에서 사용을 확인한 입력만 찾았으면 `…`를 표시합니다.
- `argv[1]`은 프로그램을 시작할 때 받은 목록에서 첫 인자가 놓이는 자리입니다. 그 자리에서 값을 읽는 코드가 확인되면 인자가 어디서 왔는지 표시합니다.
- `--callee`는 확인한 호출 이름으로 찾고, 기본 화면에는 해당 호출과 전달값을 보여 줍니다. 함수 이름이 겹치면 파드·노드·대상 ID를 함께 지정할 수 있습니다.
- `--detail`은 코드 주소, 갈림길과 반복 경로, 값이 놓인 CPU 레지스터를 표시합니다. 선택한 호출 주변의 갈림길을 보려면 `--callee`와 `--detail`을 함께 씁니다. `--json` 출력에도 분기와 근거가 담깁니다.
- `--depth`는 같은 수집본·프로세스에서 시작 주소가 확인된 다른 함수까지 펼칩니다. 재귀나 이미 펼친 함수는 표시만 남깁니다. 한 함수에서 최대 6단계, 전체 128곳까지 따라갑니다.
- `--representation pseudocode`는 사람이 읽기 좋게 풀어 쓴 코드, `disassembly`는 CPU가 읽는 명령, `both`는 두 가지를 표시합니다. 복원이 부분적일 때는 누락 범위와 확인된 명령을 함께 살펴볼 수 있습니다. 이전 분석 결과에 전달값 근거가 없으면 원래 수집본을 다시 분석해야 새 근거가 생깁니다.

### 3.3 2단계 — 제어 평면·자격증명·컨테이너 격리 (`K8s Control & Isolation`)

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show secrets [QUERY]` | 복구된 ServiceAccount JWT와 환경변수·힙 비밀정보 계보, 소유 파드 UID 불일치, `--detail` 시 연결된 K8s API 요청·응답 조회(별칭 `lineage`) | `--kind <k8s_sa_jwt\|env_secret\|runtime_credential>`, `--mismatch-only`, `--service-account <NS/NAME>`, `--token <ID>` |
| `show control-sockets` | 런타임 UNIX 제어 소켓 피어 연결, FD 보유자, 복원된 HTTP/2 gRPC CRI 요청·응답 조회 | - |
| `show share-host` | 태스크별 호스트 네임스페이스·자격 정보 공유(`sharing`)와 마운트·열린 FD 기반 호스트 자원 접근 경로(`access`) 조회(생략 시 둘 다 출력) | `--kind <sharing\|access>` |

### 3.4 3단계 — 교차 계층 파드 통신·세션·변조·타임라인 (`Cross-Layer Evidence`)

| 명령어 | 설명 | 전용 옵션 |
|---|---|---|
| `show between` | 노드 간·파드 간 확인된 통신 관계(Service VIP DNAT/SNAT, 5-튜플, `TIME_WAIT`, TCP 순서 번호 검증)와 `NO_CROSS_LINK` 요약(별칭 `relations`) | - |
| `show chains [QUERY]` | 런타임 핸들/고루틴 → 커널 FD → 소켓/CRI → 상대/종료 파드 연결, `cri_exec_chain` 자손 계보 및 3단계 파일 피해 귀속(별칭 `chain`) | `--kind <KIND>`, `--scope <single_node\|intra_node\|cross_node\|cluster>` |
| `show requests [QUERY]` | 타입이 확인된 Go HTTP/1·HTTP/2·gRPC 요청 객체와 활성 고루틴 스택, 커널 소켓 FD, 상대 파드 연결 | `--protocol <http1\|http2\|grpc>` |
| `show sessions [QUERY]` | 평문 HTTP, 128비트 인증 태그 검증 TLS 복호화 세션(Go `crypto/tls`·OpenSSL 3·`rustls`·`kTLS`), 대칭 AEAD 태그 검증 세션(`aead`), CRI gRPC/HTTP2 세션 조각 | `--protocol <http\|tls\|aead\|cri_grpc\|http2>`, `--source <SOURCE>` |
| `show drift [SELECTOR]` | 파일리스 실행(`memfd_fileless`), `shim` 정체성 불일치(`identity_mismatch`), 호스트 런타임 소켓 마운트(`host_socket_mount`), 실행 메모리 이상(`modified_exec_vma`), 하이브리드 ELF 복원·무패딩 파일 추출(`--save-to`) 및 메모리 회수 키 기반 암호화 파일 복호화 | `--kind <KIND>`, `--file-id <ID>`, `--save-to <DIR>`, `--max-bytes <N>` |
| `show timeline [QUERY]` | 노드 부팅 기준 시각(`KERN_BOOT_NS`), 수집 시각(`CAPTURE_UTC`), 시각 미상 잔존물(`UNKNOWN_TIME`)을 분리한 시간순 이벤트 표 | `--kind <sandbox\|process\|shim_exec\|exited\|printk\|capture\|residual>` |

관계 조회는 기록 번호와 양쪽 대상을 먼저 보여 줍니다. `show chains <ID> --detail`에서 연결 근거를 확인합니다. 파일 조회는 종류별 예시를 먼저 보여 줍니다. 같은 노드에서 같은 SSH 공개키 조각을 여러 번 찾으면 한 줄로 묶습니다. `--detail`로 발견 주소와 기록 번호를 볼 수 있고, `--json`으로 개별 기록을 읽을 수 있습니다. 임시 압축 파일만 볼 때는 `show drift --kind temporary_archive`를 사용합니다.

---

## 4. `show pod` 10개 섹션 (`--section`)

첫 화면은 파드의 고유 번호, 노드, 발견 건수와 대표 근거를 보여 줍니다. 같은 이름이 여러 개면 `--node`와 고유 번호로 대상을 정합니다. `--section`에는 이름이나 번호를 쉼표로 이어 쓸 수 있습니다.

- `show pod <UID> --section sessions --limit 3 --offset 3`은 앞의 3건을 건너뛰고 그다음 3건을 보여 줍니다.
- `show pod <UID> --section sessions --detail --all`은 해당 파드의 세션과 복구된 원문을 펼칩니다. `--all`은 건수 제한을 풉니다.
- `show pod <UID> --section boundary --json`은 파드 식별 정보와 수집 범위만 반환합니다. 섹션과 페이지를 지정하지 않은 단일 파드 JSON은 전체 보고서를 담습니다.

| 번호 | 별칭 (`--section`) | 내용 |
|---|---|---|
| `01` | `boundary`, `header`, `capture` | 파드 상태, 네임스페이스 번호(`netns`/`mntns`), 수집 시간창, 커널 수집 경계 |
| `02` | `containers`, `tree`, `tty`, `pty` | 파드에 속한 컨테이너 프로세스 계보(`exe`, `cmdline`, `environ`)와 대화형 `kubectl exec` TTY 화면 복원 |
| `03` | `between`, `relations`, `peer`, `net` | 해당 파드와 다른 파드·노드 사이의 통신 관계와 TCP 순서 번호 검증 근거 |
| `04` | `chains`, `chain`, `cross_layer` | 파드 기준 교차 계층 증거 체인 |
| `05` | `secrets`, `secret`, `lineage`, `jwt`, `api`, `api-usage` | 파드에 묶인 시크릿·SA 토큰 불일치 및 K8s API 요청·응답 상세 |
| `06` | `sessions`, `session`, `requests`, `http`, `tls`, `wire` | 파드에서 복원한 평문·TLS/AEAD 복호화 세션 |
| `07` | `drift`, `elf`, `container_drift` | 컨테이너 드리프트, `memfd` 하이브리드 ELF 복원 커버리지, 암호화 파일 복호화 결과 |
| `08` | `control`, `control-sockets` | 파드 연관 CRI 제어 소켓과 복원된 호출 |
| `09` | `share-host`, `host-access`, `isolation` | 파드의 호스트 네임스페이스 공유 상태와 호스트 경로·FD 접근 근거 |
| `10` | `gaps`, `provenance`, `boundary_gaps` | 파드별 미수집·미지원·예산 도달 경계 안내 |

---

## 5. 런타임별 분석 지원 범위 (`show requests`와 내부 엔진 기준)

`rrudrok`은 문자열 검색 결과와 런타임 자료형 해석 결과를 섞어 표현하지 않습니다.

| 런타임 | 현재 지원 수준 | `show requests` 수준 연결 가능 여부와 이유 |
|---|---|---|
| **Go (`1.26` / `1.27`, `-buildmode=exe\|pie`, `CGO_ENABLED=0\|1`)** | `requests`, `chains`(전역 `.bss`/`.data` 루트, 소형 힙, `*os.File`·`netFD` FD 승격), `sessions`(자동 TLS 및 대칭 AEAD 복호화), `drift`(암호화 파일 복호화), `secrets --detail`(K8s API 요청·응답), 호스트 CRI 데몬(`--daemon-core` 및 커널 상주 VMA)의 `ExecSync` 서버 고루틴·스트림 분석 지원 (`1.22` 등 비지원 버전이나 `runtime.g` ABI 불일치는 `unsupported` 처리) | **지원됨**. Go 실행 파일은 심볼을 제거(`strip`)해도 가비지 컬렉션과 리플렉션을 위해 구조체 필드 이름·오프셋(`abi.Type`), `_func` GC 스택맵, 고루틴 스택 경계(`[sp, hi)`)를 읽기 전용 영역에 남깁니다. |
| **Rust / Tokio, C / C++** | `sessions`(OpenSSL 3/`rustls`/AES 라운드 키·ChaCha20 후보·커널 큐/재전송 큐/해제 `sk_buff` TLS 및 AEAD 복호화), `drift`(메모리 회수 키 기반 `.enc` 복호화)와 내부 객체 기반 차이 비교(`diff`) 지원 | **배포용 스트립 바이너리에서는 타입 기반 `requests` 불가**. 디버그 심볼이 없으면 컴파일러가 재배치한 구조체 필드 오프셋 표가 메모리에 남지 않으므로, 문자열 근접성을 `requests`로 표시하지 않습니다. |
| **CPython, Node.js(V8), JVM** | 런타임 식별 후 전용 힙 해석은 `unsupported`로 구분 (커널 관계, `sessions` 평문 버퍼, `secrets` 원문 검사는 동작) | 전용 VM 구조체 해석기가 구현되기 전에는 타입 기반 요청 연결을 지원하지 않습니다. |
