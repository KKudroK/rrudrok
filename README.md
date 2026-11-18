# rrudrok

rrudrok은 Rust로 작성한 Kubernetes 메모리 포렌식 분석기입니다. KernelDump의 LiME 메모리와 ISF, PodDump의 ELF 코어와 manifest.json을 입력으로 사용합니다.

단일 노드와 다중 노드의 캡처에서 커널의 네트워크, 프로세스, VFS 상태를 사용자 공간 메모리와 대조합니다. 연결 근거와 자격 증명 발견 위치를 추적하고, 평문 HTTP와 프로토콜 버퍼를 추출합니다. memfd 실행 파일, 익명 실행 메모리, 쓰기 가능한 컨테이너 파일도 조사합니다.

- [CLI 설계, 옵션 명세, 런타임 지원 범위와 타임라인](docs/cli_design_and_reference.md)
- [kubectl 및 로그와 rrudrok v0.3.0의 시나리오별 비교](docs/SCENARIO_ANALYSIS.md)

## v0.8.0 빠른 시작

Windows x64와 Linux x64 실행 파일을 [릴리스](https://github.com/KKudroK/rrudrok/releases)에서 받습니다. 각 압축 파일의 SHA-256은 함께 제공하는 `.sha256` 파일과 `sha256sums.txt`로 확인할 수 있습니다.

```bash
rrudrok init case.json
# case.json에 노드별 KernelDump·ISF·PodDump manifest 경로를 적습니다.
rrudrok analyze --case case.json --check-inputs
rrudrok analyze --case case.json -o result
rrudrok use result
rrudrok show nodes
rrudrok show pods
rrudrok show chains
rrudrok show requests --all
rrudrok show sessions --pod web-gateway
rrudrok show chains --detail
```

`case.json`의 상대 경로는 그 파일이 있는 폴더를 기준으로 읽습니다. 한 파일에는 한 클러스터의 노드를 넣습니다. 다른 클러스터는 별도 파일과 결과 폴더로 분석하고 `rrudrok use`로 바꿉니다. 같은 노드 이름이 중복되거나 PodDump의 노드·부팅 식별자가 KernelDump와 다르면 분석 전에 멈춥니다. `--check-inputs`는 입력 구성과 귀속 검사이며 덤프 전체 해시·ISF 해석 성공을 보장하지 않습니다.

`use`는 현재 폴더의 `.rrudrok.json`에 선택한 결과를 저장합니다. 조회 경로는 `-o` → `RRUDROK_OUT` → 현재 폴더의 `analysis.db` → `.rrudrok.json` 순서로 선택합니다. 기존 결과 폴더는 덮어쓰지 않습니다.

`analyze`는 입력 확인 → 노드별 분석 → 노드 간 연결 → 결과 마무리의 상태 화면을 같은 자리에서 갱신합니다. 각 노드 아래에 커널 상태와 Pod를 표시하고, Pod 아래에 PID·프로세스 이름·식별한 런타임과 버전·현재 분석 단계·소요 시간을 표시합니다. 런타임을 알아내기 전에는 `detecting`, 대기 중에는 `WAITING`, 지원하지 않는 버전은 `UNSUPPORTED`로 구분합니다. 분석 일부가 지원되지 않아도 결과 저장을 성공했다면 저장 단계는 `FINISHED`입니다.

작은 터미널에서는 표시 범위를 자동으로 넘기며, 완료하면 전체 결과 트리를 남깁니다. 파일이나 파이프로 출력을 보낼 때는 최종 상태 화면을 한 번만 기록합니다. 기존처럼 단계 시작·종료 줄을 계속 추가하지 않습니다.

단계별 시간은 결과 폴더의 `details/timings.json`에도 저장합니다. 병렬 작업과 그 안의 세부 작업은 시간이 겹치므로 각 시간을 더한 값이 전체 분석 시간은 아닙니다. `--json`과 `--quiet`는 진행 출력을 숨기며 시간 기록은 유지합니다.

`--verify-hashes`를 넣으면 덤프 전체를 읽는 SHA-256 검사를 추가로 수행합니다. 이 옵션을 빼면 전체 덤프 해시 검사를 하지 않습니다. 입력 크기·노드 수·분석 기능·저장 장치·파일 캐시·해시 검사 여부가 다르면 전체 시간을 직접 비교할 수 없습니다. 이전의 약 4초 측정은 Go 서비스 분석을 검증한 수치가 아니며, 모든 입력의 실행 시간을 보장하지 않습니다.

기본 화면은 핵심 항목을 표시하고 `--detail`로 근거와 긴 항목을 펼칩니다. 표는 터미널 너비에 맞춰 줄을 나눕니다. 원문 값은 자르거나 자동으로 가리지 않습니다. 자동 감지가 맞지 않으면 `--width 100`을 지정할 수 있습니다. `--json`은 줄바꿈용 화면 가공 없이 전체 데이터를 제공합니다.

요약은 세로 목록으로 표시하며 Core가 있는 프로세스와 커널에서만 발견한 프로세스를 구분합니다. 세션·연결·비밀정보·파일 흔적은 구분선으로 나누고 복구한 원문은 청록색으로 표시합니다. `--color never`로 색상을 끌 수 있습니다. 진행 화면은 0.5초마다 바뀐 줄만 갱신하며, 작은 화면의 페이지는 8초마다 전환합니다. 분석 작업 자체에 지연을 넣지는 않습니다.

`show drift`는 파일과 실행 가능 메모리의 관측 결과입니다. 수집 이전의 기준 자료가 없다면 컨테이너 시작 후 변조됐다고 단정하지 않습니다. `show timeline [검색어] [--kind <종류>]`는 노드 부팅 기준 시각(`KERN_BOOT_NS`: 파드 샌드박스 대비 경과 시간, `containerd-shim` 하위 실행, SLAB에 남은 종료 프로세스·이름 불일치 스레드의 시작 시각, 커널 `printk`), 수집 시각, 시각을 알 수 없는 잔존물(`UNKNOWN_TIME`)을 나눠 표시합니다. 명령어 설계 기준과 런타임별 지원 범위는 [CLI 설계 기준과 명령어 명세](docs/cli_design_and_reference.md), 파일 복구 범위는 [파일 복구와 결과 읽기](docs/recovery_and_views.md)를 참고하세요.

프로세스 메모리의 HTTP 문자열은 그 자체로 특정 소켓을 증명하지 않습니다. 소유한 소켓의 큐에서 같은 바이트가 하나로 확인될 때만 연결합니다. 같은 식별자가 연결된 여러 파드에서 발견된 결과는 `multi_hop_correlation / MEDIUM`으로 표시하며, `AT`·`AND`는 전송 방향을 뜻하지 않습니다. 전체 원문과 연결 근거는 `--json`으로 확인할 수 있습니다.

Go의 실제 요청 연결은 `show requests`로 봅니다. 현재 HTTP/1 서버 요청을 가리키는 객체 주소, 고루틴의 스택 참조, 커널 소켓 양쪽 주소, 상대 소켓을 가진 Pod UID를 대조합니다. 같은 문자열이나 같은 프로세스라는 이유만으로 요청을 연결하지 않습니다. 실제 Go 1.26.8 서비스의 검증 범위와 제외 조건은 [Go 요청 분석](docs/go_request_analysis.md)에 적었습니다.

## Rust 런타임 분석

PodDump에서 Rust 프로세스의 스택, 힙 객체, 함수 동작을 분석합니다. **Rust 1.80.0~1.100.0의 Linux x86-64 GNU 프로필 31개**를 내장하며, 캡처에 남은 rustc 커밋으로 버전을 식별합니다. 힙 해석은 glibc 기준입니다.

### 실행

같은 노드의 KernelDump, ISF, PodDump manifest와 ELF 코어를 준비합니다. 출력 디렉터리는 새 경로를 사용하고, 조회할 때는 1234:5678을 실제 대상 ID로 바꿉니다.

    rrudrok analyze --kernel-dump ./kernel-dump --isf ./symbols.json --pod-manifest ./poddump/manifest.json --pod-core-dir ./poddump -o ./result
    rrudrok show -o ./result --target-id 1234:5678 objects --detail
    rrudrok show -o ./result --target-id 1234:5678 code main --detail --json

### 분석 내용

| 영역 | 결과 |
| --- | --- |
| 입력과 스택 | ELF와 manifest 검증, 레지스터와 CFI 기반 스택 복원 |
| 힙과 객체 | glibc 청크, String, Vec, HashMap, dyn 객체와 Tokio task 후보 |
| 참조와 아티팩트 | 포인터 참조 후보, HTTP 평문, 자격 증명, manifest의 파일과 소켓 정보 |
| 함수 동작 | 스택과 객체에 연결된 함수를 우선 분석하고, 직접 호출의 결과 버퍼 쓰기와 읽기를 추적 |

조회 인덱스는 **analysis.db**, 상세 레코드는 **records/details.jsonl**에 저장합니다. 객체와 참조는 후보이며, 함수 결과는 캡처된 명령을 해석한 내용입니다. 실제 반환값과 실행된 분기는 별도 근거가 필요합니다.

### 검증 결과

워크스페이스 테스트 **257개 통과**. 실제 Kubernetes PodDump 4개에서 자동 버전 식별, 프로필 선택, ripgrep main의 부분 해석과 호출 추적 결과가 기존 작업본과 일치했습니다.

| Rust 버전 | main의 해석 명령 수 | 결과 버퍼를 추적한 호출 수 |
| --- | ---: | ---: |
| 1.80.0 | 206 / 256 | 2 |
| 1.80.1 | 206 / 256 | 2 |
| 1.89.0 | 919 / 1,175 | 1 |
| 1.100.0 | 130 / 167 | 2 |

## 런타임 제어 소켓 추적

```bash
rrudrok show control-sockets --pod namespace/pod --detail
rrudrok show pod namespace/pod --section control
rrudrok inspect <연결 또는 호출 ID>
```

KernelDump의 UNIX peer·FD 보유자·원본 수신 큐를 연결하고, 남아 있는 HTTP/2 gRPC CRI 요청·응답을 복원합니다. RPC 상태와 명령 종료 코드를 분리하며 공유 FD·누락 바이트·HPACK 문맥 유실은 불확실성으로 표시합니다. 사용자 소켓 경로는 `analyze --control-socket-path <PATH>`로 추가합니다. [로직·지원 범위·실제 K3s 검증](docs/CONTROL_SOCKETS.md)을 참고하세요.

## 호스트 공유 상태와 접근 경로 분석

```bash
rrudrok show share-host --pod namespace/pod --detail
rrudrok show share-host --pod namespace/pod --kind sharing --detail
rrudrok show share-host --pod namespace/pod --kind access --detail
rrudrok show pod namespace/pod --section share-host,host-access
rrudrok inspect <태스크 또는 호스트 접근 ID>
```

태스크별 namespace와 자격 정보를 호스트 기준과 비교하고, mount/dentry 관계와 보유 FD로 호스트 자원 연결을 복원합니다. `--kind sharing`은 공유 상태, `--kind access`는 접근 경로를 선택하며 생략하면 두 결과를 함께 보여줍니다. 자원 노출, FD 보유, 완료된 I/O를 구분합니다. [로직과 검증 범위](docs/ISOLATION_HOST_ACCESS.md)를 참고하세요. `inspect`와 `show cases`는 기존 사용법을 위한 호환 명령으로 유지합니다.

## ServiceAccount 토큰 API 요청 분석

```sh
rrudrok show secrets --pod namespace/pod --kind k8s_sa_jwt --detail
rrudrok show secrets --service-account namespace/name --detail
rrudrok show secrets --token <토큰 ID> --detail
rrudrok show pod namespace/pod --section api
rrudrok inspect <요청 또는 토큰 ID>
```

SA 토큰의 식별·발견 위치·소유 UID 불일치는 기존 자격 증명 분석과 공통으로 처리한다. `show secrets --detail`은 같은 `api:token:<SHA-256>` ID에 요청·응답 관계를 연결해 보여준다. `--service-account`와 `--token`으로 좁혀 볼 수 있다. 경계가 불명확한 JWT 조각은 별도 후보로 남긴다.

토큰의 발견 위치와 완전한 Authorization 헤더를 연결하고, Go 응답의 요청 참조에서 HTTP 상태를 복원합니다. 토큰 보유와 요청·응답 관찰을 구분합니다. [분석 로직과 실제 K8s 실험](docs/API_USAGE.md)을 참고하세요.

## 분석 대상 필터

`--target-id`에는 분석 결과에 저장된 PodDump 대상 ID(일반적으로 `PID:시작시각 ticks`)를 사용합니다. 여러 노드의 ID가 같으면 `--node` 또는 노드 접두사가 포함된 ID로 구분합니다. 커널 FD·호스트 자원은 같은 노드와 수집·부팅 범위에 연결된 프로세스만 선택하며, 컨테이너 ID나 ID 마지막 숫자로 대체 매칭하지 않습니다. PodDump 수집 여부와 관계없이 호스트 PID로 조회하려면 `--pid`를 사용합니다.

대상 ID와 세대 정보를 보존하지 않은 일반 자격 증명 위치는 `--target-id` 결과에서 제외하며, 필터를 생략하면 기존대로 조회됩니다.

## 주요 분석 기능

| 영역 | 확인하는 내용 |
| --- | --- |
| Go HTTP/1 서버 요청 | show requests에서 현재 요청과 메모리에 남은 요청 객체를 확인합니다. 활성 스택의 고루틴 참조, 커널 FD의 양쪽 주소, 상대 소켓을 단독 소유한 Pod를 대조합니다. TLS, HTTP/2, 클라이언트 요청의 소유 관계는 확인 범위에 포함되지 않습니다. |
| 커널과 런타임 증거 연결 | show chains에서 런타임 상태와 열린 FD를 conntrack DNAT의 Service VIP와 백엔드 Pod IP에 연결합니다. SNAT와 TLS ClientHello SNI, 32비트 TCP 시퀀스, Pod 내부 루프백과 UNIX 소켓도 대조합니다. 종료된 상대의 메모리 단서와 노드 간 상관관계 ID를 표시합니다. |
| CRI 호출과 실행 계보 | ControlTrace와 session_buffers에서 CRI 요청과 전송 주체를 대조합니다. 전송 바이트가 없으면 containerd 런타임에서 남은 객체, 활성 호출, 실행 연결 순으로 근거를 확인합니다. 요청 객체에서 server_fd와 UNIX 상대 소켓을 거쳐 containerd-shim 자식에 연결하고, 파일 접근은 열린 FD, 닫힌 FD의 런타임 참조, 같은 Pod의 정황으로 구분합니다. |
| 자격 증명과 ServiceAccount JWT | show secrets에서 JWT의 sa, pod, pod_uid, iss, exp와 환경변수 및 힙과 스택의 복사본을 확인합니다. 토큰과 보유 Pod의 UID 불일치, 여러 Pod나 노드에서 발견된 동일 자격 증명을 표시합니다. |
| HTTP, TLS와 CRI 세션 | show sessions에서 HTTP/1 평문, TLS ClientHello의 SNI와 ALPN, CRI의 ExecSync, Exec, Attach 프레임을 조회합니다. Go crypto/tls, OpenSSL 3, rustls, Linux kTLS의 TLS 1.2와 1.3은 AES-128/256-GCM과 ChaCha20-Poly1305의 128비트 AEAD 인증 태그를 검증한 경우에 평문을 표시합니다. |
| 파일과 실행 메모리 | show drift에서 memfd, containerd-shim 자식의 실행 파일과 프로세스 이름 불일치, 호스트 런타임 소켓, 익명 실행 VMA, 연결이 끊긴 파일, 쓰기 가능한 컨테이너 파일을 확인합니다. ELF64 복원은 페이지 캐시와 읽을 수 있는 비쓰기 PodDump VMA를 합칩니다. 누락 범위를 기록하고 전체 바이트가 확인된 파일에 SHA-256을 제공합니다. --file-id와 --save-to로 복원한 바이트를 내보냅니다. |
| Pod 비교와 상세 보고서 | show diff는 같은 워크로드의 복제본 또는 지정한 두 Pod의 프로세스, 파일, 네트워크 주소, 자격 증명, Go 객체 필드를 비교합니다. show pod는 경계, 프로세스, 런타임, 소켓, 자격 증명 등 16개 영역을 모아 보여줍니다. |
| 런타임과 결과 형식 | PodDump와 호스트 CRI 데몬에서 Go 1.26과 1.27의 실행 파일 및 PIE를 CGO 설정에 관계없이 대상으로 삼습니다. GC 스택맵과 mspan으로 객체와 고루틴을 조사합니다. C, C++, Rust, Tokio 객체 후보는 show objects로 조회합니다. 지원하지 않는 구조는 unsupported로 표시합니다. 결과는 스키마 v7의 SQLite와 JSONL로 저장하며 v2, v4, v5, v6 결과를 읽을 수 있습니다. |

## 저장소 구성

| 경로 | 역할 |
| --- | --- |
| crates/rrudrok-core | LiME, ELF 코어, manifest 입력 처리, Kubernetes Pod UUID 검증, 공통 데이터 모델 |
| crates/rrudrok-kernel | Linux 커널 ISF 해석과 소켓, conntrack, TCP 시퀀스, 페이지 캐시, PTY/TTY, SLAB, VFS 복원 |
| crates/rrudrok-runtime | Go, C, C++, Rust, Tokio의 객체와 스택 분석, 함수 동작과 메모리 흔적 해석 |
| crates/rrudrok-storage | SQLite와 JSONL 저장 및 조회, 노드 결과 병합, 증거 연결, 페이지 캐시 파일 추출 |
| crates/rrudrok-cli | init, analyze, use, show, read-memory 명령과 터미널 및 JSON 출력 |

## 빌드와 테스트

```bash
cargo test --workspace --locked
cargo build --release --locked
```

빌드한 실행 파일은 Linux에서 target/release/rrudrok, Windows에서 target/release/rrudrok.exe에 생성됩니다.

## 사용법

### 1. 단일 노드 또는 다중 노드 덤프 분석

--kernel-dump를 두 번 이상 지정하면 다중 노드 분석을 실행합니다. --isf, --pod-manifest, --pod-core-dir도 노드별 입력에 맞춰 지정합니다.

```bash
# 단일 노드
rrudrok analyze \
  --kernel-dump <KERNEL_DUMP_DIR> \
  --isf <ISF_JSON_OR_XZ> \
  --pod-manifest <MANIFEST_JSON> \
  --pod-core-dir <POD_CORE_DIR> \
  --out <OUT_DIR>

# 다중 노드
rrudrok analyze \
  --kernel-dump <NODE1_KERNEL_DUMP> \
  --kernel-dump <NODE2_KERNEL_DUMP> \
  --isf <ISF_PATH> \
  --pod-manifest <NODE1_MANIFEST> \
  --pod-manifest <NODE2_MANIFEST> \
  --pod-core-dir <NODE1_CORES> \
  --pod-core-dir <NODE2_CORES> \
  --out <OUT_DIR>
```

추가 옵션
- **--daemon-core <경로>**는 종료된 Pod의 메타데이터를 찾을 containerd 또는 shim ELF 코어를 지정합니다. 여러 번 지정할 수 있습니다.
- **--control-socket-path <경로>**는 추가로 검사할 UNIX 제어 소켓의 정확한 경로를 지정합니다. 여러 번 지정할 수 있습니다.
- **--verify-hashes**는 입력 파일의 SHA-256을 계산하고 대조합니다.
- **--timeout <초>**는 분석의 시간 예산을 초 단위로 지정합니다.

### 2. 분석 결과 조회

rrudrok show --help에서 개요와 비교, 주요 발견, 상세 조회, 커널 원자료 조회 명령을 확인할 수 있습니다.

```bash
# 1단계. 전체 현황, 복제본 비교, Pod 상세 보고서
rrudrok show --out <OUT_DIR>
rrudrok show --out <OUT_DIR> nodes
rrudrok show --out <OUT_DIR> pods
rrudrok show --out <OUT_DIR> diff [<BASELINE_POD> <TARGET_POD>] [--namespace <NS>]
rrudrok show --out <OUT_DIR> pod <UID|NAME|NS/NAME> [--section 3,4,9,10,12,13,14,15]
rrudrok show --out <OUT_DIR> pod --all [--section chains,secrets,control]

# 2단계. 주요 발견, 증거 연결, 타임라인
rrudrok show --out <OUT_DIR> drift [SELECTOR] [--kind <KIND>]
rrudrok show --out <OUT_DIR> drift --file-id <FILE_ID> --save-to <EXTRACT_DIR>
rrudrok show --out <OUT_DIR> secrets [QUERY] [--kind <KIND>] [--mismatch-only]
rrudrok show --out <OUT_DIR> chains [QUERY] [--kind <KIND>] [--scope <SCOPE>]
rrudrok show --out <OUT_DIR> sessions [QUERY] [--protocol <PROTO>] [--source <SOURCE>]
rrudrok show --out <OUT_DIR> requests [QUERY]
rrudrok show --out <OUT_DIR> control-sockets
rrudrok show --out <OUT_DIR> timeline [QUERY] [--kind <KIND>]

# 3단계. 프로세스, 런타임과 커널 상세 조회
rrudrok show --out <OUT_DIR> processes [--tree]
rrudrok show --out <OUT_DIR> process <PID|TARGET_ID|COMM>
rrudrok show --out <OUT_DIR> between
rrudrok show --out <OUT_DIR> net [--protocol <PROTO>] [--external-only]
rrudrok show --out <OUT_DIR> share-host
rrudrok show --out <OUT_DIR> host-access
rrudrok show --out <OUT_DIR> files [SELECTOR] [--file-id <ID> --save-to <DIR>]
rrudrok show --out <OUT_DIR> objects [QUERY] [--category <CATEGORY>] [--all]
rrudrok show --out <OUT_DIR> goroutines
rrudrok show --out <OUT_DIR> code [QUERY]
rrudrok show --out <OUT_DIR> find <QUERY>
# 커널 원자료 조회는 fds, threads, vfs, slab, printk 사용
```

공통 조회 옵션은 --node, --pod, --pid, --target-id, --limit, --offset, --all, --detail입니다. 출력은 --json, --quiet, --width, --color로 조정합니다.

### 3. 메모리 바이트 직접 조회

```bash
rrudrok read-memory \
  --out <OUT_DIR> \
  --input-id <lime:primary|core:TARGET_ID> \
  --space <virtual|physical> \
  --address <0xHEX_OR_DEC> \
  --size <BYTES>
```

## 측정 성능과 검증

이전 Python 분석기 v0.1.0과 비교한 실험입니다.

| 실험 | Python | rrudrok | 속도 향상 |
| --- | ---: | ---: | ---: |
| native_lab_001 | 115.9초 | 8.4초 | 13.8배 |
| multi_node_attack, 노드 3대 | 72.4초 | 7.3초 | 9.9배 |
| scenario_kforensics | 330.4초 | 8.9초 | 37.1배 |

v0.3.0에서 증거 연결, 자격 증명 추적, 세션, 파일과 실행 메모리 분석을 켠 결과입니다.

| 실험 | 소요 시간 | 주요 결과 |
| --- | ---: | --- |
| scenario_kforensics_20261107 | 29,719 ms | 단일 노드, 레코드 272,531개, 연결 20개, 자격 증명 6개, 세션 28개, 파일 관측 8개, /memfd:stealth_loader.bin에서 336바이트 추출 |
| multi_node_attack_20261113 | 7,838 ms | 노드 3대, Pod 15개, 연결 4개, TCP 시퀀스 일치, 자격 증명 3개, 세션 11개, 파일 관측 8개, decoy-pod는 연결에서 제외 |
| alert_triage_multinode_20261113 | 21,161 ms | 노드 3대, Pod 18개, 연결 6개, 세션 10개, 파일 관측 8개, /export의 dry-run과 live 구분 |
| native_lab_001 | 9,841 ms | C, C++, Rust, Tokio, 레코드 30,964개, 검증 스크립트 통과, 자격 증명 4개, 런타임 객체 112개, 표준 라이브러리 항목 55개 제외 |

## 분석 범위와 한계

- 여러 노드의 KernelDump는 노드별로 순차 수집하므로 KERN_BOOT_NS 수집 구간이 서로 다릅니다.
- 네트워크 연결과 공통 문자열은 캡처에서 관찰한 근거입니다. 침해 확산을 판단하려면 추가 증거가 필요합니다. NO_CROSS_LINK는 수집 범위에서 연결을 발견하지 못했다는 뜻입니다.
- TLS 복호화는 캡처에 남은 암호문을 대상으로 합니다. 커널 소켓 큐(sk_receive_queue, sk_write_queue, tsorted_sent_queue, out_of_order_queue, sk_backlog), 해제된 sk_buff, tls.Conn.rawInput과 사용자 공간 버퍼를 조사합니다. 지원하는 암호군의 128비트 AEAD 인증 태그를 검증했을 때 평문을 출력합니다. 덮어쓴 데이터나 지원 범위 밖 암호군의 트래픽은 메모리만으로 복구할 수 없습니다.
- 전체 실험 절차와 명령 예시는 [시나리오별 분석](docs/SCENARIO_ANALYSIS.md)을 참고하세요.
