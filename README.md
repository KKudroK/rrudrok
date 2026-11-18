# rrudrok

Pure-Rust Kubernetes kernel (`LiME` + `ISF`) and container runtime (`PodDump` ELF core + `manifest.json`) memory forensics analyzer.

`rrudrok` correlates kernel network/process/VFS state with user-space ELF core memory across single-node and multi-node captures, reconstructs evidence chains, tracks credential/JWT sightings, extracts plaintext HTTP/wire buffers, and surfaces file and executable-memory findings (`memfd` binaries, anonymous executable VMAs, writable container files).

- CLI design principles, full option specification, runtime matrix, and timeline mechanics (Korean): [docs/cli_design_and_reference.md](docs/cli_design_and_reference.md)
- Detailed Korean scenario comparison (`kubectl` / logs vs. `rrudrok v0.3.0`): [docs/SCENARIO_ANALYSIS.md](docs/SCENARIO_ANALYSIS.md)

## v1.0.0 빠른 시작

Windows x64와 Linux x64 실행 파일을 [Releases](https://github.com/KKudroK/rrudrok/releases)에서 받습니다. 각 압축 파일의 SHA-256은 함께 제공하는 `.sha256` 파일과 `sha256sums.txt`로 확인할 수 있습니다.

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
rrudrok show objects --detail
rrudrok show goroutines --detail
rrudrok show code --detail
rrudrok show drift --detail
rrudrok show sessions --protocol aead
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

## Analysis capabilities

- **Typed Go HTTP/1 server requests (`show requests`)**: Shows current and retained request objects, unique active-stack goroutine references, endpoint-checked kernel FDs and uniquely owned reverse-socket peer Pods. TLS, HTTP/2 and client request ownership remain unresolved.
- **Cross-layer semantic evidence chains (`show chains`)**: Connects runtime state, open FDs, Linux `conntrack` DNAT (`Service VIP -> backend Pod IP`) and SNAT egress (masquerade NAT paired with TLS ClientHello SNI), 32-bit TCP sequence verification (`tcp_seq_check`), intra-Pod loopback/Unix links, unified `ControlTrace`+`session_buffers` CRI control/exec wire attribution (`cri_wire_confirmed` `HIGH` distinguishing unique `pod_mount_verified`/`host_cli` senders from `sender_ambiguous` and `request_consumed_or_unavailable`) plus single-capture `W1` host `containerd` Go server runtime attribution when CRI wire queues are empty (`server_runtime_inferred`: Tier 1 `tier1_residual_object_only` `LOW`, Tier 2 `tier2_active_server_call` distinguishing `host_kubelet`/`sender_unknown`/`sender_ambiguous`/`ambiguous_concurrent_exec`, and Tier 3 `tier3_inferred_exec_chain` `MEDIUM` via GC-stackmap + `mspan`-live request and `http2Server.activeStreams` -> `server_fd` -> unique `AF_UNIX` peer -> unique `containerd-shim` child), strict `containerd-shim` -> descendant (`memfd` Go child) execution lineage, 3-tier victim file attribution (`open_fd_or_inflight_syscall` / `closed_fd_runtime_object_ref` / `co_located_in_pod_actor_unproven`), dead/terminated peer RAM hints, and shared correlation IDs across single-node and multi-node clusters.
- **Credential & ServiceAccount JWT lineage (`show secrets`)**: Recovers Kubernetes ServiceAccount JWT claims (`sa`, `pod`, `pod_uid`, `iss`, `exp`), flags `TOKEN_POD_UID_MISMATCH` when a JWT's `pod_uid` differs from its host Pod UID (`--mismatch-only`), and extracts environment variables (`core_environ`) plus heap/stack key-value copies (`core_rw_kv`, `core_rw_buffer`), deduplicating local sightings while tracking `CROSS_POD_SPREAD` / `CROSS_NODE_SPREAD` in full raw form (terminal control bytes escaped safely).
- **Plaintext HTTP, TLS & tag-verified AEAD decryption (`show sessions`, `show drift`)**: Extracts HTTP/1 request/response lines, TLS ClientHello SNI/ALPN metadata, best-effort 128-bit AEAD tag-verified TLS 1.2/1.3 decryption across Go `crypto/tls`, OpenSSL 3 (`C`/`C++`), `rustls`, and Linux `kTLS` (`--protocol tls`, `AES-128/256-GCM`, `ChaCha20-Poly1305`) over RX/TX, TCP retransmit (`tsorted_sent_queue`), freed SLAB `sk_buff`s, and `rawInput`/heap buffers, plus **tag-verified symmetric AEAD (`AES-128/192/256-GCM`, `ChaCha20-Poly1305`) decryption** (`--protocol aead` across sockets, pipes, and cross-node runtime frames such as `ReceiveState.Frame`, and `show drift` across encrypted container/OverlayFS `.enc` files using memory-recovered keys and nonces), alongside CRI `RuntimeService`/`ImageService` gRPC-HTTP/2 wire frames (`ExecSync`, `Exec`, `Attach`), hosts, socket FD peer metadata (`sock=...`), and correlation tokens.
- **File/memory findings, runtime sockets, AEAD file decryption & identity checks (`show drift`)**: Surfaces `/memfd:...` fileless executables (`memfd_fileless`), `containerd-shim` child identity mismatches (`identity_mismatch` where `comm`/`cmdline` diverge from `exe`), exposed host runtime/kubelet socket mounts (`host_socket_mount`, recognizing containerd/CRI and k3s tmpfs paths while suppressing own-Pod kubelet mounts), anonymous executable VMAs (`modified_exec_vma`), `unlinked_artifact`, and `writable_container_artifact` entries, including 128-bit tag-verified AEAD decryption of encrypted container/OverlayFS files (`AEAD DECRYPT`, `DECRYPTED FILE DATA`). Performs hybrid ELF64 reconstruction combining kernel page-cache extents with clean non-writable (`!PF_W && PF_R`) `PodDump` VMAs while excluding COW writable (`rw-p`) segments, exposing explicit gap/function coverage (`byte_and_code_coverage`) and gating whole-file `sha256` strictly on zero missing bytes. Export assembled bytes with `--file-id <ID> --save-to <DIR>`; missing ranges remain explicit and are never zero-filled. Change since startup requires separate baseline evidence.
- **Pod replica baseline comparison (`show diff`)**: Automatically compares Pod replicas sharing a derived workload stem against the cleanest baseline peer (`show diff`), or compares two explicit Pods (`show diff <BASELINE_POD> <TARGET_POD>`), across processes, drift findings, network endpoints, secrets, and Go runtime object fields.
- **16-section Pod Case Dossier (`show pod <POD>`)**: Unifies sections `[01]`–`[16]` (`boundary`, `slab`, `tree`, `tty`, `runtime`, `net`, `vfs`, `gaps`, `chains`, `secrets`, `sessions`, `drift`, `control`, `share-host`, `host-access`, `api`) alongside 4-state pod lifecycle classification (`SANDBOX_ALIVE`, `OOM_KILL_CANDIDATE`, `RESTART_STAGED`, `POLICY_BOUNDARY_ONLY`), with runtime global roots and child FD bindings shown in `[05]`.
- **Global `.bss`/`.data` root recovery, multi-runtime dialect code reconstruction & Schema v8**: Decodes Go `1.26`/`1.27` (`-buildmode=exe|pie`, `CGO_ENABLED=0|1`, `_func` GC stackmaps, `mspan` liveness, `.bss`/`.data` global symbols/roots including `var heldState *T` and `any`/`interface{}` globals with child `*os.File` pipe & `*net.TCPConn` FD promotion into `runtime_roots` & `runtime_resource_bindings`, `go_value`, `goroutines` with `show goroutines [QUERY]`) across both PodDump cores and host CRI daemons (`--daemon-core` ELF cores or resident LiME daemon VMAs), Native/Rust (`C`/`C++`/`Rust`/`Tokio`: global `.bss`/`.data` roots, `rust_vec`, `rust_string`, `rust_hashmap`, `rust_tokio_task`, `rust_box_dyn`, `rust_arc_dyn`, `rust_ref_dyn`, `cpp_object_candidate`, `heap_block`), authentic per-runtime code reconstruction dialects (`go` ABI/multi-return, `rust` demangled/`Result`/`Option`/slice, `c`/`cpp` SysV ABI/`this`/vtable + ELF DWARF `.debug_line` `source_file:source_line` in `show code --detail` and `inspect <UNIT_ID>`), categorizes heap objects (`--category tls|crypto|http|config|...`), filters runtime stdlib boilerplate by default (`show objects --all` to inspect all), gates unsupported Go/runtime layouts explicitly as `unsupported`, and writes `Schema v8` SQLite + JSONL packs while preserving read-only `Schema v2`–`v7` compatibility.

## Workspace Structure

- `crates/rrudrok-core`: Dump ingestion (`LiME`, ELF cores, manifests), ELF DWARF `.debug_line` source mapping, strict Kubernetes Pod UUID parsing, AES-128/192/256 & ChaCha20-Poly1305 verified decryption, shared models for Schema v2–v8 and control sockets
- `crates/rrudrok-kernel`: Linux kernel `ISF` parsing, socket/`conntrack`/TCP sequence, bidirectional pipe & TTY extraction, `dcache`/page cache, `PTY/TTY`, `SLAB` dead-task (`KT_MISMATCH`) & `VFS` residual extraction
- `crates/rrudrok-runtime`: `Go` (`1.26`/`1.27`), `Native` (`C`/`C++`/`Rust`/`Tokio`) stack + `.bss`/`.data` global root & object recovery, child FD promotion, multi-runtime dialect pseudocode lifting, and RW core credential/session scanning
- `crates/rrudrok-storage`: `Schema v8` SQLite writer/reader (`Schema v2`–`v7` read-only compatible), cluster merger, `cross_layer` chains & AEAD file/frame/cross-node decryption, secret `lineage`, `drift` builder, and page-cache extraction (`--save-to`)
- `crates/rrudrok-cli`: CLI (`init`, `analyze`, `use`, `show`, `read-memory` with `--node`) and terminal/JSON renderers

## Build & Test

```bash
cargo test --workspace --locked
cargo build --release --locked
```

The release binary is placed at `target/release/rrudrok` (or `target/release/rrudrok.exe` on Windows).

## Usage

### 1. Analyze single-node or multi-node dumps

Passing `--kernel-dump` two or more times automatically switches `analyze` into multi-node cluster mode (with matching repeatable `--isf`, `--pod-manifest`, `--pod-core-dir` inputs):

```bash
# Single node
rrudrok analyze \
  --kernel-dump <KERNEL_DUMP_DIR> \
  --isf <ISF_JSON_OR_XZ> \
  --pod-manifest <MANIFEST_JSON> \
  --pod-core-dir <POD_CORE_DIR> \
  --out <OUT_DIR>

# Multi-node cluster (repeatable inputs)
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

Optional flags:
- `--daemon-core <PATH>`: explicit `containerd`/shim ELF core dump for dead-pod metadata carving (repeatable)
- `--control-socket-path <PATH>`: additional exact UNIX control socket pathname candidate (repeatable)
- `--verify-hashes`: compute and verify input SHA-256 hashes
- `--timeout <SECONDS>`: soft analysis timeout budget

### 2. Inspect analysis findings (`show`)

`rrudrok show --help` organizes subcommands into three investigation stages (`1. Overview & Diff`, `2. Key Findings`, `3. Drill-Down`, plus optional `Low-Level Kernel` views) without exposing internal storage plumbing:

```bash
# Stage 1: Overview, replica comparison, and pod dossiers ([01]..[15])
rrudrok show --out <OUT_DIR>
rrudrok show --out <OUT_DIR> nodes
rrudrok show --out <OUT_DIR> pods
rrudrok show --out <OUT_DIR> diff [<BASELINE_POD> <TARGET_POD>] [--namespace <NS>]
rrudrok show --out <OUT_DIR> pod <UID|NAME|NS/NAME> [--section 3,4,9,10,12,13,14,15]
rrudrok show --out <OUT_DIR> pod --all [--section chains,secrets,control]

# Stage 2: Key findings, cross-layer chains, and timeline
rrudrok show --out <OUT_DIR> drift [SELECTOR] [--kind <KIND>]
rrudrok show --out <OUT_DIR> drift --file-id <FILE_ID> --save-to <EXTRACT_DIR>
rrudrok show --out <OUT_DIR> secrets [QUERY] [--kind <KIND>] [--mismatch-only]
rrudrok show --out <OUT_DIR> chains [QUERY] [--kind <KIND>] [--scope <SCOPE>]
rrudrok show --out <OUT_DIR> sessions [QUERY] [--protocol <PROTO>] [--source <SOURCE>]
rrudrok show --out <OUT_DIR> requests [QUERY]
rrudrok show --out <OUT_DIR> control-sockets
rrudrok show --out <OUT_DIR> timeline [QUERY] [--kind <KIND>]

# Stage 3: Drill-down & low-level kernel views
rrudrok show --out <OUT_DIR> processes [--tree]
rrudrok show --out <OUT_DIR> process <PID|TARGET_ID|COMM>
rrudrok show --out <OUT_DIR> between
rrudrok show --out <OUT_DIR> net [--protocol <PROTO>] [--external-only]
rrudrok show --out <OUT_DIR> share-host
rrudrok show --out <OUT_DIR> host-access
rrudrok show --out <OUT_DIR> files [SELECTOR] [--file-id <ID> --save-to <DIR>]
rrudrok show --out <OUT_DIR> objects [QUERY] [--category <CATEGORY>] [--all]
rrudrok show --out <OUT_DIR> goroutines [QUERY]
rrudrok show --out <OUT_DIR> code [QUERY]
rrudrok inspect --out <OUT_DIR> <UNIT_ID>
rrudrok show --out <OUT_DIR> find <QUERY>
# Low-level kernel tables: fds, threads, vfs, slab, printk
```

Global `show` filters include `--node`, `--pod`, `--pid`, `--target-id`, `--limit`, `--offset`, `--all`, and `--detail`; top-level output controls are `--json`, `--quiet`, `--width`, and `--color <auto|always|never>`.

### 3. Direct raw memory inspection (`read-memory`)

```bash
rrudrok read-memory \
  --out <OUT_DIR> \
  [--node <NODE_NAME>] \
  --input-id <lime:primary|core:TARGET_ID> \
  --space <virtual|physical> \
  --address <0xHEX_OR_DEC> \
  --size <BYTES>
```

## Observed Performance & Verification

Compared with the earlier Python analyzer (`v0.1.0` baseline measurements):
- `native_lab_001`: `115.9s -> 8.4s` (**13.8x** faster)
- `multi_node_attack` (3 nodes): `72.4s -> 7.3s` (**9.9x** faster)
- `scenario_kforensics`: `330.4s -> 8.9s` (**37.1x** faster)

With full `v0.3.0` cross-layer chain, secret lineage, session buffer, and drift analysis enabled:
- `scenario_kforensics_20261107` (single node, `272,531` records): `29,719 ms` (`chains=20`, `secrets=6`, `sessions=28`, `drift_files=8`, `/memfd:stealth_loader.bin` `336 B` extracted)
- `multi_node_attack_20261113` (3 nodes, `15` pods): `7,838 ms` (`chains=4`, `tcp_seq_check matched=true`, `secrets=3`, `sessions=11`, `drift_files=8`, `decoy-pod` excluded from chains)
- `alert_triage_multinode_20261113` (3 nodes, `18` pods): `21,161 ms` (`chains=6`, `sessions=10` separating `dry-run` vs `live` `/export`, `drift_files=8`)
- `native_lab_001` (`C`/`C++`/`Rust`/`Tokio`, `30,964` records): `9,841 ms` (`verify_results.py` `"passed": true`, `secrets=4`, `runtime_objects=112` + `55` stdlib filtered)

## Analytical Boundaries

- Multi-node kernel dumps are collected sequentially per node (`KERN_BOOT_NS` capture windows differ across nodes) rather than as an atomic cluster freeze.
- Network flow correlation and shared string sightings report observed communication or memory co-occurrence; they do not by themselves prove compromise propagation, and `NO_CROSS_LINK` denotes no observed link within the captured scope rather than proven benignity.
- Automatic TLS and symmetric AEAD decryption (Go `crypto/tls`, OpenSSL 3, `rustls`, Linux `kTLS`, and Go/Rust/C/C++ runtime `AES-128/192/256-GCM` & `ChaCha20-Poly1305` keys/nonces including `.bss`/`.data` global state and small-span heap objects) operates best-effort on ciphertext remaining in kernel socket queues (`sk_receive_queue`, `sk_write_queue`, ACK-pending `tsorted_sent_queue`, `out_of_order_queue`, `sk_backlog`), pipe rings, freed kernel SLAB `sk_buff` remnants (`skbuff_head_cache`), encrypted container/OverlayFS `.enc` files (`show drift`), cross-node runtime buffers, `tls.Conn.rawInput`, or userspace buffers at capture time, emitting plaintext only when the 128-bit AEAD authentication tag verifies. Traffic or key state overwritten before capture or using cipher suites outside the verified set is not recoverable from RAM alone.
- For complete scenario walkthroughs and CLI examples, see [docs/SCENARIO_ANALYSIS.md](docs/SCENARIO_ANALYSIS.md).
