# rrudrok

Pure-Rust Kubernetes kernel (`LiME` + `ISF`) and container runtime (`PodDump` ELF core + `manifest.json`) memory forensics analyzer.

`rrudrok` correlates kernel network/process/VFS state with user-space ELF core memory across single-node and multi-node captures, reconstructs end-to-end communication chains, tracks credential/JWT lineage, extracts plaintext HTTP/wire buffers, and recovers post-start filesystem drift (`memfd` binaries, anonymous executable VMAs, writable container files).

- Detailed Korean scenario comparison (`kubectl` / logs vs. `rrudrok v0.3.0`): [docs/SCENARIO_ANALYSIS.md](docs/SCENARIO_ANALYSIS.md)

## v0.4.0 빠른 시작

Windows x64, Linux x64, macOS Apple Silicon·Intel 실행 파일을 [Releases](https://github.com/KKudroK/rrudrok/releases)에서 받습니다. macOS 파일은 별도 서명·공증을 제공하지 않습니다. 각 압축 파일의 SHA-256은 함께 제공하는 `.sha256` 파일로 확인할 수 있습니다.

```bash
rrudrok init case.json
# case.json에 노드별 KernelDump·ISF·PodDump manifest 경로를 적습니다.
rrudrok analyze --case case.json --check-inputs
rrudrok analyze --case case.json --verify-hashes -o result
rrudrok use result
rrudrok show nodes
rrudrok show pods
rrudrok show chains
rrudrok show sessions --pod web-gateway
rrudrok show chains --detail
```

`case.json`의 상대 경로는 그 파일이 있는 폴더를 기준으로 읽습니다. 한 파일에는 한 클러스터의 노드를 넣습니다. 다른 클러스터는 별도 파일과 결과 폴더로 분석하고 `rrudrok use`로 바꿉니다. 같은 노드 이름이 중복되거나 PodDump의 노드·부팅 식별자가 KernelDump와 다르면 분석 전에 멈춥니다. `--check-inputs`는 입력 구성과 귀속 검사이며 덤프 전체 해시·ISF 해석 성공을 보장하지 않습니다.

`use`는 현재 폴더의 `.rrudrok.json`에 선택한 결과를 저장합니다. 조회 경로는 `-o` → `RRUDROK_OUT` → 현재 폴더의 `analysis.db` → `.rrudrok.json` 순서로 선택합니다. 기존 결과 폴더는 덮어쓰지 않습니다.

기본 화면은 핵심 항목을 표시하고 `--detail`로 근거와 긴 항목을 펼칩니다. 표는 터미널 너비에 맞춰 줄을 나눕니다. 원문 값은 자르거나 자동으로 가리지 않습니다. 자동 감지가 맞지 않으면 `--width 100`을 지정할 수 있습니다. `--json`은 줄바꿈용 화면 가공 없이 전체 데이터를 제공합니다.

프로세스 메모리의 HTTP 문자열은 그 자체로 특정 소켓을 증명하지 않습니다. 소유한 소켓의 큐에서 같은 바이트가 하나로 확인될 때만 연결합니다. 같은 식별자가 연결된 여러 파드에서 발견된 결과는 `multi_hop_correlation / MEDIUM`으로 표시하며, `AT`·`AND`는 전송 방향을 뜻하지 않습니다. 전체 원문과 연결 근거는 `--json`으로 확인할 수 있습니다.

## 런타임 제어 소켓 추적

```bash
rrudrok show control-sockets --pod namespace/pod --detail
rrudrok show pod namespace/pod --section control
rrudrok inspect <연결 또는 호출 ID>
```

KernelDump의 UNIX peer·FD 보유자·원본 수신 큐를 연결하고, 남아 있는 HTTP/2 gRPC CRI 요청·응답을 복원합니다. RPC 상태와 명령 종료 코드를 분리하며 공유 FD·누락 바이트·HPACK 문맥 유실은 불확실성으로 표시합니다. 사용자 소켓 경로는 `analyze --control-socket-path <PATH>`로 추가합니다. [로직·지원 범위·실제 K3s 검증](docs/CONTROL_SOCKETS.md)을 참고하세요.

## 분석 대상 필터

`--target-id`에는 분석 결과에 저장된 PodDump 대상 ID(일반적으로 `PID:시작시각 ticks`)를 사용합니다. 여러 노드의 ID가 같으면 `--node` 또는 노드 접두사가 포함된 ID로 구분합니다. 커널 FD·호스트 자원은 같은 노드와 수집·부팅 범위에 연결된 프로세스만 선택하며, 컨테이너 ID나 ID 마지막 숫자로 대체 매칭하지 않습니다. PodDump 수집 여부와 관계없이 호스트 PID로 조회하려면 `--pid`를 사용합니다.

대상 ID와 세대 정보를 보존하지 않은 일반 자격 증명 위치는 `--target-id` 결과에서 제외하며, 필터를 생략하면 기존대로 조회됩니다.

## Analysis capabilities

- **Cross-layer semantic evidence chains (`show chains`)**: Connects runtime state, open FDs, Linux `conntrack` DNAT (`Service VIP -> backend Pod IP`), 32-bit TCP sequence verification (`tcp_seq_check`), dead/terminated peer RAM hints, and shared correlation IDs across single-node and multi-node clusters.
- **Credential & ServiceAccount JWT lineage (`show secrets`)**: Recovers Kubernetes ServiceAccount JWT claims (`sa`, `pod`, `iss`, `exp`), environment variables (`core_environ`), and heap/stack key-value copies (`core_rw_kv`, `core_rw_buffer`), deduplicating local sightings while tracking `CROSS_POD_SPREAD` / `CROSS_NODE_SPREAD` in full raw form (terminal control bytes escaped safely).
- **Plaintext HTTP & wire session recovery (`show sessions`)**: Extracts request/response lines, hosts, socket FD peer metadata, and correlation tokens directly from heap/RW buffers and socket queues.
- **Post-start drift & extent recovery (`show drift`)**: Surfaces `/memfd:...` fileless executables (`memfd_fileless`), anonymous executable VMAs (`modified_exec_vma`), `unlinked_artifact`, and `writable_container_artifact` entries, with lossless page-cache extraction via `--file-id <ID> --save-to <DIR>`.
- **13-section Pod Case Dossier (`show pod <POD>`)**: Unifies sections `[01]`–`[13]` (`boundary`, `slab`, `tree`, `tty`, `runtime`, `net`, `vfs`, `gaps`, `chains`, `secrets`, `sessions`, `drift`, `control`) alongside 4-state pod lifecycle classification (`SANDBOX_ALIVE`, `OOM_KILL_CANDIDATE`, `RESTART_STAGED`, `POLICY_BOUNDARY_ONLY`).
- **Go / Native / Rust runtime analysis & Schema compatibility**: Decodes Go `1.26`/`1.27` (`go_value`, `goroutines`) and Native/Rust (`C`/`C++`/`Rust`/`Tokio`: `rust_vec`, `rust_string`, `rust_hashmap`, `rust_tokio_task`, `rust_box_dyn`, `rust_arc_dyn`, `rust_ref_dyn`, `cpp_object_candidate`, `heap_block`), filters runtime stdlib boilerplate by default (`show objects --all` to inspect all), gates unsupported heap layouts (e.g., `CPython`, `Go 1.22`) explicitly as `unsupported`, and writes `Schema v5` SQLite + JSONL packs while preserving read-only `Schema v2`/`v4` compatibility.

## Workspace Structure

- `crates/rrudrok-core`: Dump ingestion (`LiME`, ELF cores, manifests), strict Kubernetes Pod UUID parsing, shared models for Schema v2/v4/v5 and control sockets
- `crates/rrudrok-kernel`: Linux kernel `ISF` parsing, socket/`conntrack`/TCP sequence, `dcache`/page cache, `PTY/TTY`, `SLAB` dead-task & `VFS` residual extraction
- `crates/rrudrok-runtime`: `Go` (`1.26`/`1.27`), `Native` (`C`/`C++`/`Rust`/`Tokio`) object & unwind recovery, boundary pseudocode lifting, and RW core credential/session scanning
- `crates/rrudrok-storage`: `Schema v5` SQLite writer/reader (`Schema v2`/`v4` read-only compatible), cluster merger, `cross_layer` chains, secret `lineage`, `drift` builder, and page-cache extraction (`--save-to`)
- `crates/rrudrok-cli`: CLI (`analyze`, `show`, `inspect`, `read-memory`) and terminal/JSON renderers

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
- `--verify-hashes`: compute and verify input SHA-256 hashes
- `--timeout <SECONDS>`: soft analysis timeout budget

### 2. Inspect analysis findings (`show`)

```bash
# Run summary, nodes, pods, cross-node pod relations
rrudrok show --out <OUT_DIR>
rrudrok show --out <OUT_DIR> nodes
rrudrok show --out <OUT_DIR> pods
rrudrok show --out <OUT_DIR> between

# v0.3.0 cross-layer views
rrudrok show --out <OUT_DIR> chains [QUERY]
rrudrok show --out <OUT_DIR> secrets [QUERY]
rrudrok show --out <OUT_DIR> sessions [QUERY]
rrudrok show --out <OUT_DIR> drift [SELECTOR]
rrudrok show --out <OUT_DIR> drift --file-id <FILE_ID> --save-to <EXTRACT_DIR>

# Pod case dossier ([01]..[12])
rrudrok show --out <OUT_DIR> pod <UID|NAME|NS/NAME>
rrudrok show --out <OUT_DIR> pod <POD> --section 3,4,9,10,12
rrudrok show --out <OUT_DIR> cases --section chains,secrets

# Runtime objects & low-level views
rrudrok show --out <OUT_DIR> objects [QUERY] [--all]
rrudrok show --out <OUT_DIR> processes [--tree]
rrudrok show --out <OUT_DIR> process <PID|TARGET_ID|COMM>
rrudrok show --out <OUT_DIR> net
rrudrok show --out <OUT_DIR> fds [QUERY]
rrudrok show --out <OUT_DIR> slab
rrudrok show --out <OUT_DIR> vfs
rrudrok show --out <OUT_DIR> files [SELECTOR] [--file-id <ID> --save-to <DIR>]
rrudrok show --out <OUT_DIR> timeline
rrudrok show --out <OUT_DIR> diagnostics
rrudrok show --out <OUT_DIR> find <QUERY>
```

Global `show` filters include `--node`, `--pod`, `--pid`, `--target-id`, `--limit`, `--offset`, `--all`, and `--detail`; top-level output controls are `--json`, `--quiet`, and `--color <auto|always|never>`.

### 3. Direct record & raw memory inspection (`inspect`, `read-memory`)

```bash
rrudrok inspect --out <OUT_DIR> <RECORD_OR_ENTITY_ID>

rrudrok read-memory \
  --out <OUT_DIR> \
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
- For complete scenario walkthroughs and CLI examples, see [docs/SCENARIO_ANALYSIS.md](docs/SCENARIO_ANALYSIS.md).
