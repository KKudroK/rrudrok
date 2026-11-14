# rrudrok

`rrudrok`은 Kubernetes 노드에서 수집한 메모리 덤프(프로그램과 운영체제 메모리 사본)를 분석해 어떤 Pod와 프로그램이 실행 중이거나 종료됐는지, 어떤 네트워크 연결과 메모리 데이터를 남겼는지를 밝히는 **순수 Rust 기반 메모리 포렌식 분석 도구**입니다. Python 기반 `kkudrok`(`han` 기준 구현)과 같은 입력·출력 형식을 따르면서 분석 속도는 동일 덤프 기준 **9.9배~37.1배** 빠르고 결과 디스크 사용량은 **76.8%~91.6%** 줄였습니다.

## 성능 비교 (동일 머신·동일 덤프 실측)

| 시나리오 | `kkudrok` (Python) | `rrudrok` (Rust) | 속도 향상 | 출력 크기 변화 | Pod 식별·상태 일치 |
|---|---:|---:|---:|---:|---|
| 혼합 런타임 단일 노드 (`native_lab_001`) | 115,925.0 ms (115.9 s) | **8,422.3 ms (8.4 s)** | **13.8배** | 511.74 MiB -> **118.87 MiB (-76.8%)** | 동일 (`8`: target 1, active 5, dead 2) |
| 다중 노드 3대 클러스터 (`multi_node_attack`) | 72,404.7 ms (72.4 s)* | **7,319.9 ms (7.3 s)** | **9.9배** | 654.40 MiB -> **130.69 MiB (-80.0%)** | 동일 (`15`: target 3, active 12) |
| 커널 SLAB·종료 Pod 포렌식 (`kforensics`) | 330,418.3 ms (330.4 s) | **8,902.8 ms (8.9 s)** | **37.1배** | 1,282.97 MiB -> **108.27 MiB (-91.6%)** | 동일 (`129`: target 1, active 20, dead 108) |
| 다중 노드 요약 조회 (`show --out`, 3회 평균) | 403.7 ms | **59.6 ms** | **6.8배** | - | - |
| 다중 노드 관계 조회 (`show between`, 3회 평균) | 298.5 ms | **38.3 ms** | **7.8배** | - | - |

> \* `kkudrok` CLI는 다중 노드 진행 표시 경로에서 오류가 발생해, 코드 수정 없이 동일 Python SDK의 클러스터 실행 함수를 진행 표시 비활성화 상태로 호출해 측정했습니다. `rrudrok`은 모든 시나리오에서 정식 CLI 실행 기준입니다.

---

## 주요 용어 설명

- **PodDump**: Kubernetes Pod 안에서 돌던 개별 프로세스 메모리를 ELF Core 파일로 덤프하고, 실행 정보와 매핑 목록을 `manifest.json` 기록 파일에 담은 입력 묶음입니다.
- **KernelDump**: 리눅스 커널 전체 물리 메모리를 `LiME`(Linux Memory Extractor) 형식 파일(`memory.lime`)과 수집 범위 기록(`ranges.jsonl`), `manifest.json`으로 담은 입력 묶음입니다.
- **ISF (Intermediate Symbol Format)**: 커널 구조체와 전역 심볼의 오프셋(어느 위치에 어떤 값이 있는지 적힌 지도 JSON 파일)입니다. 커널 버전과 정확히 일치하는 ISF가 필요합니다.
- **SLAB (슬랩 할당자)**: 리눅스 커널이 프로세스 정보(`task_struct`), 파일 이름(`dentry`), 네임스페이스(`nsproxy`), cgroup 노드(`kernfs_node`)를 빠르게 떼어 주고 회수하는 커널 메모리 공간입니다. 이미 종료된 Pod의 흔적이 여기에 남을 수 있습니다.
- **conntrack / TCP 5-tuple**: 커널이 네트워크 연결 주소 변환(NAT)과 송수신 5요소(프로토콜·출발 IP·출발 포트·목적 IP·목적 포트)를 기억하는 테이블입니다.
- **Schema v4 / v2**: 분석 결과를 저장하는 SQLite 데이터베이스(`analysis.db`)와 JSONL/바이너리 상세 기록 구조입니다. `rrudrok`은 Schema v4로 기록하며 기존 `kkudrok`의 Schema v2 결과도 그대로 조회할 수 있습니다.

---

## 분석 범위와 주의 사항

1. **필수 입력 규칙**: 분석은 **PodDump의 Core·manifest**와 **KernelDump의 LiME·해당 ISF**를 모두 함께 입력받는 것을 기본으로 합니다. 커널 전용 모드를 쓸 때도 KernelDump(`--kernel-dump`)와 ISF(`--isf`)는 반드시 필요합니다.
2. **런타임 식별 범위와 전용 분석 범위**:
   - **식별 가능 런타임**: `Go`, `Rust`, `Native(C/C++)`, `Python`, `Node.js`, `Java`, `.NET`, `Ruby` 등을 구분해 기록합니다.
   - **전용 심층 분석(함수 역어셈블·의사코드·힙/객체·태스크/고루틴 복원) 지원 범위**: **Native(C/C++)**, **Rust**(Tokio 비동기 태스크 및 문자열/구조체 포함), **지원 프로필 버전 Go(`go1.26.*`~`go1.27.*`)** 에 집중합니다. `Python`, `Node.js`, `Java`, `go1.22` 같은 미지원 버전은 추측으로 잘못 해석하지 않고 `unsupported` 상태로 명확히 분리해 남깁니다.
3. **해석과 표시 원칙**:
   - 두 Pod나 프로세스 사이에 네트워크 연결이나 파일 접근 흔적이 발견됐다는 사실만으로 침해나 공격 경로를 단정하지 않으며, 관측 근거(`conntrack_dnat`, `direct_tcp_5tuple` 등)와 신뢰도·한계를 함께 기록합니다.
   - 환경변수, 실행 인자, 복구된 메모리 바이트는 분석가가 원문 그대로 확인할 수 있도록 자동 마스킹(가림 처리)을 하지 않으며, 터미널 제어 문자가 실제 화면을 조작하지 못하도록 안전하게 이스케이프해 출력합니다.

---

## 워크스페이스 구조

```text
rrudrok/
├── Cargo.toml                  # 5개 크레이트 워크스페이스 설정
├── .github/workflows/          # CI(fmt/clippy/test) 및 태그 릴리스 자동 빌드
└── crates/
    ├── rrudrok-core/           # LiME 물리 메모리 mmap 읽기, x86-64 4단계 페이지 테이블 변환, ISF 로더, ELF Core 파서
    ├── rrudrok-kernel/         # 커널 프로세스·스레드·FD·소켓·conntrack·TIME_WAIT·ARP·dmesg·VMA·TTY 링 버퍼·메모리 잔여 아티팩트 카빙·page cache·SLAB 스캐너
    ├── rrudrok-runtime/        # 런타임 판별, iced-x86 역어셈블/CFG/경계 의사코드 리프팅, C++ RTTI/glibc tcache·Rust(&dyn/HashMap/Box<dyn>/Arc<dyn>/Tokio)·Go(go_value 구조체·SwissMap·채널) 분석기
    ├── rrudrok-storage/        # Schema v4 기록, Schema v2/v4 읽기, 종료 Pod 4-상태(SANDBOX_ALIVE/OOM_KILL_CANDIDATE/RESTART_STAGED/POLICY_BOUNDARY_ONLY) 분류, 다중 노드 병합·상관, 페이지 캐시 파일 복구
    └── rrudrok-cli/            # `analyze`, `show`(`cases`, `pod`, `between` 등 `[01]`–`[08]` 사건 요약 도시에), `inspect`, `read-memory` CLI 및 표/트리/JSON 출력
```

---

## 빌드 방법

Rust 1.85 이상(`cargo`, `rustc`)이 필요합니다. 저장소 최상위에서 릴리스 바이너리를 빌드하면 외부 Python이나 PyO3 런타임 없이 단일 실행 파일(`rrudrok` / `rrudrok.exe`)이 생성됩니다.

```bash
cargo test --workspace
cargo build --release
```

빌드가 끝나면 실행 파일은 다음 위치에 생성됩니다.
- Windows: `target/release/rrudrok.exe`
- Linux: `target/release/rrudrok`

---

## 사용 방법

### 1. 단일 노드 분석 (`analyze`)

```bash
rrudrok analyze \
  --kernel-dump /path/to/kerneldump \
  --isf /path/to/kernel.isf.json \
  --pod-manifest /path/to/poddump/manifest.json \
  --daemon-core /path/to/daemon.core \
  --out /path/to/output_dir
```

PodDump 없이 커널만 먼저 조사할 때는 `--pod-manifest`를 생략할 수 있고, 상주 데몬 코어까지 함께 대조할 때는 `--daemon-core`를 추가할 수 있습니다. 커널 덤프가 `memory.lime.partial`인 부분 수집본도 정책 범위 안에서 분석하며, 입력 해시 검증이 필요하면 `--verify-hashes`를 추가합니다.

### 2. 다중 노드 클러스터 분석 (`analyze`, 2개 이상의 `--kernel-dump`)

`--kernel-dump`를 두 개 이상 지정하면 자동으로 클러스터 모드로 전환되어 각 노드를 병렬 분석한 뒤 `nodes/` 하위 결과와 루트 `analysis.db`로 통합하고 노드 간 통신 관계를 연결합니다.

```bash
rrudrok analyze \
  --kernel-dump /path/to/node1/kernel \
  --kernel-dump /path/to/node2/kernel \
  --kernel-dump /path/to/node3/kernel \
  --isf /path/to/7.0.0-1014-aws.isf.json \
  --pod-manifest /path/to/node1/pod/manifest.json \
  --pod-manifest /path/to/node2/pod/manifest.json \
  --pod-manifest /path/to/node3/pod/manifest.json \
  --out /path/to/cluster_out
```

노드마다 커널 버전이 다르면 `--isf`를 `--kernel-dump` 개수만큼 순서대로 지정하거나 ISF 파일들이 들어 있는 디렉터리를 지정할 수 있습니다.

### 3. 분석 결과 조회 (`show`, `inspect`)

`show`는 원본 덤프를 다시 열거나 수정하지 않고 저장된 `analysis.db`와 JSONL 기록만 빠르게 읽습니다(`--json`으로 JSON 출력 가능).

```bash
rrudrok show --out /path/to/output_dir
rrudrok show nodes --out /path/to/output_dir
rrudrok show cases --out /path/to/output_dir
rrudrok show pods --out /path/to/output_dir
rrudrok show pod <POD_UID_OR_NAME> --section <1..8> --out /path/to/output_dir
rrudrok show between --out /path/to/output_dir
rrudrok show between --all --out /path/to/output_dir
rrudrok show processes --tree --out /path/to/output_dir
rrudrok show process <PID_OR_TARGET_ID> --out /path/to/output_dir
rrudrok show net --out /path/to/output_dir
rrudrok show slab --out /path/to/output_dir
rrudrok show vfs --out /path/to/output_dir
rrudrok show files --out /path/to/output_dir
rrudrok show code --out /path/to/output_dir
rrudrok show objects --out /path/to/output_dir
rrudrok show goroutines --out /path/to/output_dir
rrudrok inspect --out /path/to/output_dir <TARGET_OR_RECORD_ID>
```

커널 페이지 캐시에 실제로 캡처된 파일 조각을 디스크로 꺼내려면 파일 ID를 지정해 `--save-to`로 내보냅니다.

```bash
rrudrok show files <FILE_ID> --out /path/to/output_dir --save-to /path/to/extracted_dir
```

### 4. 상세 레코드 조회 (`inspect`) 및 직접 메모리 읽기 (`read-memory`)

```bash
# 특정 Pod, PID, record_id, blob_id, file_id, 코드 유닛 또는 객체 상세 조회
rrudrok inspect --out /path/to/output_dir <TARGET_OR_RECORD_ID>

# 특정 가상/물리 주소 바이트 직접 읽기 (ELF Core 또는 LiME)
rrudrok read-memory --out /path/to/output_dir --pid <PID> --address 0x400000 --size 64
```
