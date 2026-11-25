# rrudrok

`rrudrok`은 Rust로 작성한 **쿠버네티스(Kubernetes) 메모리 포렌식 분석기**입니다. 커널 메모리 덤프(`KernelDump`의 `LiME`·`ISF`)와 파드 프로세스 메모리 덤프(`PodDump`의 `ELF Core`·`manifest.json`)를 함께 읽어, **파드·노드·컨테이너 경계에 연결된 포렌식 결과**만 제공합니다.

커널의 열린 파일·소켓·스레드 목록이나 프로그램의 함수 역어셈블리·고루틴·힙 객체 목록처럼 커널이나 런타임 하나만 따로 훑는 조회 기능은 제공하지 않습니다. 내부 분석 엔진이 커널 상태와 Go·Rust·C·C++ 런타임 상태를 복원한 뒤, 파드 레플리카 차이·파드 간 통신·교차 계층 증거 체인·ServiceAccount 토큰 오용·복호화 세션·컨테이너 드리프트·CRI 제어 소켓·호스트 격리 공유 경로처럼 쿠버네티스 환경에 특화된 결과만 출력합니다.

- [쿠버네티스 메모리 분석 로직 상세 설명](docs/analysis_logic.md)
- [CLI 설계 기준, 명령어 명세와 지원 범위](docs/cli_design_and_reference.md)
- [파일 복구와 결과 읽기 안내](docs/recovery_and_views.md)

## 빠른 시작

```bash
rrudrok init case.json
# case.json에 노드별 KernelDump·ISF·PodDump manifest 경로를 적습니다.
rrudrok analyze --case case.json --check-inputs
rrudrok analyze --case case.json -o result
rrudrok use result

# 1단계. 클러스터·파드 현황과 레플리카 비교
rrudrok show summary
rrudrok show nodes
rrudrok show pods
rrudrok show pods --controllers
rrudrok show diff
rrudrok show pod default/web-app-0

# 2단계. 제어 평면·자격증명·컨테이너 격리
rrudrok show secrets --mismatch-only --detail
rrudrok show control-sockets --pod namespace/pod --detail
rrudrok show share-host --pod namespace/pod --detail

# 3단계. 교차 계층 파드 통신·세션·변조·타임라인
rrudrok show between
rrudrok show chains --detail
rrudrok show attack
rrudrok show requests --all
rrudrok show sessions --protocol tls
rrudrok show drift --detail
rrudrok show timeline
```

`case.json`의 상대 경로는 그 파일이 있는 폴더를 기준으로 읽습니다. 한 파일에는 한 클러스터의 노드를 넣으며, 다른 클러스터는 별도 결과 폴더로 분석하고 `rrudrok use`로 전환합니다. 같은 노드 이름이 중복되거나 `PodDump`의 노드·부팅 식별자(`boot_id`)가 `KernelDump`와 다르면 분석 전에 멈춥니다. `--check-inputs`는 입력 구조와 귀속 검사이며 덤프 전체 해시·ISF 해석 성공을 보장하지 않습니다.

`use`는 현재 폴더의 `.rrudrok.json`에 선택한 결과를 저장합니다. 조회 경로는 `-o` → `RRUDROK_OUT` → 현재 폴더의 `analysis.db` → `.rrudrok.json` 순서로 선택합니다. 기존 결과 폴더는 덮어쓰지 않습니다.

## 주요 K8s 특화 분석 기능

| 영역 | 명령어 | 확인하는 내용 |
|---|---|---|
| 클러스터·파드 현황 | `show summary`, `show nodes`, `show pods` | 노드별 수집 창, 살아 있는 파드와 커널 SLAB/VFS로 복원한 종료 파드(`SANDBOX_ALIVE`, `OOM_KILL_CANDIDATE`, `SANDBOX_DEAD_RESIDUAL`, `POLICY_BOUNDARY_ONLY`) |
| 레플리카 자동 비교 | `show diff [<BASE> <TARGET>]` | 동일 워크로드 중 이상 징후가 가장 적은 파드를 기준선으로 삼아 프로세스 구성, EXE 경로 파드 UID 충돌, 드리프트, 자격 증명, Go 설정 객체 차이 비교 |
| 파드 종합 보고서 | `show pod <POD \| --all>` | 파드의 상태·건수·대표 근거를 먼저 표시. `--section`으로 수집 범위부터 증거 한계까지 10개 주제 중 선택 |
| 자격 증명·K8s API | `show secrets` | ServiceAccount JWT 바인딩 파드 UID 불일치(`TOKEN_POD_UID_MISMATCH`), 다중 파드·노드 확산, `--detail` 시 연결된 K8s API 요청·응답 상태 |
| 런타임 제어 소켓 | `show control-sockets` | CRI(`containerd`/`CRI-O`) UNIX 소켓 피어와 미소비 `ExecSync`/`Exec`/`Attach` 호출 복원 |
| 호스트 격리·접근 | `show share-host` | 컨테이너별 호스트 네임스페이스 공유·권한(`--kind sharing`)과 마운트·열린 FD 기반 실제 호스트 경로 연결(`--kind access`) |
| 파드 간 통신 | `show between` | 커널 `conntrack`(Service VIP DNAT/SNAT)·소켓·`TIME_WAIT`·32비트 TCP 순서 번호 대조 기반 파드·노드 간 통신 관계 |
| 교차 계층 증거 체인 | `show chains` | 런타임 객체·고루틴 → 커널 FD → 소켓/CRI → 상대·종료 파드 연결, `cri_exec_chain` 자손 계보 및 3단계 파일 피해 귀속 |
| Go 요청·세션 복호화 | `show requests`, `show sessions` | Go(`1.26`/`1.27`) 현재 HTTP/1·HTTP/2 요청과 고루틴·소켓 연결, Go/Rust/C/C++/`kTLS` 128비트 인증 태그 검증 TLS·AEAD 평문 복호화 |
| 컨테이너 변조·복구 | `show drift [--save-to]` | `memfd` 파일리스 실행, `containerd-shim` 신원 불일치, 호스트 소켓 마운트, 하이브리드 ELF64 복원 및 무패딩 파일 추출, 암호화 파일 복호화 |
| 파드 타임라인 | `show timeline` | 노드 부팅 기준 시각(`KERN_BOOT_NS`: 샌드박스 대비 경과 시간, `shim` 실행, SLAB 종료 프로세스 시작), 수집 시각(`CAPTURE_UTC`), 시각 미상 잔존물(`UNKNOWN_TIME`) 분리 |

세부 동작 원리는 [쿠버네티스 메모리 분석 로직](docs/analysis_logic.md)과 각 기능 문서([런타임 제어 소켓 추적](docs/CONTROL_SOCKETS.md), [호스트 공유 상태와 접근 경로](docs/ISOLATION_HOST_ACCESS.md), [ServiceAccount 토큰과 API 요청 분석](docs/API_USAGE.md), [Go 요청 분석](docs/go_request_analysis.md))에 정리되어 있습니다.

## 분석 실행과 조회 옵션

### ATT&CK 행동 조회

`rrudrok show -o result attack`은 기존 분석 결과를 읽습니다. 호스트에서 컨테이너 이미지를 직접 만든 행동(`T1612`), 호스트 cron이 명령을 시작한 행동(`T1053.003`), 쿠버네티스 예약 작업이 Job을 통해 파드를 관리한 관계(`T1053.007`), Go 프로그램이 쿠버네티스에서 파드 목록을 조회한 행동(`T1613`)을 검사합니다.

```bash
rrudrok show -o result attack --technique T1612 --pod origin-service
rrudrok show -o result attack --technique T1053.007 --detail --json
rrudrok show -o result attack --technique T1613 --detail --json
rrudrok show -o result attack --matrix case_matrix.html
```

`OBSERVED`는 해당 행동의 근거를 찾았다는 뜻입니다. 같은 이미지가 실행된 흔적만 있고 그 노드에서 만든 기록이 없으면 `INSUFFICIENT EVIDENCE`로 표시합니다. 대상이 정상적인 관리 작업인지 공격에 쓰였는지는 추가 문맥이 필요합니다. 해당 규칙에 쓸 기록이 전혀 없으면 빈 목록을 반환합니다. 상세 결과에는 수집본을 식별하는 실행 번호, 노드, 부팅 번호, 근거가 들어 있습니다. 같은 결과 폴더에서 `show chains <증거 번호> --detail`로 원래 기록을 열 수 있습니다.

보고서는 인터넷 없이 열 수 있습니다. Containers Matrix v20의 10개 전술에서 상위·하위 기법을 합쳐 고유 번호 48개를 표시합니다. 각 칸에는 행동 확인, 증거 부족, 일치 기록 없음, 규칙 미지원 중 하나가 표시됩니다. 기법을 누르면 어떤 파드에서 무엇을 했는지, 어떤 기록으로 확인했는지 볼 수 있습니다. 호스트 cron은 별도 기법으로 조회할 수 있습니다.

파드 목록 조회는 같은 수집본에서 Go 프로그램의 응답과 API 서버의 감사 기록이 같은 요청 번호(Audit-ID), 파드 UID, 요청 경로를 가리켜야 확인됩니다. 두 기록에서 HTTP 200도 확인합니다. 응답에 쓰인 연결과 커널 소켓까지 연결되면 상세 근거에 파일 번호(FD)와 통신 주소가 나옵니다. 이 기능을 추가하기 전에 만든 DB로 조회 근거를 얻으려면 덤프를 다시 분석해야 합니다. [목표 아키텍처 그림](docs/attack_evidence_architecture.svg) · [Containers Matrix](https://attack.mitre.org/versions/v20/matrices/enterprise/containers/)

규칙은 기법 정의 버전을 함께 제공합니다. [CISA 매핑 지침](https://www.cisa.gov/sites/default/files/2023-01/Best%20Practices%20for%20MITRE%20ATTCK%20Mapping.pdf) · [MITRE 이미지 빌드](https://attack.mitre.org/techniques/T1612/) · [호스트 예약 작업](https://attack.mitre.org/techniques/T1053/003/) · [쿠버네티스 예약 작업](https://attack.mitre.org/techniques/T1053/007/)

### 1. 단일 노드 또는 다중 노드 덤프 분석

`--kernel-dump`를 두 번 이상 지정하거나 `--case case.json`에 여러 노드를 적으면 다중 노드 클러스터 분석을 실행합니다.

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

추가 분석 옵션:
- `--daemon-core <경로>`: 종료된 파드 메타데이터와 `ExecSync` 서버 고루틴을 찾을 호스트 `containerd`·`shim`·`kubelet` ELF 코어를 지정합니다(반복 가능).
- `--control-socket-path <경로>`: 추가로 검사할 UNIX 제어 소켓 경로를 지정합니다(반복 가능).
- `--verify-hashes`: 입력 덤프 파일 전체의 SHA-256 해시를 계산하고 대조합니다.
- `--timeout <초>`: 분석 시간 예산을 초 단위로 지정합니다.

### 2. 공통 조회 및 출력 제어 옵션

`show` 명령에서는 `--node`, `--pod`, `--target-id`, `--pid`, `--limit`, `--offset`, `--all`, `--detail`로 범위를 조절할 수 있습니다. 모든 명령은 `--json`, `--quiet`, `--color <auto|always|never>`, `--width <40..500>`을 지원합니다.

예를 들어 `rrudrok show pod default/web-app-0`으로 파드 상태를 보고, `rrudrok show pod default/web-app-0 --section secrets --limit 1 --detail`로 첫 시크릿의 원문과 발견 위치를 확인합니다. 전체 시크릿은 같은 섹션에서 `--all`로 열 수 있습니다.

## 저장소 구성

| 경로 | 역할 |
|---|---|
| `crates/rrudrok-core` | `LiME`, ELF 코어, `manifest`, DWARF `.debug_line`, Pod UID 검증, TLS/AEAD 및 대칭 파일 암호 복호화 |
| `crates/rrudrok-kernel` | 커널 ISF 해석과 소켓, `conntrack`, TCP 시퀀스, 페이지 캐시, PTY/TTY, SLAB, VFS, 제어 소켓, 격리 복원 |
| `crates/rrudrok-runtime` | Go(`1.26`/`1.27`), Rust, C, C++의 런타임 객체·고루틴·루트·자식 FD 승격·키/IV 카빙 내부 추출 |
| `crates/rrudrok-storage` | `Schema v9` SQLite/JSONL 저장 및 이전 결과 호환 조회, 클러스터 병합, 교차 계층 증거 연결, 파일·세션 복호화, 하이브리드 파일 추출(`--save-to`) |
| `crates/rrudrok-cli` | `init`, `analyze`, `use`, `show` 명령과 K8s 특화 터미널/JSON 출력 |

## 빌드와 테스트

```bash
cargo test --workspace --locked
cargo build --release --locked
```

빌드한 실행 파일은 Linux에서 `target/release/rrudrok`, Windows에서 `target/release/rrudrok.exe`에 생성됩니다.

## 공통 한계

- 여러 노드의 `KernelDump`와 `PodDump`는 순차 수집하므로 노드별 `KERN_BOOT_NS` 수집 구간이 다르며, 클러스터 전체를 한순간에 멈춘 스냅샷이 아닙니다.
- 네트워크 연결, 공통 문자열, 호스트 마운트·FD 보유는 캡처 시점에 관측된 근거 사실입니다. 이 사실만으로 침해 확산이나 완료된 입출력을 자동 단정하지 않으며, `NO_CROSS_LINK`는 수집 범위 안에서 연결을 발견하지 못했다는 뜻입니다.
- TLS·AEAD 및 파일 복호화는 캡처 시점에 커널 소켓 큐, `rawInput`, 사용자 버퍼, 페이지 캐시에 남아 있는 암호문과 키 재료만 대상으로 동작하며, 이미 덮어쓴 과거 데이터는 복구할 수 없습니다.
