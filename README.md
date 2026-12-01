# rrudrok

`rrudrok`은 Rust로 작성한 **쿠버네티스(Kubernetes) 메모리 포렌식 분석기**입니다. 커널 메모리 덤프(`KernelDump`의 `LiME`·`ISF`)와 파드 프로세스 메모리 덤프(`PodDump`의 `ELF Core`·`manifest.json`)를 함께 읽어, **파드·노드·컨테이너 경계에 연결된 포렌식 결과**만 제공합니다.

기본 조회는 파드 경계를 중심으로 레플리카 차이, 파드 간 통신, 자격 증명, 세션, 변경된 파일, 컨테이너 제어 소켓과 호스트 자원 접근을 보여 줍니다. 근거가 되는 커널 구조체는 노드·자료형·주소로 따로 열 수 있습니다.

- [쿠버네티스 메모리 분석 로직 상세 설명](docs/analysis_logic.md)
- [CLI 설계 기준, 명령어 명세와 지원 범위](docs/cli_design_and_reference.md)
- [파일 복구와 결과 읽기 안내](docs/recovery_and_views.md)

## rrudrok 아키텍처

![덤프 수집부터 분석, 대시보드·MCP 조회까지 이어지는 rrudrok 아키텍처](docs/rrudrok_architecture.svg)

`analyze`는 덤프에서 값을 읽고, 같은 노드와 부팅에서 얻은 근거를 연결해 `analysis.db`에 저장합니다. 대시보드와 MCP는 기존처럼 `AnalysisReader`에 결과 경로를 넘깁니다. 여러 노드를 분석했을 때도 결과 폴더의 `analysis.db` 하나로 노드별 상세 내용과 노드 사이의 관계를 조회할 수 있습니다.

| 화면에서 보고 싶은 내용 | `analysis.db`에 담기는 값 |
|---|---|
| 파드에서 실행된 프로세스 | `pod_inventory`의 노드·Pod UID, `processes`의 컨테이너 ID·PID·시작 시각·연결 상태. 커널에서만 발견한 프로세스도 남습니다. |
| 함수의 실행 경로와 복원 코드 | `code_units`의 함수, `code_representations`의 표현 종류·복원 상태, `record_refs`가 가리키는 상세 바이트. `AnalysisReader::code()`가 해당 함수의 결과를 읽습니다. |
| 네트워크와 요청 | `kernel_sockets`의 주소·포트, `socket_owners`의 소유 PID, `session_buffers`의 요청 경로·상대 파드, `horizontal_relations`의 통신 근거. |
| IP·도메인·URL·파일 해시 | `AnalysisReader::indicator_candidates()`와 SQL 뷰 `indicator_candidates`가 소켓·세션·파일 중 어느 기록에서 값을 얻었는지 보여 줍니다. 파일 해시에는 복구한 바이트 수와 범위를 함께 표시합니다. 외부 서비스의 평판과 조회 작업 상태는 대시보드가 관리합니다. |

`show diff`는 `pod_comparisons`에서 두 파드의 비교 결과를 읽습니다. 파드를 어느 순서로 지정해도 읽을 수 있도록 분석할 때 모든 방향의 쌍을 저장합니다. 파드 수가 늘면 비교 쌍의 수는 그 제곱만큼 늘어납니다. `show account-chains`와 `show image-flows`는 각각 `service_account_chains`, `workload_image_flows`를 조회합니다. `show structure`의 커널 필드 값과 읽기 실패 여부도 분석할 때 `decoded_structure_fields`에 기록합니다.

`evidence_pack_chunks`에는 함수의 상세 JSON과 구조체 등의 근거 바이트가 들어갑니다. `cached_file_extents`는 복구할 파일의 위치, 원본 메모리 주소, 길이, 읽기 오류를 담습니다. 읽은 구간은 `content_sha256`으로 `recovered_content`의 바이트와 연결됩니다. `show structure`는 원본 LiME 위치까지, 파일 복구는 실제 읽은 범위까지 확인할 수 있습니다.

다중 노드 결과에는 `node_reader_tables`와 `node_local_*` 표가 있습니다. 노드마다 같은 PID나 주소가 나올 수 있으므로 Reader는 먼저 노드를 정하고 그 노드에서 얻은 행을 읽습니다. 기존 버전의 Reader를 포함한 대시보드에는 지금처럼 분석 결과 폴더를 그대로 제공합니다. 예전 Reader가 내부에서 열던 노드별 파일과 JSONL도 같은 위치에 생성됩니다. 새 Reader는 같은 호출로 DB 안의 값을 읽습니다. 예전에 만든 `observations.db`는 `replay`로 새 형식에 가져올 수 있습니다.

실제 RS01 수집본에서 `processes`에는 노드 `k3s-falco`, PID `3540`, 프로세스 이름 `real_workload`, 파드 `rs01-hildegard/api-gateway`, 런타임 `go1.26.8`이 한 행에 저장됐습니다.

[조회용 스키마와 필드 정의](crates/rrudrok-storage/sql/schema_v10.sql)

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
rrudrok show containers
rrudrok show account-chains --detail
rrudrok show image-flows --detail
rrudrok show requests --all
rrudrok show sessions --protocol tls
rrudrok show drift --detail
rrudrok show timeline
```

`case.json`의 상대 경로는 그 파일이 있는 폴더를 기준으로 읽습니다. 한 파일에는 한 클러스터의 노드를 넣으며, 다른 클러스터는 별도 결과 폴더로 분석하고 `rrudrok use`로 전환합니다. 같은 노드 이름이 중복되거나 `PodDump`의 노드·부팅 식별자(`boot_id`)가 `KernelDump`와 다르면 분석 전에 멈춥니다. `--check-inputs`는 입력 구조와 귀속 검사이며 덤프 전체 해시·ISF 해석 성공을 보장하지 않습니다.

케이스의 선택 필드인 **snapshot_metadata**에 수집 시점 JSON 파일 경로를 지정할 수 있습니다. JSON의 **pods**는 노드 이름별로 Pod의 **uid**와 **ip** 목록을 담습니다. 메타데이터의 노드 이름이 KernelDump의 이름과 다르면 케이스의 해당 노드에 **snapshot_node**를 지정합니다. 러드럭은 같은 노드와 Pod UID의 기존 인벤토리에서 비어 있는 IP를 채우고 근거에 **snapshot_metadata**를 남깁니다.

확인된 Service 가상 IP는 케이스의 **service_ips** 배열에 기록할 수 있습니다. 러드럭은 이 주소들을 분석 결과의 **case_scope.json**에 저장합니다.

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
- `--skip-aead-core-scan`: Pod Core 전체를 정렬 간격으로 훑는 AEAD 암호문 탐색을 생략합니다. 페이지 캐시의 바이트와 정확한 포인터 및 길이로 찾은 암호문 검사는 유지합니다. 건너뛴 파일 후보는 `decrypted_status=not_attempted_policy`로 기록하고 `details/result.json`에 `aead_core_scan=skipped`를 남깁니다. 기본 동작은 전체 탐색입니다.
- `--container-core-manifest <경로>`: PodDump에 속하지 않는 독립 컨테이너의 Core 명세를 추가합니다. 여러 파일을 지정할 수 있습니다.
- `--daemon-core <경로>`: 종료된 파드 메타데이터와 `ExecSync` 서버 고루틴을 찾을 호스트 `containerd`·`shim`·`kubelet` ELF 코어를 지정합니다(반복 가능).
- `--control-socket-path <경로>`: 추가로 검사할 UNIX 제어 소켓 경로를 지정합니다(반복 가능).
- `--verify-hashes`: 입력 덤프 파일 전체의 SHA-256 해시를 계산하고 대조합니다.
- `--timeout <초>`: 분석 시간 예산을 초 단위로 지정합니다.

### Kubernetes Pod 밖의 컨테이너 Core

Docker, containerd, Podman 등으로 직접 만든 컨테이너가 PodDump 대상이 아니어도 별도로 수집한 ELF Core를 분석 입력에 넣을 수 있습니다. 다음 내용을 JSON 명세 파일에 기록하고 --container-core-manifest로 지정합니다.

    {
      "version": 1,
      "node": "node-a",
      "boot_id": "same-boot-id-as-kernel-dump",
      "runtime": "docker",
      "container_id": "abcdef0123456789abcdef0123456789",
      "processes": [
        {
          "host_pid": 2754,
          "starttime_ticks": 12345,
          "core": "target.core",
          "sha256": "core-file-sha256",
          "cgroup": "/docker/abcdef0123456789abcdef0123456789"
        }
      ]
    }

Core 경로는 명세 파일의 폴더를 기준으로 해석합니다. 노드와 부팅 ID가 KernelDump와 다르면 분석을 중단합니다. --verify-hashes를 사용하면 각 Core의 SHA-256 값도 대조합니다. 호스트 PID의 시작 시각을 모르면 starttime_ticks를 생략할 수 있지만, 이때는 PID만으로 커널 프로세스에 연결하지 않고 별도 Core로 표시합니다. 결과는 show containers에서 확인합니다. 같은 컨테이너 ID의 다른 프로세스도 함께 표시하지만, 같은 프로세스라고 단정하지 않습니다. Core가 수집되지 않았거나 명세가 입력되지 않았다면 그 컨테이너의 메모리 내용은 분석 결과에 포함되지 않습니다.

### 2. 공통 조회 및 출력 제어 옵션

`show` 명령에서는 `--node`, `--pod`, `--target-id`, `--pid`, `--limit`, `--offset`, `--all`, `--detail`로 범위를 조절할 수 있습니다. 모든 명령은 `--json`, `--quiet`, `--color <auto|always|never>`, `--width <40..500>`을 지원합니다.

예를 들어 `rrudrok show pod default/web-app-0`으로 파드 상태를 보고, `rrudrok show pod default/web-app-0 --section secrets --limit 1 --detail`로 첫 시크릿의 원문과 발견 위치를 확인합니다. 전체 시크릿은 같은 섹션에서 `--all`로 열 수 있습니다.

## 저장소 구성

| 경로 | 역할 |
|---|---|
| `crates/rrudrok-core` | `LiME`, ELF 코어, `manifest`, DWARF `.debug_line`, Pod UID 검증, TLS/AEAD 및 대칭 파일 암호 복호화 |
| `crates/rrudrok-kernel` | 커널 ISF 해석과 소켓, `conntrack`, TCP 시퀀스, 페이지 캐시, PTY/TTY, SLAB, VFS, 제어 소켓, 격리 복원 |
| `crates/rrudrok-runtime` | Go(`1.26`/`1.27`), Rust, C, C++의 런타임 객체·고루틴·루트·자식 FD 승격·키/IV 카빙 내부 추출 |
| `crates/rrudrok-storage` | `Schema v10` SQLite 저장 및 이전 결과 호환 조회, 클러스터 병합, 교차 계층 증거 연결, 파일·세션 복호화, 하이브리드 파일 추출(`--save-to`) |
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
