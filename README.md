# rrudrok — Kubernetes 파드·커널 메모리 포렌식 통합 분석 및 객관적 행위 프로비넌스 엔진 (Schema v13)

`rrudrok`은 Kubernetes 노드 커널 메모리(`KernelDump`: 물리 메모리 덤프 LiME와 커널 심볼 파일 ISF)와 파드 프로세스 메모리(`PodDump`: 프로세스 메모리 덤프 ELF Core와 매니페스트)를 `analyze` 단계에서 한 번 분석해 단일 SQLite 파일(`analysis.db`)에 모두 저장하는 메모리 포렌식 도구다. 이후 원본 덤프 파일이 없는 환경에서도 `show` CLI(43개 읽기 전용 하위 명령)와 웹 대시보드(`kkudrok_GUI`)로 원문 바이트, 커널 구조체, 복원 코드, Go·Rust·Native 런타임 객체, 17개 기본 동사 행위 프로비넌스까지 재조사할 수 있다.

Schema v13 재설계는 단일 노드 `132`개·다중 노드 `205`개에 달하던 기존 `main` 스키마를 **단일·다중 노드 공통 `51`개 `STRICT` 물리 테이블**과 **`0`개 호환 뷰**로 통합하고, MITRE ATT&CK 기법 매핑과 조회 시점 재분석을 완전히 제거했다. 그 결과 압축을 끈 순수 스키마 비교(`v13_raw`)만으로도 기존 `main` 대비 실행 시간을 최대 **`48.3%`** 단축하고 디스크 사용 블록을 최대 **`79.6%`** 줄였으며, 사용자 옵션 없는 자동 내부 `LZ4` 압축(`v13_lz4`, 기본 동작)에서는 실행 시간 최대 **`54.6%`** 단축·출력 크기 최대 **`85.6%`** 축소(`1,994.8 MiB → 288.2 MiB`)를 달성하면서도 `main`이 저장하지 않던 **원본 메모리 `2,893,467,648`바이트 + ELF 노트 `101,595`바이트(`44,319`개 구간)**를 1바이트 오차 없이 DB 안에 보존했다.

---

## 목차

1. [프로젝트 범위와 핵심 설계 원칙](#1-프로젝트-범위와-핵심-설계-원칙)
2. [Schema v13 통합 구조 (51개 STRICT 테이블, 0개 뷰)](#2-schema-v13-통합-구조-51개-strict-테이블-0개-뷰)
3. [같은 원본 4종 기준 `main` vs 압축 OFF vs 압축 ON 실측 대조](#3-같은-원본-4종-기준-main-vs-압축-off-vs-압축-on-실측-대조)
4. [객관적 저수준 근거 기반 17개 동사 행위 프로비넌스](#4-객관적-저수준-근거-기반-17개-동사-행위-프로비넌스)
5. [공격 시나리오 10종(`RS01`–`RS10`) 실측 검증 결과](#5-공격-시나리오-10종rs01rs10-실측-검증-결과)
6. [사각지대 없는 `show` CLI (43개 명령)와 MCP 연동 구조](#6-사각지대-없는-show-cli-43개-명령와-mcp-연동-구조)
7. [원본 바이트 정합성, 단독 이동 조회 및 재현 방법](#7-원본-바이트-정합성-단독-이동-조회-및-재현-방법)

---

## 1. 프로젝트 범위와 핵심 설계 원칙

`rrudrok`은 수집된 메모리 덤프를 입력으로 받아 다음 네 가지 질문에 객관적 근거와 함께 답한다.

1. **원본 덤프 없는 재조사**: LiME·Core의 실제 바이트와 파일 오프셋을 DB에 함께 보관해, 덤프를 지운 뒤에도 커널 필드·복호화 페이로드·삭제된 실행 파일의 원문 바이트를 다시 확인할 수 있다.
2. **런타임과 커널 자원의 결합**: Go(`1.26`/`1.27`), Rust, Native(C/C++) 프로세스에서 복원한 고루틴·스레드 스택·복원 함수(`code_units`/`code_edges`)·런타임 객체(`runtime_objects`)를 `Sysfd` 바인딩(`resource_bindings`)을 거쳐 커널 FD·소켓·파이프·파일로 연결한다.
3. **단순 상태와 객관적 행위의 엄격한 분리**: 프로세스가 존재함, FD가 열려 있음, 소켓이 대기 중임 같은 단순 상태는 원시 테이블에만 두고, 실제 시스템 콜·커널 버퍼·물리 변조·복원된 런타임 구조체·인증 태그 검증 세션처럼 분석 방식에 따라 달라지지 않는 저수준 근거가 있을 때만 행위(`activities`)로 기록한다.
4. **분석과 조회의 완전 분리**: 모든 디코딩·복호화·코드 복원·교차 연결·행위 생성은 `analyze`에서 끝낸다. `show`는 완성된 `analysis.db`를 읽기 전용으로 열어 조회할 뿐이며, DB의 모든 51개 테이블을 사각지대 없이 직접 열람할 수 있다.

---

## 2. Schema v13 통합 구조 (51개 STRICT 테이블, 0개 뷰)

기존 `main` 브랜치는 단일 노드 `132`개 테이블, 2노드 클러스터 `205`개 테이블(`node_local_*` 복제 테이블 `122`개 포함)을 생성했고 원본 메모리 바이트를 저장하지 않았다. Schema v13은 이를 9개 도메인 **51개 `STRICT` 물리 테이블**로 재설계했다.

- **단일·다중 노드 공통 스키마**: 모든 노드별 테이블이 `node_id` 복합 키를 사용해 노드가 늘어나도 테이블 수가 51개로 고정된다.
- **8바이트 Big-Endian 주소(`*_be`)**: 가상·물리 주소를 8바이트 `BLOB`으로 저장해 바이트 정렬 순서와 주소 크기 순서를 일치시켰다.
- **내용 주소 지정 저장소(`content_blobs`)**: 원본 메모리 구간, ELF 노트, 커널 구조체 원문·해석본, 복원 함수 상세, 페이지 캐시 파일, 데이터 버퍼, 세션 페이로드, 복호화 파일, BPF 바이트코드, 코드 변조 페이지를 SHA-256 해시로 중복 제거해 한 테이블에 저장한다. 크기 이득이 날 때만 내부 `LZ4` 압축을 자동 적용하며, 사용자에게 압축 선택 옵션을 노출하지 않는다.
- **원자적 봉인과 불변 조회**: `analyze`가 모든 단계를 마친 마지막 트랜잭션에서 `analysis_runs.view_state`를 `'complete'`로 확정한다. 미완료 DB는 `show`가 거부하며, 정상 조회는 항상 `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`으로 열어 `-wal`/`-shm` 파일을 만들지 않는다.

| 도메인 | 테이블 수 | 주요 테이블 |
|---|---:|---|
| 1. 수집·실행 메타데이터 | 5 | `analysis_runs`, `capture_nodes`, `inputs`, `coverage`, `diagnostics` |
| 2. 원문 메모리·ELF Core | 7 | `content_blobs`, `memory_regions`, `memory_gaps`, `memory_extents`, `elf_notes`, `elf_threads`, `elf_file_mappings` |
| 3. 커널 ISF 구조체 | 3 | `kernel_type_layouts`, `kernel_structures`, `kernel_field_reads` |
| 4. 프로세스·스레드·메모리 맵 | 6 | `processes`, `process_candidates`, `threads`, `vmas`, `code_anomalies`, `namespaces` |
| 5. 파일·파이프·소켓·버퍼·호스트 | 11 | `open_files`, `files`, `file_extents`, `pipes`, `sockets`, `socket_owners`, `socket_filters`, `conntrack`, `neighbors`, `data_buffers`, `host_accesses` |
| 6. 커널 잔존물·로그 | 2 | `kernel_log`, `carved_artifacts` |
| 7. 코드 복원·런타임·바인딩 | 7 | `code_units`, `code_edges`, `goroutines`, `runtime_objects`, `runtime_roots`, `runtime_links`, `resource_bindings` |
| 8. Kubernetes·시크릿·세션·드리프트 | 7 | `pods`, `secrets`, `secret_sightings`, `sessions`, `peer_relations`, `drift_files`, `replica_differences` |
| 9. 지표·행위 프로비넌스 | 3 | `indicators`, `activities`, `activity_evidence` |

전체 51개 테이블의 기본 키·외래 키·열 명세는 [`docs/schema_catalog.md`](docs/schema_catalog.md), 원문·상태·시차 설계는 [`docs/memory_inventory.md`](docs/memory_inventory.md)에서 확인한다.

---

## 3. 같은 원본 4종 기준 `main` vs 압축 OFF vs 압축 ON 실측 대조

동일 원본 4종(`four_lang`, `RS09_S3`, `RS01`, 2노드 `RS02`)에 대해 `main` 브랜치와 Schema v13을 짝지어 측정했다. 순수 스키마 정규화 효과를 분리 확인하기 위해 내부 검증 플래그로 압축을 끈 상태(`v13_raw`)와 기본 자동 LZ4 압축 상태(`v13_lz4`)를 각각 `main`과 동일 조건에서 대조했다.

### 3.1 순수 스키마 정규화 효과 (`main` vs `v13_raw`, 압축 OFF)

압축을 완전히 끈 상태에서도 테이블 통합, `content_blobs` 중복 제거, `evidence_packs`·`node_local_*` 폐기만으로 실행 시간과 디스크 사용량이 크게 줄었다. (`v13_raw`의 `analysis.db`에는 `main`이 전혀 저장하지 않던 **원본 메모리 `2.89 GB`**가 비압축으로 포함된다.)

| 수집본 | 물리 테이블 (`main → v13`) | 실행 시간 wall (`main → v13_raw`) | CPU 시간 (`main → v13_raw`) | 출력 전체 크기 (`main → v13_raw`) | 디스크 블록 (`main → v13_raw`) |
|---|---|---:|---:|---:|---:|
| `four_lang` (단일 노드) | `132 → 51` | `99.41s → 88.36s` (`-11.1%`) | `98.54s → 97.80s` (`-0.8%`) | `547.1 → 775.8 MiB` (`+41.8%`, 원문 `774MB` 포함) | `1,975,460 → 1,519,888` (`-23.1%`) |
| `RS09_S3` (단일 노드) | `132 → 51` | `61.61s → 47.37s` (`-23.1%`) | `55.55s → 48.97s` (`-11.8%`) | `526.4 → 361.3 MiB` (`-31.4%`) | `1,949,176 → 710,560` (`-63.5%`) |
| `RS01` (단일 노드) | `132 → 51` | `73.75s → 42.74s` (`-42.0%`) | `86.04s → 59.53s` (`-30.8%`) | `868.9 → 492.5 MiB` (`-43.3%`) | `3,250,684 → 963,616` (`-70.4%`) |
| `RS02` (2노드 클러스터) | `205 → 51` | `151.65s → 78.42s` (`-48.3%`) | `187.30s → 120.17s` (`-35.8%`) | `1,994.9 → 814.8 MiB` (`-59.2%`) | `7,811,052 → 1,596,528` (`-79.6%`) |

### 3.2 기본 자동 LZ4 압축 적용 (`main` vs `v13_lz4`, 기본 동작)

| 수집본 | 물리 테이블 (`main → v13`) | 실행 시간 wall (`main → v13_lz4`) | CPU 시간 (`main → v13_lz4`) | 출력 전체 크기 (`main → v13_lz4`) | 디스크 블록 (`main → v13_lz4`) |
|---|---|---:|---:|---:|---:|
| `four_lang` (단일 노드) | `132 → 51` | `68.09s → 68.61s` (`+0.8%`) | `75.28s → 77.89s` (`+3.5%`) | `547.1 → 261.5 MiB` (`-52.2%`) | `2,004,572 → 510,992` (`-74.5%`) |
| `RS09_S3` (단일 노드) | `132 → 51` | `51.86s → 37.10s` (`-28.5%`) | `47.55s → 38.13s` (`-19.8%`) | `526.4 → 136.7 MiB` (`-74.0%`) | `1,947,500 → 267,264` (`-86.3%`) |
| `RS01` (단일 노드) | `132 → 51` | `64.24s → 34.42s` (`-46.4%`) | `70.93s → 50.09s` (`-29.4%`) | `868.9 → 185.0 MiB` (`-78.7%`) | `3,139,980 → 361,632` (`-88.5%`) |
| `RS02` (2노드 클러스터) | `205 → 51` | `119.61s → 54.28s` (`-54.6%`) | `138.46s → 86.49s` (`-37.5%`) | `1,994.8 → 288.2 MiB` (`-85.6%`) | `7,707,056 → 565,808` (`-92.7%`) |

---

## 4. 객관적 저수준 근거 기반 17개 동사 행위 프로비넌스

`activities`와 `activity_evidence`는 모든 행위를 `[Subject] -> Verb(+Data) -> [Object]` 3항 관계와 시간축(`residual` → `retained` → `in_progress`)으로 저장한다. 행위 판정은 임의의 규칙·휴리스틱·시나리오 추론을 쓰지 않으며, 단순 상태 나열(프로세스가 실행 중임, FD가 열려 있음, 유휴 소켓)도 배제한다. Go·Rust·Native 런타임을 동일 기준으로 다루고, 각 행위에 원천 테이블·키·실제 메모리 주소(`address_be`)와 `detail_json.evidence_chain`(`goroutines`/`elf_threads` → `code_units`/`code_edges` → `runtime_roots`/`runtime_objects`/`runtime_links` → `resource_bindings` → 커널 자원)을 부착한다.

| 동사 (`verb`) | 허용되는 객관적 저수준 근거 (커널 / 호출 스택 / 런타임 객체) | 제외되는 단순 상태·휴리스틱 | `RS01`–`RS10` 실측 건수 |
|---|---|---|---:|
| `spawn` | `task_struct.real_parent` 검증 계보(PID 재사용 제외), `threads`/`elf_threads`의 `fork`/`clone`/`vfork`, Go `exec.Cmd` / Rust `std::process::Child` 객체, 활성 호출 스택 | 커널 스레드(`kthreadd`), 부모-자식 시작 시각 역전(`starttime` 충돌) | `1,225` |
| `execute` | `threads`/`elf_threads`의 `execve`/`execveat` 시스템 콜, 활성 실행 스택 호출 | `processes` 행 존재(`mm_exe_file`), `exited_slab` 단순 잔존 | `0` (시나리오 캡처 순간 `execve` 정지 없음; 단위 테스트 검증) |
| `load` | `vmas` 실행 가능 파일 매핑(`is_exec=1`), `elf_file_mappings` 실행 세그먼트 + 겹치는 `code_units` | 익명/가상 영역(`[vdso]`, `[stack]`, `[heap]`) | `7,104` |
| `open` | `threads`/`elf_threads`의 `open`/`openat`/`openat2`/`creat`, 닫힌 런타임 파일 객체(Go `os.File` `Sysfd==-1` 등), 활성 스택 | 단순히 열려 있는 FD(`open_files` 존재 자체) | `0` (단순 FD 제외; 단위 테스트 검증) |
| `read` | `threads`/`elf_threads`의 `read`/`pread64`/`readv`, 단방향 읽기 전용(`FMODE_READ`)이면서 `f_pos > 0`, 커널 `pipe`/`tty`/`stdio` 읽기 버퍼, 활성 스택 | `f_pos == 0`, 방향 모호한 `O_RDWR` | `96` |
| `write` | `threads`/`elf_threads`의 `write`/`pwrite64`/`writev`, 단방향 쓰기 전용(`FMODE_WRITE`)이면서 `f_pos > 0`, 물리 변조가 확인된 `drift_files`(`writable_container_artifact`/`memfd_fileless`), 커널 쓰기 버퍼, 활성 스택 | 호스트 `/etc/*` dcache 목록(`host_persistence_config`), 카빙 잔존물(`kernel_page_residual`), `f_pos == 0` | `454` |
| `listen` | 수락 피어가 확인된 `LISTEN` 소켓, 활성 `accept`/`listen` 스택(`runtime_stack_socket_listen`), `threads`/`elf_threads`의 `listen` 시스템 콜 | 피어·활성 스택 없는 유휴 `LISTEN` 소켓 | `169` |
| `connect` | 전송·수신 바이트 또는 `sk_buff`/세션/활성 핸들이 확인된 클라이언트 소켓, 커널 5-튜플 `peer_relations`, `connect` 시스템 콜·활성 스택 | 트래픽(`bytes=0`)·버퍼·세션·스택 없는 유휴 소켓 | `179` |
| `accept` | 리스너 포트와 일치하는 서버 측 `ESTABLISHED` 소켓, `accept`/`accept4` 시스템 콜·활성 스택 | 리스너 미확인 고립 소켓 | `222` |
| `send` | `tcp_sock` 송신 카운터(`bytes_sent > 0`), `socket_skb` 송신 큐, `sendto`/`sendmsg` 시스템 콜, 태그 검증 TLS/AEAD 복호화 세션, 타입 확인 Go HTTP 클라이언트·CRI 제어 소켓 세션 | 소켓 미귀속 `core_rw_buffer`, 방향 미상 `kernel_syscall_buffer`, 원시 스캔 `k8s_api_request` | `463` |
| `receive` | `tcp_sock` 수신 카운터(`bytes_received > 0`), `socket_skb` 수신 큐, `recvfrom`/`recvmsg` 시스템 콜, 태그 검증 TLS/AEAD 복호화 세션, 타입 확인 Go HTTP 요청·소켓 귀속 버퍼 | 미귀속 `core_rw_buffer`(360건 제거), 방향 미상 `kernel_syscall_buffer`(72건 제거) | `426` |
| `attach` | `socket_filters`(커널 `sk_filter`에 실제 부착된 cBPF/eBPF 바이트코드), `bpf`/`mount` 시스템 콜 | `host_accesses` 일반 컨테이너 바인드 마운트 목록 | `315` |
| `trace` | `task_struct.parent != real_parent`(`tracer_pid > 0`), `ptrace`/`process_vm_readv`/`process_vm_writev` 시스템 콜 | 단순 부모-자식 관계 | `0` (단위 테스트 검증) |
| `change_identity` | `task_struct.comm != basename(mm.exe_file)`(`spoofed_comm=1`), `cred != real_cred`, `euid != uid`, 직계 `real_parent` 기준 같은 `mntns` 내 권한 상승, `setuid`/`setgid`/`setresuid` 시스템 콜 | 커널 스레드(`exe_path IS NULL`), 재사용 PID 부모 | `124` |
| `enter` | 컨테이너 프로세스가 호스트 init 네임스페이스 또는 타 파드 네임스페이스에 속한 커널 `nsproxy` 사실, `setns`/`unshare` 시스템 콜 | 정상 격리 컨테이너 | `514` |
| `modify` | `code_anomalies`(실행 코드 페이지 변조, 익명 실행 영역, 삭제 실행 매핑) | 정상 읽기 전용 `.text` | `14` |
| `delete` | 커널 `inode` `i_nlink == 0`(`unlinked_process_executable`, `unlinked_open_file`, `unlinked_file_in_page_cache`), `unlink`/`unlinkat` 시스템 콜 | 존재 확인 파일 | `1,456` |

- 위 10개 실측 DB 전체에서 `activity_evidence`의 실제 메모리 주소(`address_be`) 부착률은 `vmas`·`processes`·`files`·`sockets`·`code_units`·`code_edges`·`runtime_roots`·`runtime_links`·`open_files`·`socket_filters`·`goroutines`·`threads`·`data_buffers`·`elf_threads`·`drift_files`·`code_anomalies` 모두 **100%**다.

---

## 5. 공격 시나리오 10종(`RS01`–`RS10`) 실측 검증 결과

10개 Kubernetes 공격 시나리오(`S3` 최종 단계, 2~3노드 클러스터)에 대해 `analyze` 실행과 객관적 행위 검증을 수행했다.

| 시나리오 | 노드 수 | 분석 시간 | DB 크기 | `activities` (데이터 부착) | 핵심 행위 재현율 | 메모리 차별 근거 |
|---|---:|---:|---:|---:|---:|---:|
| `RS01` TeamTNT Hildegard (Peirates·`[bioset]`·Stratum) | 2 | `27.1s` | `269.2 MB` | `1,190` (`289`) | `7/7` (`100%`) | `5/5` |
| `RS02` SCARLETEEL + RBAC Buster (SSRF·TLS 유출) | 3 | `22.1s` | `373.6 MB` | `1,268` (`309`) | `5/5` (`100%`) | `4/4` |
| `RS03` Kinsing H2Miner (Redis RCE·Cron·Stratum) | 2 | `21.2s` | `274.0 MB` | `1,163` (`290`) | `4/5` (`80%`) | `2/3` |
| `RS04` PyLoose (`memfd` 파일리스) + Perfctl (삭제 위장) | 2 | `28.0s` | `401.6 MB` | `1,156` (`245`) | `4/4` (`100%`) | `3/3` |
| `RS05` Doki Host Escape (특권 마운트·OpenSSL 3 TLS) | 2 | `14.6s` | `266.6 MB` | `1,137` (`241`) | `5/5` (`100%`) | `5/5` |
| `RS06` K8s PVC Ransomware (Go AES-256-GCM·TLS 키 에스크로) | 2 | `29.9s` | `286.4 MB` | `1,108` (`235`) | `4/4` (`100%`) | `3/3` |
| `RS07` Supply Chain Registry Poisoning (3노드 트로이목마) | 3 | `43.7s` | `406.8 MB` | `1,948` (`310`) | `4/4` (`100%`) | `1/1` |
| `RS08` ShadowRay Multi-Node Lateral (Rust `rust_cred_spray`·Vault) | 3 | `82.8s` | `412.1 MB` | `1,418` (`342`) | `5/5` (`100%`) | `4/4` |
| `RS09` BPFDoor (`AF_PACKET` cBPF·`kworker` 위장) + hostPath | 2 | `21.5s` | `264.1 MB` | `1,088` (`236`) | `3/4` (`75%`) | `3/4` |
| `RS10` DaemonSet Proxyjacking (`.ssh` 마운트·`:1080` 릴레이) | 3 | `27.4s` | `378.5 MB` | `1,285` (`316`) | `4/4` (`100%`) | `3/3` |
| **합계** | **24노드** | **14.6~82.8s** | **264~412 MB** | **12,761 (2,813)** | **`45/47` (`95.7%`)** | **`33/35`** |

- **멀티 런타임 근거 체인 확인**:
  - **Go (`RS01` `stratum_miner`, `peirates`, `RS02` `tls_exfil_worker`)**: `goroutine` → `code_units`/`code_edges`(`main.main` 호출 지점) → `runtime_roots` → `runtime_objects`(`http.persistConn`/`tls.Conn`/`net.TCPConn`) → `resource_bindings`(`Sysfd`) → 커널 `sockets` → 복호화 TLS 세션·`sk_buff`.
  - **Rust (`RS08` `rust_cred_spray`)**: `elf_threads` → DWARF 스택 프레임(`std::thread::functions::sleep`) → `code_units`/`code_edges`(`dialect='rust'`) → `resource_bindings` → `open_files`(`f_pos=275` `/tmp/spray.log`).
  - **Native (`RS01` `bioset`, `RS09` `kworker/u8:2`)**: `elf_threads` → `code_units`/`code_edges`(`dialect='c'`) → `vmas`(`libprocesshider.so`), `socket_filters`(cBPF 48B), `processes`(`spoofed_comm=1`), `data_buffers`(`socket_skb`).
- **미검출 2건의 한계와 원시 보존**: `RS03`의 `/etc/cron.d/kinsing_sync`는 캡처 시점에 캐시 페이지·프로세스 귀속이 없는 overlayfs dcache 항목과 카빙 조각으로만 남았고, `RS09`의 `/host_escape → /tmp/host_target_dir`는 바인드 마운트(`host_accesses.mapped_mount`)와 비캐시 dentry로만 확인되었다. 임의의 경로 휴리스틱을 넣지 않기 위해 `activities`로 승격하지 않고 원시 테이블(`files`, `host_accesses`, `carved_artifacts`)에 그대로 보존했다.

---

## 6. 사각지대 없는 `show` CLI (43개 명령)와 MCP 연동 구조

`rrudrok show`는 43개 읽기 전용 하위 명령으로 Schema v13 물리 테이블 51개 전부를 직접 조회할 수 있다.

- **자기 설명 카탈로그(`show capabilities --json`)**: 결과 디렉터리 없이도 모든 `show` 명령, 허용 필터, 51개 테이블 대응표를 JSON으로 반환해 MCP 서버가 질문에 맞는 정확한 명령을 선택할 수 있게 한다.
- **전역 교차 검색과 엔티티 추적**: `show find <QUERY>`로 DB 전체를 검색하고 `show entity <KIND> <ID>`로 연관 행위·원문 바이트·복원 코드를 한 번에 따라간다.
- **복원 코드 직접 열람**: 행위 연계 여부와 무관하게 `show code [SELECTOR]`(함수 목록·역어셈블·의사코드·Rust 유사 뷰·CFG·호출 엣지)와 `show flow [FUNCTION]`(호출 그래프 1~6단계 탐색)으로 바로 열람한다.
- **엄격한 필터 검증과 통일 JSON 봉투**: 모든 목록 조회는 `items`, `total`, `limit`, `offset`, `has_more`, `filters` JSON 구조를 따르며, 적용 불가한 전역 필터는 조용히 무시하지 않고 `unsupported_filter` 구조화 오류를 반환한다.

전체 43개 하위 명령과 옵션 명세는 [`docs/cli_design_and_reference.md`](docs/cli_design_and_reference.md)에서 확인한다.

`show summary`의 `unique_pods`는 Pod 목록과 프로세스에서 확인한 고유 UID 수다. `pod_observations`와 기본 JSON의 `counts.pods`는 노드별 Pod 목록의 행 수다. `show pods`에서 같은 UID가 여러 노드에 나오면 `show pod <UID>`는 실행·수집 근거가 한 노드에 있을 때 그 노드를 연다. 어느 노드를 볼지 정할 수 없으면 `show --node <NODE> pod <UID>`로 관측 기록을 고른다. `rr-agent` 프로필에서는 `counts.pods`에 고유 UID 수, `counts.pod_observations`에 관측 행 수를 전달한다.

별도 저장소의 **KKudrokMCP**로 조회할 때는 `rr-agent`를 시작하는 프로세스에 `RRUDROK_JSON_PROFILE=rr-agent`를 설정한다. PowerShell에서는 `$env:RRUDROK_JSON_PROFILE = 'rr-agent'`, Linux에서는 `RRUDROK_JSON_PROFILE=rr-agent rr-agent --config ./config.toml --mcp`를 사용한다. 그러면 목록은 행 배열로, 상세 조회는 단일 객체로 전달된다. Pod 행에는 노드 이름과 해당 Pod의 수집 대상 수가 들어간다. 이 설정은 현재 CLI와 외부 MCP에 공통으로 있는 조회에 적용된다. 외부 MCP가 부르는 예전 명령의 지원 여부는 `rrudrok show capabilities --json`에서 확인할 수 있다.

---

## 7. 원본 바이트 정합성, 단독 이동 조회 및 재현 방법

- **원본 바이트 100% 일치(`evaluation/verify_memory_bytes.py`)**: 4개 수집본(`four_lang`, `RS09_S3`, `RS01`, `RS02`)의 LiME 5개와 Core 16개에 대해 `v13_raw`와 `v13_lz4` 모두 **`2,893,467,648`바이트(메모리) + `101,595`바이트(ELF 노트), `44,319`개 구간**이 원본과 1바이트 오차 없이 일치했다.
- **단독 이동 DB 불변성 및 CLI 응답 시간**: 원본 덤프가 없는 격리 폴더로 `analysis.db` 하나만 옮겨 9종 조회(`capabilities`, `summary`, `structure`, `activities`, `find`, `bytes`, `code`, `entity`, `files --save-to`)를 실행한 결과 전 항목 성공, `-wal`/`-shm` 미생성, 조회 전후 DB SHA-256 완전 불변을 확인했다. `v13_lz4` 기준 주요 CLI p50 응답 시간은 `summary` `39.5~93.6 ms`, `activities` `60.5~88.3 ms`, `processes` `57.9~91.5 ms`, `code` `66.0~97.5 ms`, `bytes --sha256` `44.3~78.2 ms`다.

### 빌드·테스트·실행 예시

```sh
# 1. 포맷, 린트 및 전체 워크스페이스 테스트
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked

# 2. 단일·다중 노드 분석 실행 (내부 자동 LZ4 압축, 별도 압축 옵션 없음)
rrudrok analyze --case case.json -o result

# 3. 원본 덤프 없이 analysis.db 단독 조회
rrudrok use result
rrudrok show capabilities --json
rrudrok show activities --with-data-only --evidence --detail --json
rrudrok show code --dialect go --limit 20
rrudrok show bytes --sha256 <HEX_PREFIX> --length 256 --format utf8
```

- 상세 테이블 명세: [`docs/schema_catalog.md`](docs/schema_catalog.md)
- 원문·상태·시차 설계: [`docs/memory_inventory.md`](docs/memory_inventory.md)
- CLI 43개 명령어 참조: [`docs/cli_design_and_reference.md`](docs/cli_design_and_reference.md)
