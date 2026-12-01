# rrudrok — Kubernetes 파드·커널 메모리 포렌식 수집 후 통합 분석 및 증거 인벤토리 DB 연구

`rrudrok`은 Kubernetes 노드 커널 메모리(`KernelDump`: LiME와 커널 심볼 파일 ISF)와 파드 프로세스 메모리(`PodDump`: ELF Core와 manifest)를 `analyze` 단계에서 한 번 분석해 단일 SQLite 파일(`analysis.db`)에 원문 바이트·해석값·교차 관계를 함께 저장하고, 이후 원본 덤프가 없어도 `show` CLI와 웹 대시보드(`kkudrok_GUI`)로 파드 객체에서 커널 자원과 원본 바이트 오프셋까지 재조사할 수 있는 메모리 포렌식 도구다.

이번 Schema v12 재설계는 단일 노드 `132`개·다중 노드 `205`개까지 늘어나 있던 `main` 브랜치 테이블 구조를 **단일·다중 노드 공통 `49`개 `STRICT` 물리 테이블**과 **58개 읽기 전용 호환 뷰**로 줄였다. 그 결과 압축을 끈 상태(`v12_raw`)에서도 `main`이 전혀 저장하지 않던 **원본 메모리·노트 `2,893,467,648`바이트(`2.69 GiB`) + `105,756`바이트**를 모두 보존하면서 팩·커널 필드 중복 저장을 `42~84%` 줄였고, 기본 자동 `LZ4` 압축(`v12_lz4`, 사용자 옵션 없음)을 켜면 최종 DB 크기를 `main`의 **`0.44~0.88`배**(`161.9~342.0 MiB`)로 줄이면서 분석 실행 시간도 최대 **`33.7%`**(`94.46초 → 62.62초`) 단축했다. 수정하지 않은 `kkudrok_GUI`(`main` 브랜치)는 v12 8개 결과 번들 모두에서 전 API `HTTP 200` 응답을 유지했다.

---

## 목차

1. [프로젝트 질문과 기존 도구·연구 대비 위치](#1-프로젝트-질문과-기존-도구연구-대비-위치)
2. [선행 연구·도구에서 가져온 설계 판단](#2-선행-연구도구에서-가져온-설계-판단)
3. [기존 `main` 구현의 결함과 Schema v12 통합 구조 (49개 STRICT 테이블)](#3-기존-main-구현의-결함과-schema-v12-통합-구조-49개-strict-테이블)
4. [6대 DB 스키마 설계 질문에 대한 답변](#4-6대-db-스키마-설계-질문에-대한-답변)
5. [같은 원본 4종 기준 `main` vs 압축 OFF vs 압축 ON 실측 대조](#5-같은-원본-4종-기준-main-vs-압축-off-vs-압축-on-실측-대조)
6. [원본 바이트 일치, 조회 동등성, 인덱스 실행 계획 검증](#6-원본-바이트-일치-조회-동등성-인덱스-실행-계획-검증)
7. [대표 교차 계층 바이트 추적 사례와 경계·결함 검증](#7-대표-교차-계층-바이트-추적-사례와-경계결함-검증)
8. [수집·해석·검증 범위 한계 및 재현 방법](#8-수집해석검증-범위-한계-및-재현-방법)

---

## 1. 프로젝트 질문과 기존 도구·연구 대비 위치

기존 메모리 포렌식 도구는 대부분 커널 덤프 하나를 열어 현재 시점의 프로세스·소켓 목록을 사람이 읽는 표로 출력하거나, 가상 파일 시스템으로 매핑하는 데 초점을 맞춘다. 하지만 실제 Kubernetes 사고 분석에서는 다음 질문에 동시에 답해야 한다.

1. **런타임 내부 상태와 커널 자원 연결**: 파드 안에서 실행된 Go 프로그램의 어떤 객체와 고루틴이 프로세스의 어떤 파일 번호(FD)를 거쳐 커널의 파이프·소켓·파일로 이어지는가?
2. **원본 바이트 단위 재검증**: 분석 도구가 내린 해석(예: 파이프 `head`/`tail`, 소켓 패킷 필터 바이트코드)이 실제 LiME·Core 파일의 어느 주소와 어느 바이트에서 나왔는지 덤프 없이 다시 확인할 수 있는가?
3. **수집 한계와 실패의 구분**: 값이 비어 있을 때 원래 `0`인지, 수집기가 정책상 빼고 수집했는지, 물리 주소 매핑이 깨져 읽기에 실패했는지, 커널 심볼(ISF)이나 런타임 지원이 빠져 해석하지 못했는지 조회자가 구별할 수 있는가?
4. **다중 노드와 재사용 안전성**: 서로 다른 노드에 같은 PID·FD·물리 주소가 존재할 때 충돌 없이 한 DB에서 노드별로 정확히 구분하고, Core와 LiME가 동시에 정지하지 않고 순차 수집되면서 생긴 시간 차이도 기록할 수 있는가?

| 비교 항목 | Volatility 3 (`linux.*`) | MemProcFS | `rrudrok` (`main` 브랜치) | `rrudrok` (Schema v12) |
|---|---|---|---|---|
| 핵심 입력 단위 | 커널 RAM + ISF | 물리 메모리 / 라이브 RAM | PodDump(Core·manifest) + KernelDump(LiME·ISF) | PodDump(Core·manifest) + KernelDump(LiME·ISF) |
| Go 런타임(`abi.Type`·고루틴) ↔ 커널 FD 결합 | 별도 Go 플러그인 수준, 커널 자원 바인딩 DB 없음 | 프로세스·핸들 파일 뷰 중심 | 결과 JSON/요약만 저장 | Go 객체·고루틴 ↔ `verified_fd_row_id` ↔ 커널 구조체 직접 연결 |
| 원본 메모리 바이트 보존(덤프 없이 재조사) | 불가(항상 원본 덤프 필요) | 마운트 시 원본 덤프 필요 | 불가(일부 페이로드 미리보기 JSON만 저장) | **가능(`2.89 GB` 전체 구간·노트·구조체 원문 `analysis.db` 내장)** |
| DB 구조 및 제약 | 메모리 내 객체 / 단발 출력 | 가상 파일시스템 | 단일 132 / 클러스터 205 테이블(`node_local_*` 122개 복제) | **단일·클러스터 공통 49개 `STRICT` 물리 테이블 + 58개 뷰** |
| 수집 제외(`policy_excluded`) vs 실제 0(`zero`) vs 읽기 실패 구분 | 플러그인 오류 로그 수준 | 0 패딩과 혼합 가능 | 일부 누락, 커널 필드 상태 비정형 JSON | **행 단위 `status` 열 + 매니페스트 gap 테이블로 명시 분리** |
| 순차 수집 시차(`capture_skew_ns`) 기록 | 미기록 | 미기록 | 별도 `capture_windows` 요약만 존재 | **`memory_resource_files`·`inputs`에 나노초 단위 시차 기록** |

---

## 2. 선행 연구·도구에서 가져온 설계 판단

각 아키텍처 결정은 기존 공개 도구와 동료 평가 논문이 지적한 구체적 한계에서 도출했다.

| 참고 자료 (원문 링크) | 기존 연구·도구가 지적한 문제 | `rrudrok` Schema v12에 반영한 설계 판단 |
|---|---|---|
| **DFRWS Go 메모리 포렌식** — Hala Ali, Andrew Case, Irfan Ahmed, [*Memory Forensics Techniques for Automated Detection and Analysis of Go Malware*](https://dfrws.org/presentation/memory-forensics-techniques-for-automated-detection-and-analysis-of-go-malware/) | Go 실행 파일은 정적 링크와 공격적 최적화로 심볼이 제거되지만 `runtime.moduledata`, `abi.Type`, 고루틴(`g`) 스택이 남고 문자열은 포인터-길이 쌍으로 관리된다. | Go 1.26/1.27에 대해 문자열 카빙이 아니라 실제 `goroutines`, `runtime_objects`, `runtime_roots`를 복원하고, Rust/C/미지원 런타임은 전용 객체 연결(`memory_resource_bindings`)과 일반 FD 목록(`memory_resource_files`)을 명시적으로 분리했다. |
| **DFRWS EU 커널 구조체 진화 연구** — Andrea Oliveri et al., [*DFRWS EU 2025*](https://www.s3.eurecom.fr/docs/dfrwseu25_oliveri.pdf), [*Automatic Profile Generation*](https://dfrws.org/presentation/automatic-profile-generation-for-live-linux-memory-analysis/) | 커널 버전이 같아도 컴파일 옵션(`.config`)에 따라 `task_struct` 등 구조체 오프셋이 크게 달라져 고정 오프셋 기반 분석이 깨진다. | `kernel_type_layouts`에 ISF 레이아웃(`layout_digest`, `members_json`)을 정규화 저장하고, 해석 결과에 `layout_missing`/`unsupported_layout` 상태를 남겨 배치 의존성을 추적한다. |
| **USENIX Security '19 메모리 시간성 연구** — Fabio Pagani, Oleksii Fedorov, Davide Balzarotti, [*Back to the Whiteboard / Page & Time Smearing*](https://www.usenix.org/conference/usenixsecurity19/presentation/pagani) | 정지 없는 순차 수집은 시작 시점과 끝 시점 사이의 상태가 섞여 존재하지 않던 하이브리드 객체나 깨진 포인터를 만든다. | 순차 수집본을 단일 스냅샷으로 포장하지 않고 `capture_nodes`·`inputs`·`memory_resource_files`에 Core/LiME 시작·종료 나노초 시각과 `capture_time_relation`(`timestamp_missing` 포함)을 기록한다. |
| **Volatility 3 Linux 소켓 분석** — [Volatility 3](https://github.com/volatilityfoundation/volatility3) / [`linux.sockstat`](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.sockstat.html) | 커널 소켓 나열은 FD 테이블·소켓 필터·소유자 다중성(부모/자식 공유)을 한눈에 이어 주기 어렵고, 원본 필터 바이트코드를 덤프 없이 되짚기 어렵다. | `kernel_socket_entries`, `socket_process_owners`(1:N 소유권 `exclusive`/`shared_socket`/`pid_candidate_only`), `kernel_socket_filters`(존재·종류·cBPF 바이트코드 원문·SHA-256·`interpretation_limit` 분리)를 도입했다. |
| **MemProcFS 메모리 주소 지도** — [Ulf Frisk, MemProcFS](https://github.com/ufrisk/MemProcFS) | 물리 주소·가상 주소 영역을 탐색할 때 비할당 영역과 수집 제외 영역, 0 페이지, 읽기 오류를 주소 지도에서 즉시 구분할 수 있어야 한다. | `memory_regions`(LiME·`PT_LOAD`·`PT_NOTE`), `memory_manifest_gaps`, `memory_extents`(`stored`/`zero`/`policy_excluded`/`truncated`)로 주소 구간과 누락 이유를 분리했다. |
| **W3C PROV-DM** — [W3C Recommendation](https://www.w3.org/TR/prov-dm/) | 출처 모델은 원본 엔티티(Entity), 수행 활동/해석(Activity), 유도된 관계(Derivation)를 섞지 않아야 사후 검증이 가능하다. | DB 계층을 원문 바이트(`memory_extents`·`elf_notes`), 디코딩 값(`kernel_field_reads`·`kernel_structures`), 확인된 관계(`memory_resource_bindings`·`socket_process_owners`) 3단으로 분리했다. |
| **SQLite 공식 사양** — [`STRICT`](https://www.sqlite.org/stricttables.html), [`WITHOUT ROWID`](https://www.sqlite.org/withoutrowid.html), [`EQP`](https://www.sqlite.org/eqp.html), [`DBSTAT`](https://www.sqlite.org/dbstat.html) | 느슨한 타입 친화도는 잘못된 값 삽입을 방치하고, 복합 기본 키 테이블의 숨은 `rowid` B-트리는 용량과 2차 탐색 비용을 배가한다. | 49개 물리 테이블 전체에 `STRICT`를 강제하고 14개 복합 키 테이블에 `WITHOUT ROWID`를 적용했으며, 모든 핵심 경로의 인덱스 사용 여부를 `EXPLAIN QUERY PLAN`과 `DBSTAT`로 실측 검증했다. |

---

## 3. 기존 `main` 구현의 결함과 Schema v12 통합 구조 (49개 STRICT 테이블)

### 3.1 기존 `main`과 비대화 구조의 냉정한 진단

`main`(`9d9883c`)을 코드와 실측으로 검토한 결과 다음 6가지 구조적 결함을 확인했다.

1. **테이블 난립과 다중 노드 테이블 복제**: 단일 노드 `analysis.db`에 `132`개 테이블(그중 `STRICT`는 절반 이하인 `64`개)이 있고, 2노드 클러스터(`RS02`)로 합치면 모든 노드별 테이블을 `node_local_*` 접두사로 통째로 복제해 테이블이 **`205`개**(모드·기능을 더 늘리면 230개 초과, `STRICT`는 단 **`15`개**)로 폭증했다. 노드가 $N$대면 테이블 수가 선형으로 늘어나 사람이 스키마를 이해하거나 일반 SQL 도구를 붙이기 어려웠다.
2. **원본 바이트·커널 필드 출처 부재**: `main`은 Core·LiME 주소 구간 지도와 원본 바이트(`memory_extents`), ELF 노트 원문(`elf_notes`), 커널 구조체 멤버의 물리 주소/파일 오프셋(`kernel_field_spans`)을 저장하지 않아 덤프를 지우면 검증이 끊겼다.
3. **비결정적 정렬로 인한 재현성 실패**: `control-sockets`, `share-host`, `secrets`, `pods --controllers` 등이 실행마다 바뀌는 실행 ID(`run_id`) 순으로 정렬되거나 정렬 기준이 느슨해 같은 원본을 두 번 분석하면 첫 페이지(`--limit`) 대상 자체가 바뀔 수 있었다.
4. **팩 청크와 구조체 문자열의 과도한 중복 저장**: `dbstat` 실측상 `main`은 `evidence_pack_chunks`에 4개 수집본 기준 **`205.6~438.1 MiB`**, `decoded_structure_fields`에 **`53.3~147.9 MiB`**를 썼다. 구조체 이름·멤버 이름·오프셋 문자열이 인스턴스 수만 건마다 반복 저장됐다.
5. **단일 소유·단순 PID 키 가정의 위험**: 소켓 소유자 덮어쓰기와 PID 단독 매칭 위험, 수집 시차(`capture_skew_ns`) 미기록, `sk_filter` 유무·종류·바이트코드 구분 부재 문제가 있었다.
6. **GUI 호환과 `kernel_sockets` 설계 충돌 수정**: 통합 과정에서 활성(`live`) 소켓과 `TIME_WAIT` 소켓(`protocol IS NULL`)을 같은 이름의 물리 테이블 `kernel_sockets`에 넣자, 기존 `kkudrok_GUI`(`main`)의 `net()` 질의가 `Invalid column type Null at index: 1, name: protocol` 오류로 `/api/v1/network/{summary,peers,evidence}` 503을 일으켰다. 물리 테이블을 **`kernel_socket_entries`**로 분리하고 **`kernel_sockets`를 `WHERE socket_lifecycle='live'` 영구 뷰**로 제공해 GUI 코드 수정 없이 해결했다.

### 3.2 Schema v12 통합 아키텍처 (`49`개 `STRICT` 테이블 + `58`개 호환 뷰)

Schema v12는 같은 목적의 파편 테이블(예: `elf_note_*` 6개, `control_socket_*`+`cri_*`+`api_usage_records`+`sa_chain`/`image_flow` 10개, `isolation_*`+`host_accesses` 4개, `kernel_sockets`+`socket_states`+`timewait` 3개, `kernel_conntrack`+`arp` 2개, `slab_*` 2개, `printk`+`tty` 2개, `carved_*`/`recovered_content`/`blob_refs` 등)을 역할 구분 열(`entry_kind`, `record_kind`, `socket_lifecycle`, `slab_kind`, `event_kind`, `origin_kind`)로 정규화해 **단일 노드와 다중 노드 클러스터 모두 정확히 `49`개 `STRICT` 물리 테이블**로 통일했다.

```mermaid
flowchart LR
  subgraph G1["1. 실행·입력·증거팩 (6)"]
    CN["capture_nodes"] --> IN["inputs"]
    AR["analysis_runs"] --> IN
    IN --> RR["record_refs"]
    EP["evidence_packs"] -.-> RR
    CN --> DG["diagnostics"]
  end

  subgraph G2["2. 메모리 원문·영역·ELF 노트 (6)"]
    IN --> MR["memory_regions"]
    IN --> MG["memory_manifest_gaps"]
    MR --> ME["memory_extents"]
    MR --> EN["elf_notes"]
    EN --> EFM["elf_file_mappings"]
    EN --> ET["elf_threads"]
  end

  subgraph G3["3. 커널 레이아웃·구조체·필드 (4)"]
    KTL["kernel_type_layouts"] --> KS["kernel_structures"]
    KFR["kernel_field_reads"] --> KFS["kernel_field_spans"]
  end

  subgraph G4["4. 프로세스·FD·소켓·파일·이벤트 (13)"]
    PR["processes"] --> KFD["kernel_fds"]
    CN --> PAC["process_attribution_candidates"]
    KSE["kernel_socket_entries"] --> SPO["socket_process_owners"]
    KSE --> KSF["kernel_socket_filters"]
    KF["kernel_files"] --> KFE["kernel_file_extents"]
  end

  subgraph G5_G6["5~6. 런타임·교차 계층 자원 (20)"]
    GR["goroutines"] --> RO["runtime_objects"]
    RO --> MRB["memory_resource_bindings"]
    MRB --> MRF["memory_resource_files"]
    KFD --> MRF
    POD["pod_inventory"] -.-> PR
    OP["cross_layer_chains / session_buffers / container_drift_files / horizontal_relations / secret_* / control_plane_records / isolation_records / timeline_events / indicator_evidence / evidence_links / runtime_* / code_*"]
  end

  MRF -. "target_type, target_address" .-> KFR
  KSF -. "원본 cBPF PA/offset" .-> ME
```

전체 49개 테이블·기본 키·외래 키·58개 영구 호환 뷰 목록은 [Schema v12 전체 카탈로그](docs/schema_catalog.md)에서 확인할 수 있다.

---

## 4. 6대 DB 스키마 설계 질문에 대한 답변

| 검토 질문 | Schema v12의 설계 답변과 근거 |
|---|---|
| **Q1. 원문 바이트·읽은 값·확인된 관계가 명확히 구분되고 입력 ID·노드·주소·파일 위치·길이·자료형으로 돌아갈 수 있는가?** | **3단 분리**: 원문은 `memory_extents`(`node_id, input_id, region_index, relative_offset, source_offset, byte_length, data`)와 `elf_notes`, 읽은 값은 `kernel_field_reads` + `kernel_field_spans`(`physical_address, source_offset, byte_length`) 및 `kernel_type_layouts`(`type_key, layout_id`), 교차 관계는 `memory_resource_files`·`memory_resource_bindings`·`socket_process_owners`·`kernel_socket_filters`에 분리 저장한다. 모든 행에서 `node_id`, `input_id`, 주소, `source_offset`, 길이, `target_type`으로 역추적할 수 있다. |
| **Q2. PID·FD·주소 재사용, 소켓 공동 소유, 모호한 귀속 후보를 안전하게 다루는가?** | **복합 키 + 상태 보존**: 프로세스 키는 `starttime_ticks`를 포함한 `process_key`(`<pid>:<ticks>`)를 쓰며, 대조 후보와 재사용 의심 상태는 `process_attribution_candidates`(`candidate_status='matched_verified_ticks'`/`'ambiguous_pid_reuse'` 등)에 보존한다. 소켓은 `socket_process_owners`를 `PRIMARY KEY(node_id, socket_id, owner_key)` 1:N 구조로 두어 `exclusive`와 `shared_socket`(`RS01` 5건, `RS02` 8건)을 모두 저장하고, FD 표가 없는 후보는 `ownership_kind='pid_list_fallback'`, `ownership_status='pid_candidate_only'`로 낮춰 기록한다. |
| **Q3. 실제 `0`, 관계 없음, 수집 제외, 읽기/해석 실패, 미지원, Core–LiME 시차를 구별하는가?** | **명시적 상태 열 + 나노초 시차**: `memory_extents.status`는 실제 `0`(`zero`)·보관(`stored`)·정책 제외(`policy_excluded`)·잘림(`truncated`)을, `memory_manifest_gaps`는 수집기 제외 사유/`errno`를, `kernel_field_reads.status`와 `kernel_socket_filters.*_status`는 `observed`/`partial`/`unreadable`/`layout_missing`/`unsupported_layout`·`filter_presence='none'`을 구분한다. `memory_resource_files`는 `core_started_ns`/`ended_ns`, `lime_started_ns`/`ended_ns`, `capture_time_relation`, `capture_skew_ns`로 시차를 기록한다. |
| **Q4. 정방향(파드→Go객체→FD→커널→원문)과 역방향(소켓/커널→소유자) 조회에 맞는 구조인가?** | **전용 관계 표 + `EXPLAIN QUERY PLAN` 실측 검증**: 범용 `evidence_links` 하나에 모든 관계를 몰아넣으면 문자열 비교와 전체 스캔이 발생한다. v12는 자주 조회하는 핵심 경로에 `memory_resource_bindings`, `memory_resource_files`, `socket_process_owners`, `kernel_socket_filters` 전용 관계 표를 두고 `WITHOUT ROWID` + 커버링 인덱스를 배치해 양방향 모두 `0.002~10.97 ms`(p50)에 탐색한다. |
| **Q5. 주소 구간·노드 조회·페이지 이동에 인덱스가 쓰이고 용량·속도·결정적 정렬을 만족하는가?** | **전 경로 인덱스 히트 + 반복 `88/88` 결정성**: `memory_regions_bounds`, `idx_processes_pod`, `idx_mrb_object`, `idx_socket_filters_presence` 등이 실측에서 `SEARCH ... USING INDEX/PRIMARY KEY`로 동작한다. `v12_lz4` 반복 실행 `22/22` × 4 = `88/88` 동일 출력을 달성해 `main`의 실행 ID 기반 첫 페이지 흔들림을 해결했다. |
| **Q6. 분석 중단·재실행·동시 조회·노드 통합·기존 호환은 어떻게 보장되는가?** | **원자적 봉인 + 단일/다중 동일 49테이블 + 58 영구 뷰**: 스테이징 완료 후 `view_state='building'` → `'complete'` 트랜잭션으로 확정해 중단된 DB는 `show`가 거부(`rc=1`)한다. 덤프 없는 단독 복사 DB에서 8개 동시 읽기 실행 후에도 DB SHA-256이 불변이며, 58개 영구 뷰로 구버전 SQL/`kkudrok_GUI`(`main`)를 무수정 지원한다(구형 v10 DB는 `rrudrok v12`가 `88/88` 읽기 전용 조회 지원; `main` CLI는 `attack_evaluations` 생략으로 v12 DB 읽기 불가). |

---

## 5. 같은 원본 4종 기준 `main` vs 압축 OFF vs 압축 ON 실측 대조

측정 환경은 WSL2 `x86_64`(Intel Core Ultra 7 255H, 16 논리 CPU, `ext4` 파일시스템, `RAYON_NUM_THREADS=2`, `MALLOC_ARENA_MAX=2`)이며, 각 실행 전 모든 입력 파일의 SHA-256을 다시 읽어 페이지 캐시 조건을 맞췄다. 압축 OFF(`v12_raw`)와 자동 기본 압축 ON(`v12_lz4`)은 내부 검증 플래그(`RRUDROK_INTERNAL_NO_COMPRESS`)로만 분리 측정했으며 **사용자가 선택하는 압축 CLI 옵션은 두지 않았다.**

### 5.1 전체 분석 시간·메모리·DB 크기·테이블 수 3자 비교

| 수집본 (원본 입력 합계) | 측정 버전 | 실행 시간(wall) | 사용자 CPU(`user`) | 최대 RSS | `analysis.db` 크기 (`main` 대비) | 물리 테이블 (`STRICT`) / `node_local_*` |
|---|---|---:|---:|---:|---:|---|
| **`four_lang`** (`768.67 MiB`) | `main` (`9d9883c`) | `38.83 s` | `47.74 s` | `1,592.0 MiB` | `316.57 MiB` (`1.00x`) | `132` (`64` STRICT) / `0` |
| Go `1.26.8` + 4언어 | `v12_raw` (압축 OFF) | `48.11 s` | `47.51 s` | `1,747.4 MiB` | `778.41 MiB` (`2.46x`, 2.89GB 중 `774.2MB` 원문 포함) | `49` (`49` STRICT) / `0` |
| (단일 노드) | **`v12_lz4` (기본 ON)** | **`36.77 s`** (`-5.3%`) | `48.37 s` | `1,639.6 MiB` | **`277.88 MiB` (`0.88x`)** | **`49` (`49` STRICT) / `0`** |
| **`RS09_S3`** (`386.52 MiB`) | `main` (`9d9883c`) | `30.49 s` | `28.23 s` | `1,186.8 MiB` | `313.72 MiB` (`1.00x`) | `132` (`64` STRICT) / `0` |
| 패킷 필터·공유 소켓 | `v12_raw` (압축 OFF) | `32.40 s` | `26.15 s` | `1,324.2 MiB` | `459.52 MiB` (`1.46x`, `380.5MB` 원문 포함) | `49` (`49` STRICT) / `0` |
| (단일 노드) | **`v12_lz4` (기본 ON)** | **`23.01 s`** (`-24.5%`) | `25.99 s` | `1,323.9 MiB` | **`161.90 MiB` (`0.52x`)** | **`49` (`49` STRICT) / `0`** |
| **`RS01`** (`710.17 MiB`) | `main` (`9d9883c`) | `44.97 s` | `41.41 s` | `1,934.9 MiB` | `492.90 MiB` (`1.00x`) | `132` (`64` STRICT) / `0` |
| 단일 노드 부하·드리프트 | `v12_raw` (압축 OFF) | **`42.50 s`** (`-5.5%`) | **`37.57 s`** | `2,086.9 MiB` | `654.51 MiB` (`1.33x`, `715.5MB` 원문 포함) | `49` (`49` STRICT) / `0` |
| | **`v12_lz4` (기본 ON)** | **`32.85 s`** (`-27.0%`) | `37.36 s` | `2,003.2 MiB` | **`237.16 MiB` (`0.48x`)** | **`49` (`49` STRICT) / `0`** |
| **`RS02`** (`1,010.89 MiB`) | `main` (`9d9883c`) | `94.46 s` | `86.46 s` | `2,460.1 MiB` | `769.48 MiB` (`1.00x`) | **`205` (`15` STRICT) / `122`** |
| 2노드 클러스터 | `v12_raw` (압축 OFF) | `97.04 s` | **`75.34 s`** | `2,612.7 MiB` | `1,043.10 MiB` (`1.36x`, `1,022.3MB` 원문 포함) | **`49` (`49` STRICT) / `0`** |
| (`k3s-falco`+`k3s-worker2`) | **`v12_lz4` (기본 ON)** | **`62.62 s`** (`-33.7%`) | `74.99 s` | `2,416.7 MiB` | **`342.04 MiB` (`0.44x`)** | **`49` (`49` STRICT) / `0`** |

- `v12_lz4` 두 번째 반복(`r2`) 실행 시간은 각각 `37.01 s`, `22.95 s`, `33.79 s`, `65.24 s`이며, 네 수집본 모두 `db_bytes`가 1바이트 단위까지 동일(`291,373,056 B`, `169,762,816 B`, `248,680,448 B`, `358,649,856 B`), `PRAGMA quick_check = ok`, `PRAGMA foreign_key_check = 0`을 통과했다.

### 5.2 압축 때문만이 아닌 순수 스키마 정규화 효과 (`DBSTAT` 실측 분해)

압축이 전혀 없는 `v12_raw`를 `main`과 `dbstat` 페이지 사용량으로 대조하면, 스키마 정규화와 중복 제거 자체에서 큰 구조적 이득이 발생했음이 드러난다.

| 수집본 | 비교 항목 | `main` (`9d9883c`) | `v12_raw` (압축 OFF) | `v12_lz4` (기본 ON) | 순수 정규화 효과 (`main → v12_raw`) |
|---|---|---:|---:|---:|---|
| `four_lang` | `evidence_pack*` | `205.55 MiB` | `67.71 MiB` | `11.24 MiB` | **`-67.1%` (비압축 청크·중복 제거)** |
| `four_lang` | 커널 구조체/필드 표 | `53.27 MiB` (`decoded_structure_fields`) | `13.89 MiB` (`kernel_field_reads+spans`) | `13.89 MiB` | **`-73.9%` (`kernel_type_layouts` 분리)** |
| `RS09_S3` | `evidence_pack*` | `188.62 MiB` | `108.79 MiB` | `14.09 MiB` | **`-42.3%`** |
| `RS01` | `evidence_pack*` | `336.38 MiB` | `174.00 MiB` | `30.03 MiB` | **`-48.3%`** |
| `RS02` | `evidence_pack*` | `438.07 MiB` | `234.28 MiB` | `32.22 MiB` | **`-46.5%` (노드 간 2중 복제 제거)** |
| `RS02` | 커널 구조체/필드 표 | `147.89 MiB` (`node_local_decoded_structure_fields`) | `23.65 MiB` (`kernel_field_reads+spans`) | `23.65 MiB` | **`-84.0%` (`node_local_*` 제거 + 레이아웃 정규화)** |
| 전체 4종 | `memory_extents` (신규 원문) | `0 MiB` (미저장) | `283.13 ~ 668.12 MiB` | `82.15 ~ 190.61 MiB` | `v12_raw` 용량 증가는 **전액 `2.89 GB` 원문 보존 비용** |

- CPU 시간(`user_seconds`) 역시 압축 OFF(`v12_raw`) 상태에서 이미 `RS09_S3`(`28.23s → 26.15s`), `RS01`(`41.41s → 37.57s`), `RS02`(`86.46s → 75.34s`) 모두 감소해, 122개 `node_local_*` 테이블 생성·복사와 과도한 `PRAGMA table_info` 스캔 제거가 실행 속도 개선에도 기여했음을 확인했다.

---

## 6. 원본 바이트 일치, 조회 동등성, 인덱스 실행 계획 검증

### 6.1 수집본 전체 원본 바이트 정합성 (`2,893,467,648` + `105,756` B)

독립 검증 스크립트([`evaluation/verify_memory_bytes.py`](evaluation/verify_memory_bytes.py))로 4개 수집본의 5개 LiME 파일과 16개 Core 파일(`PT_LOAD` 및 `PT_NOTE`)을 직접 파싱해 `v12_raw` 및 `v12_lz4_r1` DB와 1바이트 단위로 대조했다.

| 수집본 / 노드 | LiME 일치 바이트 (`physical`) | Core `PT_LOAD` 일치 바이트 (`process_virtual`) | Core `PT_NOTE` 일치 바이트 | 일치 Extent 수 | 누락·불일치 |
|---|---:|---:|---:|---:|---|
| `four_lang` / `k3s-falco` (Core 5) | `700,104,704` | `74,100,736` | `22,352` | `8,799` | **0 (`v12_raw`·`v12_lz4` 동일)** |
| `RS09_S3` / `k8s-worker1` (Core 4) | `292,036,608` | `88,440,832` | `19,808` | `3,272` | **0 (`v12_raw`·`v12_lz4` 동일)** |
| `RS01` / `k3s-falco` (Core 7) | `461,783,040` | `253,669,376` | `39,764` | `4,506` | **0 (`v12_raw`·`v12_lz4` 동일)** |
| `RS02` / `k3s-falco` (Core 2) | `422,653,952` | `87,482,368` | `11,916` | `3,869` | **0 (`v12_raw`·`v12_lz4` 동일)** |
| `RS02` / `k3s-worker2` (Core 2) | `425,713,664` | `87,482,368` | `11,916` | `3,497` | **0 (`v12_raw`·`v12_lz4` 동일)** |
| **합계** | **`2,302,291,968`** | **`591,175,680`** | **`105,756`** | **`23,943`** | **`2,893,467,648 B + 105,756 B` 100% 일치** |

### 6.2 CLI/SQL 동등성·반복성·실행 계획 (`EXPLAIN QUERY PLAN`)

- **핵심 13개 표 지정 열 SHA-256 일치**: `processes`, `kernel_fds`, `kernel_sockets`, `kernel_files_dcache`, `goroutines`, `runtime_objects`, `runtime_resource_bindings`, `pod_inventory`, `horizontal_relations`, `session_buffers`, `secret_lineage`, `container_drift_files`, `cross_layer_chains` 13개 표 × 4종 = **`52/52` (100%) 일치** ([`evaluation/query_results.md`](evaluation/query_results.md)).
- **`v12_raw` vs `v12_lz4` 동등성**: 22개 CLI 명령 × 4종 = **`88/88` (100%) 동일 JSON**.
- **`v12_lz4` 반복 실행 결정성(`r1` vs `r2`)**: 22개 CLI 명령 × 4종 = **`88/88` (100%) 동일 JSON**. (`main`과 달랐던 `control-sockets`, `share-host`, `secrets`, `pods.controllers`는 `control_socket_connections` 33건, `isolation_tasks` 466건 값이 `main`과 동일하고 `host_accesses` 54,686건 행 수도 일치하며 v12에서는 반복 실행 간 첫 페이지가 흔들리지 않는다.)
- **인덱스 기반 SQL 조회 속도 (SQLite 101회 측정, `RS02` 2노드 통합 기준)**:
  - 정방향 Go 객체 → 바인딩(`idx_mrb_object`): **p50 `0.0037 ms` / p95 `0.0059 ms`**
  - 정방향 FD → 커널 자원·필드·LiME 오프셋(`PRIMARY KEY` 3단 조인): **p50 `0.0239 ms` / p95 `0.0289 ms`**
  - 역방향 패킷 필터 → 소켓 소유자 → 프로세스(`PRIMARY KEY` 3단 조인): **p50 `0.0089 ms` / p95 `0.0127 ms`**
  - 다중 노드 동일 물리 주소 범위 조회(`memory_regions_bounds` + `memory_extents PK`): **p50 `0.1110 ms` / p95 `0.1589 ms`**

---

## 7. 대표 교차 계층 바이트 추적 사례와 경계·결함 검증

### 7.1 `four_lang` — Go 1.26.8 객체 3개 → FD 1 파이프 vs 일반 FD 6 eventfd

`four_lang` (`v12_lz4`, 덤프 없는 단독 DB 조회)에서 `badge-lab` 파드(`fcd88823-0e25-4f9f-b871-73b492a6c461`)의 Go `1.26.8` 프로세스(`PID 66882`, `target_id=66882:6273968`, 고루틴 `7`개, 타입 해석 Go 객체 `77`개)를 추적했다.

- **Go 객체가 직접 참조한 FD 1(파이프)**: `rrudrok show memory --input core:66882:6273968 --resources --fd 1 --json`은 Go `abi.Type`으로 해석한 **Go 객체 3개**(`os.file @ 00000f0575e5e0c0`, `os.File @ 00000f0575df6030`, `os.File @ 00000f0575df6040`) → FD `1` → 커널 `file @ 0xffff8a7bd8df2100` (`f_op = pipefifo_fops @ 0xffffffffa8649820`) → `pipe_inode_info @ 0xffff8a7b82422cc0`까지 이어진다. 해당 파이프의 `head=1`(PA `0x102422d10`, LiME 오프셋 `373,374,960`, 바이트 `01000000`)과 `tail=1`(PA `0x102422d14`, LiME 오프셋 `373,374,964`, 바이트 `01000000`), `ring_size=16`, `readers=1`, `writers=1`을 DB만으로 직접 검증했다.
- **일반 FD 6(`eventfd_ctx`)와의 엄격한 구분**: 같은 프로세스의 `--fd 6`은 커널 `file @ 0xffff8a7b87173e00` (`f_op = eventfd_fops`) → `eventfd_ctx @ 0xffff8a7b84155580` (`count=0`, `flags=526336`, `id=15`, PA `0x1041555ac`, LiME 오프셋 `403,255,020`, 바이트 `0F000000`)까지 확인되었으나 **`go_objects` 목록은 빈 배열(`[]`)**이다. 즉 프로세스의 일반 FD 목록과 Go 객체가 직접 참조한 자원을 섞어 성과로 보고하지 않는다.
- Core 매니페스트에 나노초 타임스탬프가 빠져 있으므로 해당 `memory_resource_files` 18건은 모두 `capture_time_relation='timestamp_missing'`으로 남겼다.

### 7.2 `RS09_S3` — 소켓 패킷 필터의 존재·종류·용도 분리와 cBPF 바이트코드 검증

`RS09_S3`(`v12_lz4`)에서는 `kernel_socket_filters` 전체 87개 소켓 중 **`86`개는 `filter_presence='none'`**(`sk_filter` NULL 확인)이고, **`1`개만 `filter_presence='attached'`**다.

- `rrudrok show memory --filters --presence attached --json`: 소유자 **`PID 2200` FD `3`**(`process_key=2200:4769`, `ownership_status='exclusive'`, `pod_uid=19e27edf-cc63-47f4-9654-8b7f539a7329`)의 `AF_PACKET` 소켓(`0xffff8ef103565000`) → `sk_filter @ 0xffff8ef1066b3840` → `bpf_prog @ 0xffffd121c055e000` (`converted_insn_len=28`, `jited=1`, `jited_len=138`) → `orig_fprog @ 0xffff8ef1010551c0` → `orig_filter @ 0xffff8ef1011c6ec0`(물리 주소 `0x00000000011c6ec0`, **LiME 파일 오프셋 `3,104,576`**)의 **classic cBPF 6명령어 48바이트**(`orig_bytecode_sha256 = 71147d9cdb854700d2026fa1c1ae9196c949277f12bc3cec24d3371d2ed1bba1`)를 복원했다:
  - 역어셈블 요약: `ld len; jge #0x18 (+0,+2); ldh [20]; jeq #0x5293 (+0,+1); ret #262144 (0x40000); ret #0 (0x0)`
- `interpretation_limit` 열에는 필터의 **존재**(`sk_filter` non-null), **종류**(`classic_cbpf`), 그리고 **용도 한계**(패킷 오프셋 20과 상수 `0x5293` 비교 조건이 관측될 뿐 악성 의도의 자동 확정이 아님)를 분리해 기록했다.

### 7.3 다중 노드, 경계·결함 주입, 및 수정 없는 `kkudrok_GUI` 검증

- **공유 소켓과 2노드 충돌 분리**: `RS01`에서는 `shared_socket` 10건(공유 소켓 5개), `RS02`에서는 `shared_socket` 16건(공유 소켓 8개)이 유실 없이 저장됐다. `RS02`에서 `--node k3s-falco`와 `--node k3s-worker2`를 지정하면 같은 물리 주소 `0x1000`도 노드별 원문과 오프셋으로 분리 조회된다.
- **단독 이동·동시 조회·중단 DB·구형 DB·결함 주입 실측**:
  - 덤프 없이 `analysis.db` 하나만 임시 폴더로 복사해 7종 CLI + 8개 동시 읽기 스레드를 실행해도 모두 `rc=0`, 페이징 중복 `0`, 조회 전후 DB SHA-256(`4e4bedff...`) 완전 일치.
  - `view_state='building'` 상태의 중단된 DB는 `show summary`가 `rc=1`로 거부.
  - 구형 `main` v10 DB(`four_lang`, `RS02`)는 SHA-256 변경 없이 `rc=0` 조회(`88/88` 동등성 확인).
  - 끝부분 16 MiB를 잘라낸 `RS01` LiME 입력은 `analyze`가 `rc=1`(`Selected payload exceeds image size`)로 거부.
  - Core(`3245_8613.core`)를 절반(`522,240 B`)으로 자르고 ISF에서 `pipe_inode_info`·`bpf_prog`를 삭제한 결함 주입에서는 `inputs.inventory_status='partial'`, `memory_extents.status='truncated'` 8건, `kernel_field_reads.status='layout_missing'` 28건, `FK violation = 0`으로 부분/누락 사유를 안전하게 분리 기록했다.
- **수정하지 않은 `kkudrok_GUI` (`main` 브랜치 `d73e6f7`) 검증**: `v12_lz4` 4종 + `v12_raw` 4종 전체 **8개 번들**에 대해 `rrudrok-ioc-worker.exe --prepare`(`rc=0`) 및 `rrudrok-dashboard.exe`를 기동해 `/`, `/api/v1/case`, `/api/v1/workloads`, `/api/v1/processes`, `/api/v1/processes/{id}`, `/api/v1/functions?target_id=...`, `/api/v1/functions/{id}`, `/api/v1/network/summary`, `/api/v1/network/peers`, `/api/v1/network/tcp-queues`, `/api/v1/network/evidence`, `/api/v1/network/evidence/{id}`, `/api/v1/indicators`, `/api/v1/virustotal/status`까지 **전 엔드포인트 `HTTP 200`**, DB SHA-256 불변을 확인했다.

---

## 8. 수집·해석·검증 범위 한계 및 재현 방법

- **수집 범위와 해석 한계의 구분**: `PodDump`와 `KernelDump`는 freeze 없이 순차 수집할 수 있으며 매니페스트 정책상 제외된 영역은 `memory_manifest_gaps`와 `policy_excluded`로 기록된다. 수집에 성공했더라도 지원하지 않는 런타임(예: Go 1.22, stripped Rust/C의 힙 객체)이나 ISF가 없는 구조체는 전용 객체 연결이 아닌 `unsupported`/`layout_missing`으로 남긴다.
- **합성 검증만 수행된 기능**: `service_account_chains`와 `workload_image_flows`는 위 실제 4개 수집본에서 모두 `0`건이었으므로, 해당 기능의 양성 동작은 합성 단위 테스트로만 확인되었고 실제 수집본 기반 성과로 계산하지 않는다.

### 빌드·테스트·평가 재현

```sh
# 1. 정적 검사 및 전체 테스트
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked --no-fail-fast

# 2. 릴리스 분석 실행 (자동 내부 LZ4 압축 적용, 별도 압축 옵션 없음)
rrudrok analyze -o /path/to/out \
  --kernel-dump /path/to/kernel \
  --isf /path/to/kernel.isf.json \
  --pod-manifest /path/to/pod/manifest.json \
  --pod-core-dir /path/to/pod

# 3. 덤프 없이 analysis.db 단독 조회 및 원문 바이트/필터 확인
rrudrok show -o /path/to/out memory --input core:66882:6273968 --resources --fd 1 --json
rrudrok show -o /path/to/out memory --filters --presence attached --json
rrudrok show -o /path/to/out memory --node k3s-falco --input lime:primary --address 0x1000 --length 16 --json

# 4. 원본 바이트·조회 동등성·스키마 표 내보내기
python3 evaluation/verify_memory_bytes.py /path/to/out/analysis.db --source lime:primary=/path/to/memory.lime
python3 evaluation/compare_queries.py --main-bin /path/to/main --feature-bin /path/to/v12 ...
python3 evaluation/export_schema.py /path/to/out/analysis.db docs/schema_catalog.md
```

- 상세 테이블 명세: [`docs/schema_catalog.md`](docs/schema_catalog.md)
- 원문·상태·시차 설계: [`docs/memory_inventory.md`](docs/memory_inventory.md)
- CLI 명령어 안내: [`docs/cli_design_and_reference.md`](docs/cli_design_and_reference.md)
- 조회 동등성·속도 기록: [`evaluation/query_results.md`](evaluation/query_results.md)
