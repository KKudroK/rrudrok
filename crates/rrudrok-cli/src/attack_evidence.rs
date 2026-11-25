use rrudrok_storage::attack::AttackMapping;
use serde_json::Value;

pub struct EvidenceLine {
    pub label: &'static str,
    pub ko: &'static str,
    pub value: String,
}
pub struct Step {
    pub layer: &'static str,
    pub text: String,
    pub source: String,
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("미확인")
}
fn number(v: &Value, key: &str) -> String {
    v[key]
        .as_u64()
        .map_or_else(|| "미확인".into(), |n| n.to_string())
}
fn address(v: &Value, key: &str) -> String {
    v[key]
        .as_u64()
        .map_or_else(|| "미확인".into(), |n| format!("{n:#x}"))
}
fn file(v: &Value) -> String {
    format!(
        "{} · 파일 {} · {}바이트 위치",
        text(v, "path"),
        text(v, "file_id"),
        number(v, "offset")
    )
}
fn step(layer: &'static str, text: String, source: String) -> Step {
    Step {
        layer,
        text,
        source,
    }
}

pub fn steps(r: &AttackMapping) -> Vec<Step> {
    let Some(b) = r.basis.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match r.technique.id {
        "T1613" => {
            let audit = &b["audit"];
            let socket = &b["kernel_socket"];
            let input = b["request_evidence"]
                .as_array()
                .and_then(|a| a.first())
                .map(|v| text(v, "input_id"))
                .unwrap_or("미확인");
            out.push(step(
                "Go · 요청 객체",
                format!(
                    "프로세스 {}의 요청 객체에서 {} {}를 읽었습니다.",
                    text(b, "process_key"),
                    text(b, "method"),
                    text(b, "url")
                ),
                format!("{} · 요청 객체 {}", input, address(b, "request_address")),
            ));
            out.push(step("Go · 응답 객체",format!("이 요청을 가리키는 응답 객체에서 HTTP 상태 {} 및 서버가 돌려준 요청 번호 {}를 읽었습니다.",number(b,"response_status"),text(b,"response_audit_id")),format!("{} · 응답 객체 {}",input,address(b,"response_address"))));
            if socket["fd"].is_u64() {
                out.push(step("Go ↔ 커널 · 통신 연결",format!("응답의 TLS 상태와 같은 상태를 가리키는 HTTP 연결이 하나였습니다. 이 연결의 파일 번호 {}는 {}에서 {}로 이어집니다.",number(socket,"fd"),text(socket,"local_endpoint"),text(socket,"remote_endpoint")),
                    format!("TLS 상태 {} · 커널 소켓 {} · {}",address(socket,"tls_state_address"),text(socket,"sock_address"),text(socket,"session_id"))));
            }
            out.push(step("커널 파일 캐시 ↔ Kubernetes",format!("메모리에 남은 API 서버 감사 파일에서 같은 요청 번호와 목록 경로를 찾았습니다. 서버가 인증한 파드 UID는 {}입니다.",text(audit,"bound_pod_uid")),format!("{} · 감사 이벤트 {}",file(&audit["source"]),text(audit,"audit_id"))));
        }
        "T1610" => {
            out.push(step("Kubernetes · 파드 생성",format!("API 서버가 {}의 생성 요청에 HTTP {}으로 응답했습니다. 생성된 파드는 {}/{}입니다.",text(b,"authenticated_user"),number(b,"response_code"),text(b,"namespace"),text(b,"object_name")),
                format!("{} · 감사 이벤트 {} · UID {}",file(&b["source"]),text(b,"audit_id"),text(b,"object_uid"))));
            let t = &b["workload_task"];
            if t.is_object() {
                out.push(step("커널 · 실행 주체",format!("같은 파드 UID의 일반 컨테이너에서 프로세스 {}을 찾았습니다. 프로세스 번호는 {}, 부팅 뒤 시작 틱은 {}입니다.",text(t,"comm"),number(t,"pid"),number(t,"start_ticks")),format!("컨테이너 {} · 커널 cgroup {}",text(t,"container_id"),text(t,"cgroup"))));
                out.push(step(
                    "PodDump ↔ 커널",
                    format!(
                        "파드 메모리로 수집한 프로세스와 커널의 실행 식별값 {}이 일치합니다.",
                        text(t, "process_key")
                    ),
                    format!("Core {} · 파드 UID {}", text(t, "core"), text(t, "pod_uid")),
                ));
            }
        }
        "T1053.007" => {
            if let Some(path) = b["pod_to_controller"].as_array() {
                let mut it = path.iter().take(3).rev();
                if let Some(cron) = it.next() {
                    out.push(step(
                        "Kubernetes · CronJob",
                        format!(
                            "예약 작업 {}/{}을 식별했습니다.",
                            text(cron, "namespace"),
                            text(cron, "name")
                        ),
                        format!("CronJob UID {}", text(cron, "uid")),
                    ))
                }
                if let Some(job) = it.next() {
                    out.push(step(
                        "소유 관계 · Job",
                        format!(
                            "Job {}의 소유자 기록이 위 CronJob의 고유 번호를 가리킵니다.",
                            text(job, "name")
                        ),
                        format!("Job UID {}", text(job, "uid")),
                    ))
                }
                if let Some(pod) = it.next() {
                    out.push(step("소유 관계 · 수집 파드",format!("파드 {}의 소유자는 위 Job이며, 이 파드의 UID가 분석 대상과 일치합니다.",text(pod,"name")),format!("Pod UID {}",text(pod,"uid"))))
                }
            }
        }
        "T1612" => {
            let e = &b["local_build_event"];
            out.push(step("커널 파일 캐시 · 호스트 저널",format!("수집 노드와 부팅 번호가 같은 Podman 저널에서 이미지 빌드 완료 항목을 찾았습니다. 빌드한 이미지의 설정 해시는 {}입니다.",text(e,"config_digest")),
                format!("{} · 파일 {} · {}바이트 위치 · 시각 {} µs",text(e,"journal_path"),text(e,"file_id"),number(e,"entry_offset"),number(e,"realtime_usec"))));
            if r.built_image_used_by_pod == Some(true) {
                let im = &b["runtime_image"];
                out.push(step(
                    "이미지 ↔ 실행 파드",
                    format!(
                        "파드의 런타임 이미지 기록과 빌드 결과가 연결됩니다. 파드 UID는 {}입니다.",
                        r.pod_uid.as_deref().unwrap_or("미확인")
                    ),
                    format!(
                        "런타임 이미지 {} · 파드 상태 기록 {}",
                        text(im, "digest"),
                        number(im, "pod_status_record")
                    ),
                ));
            }
        }
        "T1053.003" if b["source"].is_object() => out.push(step(
            "호스트 · cron 저널",
            format!(
                "cron이 {} 계정으로 명령 {}을 전달했습니다.",
                text(b, "user"),
                text(b, "command")
            ),
            file(&b["source"]),
        )),
        "T1053.003" => out.push(step(
            "커널 · 부모와 자식",
            format!(
                "cron 프로세스 {} 아래에서 자식 프로세스 {}를 확인했습니다.",
                text(b, "parent_process_key"),
                text(b, "process_key")
            ),
            r.evidence_ids.join(", "),
        )),
        _ => {}
    }
    out
}
pub fn describe(r: &AttackMapping) -> String {
    let p = r
        .pod_name
        .as_deref()
        .or(r.pod_uid.as_deref())
        .unwrap_or("이 파드");
    match r.technique.id {
        "T1613" => {
            format!("{p}의 Go 프로세스가 파드 목록을 조회했고 API 서버가 성공을 돌려줬습니다.")
        }
        "T1610" => format!(
            "API 서버가 {p}를 생성했고, 수집 시점에 이 파드에서 실행 중인 프로세스를 확인했습니다."
        ),
        "T1053.007" => format!("예약 작업이 만든 Job과 {p}의 소유 관계가 이어집니다."),
        "T1612" if r.built_image_used_by_pod == Some(true) => {
            format!("이 노드에서 빌드한 이미지를 {p}가 사용했습니다.")
        }
        "T1612" => "수집한 노드에서 이미지 빌드가 완료됐습니다.".into(),
        "T1053.003" => "호스트의 cron이 명령을 전달했거나 자식 프로세스를 시작했습니다.".into(),
        _ => r.behavior.clone(),
    }
}
pub fn limitation(r: &AttackMapping) -> &'static str {
    match r.technique.id{
        "T1613"=>"조회 목적과 응답 데이터를 이후에 어떻게 썼는지는 알 수 없습니다.",
        "T1610"=>"파드를 생성한 계정과 실행 중인 프로세스를 확인했습니다. 배포 목적과 승인 여부는 운영 기록이 필요합니다.",
        "T1053.007"=>"소유 관계를 확인했습니다. 예약 작업을 등록한 사람과 명령의 종료 결과는 알 수 없습니다.",
        "T1612"=>"빌드 요청자의 신원과 빌드 목적은 이 저널에 남지 않았습니다.",
        _=>"실행 목적과 명령이 끝난 결과는 별도의 기록이 필요합니다."
    }
}
pub fn explain(row: &AttackMapping) -> Vec<EvidenceLine> {
    let Some(b) = row.basis.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (pointer, label, ko) in [
        ("/process_key", "Process identity", "프로세스 식별값"),
        ("/url", "Request URL", "요청 주소"),
        (
            "/response_audit_id",
            "Response audit ID",
            "응답의 요청 번호",
        ),
        ("/kernel_socket/fd", "Socket FD", "소켓 파일 번호"),
        (
            "/kernel_socket/sock_address",
            "Kernel socket",
            "커널 소켓 주소",
        ),
        ("/audit/audit_id", "Server audit ID", "서버의 요청 번호"),
        (
            "/audit/source/offset",
            "Audit file byte offset",
            "감사 파일 바이트 위치",
        ),
        (
            "/local_build_event/config_digest",
            "Built image",
            "빌드 이미지 식별값",
        ),
        (
            "/local_build_event/entry_offset",
            "Journal byte offset",
            "저널 바이트 위치",
        ),
        ("/pod_uid", "Pod UID", "파드 고유 번호"),
        ("/object_uid", "Created Pod UID", "생성된 파드 고유 번호"),
        (
            "/workload_task/process_key",
            "Workload task",
            "일반 컨테이너의 프로세스 식별값",
        ),
        ("/workload_task/core", "Pod core input", "파드 Core 입력"),
        ("/command", "Dispatched command", "전달한 명령"),
        ("/source/offset", "Source byte offset", "원본 바이트 위치"),
    ] {
        if let Some(v) = b.pointer(pointer) {
            if v.is_string() || v.is_number() {
                out.push(EvidenceLine {
                    label,
                    ko,
                    value: v
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string()),
                });
            }
        }
    }
    for (key, label, ko) in [
        (
            "request_evidence",
            "Request core range",
            "요청을 읽은 Core 위치",
        ),
        (
            "response_evidence",
            "Response core range",
            "응답을 읽은 Core 위치",
        ),
    ] {
        for item in b[key].as_array().into_iter().flatten() {
            out.push(EvidenceLine {
                label,
                ko,
                value: format!(
                    "{} · {} · {} B · {}",
                    text(item, "input_id"),
                    address(item, "address"),
                    number(item, "length"),
                    text(item, "kind")
                ),
            });
        }
    }
    out
}
