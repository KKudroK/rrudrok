use rrudrok_storage::attack::{self, AttackMapping, MappingStatus};
use serde::Serialize;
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

#[derive(Debug, Clone, Serialize)]
pub struct FormulaTerm {
    pub var: &'static str,
    pub title: &'static str,
    pub rule: &'static str,
    pub actual: String,
    pub met: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionFormula {
    pub expression: String,
    pub passed: bool,
    pub analysis_summary: String,
    pub terms: Vec<FormulaTerm>,
}

fn opt_text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v[key].as_str().filter(|s| !s.is_empty())
}

fn scalar(v: &Value, key: &str) -> Option<String> {
    let val = &v[key];
    if let Some(s) = val.as_str().filter(|s| !s.is_empty()) {
        return Some(s.to_owned());
    }
    if let Some(n) = val.as_u64() {
        return Some(n.to_string());
    }
    if let Some(n) = val.as_i64() {
        return Some(n.to_string());
    }
    val.as_bool().map(|b| b.to_string())
}

fn text_or<'a>(v: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    opt_text(v, key).unwrap_or(fallback)
}

fn scalar_or(v: &Value, key: &str, fallback: &str) -> String {
    scalar(v, key).unwrap_or_else(|| fallback.to_owned())
}

fn address(v: &Value, key: &str) -> Option<String> {
    if let Some(n) = v[key].as_u64() {
        return Some(format!("{n:#x}"));
    }
    opt_text(v, key).map(str::to_owned)
}

fn address_or(v: &Value, key: &str, fallback: &str) -> String {
    address(v, key).unwrap_or_else(|| fallback.to_owned())
}

fn source_loc(v: &Value) -> String {
    if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
        return s.to_owned();
    }
    let mut parts = Vec::new();
    if let Some(p) = opt_text(v, "path") {
        parts.push(p.to_owned());
    }
    if let Some(fid) = scalar(v, "file_id") {
        parts.push(format!("file_id={fid}"));
    }
    if let Some(inode) = scalar(v, "inode_address").or_else(|| scalar(v, "inode")) {
        parts.push(format!("inode={inode}"));
    }
    if let Some(off) = scalar(v, "offset") {
        parts.push(format!("offset={off}"));
    }
    if parts.is_empty() {
        return opt_text(v, "type").unwrap_or("recorded_source").to_owned();
    }
    parts.join(" · ")
}

fn join_str_array(v: &Value, sep: &str) -> Option<String> {
    let arr = v.as_array()?;
    let items: Vec<&str> = arr
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    (!items.is_empty()).then(|| items.join(sep))
}

fn step(layer: &'static str, text: String, source: String) -> Step {
    Step {
        layer,
        text,
        source,
    }
}

fn cond_met(r: &AttackMapping, index: usize) -> bool {
    r.conditions
        .get(index)
        .map_or(r.status == MappingStatus::Observed, |c| c.met)
}

fn term(
    var: &'static str,
    title: &'static str,
    rule: &'static str,
    actual: String,
    met: bool,
    source: String,
) -> FormulaTerm {
    FormulaTerm {
        var,
        title,
        rule,
        actual,
        met,
        source,
    }
}

fn expr_for(terms: &[FormulaTerm]) -> String {
    if terms.is_empty() {
        "—".into()
    } else {
        terms.iter().map(|t| t.var).collect::<Vec<_>>().join(" ∧ ")
    }
}

fn scope_label(r: &AttackMapping, b: &Value) -> String {
    if let Some(pod) = r.pod_name.as_deref().or(r.pod_uid.as_deref()) {
        format!("node={} · pod={}", r.node, pod)
    } else if let Some(cid) = opt_text(b, "container_id") {
        format!("node={} · container={}", r.node, &cid[..cid.len().min(12)])
    } else {
        format!("node={}", r.node)
    }
}

fn k8s_target(b: &Value) -> String {
    let ns = opt_text(b, "namespace").or_else(|| opt_text(&b["object"], "namespace"));
    let name = opt_text(b, "object_name").or_else(|| opt_text(&b["object"], "name"));
    let res = opt_text(b, "resource")
        .or_else(|| opt_text(&b["object"], "resource"))
        .unwrap_or("resource");
    match (ns, name) {
        (Some(ns), Some(name)) => format!("{res} {ns}/{name}"),
        (None, Some(name)) => format!("{res} {name}"),
        _ => res.to_owned(),
    }
}

fn audit_src_summary(r: &AttackMapping, b: &Value) -> String {
    if b["source"].is_object() || b["source"].is_string() {
        source_loc(&b["source"])
    } else if let Some(core) = opt_text(b, "core") {
        core.to_owned()
    } else if !r.evidence_ids.is_empty() {
        r.evidence_ids
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        scope_label(r, b)
    }
}

fn step_list_for_basis(r: &AttackMapping, b: &Value) -> Option<Vec<Step>> {
    let source_type = opt_text(&b["source"], "type");
    if source_type == Some("apiserver_audit") && b["verb"].is_string() {
        let verb = text_or(b, "verb", "-");
        let code = scalar_or(b, "response_code", "-");
        let path = text_or(b, "request_path", "-");
        let user = text_or(b, "authenticated_user", "-");
        let eff = opt_text(b, "effective_user")
            .filter(|e| *e != user)
            .map(|e| format!(" (effective={e})"))
            .unwrap_or_default();
        let target = k8s_target(b);
        let uid = opt_text(b, "object_uid");
        let mut out = vec![
            step(
                "1단계 · 커널 캐시에서 API 서버 감사 이벤트 복원",
                format!(
                    "커널 dcache/페이지 캐시에 남은 API 서버 감사 기록({})에서 ResponseComplete JSON 이벤트를 읽었습니다.",
                    source_loc(&b["source"])
                ),
                format!(
                    "audit_id={} · time={}",
                    text_or(b, "audit_id", "-"),
                    text_or(b, "time", "-")
                ),
            ),
            step(
                "2단계 · 요청 주체·경로·HTTP 완료 상태 검증",
                format!(
                    "인증 주체 `{user}`{eff}가 `{verb}` `{path}` 요청에 대해 최종 HTTP {code} 응답을 받았습니다."
                ),
                format!(
                    "object={} · bound_pod_uid={}",
                    target,
                    opt_text(b, "bound_pod_uid").unwrap_or("none")
                ),
            ),
        ];
        if b["command_present"] == true {
            let cmd_detail = join_str_array(&b["exec_command"], " ").map_or_else(
                || "command_present=true (요청 URI에 non-empty command= 파라미터 존재)".to_owned(),
                |cmd| format!("exec_command=`{cmd}`"),
            );
            out.push(step(
                "3단계 · pods/exec 업그레이드 및 명령 인자 확인",
                format!("대상 `{target}`에 대해 HTTP {code} exec 스트림이 열렸고, {cmd_detail}를 확인했습니다."),
                format!("path={path} · command_present=true"),
            ));
        } else if b["role_ref"].is_object() {
            let rr = &b["role_ref"];
            let subs = b["subjects"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|s| format!("{}:{}", text_or(s, "kind", "?"), text_or(s, "name", "?")))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".into());
            out.push(step(
                "3단계 · RBAC RoleRef 및 권한 주체(subjects) 대조",
                format!(
                    "응답 객체에 `{} {}`가 부여된 주체 [{}]가 명시돼 있습니다.",
                    text_or(rr, "kind", "-"),
                    text_or(rr, "name", "-"),
                    subs
                ),
                format!("object_uid={}", uid.unwrap_or("none")),
            ));
        } else if b["credential_field_returned"].is_boolean()
            || b["secret_data_returned"].is_boolean()
        {
            out.push(step(
                "3단계 · Secret 응답 본문 자격 필드 포함 여부 확인",
                format!(
                    "`{target}` 응답 본문에서 secret_data_returned={}, credential_field_returned={}로 확인됐습니다.",
                    scalar_or(b, "secret_data_returned", "false"),
                    scalar_or(b, "credential_field_returned", "false")
                ),
                format!("object_uid={}", uid.unwrap_or("none")),
            ));
        } else if b["deletion_complete"] == true {
            out.push(step(
                "3단계 · 삭제 완료 상태 및 객체 UID 확인",
                format!(
                    "`{target}`(UID `{}`) DELETE 요청이 HTTP {code} Success 상태로 완료됐습니다.",
                    uid.unwrap_or("-")
                ),
                format!("deletion_complete=true · uid={}", uid.unwrap_or("-")),
            ));
        } else if b["workload_template"] == true || b["scheduled_template"] == true {
            out.push(step(
                "3단계 · 워크로드/예약 실행 템플릿 포함 확인",
                format!(
                    "`{target}`(UID `{}`) 응답에 실행 컨테이너 템플릿 정의가 포함돼 있습니다.",
                    uid.unwrap_or("-")
                ),
                format!("object_uid={}", uid.unwrap_or("-")),
            ));
        } else if r.technique.id == "T1136" {
            out.push(step(
                "3단계 · 신규 ServiceAccount 생성 객체 확인",
                format!(
                    "컨트롤러 기본 계정이 아닌 `{target}`(UID `{}`) ServiceAccount가 생성됐습니다.",
                    uid.unwrap_or("-")
                ),
                format!(
                    "object_uid={}{}",
                    uid.unwrap_or("-"),
                    opt_text(b, "downstream_pod_uid")
                        .map(|p| format!(" · downstream_pod_uid={p}"))
                        .unwrap_or_default()
                ),
            ));
        } else if r.technique.id == "T1069" {
            out.push(step(
                "3단계 · RBAC 권한 조회 주체 확인",
                format!(
                    "클러스터 내부 조정자가 아닌 주체 `{user}`가 `{path}` 권한 목록을 조회했습니다."
                ),
                format!("resource={}", text_or(b, "resource", "rbac")),
            ));
        }
        return Some(out);
    }

    if source_type == Some("linux_audit") {
        let event = text_or(b, "event", "-");
        let exe = text_or(b, "executable", "-");
        let mut out = vec![step(
            "1단계 · 커널 파일 캐시에서 Linux 감사 원문 복원",
            format!(
                "커널 캐시의 Linux 감사 로그에서 사건 `{event}`(실행 파일 `{exe}`)를 복원했습니다."
            ),
            source_loc(&b["source"]),
        )];
        if b["pattern"] == "audited_service_probe" || b["events"].is_array() {
            let endpoints = b["events"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .take(5)
                        .map(|ev| {
                            format!(
                                "{}(connected={})",
                                text_or(ev, "destination", "-"),
                                scalar_or(ev, "connected", "-")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into());
            let evs = b["events"].as_array().map(|a| a.len()).unwrap_or(0);
            out.push(step(
                "2단계 · 동일 PID connect() 시스템 콜 연속 접속 비교",
                format!(
                    "PID `{}` (`{exe}`, session `{}`)가 총 {evs}건의 연결을 시도했습니다: [{endpoints}].",
                    scalar_or(b, "pid_at_event", "-"),
                    scalar_or(b, "session", "-")
                ),
                format!("audit_session={} · events={evs}", scalar_or(b, "audit_session", "-")),
            ));
        } else if b["operation"].is_string() && exe.ends_with("/shred") {
            out.push(step(
                "2단계 · shred 쓰기 및 offset=0 덮어쓰기 시스템 콜 추적",
                format!(
                    "`{exe}`(PID {}, EUID {})가 `{}`(inode `{}`)를 열어 syscall={}로 offset={}에 {}바이트를 기록했습니다.",
                    scalar_or(b, "pid_at_event", "-"),
                    scalar_or(b, "euid", "-"),
                    text_or(b, "path", "-"),
                    scalar_or(b, "inode", "-"),
                    scalar_or(b, "syscall", "-"),
                    scalar_or(b, "write_offset", "-"),
                    scalar_or(b, "return_value", "-")
                ),
                format!(
                    "login_uid={} · session={}",
                    scalar_or(b, "login_uid", "-"),
                    scalar_or(b, "session", "-")
                ),
            ));
        } else if r.technique.id == "T1685" || b["result"].is_number() {
            out.push(step(
                "2단계 · Linux CONFIG_CHANGE 감사 설정 변경 확인",
                format!(
                    "auid={}, session={}에서 operation=`{}`, result={} 기록이 확인됐습니다.",
                    scalar_or(b, "login_uid", "-"),
                    scalar_or(b, "session", "-"),
                    text_or(b, "operation", "-"),
                    scalar_or(b, "result", "-")
                ),
                format!(
                    "event={event}{}{}",
                    scalar(b, "enabled")
                        .map(|v| format!(" · enabled={v}"))
                        .unwrap_or_default(),
                    scalar(b, "old")
                        .map(|v| format!(" · old={v}"))
                        .unwrap_or_default()
                ),
            ));
        } else if b["operation"].is_string() {
            out.push(step(
                "2단계 · 감사 대상 파일 변경 및 inode 확인",
                format!(
                    "`{exe}`(EUID {})가 `{}`(inode `{}`)에 대해 `{}` 작업을 완료했습니다.",
                    scalar_or(b, "euid", "-"),
                    text_or(b, "path", "-"),
                    scalar_or(b, "inode", "-"),
                    text_or(b, "operation", "-")
                ),
                format!(
                    "device={} · pid={}",
                    text_or(b, "device", "-"),
                    scalar_or(b, "pid_at_event", "-")
                ),
            ));
        } else if b["reference_account"].is_string() {
            out.push(step(
                "2단계 · 선행 로그인 계정과 유사 계정명 대조",
                format!(
                    "선행 로그인 계정 `{}`(사건 `{}`)와 문자 형태가 닮은 계정 `{}`(사건 `{}`)가 생성됐습니다.",
                    text_or(b, "reference_account", "-"),
                    text_or(b, "reference_event", "-"),
                    text_or(b, "account", "-"),
                    event
                ),
                format!(
                    "reference_offset={} · login_uid={} · session={}",
                    scalar_or(b, "reference_offset", "-"),
                    scalar_or(b, "login_uid", "-"),
                    scalar_or(b, "session", "-")
                ),
            ));
        } else if b["event_type"].is_string() {
            let et = text_or(b, "event_type", "-");
            let acct = opt_text(b, "account")
                .map(str::to_owned)
                .or_else(|| scalar(b, "account_uid").map(|u| format!("uid={u}")))
                .unwrap_or_else(|| "-".into());
            out.push(step(
                "2단계 · 계정·인증 감사 이벤트 해석",
                format!(
                    "`{exe}`가 `{et}` 사건을 success={}로 기록했으며 대상은 `{acct}`입니다.{}",
                    scalar_or(b, "success", "-"),
                    opt_text(b, "remote_address")
                        .map(|ip| format!(" 원격 주소는 `{ip}`입니다."))
                        .unwrap_or_default()
                ),
                format!(
                    "login_uid={} · session={} · time={}",
                    scalar_or(b, "login_uid", "-"),
                    scalar_or(b, "session", "-"),
                    scalar_or(b, "time_seconds", "-")
                ),
            ));
        }
        return Some(out);
    }

    if b["source"] == "local_sflow_agent" {
        return Some(vec![
            step(
                "1단계 · 로컬 sFlow 수집기 UDP 소켓 큐에서 샘플 추출",
                format!(
                    "로컬 sFlow 에이전트(`{}`)의 UDP 수집기 소켓(FD `{}`)에 남은 연속 패킷(interface `{}`)을 파싱했습니다.",
                    text_or(b, "agent", "-"),
                    scalar_or(b, "fd", "-"),
                    scalar_or(b, "interface", "-")
                ),
                format!(
                    "collector={} · sock={}",
                    text_or(b, "collector_socket", "-"),
                    text_or(b, "socket", "-")
                ),
            ),
            step(
                "2단계 · 수신 바이트·폐기 수 및 목적지 집중 확인",
                format!(
                    "{}ms 구간 동안 input_bytes={} B, discarded={}, destination=`{}`, 출발지 {}개가 관측됐습니다.",
                    scalar_or(b, "interval_ms", "-"),
                    scalar_or(b, "input_bytes", "-"),
                    scalar_or(b, "discarded", "-"),
                    text_or(b, "destination", "-"),
                    b["sources"]
                        .as_u64()
                        .or_else(|| b["sources"].as_array().map(|a| a.len() as u64))
                        .unwrap_or(0)
                ),
                format!(
                    "first_pkt={} · last_pkt={}",
                    text_or(b, "first_packet", "-"),
                    text_or(b, "last_packet", "-")
                ),
            ),
        ]);
    }

    if b["pattern"] == "sampled_link_pressure" {
        return Some(vec![
            step(
                "1단계 · 커널 UDP 소켓 큐에서 sFlow v5 데이터그램 쌍 추출",
                format!(
                    "로컬 UDP 수집기 큐의 연속 sFlow v5 패킷(if_index `{}`)을 파싱했습니다.",
                    scalar_or(b, "if_index", "-")
                ),
                format!(
                    "rx_bps_prev={} → rx_bps_curr={} · discards +{}",
                    scalar_or(b, "prev_if_in_octets_bps", "-"),
                    scalar_or(b, "curr_if_in_octets_bps", "-"),
                    scalar_or(b, "in_discards_delta", "-")
                ),
            ),
            step(
                "2단계 · 수신 포화·패킷 폐기 증가 및 목적지 집중 검증",
                format!(
                    "목적지 `{}`로 향하는 출발지 {}개와 폐기 증가가 동일 구간에서 확인됐습니다.",
                    text_or(b, "target_dst", "-"),
                    scalar_or(b, "sampled_src_count", "-")
                ),
                format!("boot_id={}", text_or(b, "boot_id", "-")),
            ),
        ]);
    }

    None
}

fn push_range_evidence(b: &Value, key: &str, label: &str, out: &mut Vec<String>) {
    if let Some(arr) = b[key].as_array() {
        if let Some(first) = arr.first() {
            out.push(format!(
                "{label}={}@{}({}B)",
                text_or(first, "input_id", "core"),
                address_or(first, "address", "-"),
                scalar_or(first, "length", "-")
            ));
        }
    }
}

pub fn steps(r: &AttackMapping) -> Vec<Step> {
    let Some(b) = r.basis.as_ref() else {
        return Vec::new();
    };
    if let Some(action) = opt_text(b, "observed_behavior") {
        let mut out = Vec::new();
        if let Some(core) = opt_text(b, "core") {
            let scope_desc = if let Some(uid) = opt_text(b, "pod_uid") {
                format!("파드 UID {uid}")
            } else if let Some(cid) = opt_text(b, "container_id") {
                format!("컨테이너 {}", &cid[..cid.len().min(12)])
            } else {
                "프로세스".to_string()
            };
            out.push(step(
                "커널 · 실행 주체",
                format!(
                    "{scope_desc}에서 PID {}, start_ticks {}로 식별됐습니다.",
                    scalar_or(b, "pid", "-"),
                    scalar_or(b, "start_ticks", "-")
                ),
                format!("{core} · process_key={}", text_or(b, "process_key", "-")),
            ));
        }
        if let Some(source) = opt_text(b, "source_pod") {
            out.push(step(
                "원본 파드 · 응답",
                format!(
                    "파드 {source}의 응답이 클라이언트 메모리 버퍼와 연결됐습니다. 요청={}",
                    opt_text(b, "source_request").unwrap_or("-")
                ),
                r.evidence_ids
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" · "),
            ));
            if let Some(target) = opt_text(b, "target_pod") {
                out.push(step(
                    "후속 파드 · 재사용 요청",
                    format!(
                        "파드 {target}에서 {} 요청과 결합됐습니다. {action}",
                        text_or(b, "target_request", "-")
                    ),
                    r.evidence_ids
                        .iter()
                        .skip(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" · "),
                ));
            }
        } else if let Some(digest) =
            opt_text(b, "indicator_source").and_then(|_| opt_text(b, "digest"))
        {
            out.push(step(
                "1단계 · 저널/레지스트리에서 이미지 행위 추출",
                action.to_owned(),
                source_loc(&b["source"]),
            ));
            let proof = if b["terminal_source"].is_object() {
                &b["terminal_source"]
            } else if b["blob"].is_object() {
                &b["blob"]
            } else {
                &b["repository_link"]
            };
            out.push(step(
                "2단계 · 교차 검증된 보조 원본 위치",
                "같은 세션의 키 입력 기록 또는 레지스트리 저장소 블롭 위치를 함께 확인했습니다."
                    .into(),
                source_loc(proof),
            ));
            out.push(step(
                "3단계 · 분석가 지정 이미지 다이제스트 대조",
                "위 행위의 이미지 SHA-256 해시가 `--malicious-image` 입력 다이제스트와 일치했습니다.".into(),
                digest.to_owned(),
            ));
        } else if b["account_record"].is_object() {
            let v = &b["account_record"];
            out.push(step(
                "1단계 · 부모 프로세스 메모리에서 계정 레코드 복원",
                format!(
                    "부모 프로세스(`{}`) 메모리에서 계정 `{}` (UID {}, GID {}) 정보를 읽었습니다.",
                    text_or(b, "parent_exe", "su"),
                    text_or(v, "account", "-"),
                    scalar_or(v, "uid", "-"),
                    scalar_or(v, "gid", "-")
                ),
                format!(
                    "{} · {}",
                    text_or(v, "core", "-"),
                    address_or(v, "core_address", "-")
                ),
            ));
            out.push(step(
                "2단계 · 커널 자식 프로세스 UID/EUID 전환 확인",
                format!(
                    "부모 PID {}가 생성한 자식 프로세스(`{}`)의 커널 UID={}가 확인됐습니다.",
                    scalar_or(b, "parent_pid", "-"),
                    text_or(b, "child_exe", "-"),
                    scalar_or(b, "account_uid", "-")
                ),
                r.evidence_ids.join(" · "),
            ));
        } else if b["pattern"] == "open_credential_file" {
            out.push(step(
                "1단계 · 커널 열린 파일 및 페이지 캐시 복원",
                format!(
                    "FD {}에서 복원한 경로는 `{}`이며 페이지 캐시 바이트를 읽었습니다.",
                    scalar_or(b, "fd", "-"),
                    text_or(b, "path", "-")
                ),
                format!(
                    "inode={} · {}",
                    text_or(b, "inode", "-"),
                    source_loc(&b["source"])
                ),
            ));
            out.push(step(
                if b["go_type"].is_string() {
                    "2단계 · Go 객체 ↔ 파일 바이트 동일성 비교"
                } else {
                    "2단계 · 프로세스 메모리 ↔ 파일 바이트 동일성 비교"
                },
                format!(
                    "프로세스 메모리의 `{}` 값 {}바이트가 커널 열린 파일 내용과 일치했습니다.",
                    text_or(b, "key", "-"),
                    scalar_or(b, "length", "-")
                ),
                format!(
                    "{} · {} · 주소 {}",
                    text_or(b, "core", "-"),
                    text_or(b, "go_type", "raw_memory"),
                    text_or(b, "core_address", "-")
                ),
            ));
        } else if b["pattern"] == "credential_in_error" {
            out.push(step(
                "환경변수 → Go 오류 객체 값 복사 확인",
                format!(
                    "`{}` 환경변수 자격 값이 동일 프로세스의 Go 오류 객체(`{}`) 안에 남아 있습니다.",
                    text_or(b, "environment_key", "-"),
                    text_or(b, "go_type", "-")
                ),
                format!(
                    "{} · 객체 {}",
                    text_or(b, "core", "-"),
                    address_or(b, "object_address", "-")
                ),
            ));
        } else if b["pattern"] == "accepted_mining_share" {
            out.push(step(
                "1단계 · 커널 소켓 SKB 큐에서 Stratum 채굴 작업 추출",
                format!(
                    "커널 소켓 `{}`의 수신 버퍼에서 작업 ID `{}`를 확인했습니다.",
                    text_or(b, "sock_address", "-"),
                    text_or(b, "job", "-")
                ),
                text_or(b, "job_skb", "-").to_owned(),
            ));
            out.push(step(
                "2단계 · 동일 연결·요청 ID 제출 및 풀 수락 응답 대조",
                format!(
                    "request_id `{}` 제출 SKB와 풀의 수락 응답 SKB가 같은 소켓에서 이어졌습니다.",
                    scalar_or(b, "request_id", "-")
                ),
                format!(
                    "{} · {}",
                    text_or(b, "submit_skb", "-"),
                    text_or(b, "reply_skb", "-")
                ),
            ));
        } else if b["pattern"] == "public_file_disclosure" {
            out.push(step(
                "1단계 · 웹 방화벽 거래 기록에서 외부 GET 응답 복원",
                format!(
                    "원격 IP `{}`(transaction `{}`)의 요청에 웹 서버가 HTTP {}로 응답한 기록을 확인했습니다.",
                    text_or(b, "client_ip", "-"),
                    text_or(b, "event", "-"),
                    scalar_or(b, "status", "-")
                ),
                source_loc(&b["source"]),
            ));
            out.push(step(
                "2단계 · 응답 본문 ↔ 서버 열린 파일·커널 소켓 대조",
                format!(
                    "웹 서버 프로세스가 열어 둔 `{}`({} B)와 HTTP 응답 본문, 커널 소켓 `{}`가 일치했습니다.",
                    text_or(b, "path", "-"),
                    scalar_or(b, "response_length", "-"),
                    text_or(b, "sock_address", "-")
                ),
                format!(
                    "FD={} · inode={}",
                    scalar_or(b, "fd", "-"),
                    text_or(b, "inode", "-")
                ),
            ));
        } else if b["pattern"] == "bound_token_cross_pod" {
            out.push(step(
                "1단계 · Go 클라이언트 Core에서 요청/응답 객체 추출",
                format!(
                    "파드 `{}`의 Go 프로세스에서 `{}` 요청과 HTTP 응답을 복원했습니다.",
                    text_or(b, "pod_uid", "-"),
                    text_or(b, "url", "-")
                ),
                format!(
                    "req={} · resp={}",
                    address_or(b, "request_address", "-"),
                    address_or(b, "response_address", "-")
                ),
            ));
            out.push(step(
                "2단계 · API 서버 감사 로그의 토큰 발급 대상(bound_pod) 대조",
                format!(
                    "노드 `{}` 감사 이벤트(`{}`)의 토큰 발급 대상 UID는 `{}`(계정 `{}`)로, 클라이언트 파드와 다릅니다.",
                    text_or(b, "audit_node", "-"),
                    text_or(b, "response_audit_id", "-"),
                    text_or(b, "bound_pod", "-"),
                    text_or(b, "service_account", "-")
                ),
                format!(
                    "{} · boot={}",
                    source_loc(&b["source"]),
                    text_or(b, "audit_boot", "-")
                ),
            ));
        } else if let Some(custom) = step_list_for_basis(r, b) {
            out.extend(custom);
        } else if let Some(url) = opt_text(b, "url") {
            let mut ranges = Vec::new();
            push_range_evidence(b, "request_evidence", "req_core", &mut ranges);
            push_range_evidence(b, "response_evidence", "resp_core", &mut ranges);
            out.push(step(
                "1단계 · Go Core에서 HTTP 요청·응답 구조체 복원",
                format!(
                    "Go 프로세스 메모리에서 URL `{url}` (HTTP {}, audit_id={}) 요청·응답 포인터 쌍을 추출했습니다.",
                    scalar_or(b, "response_status", "-"),
                    text_or(b, "response_audit_id", "-")
                ),
                if ranges.is_empty() {
                    format!(
                        "req={} · resp={}",
                        address_or(b, "request_address", "-"),
                        address_or(b, "response_address", "-")
                    )
                } else {
                    ranges.join(" · ")
                },
            ));
            if b["audit"].is_object() {
                let audit = &b["audit"];
                out.push(step(
                    "2단계 · API 서버 감사 이벤트 교차 일치",
                    format!(
                        "서버 감사 기록(노드 `{}`)에서 같은 audit_id 및 bound_pod_uid=`{}`(`{}`)를 확인했습니다.",
                        text_or(b, "audit_node", &r.node),
                        text_or(audit, "bound_pod_uid", "-"),
                        text_or(audit, "request_path", "-")
                    ),
                    source_loc(&audit["source"]),
                ));
            }
        } else if b["source"].is_object() {
            let who = opt_text(b, "authenticated_user")
                .or_else(|| opt_text(b, "account"))
                .or_else(|| opt_text(b, "executable"))
                .or_else(|| opt_text(b, "remote_address"))
                .unwrap_or("-");
            let what = opt_text(b, "request_path")
                .or_else(|| opt_text(b, "path"))
                .or_else(|| opt_text(b, "object_name"))
                .or_else(|| opt_text(b, "event"))
                .unwrap_or("-");
            out.push(step(
                "커널 파일 캐시 · 감사 기록 분석",
                format!(
                    "{action} subject={who} · target={what}{}",
                    scalar(b, "account_uid")
                        .map(|uid| format!(" (uid={uid})"))
                        .unwrap_or_default()
                ),
                format!(
                    "{}{}",
                    source_loc(&b["source"]),
                    opt_text(b, "audit_id")
                        .or_else(|| opt_text(b, "event"))
                        .map(|id| format!(" · {id}"))
                        .unwrap_or_default()
                ),
            ));
        } else {
            let detail = [
                "parent_exe",
                "child_exe",
                "advertised",
                "actual",
                "comm",
                "observed_exe",
                "source_pod",
                "target_pod",
                "endpoint",
                "socket",
                "session",
                "provider",
                "consumer",
                "received_bytes",
                "sent_bytes",
                "input_bytes",
                "discarded",
                "job",
                "request_id",
                "account",
                "account_uid",
                "source_ip",
                "service",
                "path",
                "fd",
                "inode",
                "anomaly_rowid",
                "failed_events",
                "distinct_passwords",
            ]
            .iter()
            .filter_map(|k| scalar(b, k).map(|val| format!("{k}={val}")))
            .collect::<Vec<_>>()
            .join(" · ");
            out.push(step(
                if b["go_type"].is_string() {
                    "Go · 복원한 구조체 비교"
                } else {
                    "커널 · 프로세스/메모리 상관 분석"
                },
                if detail.is_empty() {
                    action.to_owned()
                } else {
                    format!("{action} ({detail})")
                },
                address(b, "object_address")
                    .or_else(|| opt_text(b, "file_address").map(str::to_owned))
                    .unwrap_or_else(|| r.evidence_ids.join(", ")),
            ));
        }
        return out;
    }

    let mut out = Vec::new();
    match r.technique.id {
        "T1613" => {
            let audit = &b["audit"];
            let socket = &b["kernel_socket"];
            let mut ranges = Vec::new();
            push_range_evidence(b, "request_evidence", "req", &mut ranges);
            push_range_evidence(b, "response_evidence", "resp", &mut ranges);
            out.push(step(
                "1단계 · Go Core 메모리에서 HTTP Request/Response 객체 복원",
                format!(
                    "프로세스 `{}`의 Go 메모리에서 `{} {}` 요청과 이를 가리키는 HTTP {} 응답(Audit-Id `{}`)을 추적했습니다.",
                    text_or(b, "process_key", "-"),
                    text_or(b, "method", "-"),
                    text_or(b, "url", "-"),
                    scalar_or(b, "response_status", "-"),
                    text_or(b, "response_audit_id", "-")
                ),
                format!(
                    "{} · req={} → resp={}",
                    if ranges.is_empty() {
                        text_or(b, "target_id", "-")
                    } else {
                        "core_ranges"
                    },
                    address_or(b, "request_address", "-"),
                    address_or(b, "response_address", "-")
                ),
            ));
            if socket["fd"].is_u64() {
                out.push(step(
                    "2단계 · Go TLS 상태 포인터 ↔ 커널 TCP 소켓 FD 연결",
                    format!(
                        "응답이 참조하는 TLS 포인터를 따라 커널 FD {} (`{} → {}`)를 1:1로 연결했습니다.",
                        scalar_or(socket, "fd", "-"),
                        text_or(socket, "local_endpoint", "-"),
                        text_or(socket, "remote_endpoint", "-")
                    ),
                    format!(
                        "tls={} · sk={}",
                        address_or(socket, "tls_state_address", "-"),
                        text_or(socket, "sock_address", "-")
                    ),
                ));
            }
            if audit.is_object() {
                out.push(step(
                    "3단계 · API 서버 감사 파일 캐시와 요청 번호·파드 UID 대조",
                    format!(
                        "커널 캐시의 API 서버 감사 이벤트에서 같은 Audit-Id와 경로(`{}`)를 찾았고, bound_pod_uid `{}`가 Go 프로세스 파드 UID와 일치했습니다.",
                        text_or(audit, "request_uri", "-"),
                        text_or(audit, "bound_pod_uid", "-")
                    ),
                    format!(
                        "{} · audit_id={}",
                        source_loc(&audit["source"]),
                        text_or(audit, "audit_id", "-")
                    ),
                ));
            }
        }
        "T1610" => {
            out.push(step(
                "1단계 · API 서버 감사 로그에서 Pod 생성 완료(HTTP 201) 확인",
                format!(
                    "`{}`의 생성 요청에 API 서버가 HTTP {}과 새 파드 `{}/{}`(UID `{}`)를 반환했습니다.",
                    text_or(b, "authenticated_user", "-"),
                    scalar_or(b, "response_code", "-"),
                    text_or(b, "namespace", "-"),
                    text_or(b, "object_name", "-"),
                    text_or(b, "object_uid", "-")
                ),
                format!(
                    "{} · audit_id={}",
                    source_loc(&b["source"]),
                    text_or(b, "audit_id", "-")
                ),
            ));
            let t = &b["workload_task"];
            if t.is_object() {
                out.push(step(
                    "2단계 · 커널 task_struct cgroup과 PodDump Core 시작 틱 결합",
                    format!(
                        "pause 샌드박스를 제외한 워크로드 프로세스 `{}`(PID `{}`, start_ticks `{}`)가 같은 파드 UID에서 실행 중이며 PodDump Core와 일치했습니다.",
                        text_or(t, "comm", "-"),
                        scalar_or(t, "pid", "-"),
                        scalar_or(t, "start_ticks", "-")
                    ),
                    format!(
                        "core={} · container={}",
                        text_or(t, "core", "-"),
                        text_or(t, "container_id", "-")
                    ),
                ));
            }
        }
        "T1053.007" => {
            if let Some(path) = b["pod_to_controller"].as_array() {
                let mut it = path.iter().take(3).rev();
                if let Some(cron) = it.next() {
                    out.push(step(
                        "1단계 · 커널 Kubernetes 메타데이터에서 CronJob 식별",
                        format!(
                            "예약 작업 `{}/{}`를 복원했습니다.",
                            text_or(cron, "namespace", "-"),
                            text_or(cron, "name", "-")
                        ),
                        format!("CronJob UID={}", text_or(cron, "uid", "-")),
                    ));
                }
                if let Some(job) = it.next() {
                    out.push(step(
                        "2단계 · ownerReferences로 CronJob → Job 소유 사슬 검증",
                        format!("Job `{}`의 ownerReference가 위 CronJob UID를 가리킵니다.", text_or(job, "name", "-")),
                        format!("Job UID={}", text_or(job, "uid", "-")),
                    ));
                }
                if let Some(pod) = it.next() {
                    out.push(step(
                        "3단계 · Job → 실행 파드 UID 대조",
                        format!("수집 파드 `{}`의 owner가 위 Job임을 확정했습니다.", text_or(pod, "name", "-")),
                        format!("Pod UID={}", text_or(pod, "uid", "-")),
                    ));
                }
            }
        }
        "T1612" => {
            let e = &b["local_build_event"];
            out.push(step(
                "1단계 · 동일 부팅 systemd-journal 캐시에서 Podman 빌드 완료 추적",
                format!(
                    "호스트 저널 파일에서 `PODMAN_TYPE=image, PODMAN_EVENT=build` 레코드와 설정 해시 `{}`를 추출했습니다.",
                    text_or(e, "config_digest", "-")
                ),
                format!(
                    "{} · file_id={} · offset={} · usec={}",
                    text_or(e, "journal_path", "-"),
                    scalar_or(e, "file_id", "-"),
                    scalar_or(e, "entry_offset", "-"),
                    scalar_or(e, "realtime_usec", "-")
                ),
            ));
            if r.built_image_used_by_pod == Some(true) {
                let im = &b["runtime_image"];
                out.push(step(
                    "2단계 · 빌드 해시 ↔ 실행 파드 CRI 이미지 해시 대조",
                    format!(
                        "파드 `{}`가 실행 중인 이미지 다이제스트가 위 호스트 빌드 설정 해시와 동일합니다.",
                        r.pod_uid.as_deref().unwrap_or("-")
                    ),
                    format!("digest={}", text_or(im, "digest", "-")),
                ));
            }
        }
        "T1053.003" if b["source"].is_object() => out.push(step(
            "호스트 cron 저널에서 실제 명령 실행 이벤트 복원",
            format!(
                "동일 부팅 systemd-journal에서 cron 서비스가 `{}` 계정으로 명령 `{}`를 실행한 기록을 읽었습니다.",
                text_or(b, "user", "-"),
                text_or(b, "command", "-")
            ),
            source_loc(&b["source"]),
        )),
        "T1053.003" => out.push(step(
            "커널 프로세스 계보에서 cron 부모→자식 실행 관계 추출",
            format!(
                "커널 task 계보상 cron 프로세스 `{}`의 직계 자식으로 `{}`가 살아 있음을 확인했습니다.",
                text_or(b, "parent_process_key", "-"),
                text_or(b, "process_key", "-")
            ),
            r.evidence_ids.join(", "),
        )),
        _ => {}
    }
    out
}

pub fn formula(r: &AttackMapping) -> DecisionFormula {
    let b = r.basis.as_ref().unwrap_or(&Value::Null);
    let passed = r.status == MappingStatus::Observed;
    let id = r.technique.id;
    let src = audit_src_summary(r, b);

    // 1. K8s API Resource Operations (apiserver_audit)
    if opt_text(&b["source"], "type") == Some("apiserver_audit") && b["verb"].is_string() {
        let user = text_or(b, "authenticated_user", "-");
        let target = k8s_target(b);
        let a = term(
            "A",
            "API 서버 감사 원본 및 경로 정규화",
            "source.type == \"apiserver_audit\" ∧ valid audit_id UUID ∧ stage == \"ResponseComplete\" ∧ canonical API path match",
            format!(
                "file_id={} · offset={} · audit_id={}",
                scalar_or(&b["source"], "file_id", "-"),
                scalar_or(&b["source"], "offset", "-"),
                text_or(b, "audit_id", "-")
            ),
            cond_met(r, 0),
            src.clone(),
        );
        let b_term = term(
            "B",
            "완료된 API 동사·응답 코드 및 대상",
            match id {
                "T1069" => "verb ∈ {get, list} ∧ resource ∈ {roles, rolebindings, clusterroles, clusterrolebindings} ∧ status == 200",
                "T1098" | "T1098.006" => "verb == \"create\" ∧ resource ∈ {rolebindings, clusterrolebindings} ∧ status == 201",
                "T1136" => "verb == \"create\" ∧ resource == \"serviceaccounts\" ∧ status == 201",
                "T1059" | "T1059.013" | "T1609" | "T1078" | "T1078.001" => "subresource == \"exec\" ∧ verb ∈ {get, create} ∧ status == 101",
                "T1552" | "T1552.007" => "resource == \"secrets\" ∧ verb ∈ {get, list} ∧ status == 200",
                "T1490" => "resource ∈ {volumesnapshots, volumesnapshotcontents} ∧ verb == \"delete\" ∧ status == 200",
                "T1070" => "resource == \"events\" ∧ verb == \"delete\" ∧ status == 200",
                "T1543" | "T1543.005" => "resource == \"daemonsets\" ∧ verb == \"create\" ∧ status == 201",
                "T1053.007" | "T1053" => "resource == \"cronjobs\" ∧ verb == \"create\" ∧ status == 201",
                _ => "valid completed API verb ∧ HTTP 2xx/101",
            },
            format!(
                "verb={} · path={} · HTTP {}",
                text_or(b, "verb", "-"),
                text_or(b, "request_path", "-"),
                scalar_or(b, "response_code", "-")
            ),
            cond_met(r, 1),
            format!("{} ({})", target, opt_text(b, "object_uid").unwrap_or("uid_none")),
        );
        let c_term = term(
            "C",
            "인증 주체 및 컨트롤러 필터",
            match id {
                "T1069" => "authenticated_user ∉ internal Kubernetes reconcilers",
                "T1136" => "!(user == system:kube-system:service-account-controller ∧ object == default)",
                "T1078" => "user starts_with \"system:serviceaccount:\" ∧ bound_pod_uid valid UUID",
                "T1078.001" => "user starts_with \"system:serviceaccount:\" ∧ sa == \"default\" ∧ bound_pod_uid valid UUID",
                _ => "non-empty authenticated_user ∧ unique target object_name/object_uid",
            },
            format!(
                "actor={user} · target={target} · uid={}",
                opt_text(b, "object_uid").unwrap_or("none")
            ),
            cond_met(r, 2),
            format!(
                "bound_pod_uid={}",
                opt_text(b, "bound_pod_uid").unwrap_or("none")
            ),
        );
        let d_opt: Option<(&'static str, &'static str, String)> = match id {
            "T1098" | "T1098.006" => {
                let subs = b["subjects"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .map(|s| {
                                format!("{}:{}", text_or(s, "kind", "?"), text_or(s, "name", "?"))
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "-".into());
                Some((
                    "RoleRef 및 권한 수혜 주체(subjects) 명시",
                    "role_ref.kind ∈ {Role, ClusterRole} ∧ subjects[].name ≠ ∅",
                    format!(
                        "role_ref={}:{} · subjects=[{}]",
                        text_or(&b["role_ref"], "kind", "-"),
                        text_or(&b["role_ref"], "name", "-"),
                        subs
                    ),
                ))
            }
            "T1059" | "T1059.013" | "T1609" | "T1078" | "T1078.001" => Some((
                "실행 명령 인자(command_present) 검증",
                "command_present == true (non-empty query command=)",
                join_str_array(&b["exec_command"], " ").map_or_else(
                    || {
                        format!(
                            "command_present={} · subresource={} · path={}",
                            scalar_or(b, "command_present", "-"),
                            text_or(b, "subresource", "exec"),
                            text_or(b, "request_path", "-")
                        )
                    },
                    |cmd| {
                        format!(
                            "command_present={} · exec_command={cmd}",
                            scalar_or(b, "command_present", "-")
                        )
                    },
                ),
            )),
            "T1552" | "T1552.007" => Some((
                "응답 본문 내 자격 필드 포함",
                "secret_data_returned == true ∧ credential_field_returned == true",
                format!(
                    "secret_data_returned={} · credential_field_returned={} · object={}/{}",
                    scalar_or(b, "secret_data_returned", "-"),
                    scalar_or(b, "credential_field_returned", "-"),
                    text_or(b, "namespace", "-"),
                    text_or(b, "object_name", "-")
                ),
            )),
            "T1490" | "T1070" => Some((
                "객체 삭제 완료 및 UID 일치",
                "deletion_complete == true ∧ valid object_uid UUID",
                format!(
                    "deletion_complete={} · uid={}",
                    scalar_or(b, "deletion_complete", "-"),
                    text_or(b, "object_uid", "-")
                ),
            )),
            "T1543" | "T1543.005" => Some((
                "컨테이너 워크로드 템플릿 포함",
                "workload_template == true ∧ valid object_uid UUID",
                format!(
                    "workload_template={} · ds_uid={}",
                    scalar_or(b, "workload_template", "-"),
                    text_or(b, "object_uid", "-")
                ),
            )),
            "T1053.007" | "T1053" => Some((
                "예약 스케줄 및 컨테이너 정의 포함",
                "scheduled_template == true ∧ valid object_uid UUID",
                format!(
                    "scheduled_template={} · cron_uid={}",
                    scalar_or(b, "scheduled_template", "-"),
                    text_or(b, "object_uid", "-")
                ),
            )),
            "T1136" => Some((
                "신규 ServiceAccount 객체 생성 확인",
                "resource == \"serviceaccounts\" ∧ valid created object_uid",
                format!(
                    "sa_uid={} · name={}/{}{}",
                    text_or(b, "object_uid", "-"),
                    text_or(b, "namespace", "-"),
                    text_or(b, "object_name", "-"),
                    opt_text(b, "downstream_pod_uid")
                        .map(|p| format!(" · downstream_pod={p}"))
                        .unwrap_or_default()
                ),
            )),
            _ => None,
        };
        let mut terms = vec![a, b_term, c_term];
        if let Some((d_title, d_rule, d_val)) = d_opt {
            terms.push(term(
                "D",
                d_title,
                d_rule,
                d_val,
                passed,
                format!("run_id={}", r.run_id),
            ));
        }
        return DecisionFormula {
            expression: expr_for(&terms),
            passed,
            analysis_summary: format!(
                "커널 페이지 캐시에 남아 있던 API 서버 감사 로그(`{}`)에서 요청·응답 완료 상태와 객체 식별 정보를 대조해 `{}`로 판정했습니다.",
                source_loc(&b["source"]),
                r.technique.id
            ),
            terms,
        };
    }

    // 2. Specialized Core / Kernel / Network / Audit Techniques
    match id {
        "T1610" => {
            let wt = &b["workload_task"];
            let terms = vec![
                term(
                    "A",
                    "API 서버 Pod 생성(HTTP 201)",
                    "k8s_pod_created ∧ response_code == 201 ∧ valid object_uid",
                    format!(
                        "pod={}/{} · uid={} · actor={}",
                        text_or(b, "namespace", "-"),
                        text_or(b, "object_name", "-"),
                        text_or(b, "object_uid", "-"),
                        text_or(b, "authenticated_user", "-")
                    ),
                    cond_met(r, 0),
                    src,
                ),
                term(
                    "B",
                    "동일 Pod UID 내 비-샌드박스 커널 태스크",
                    "host_pid != pause_pid ∧ match_status == 'matched' ∧ non-empty cgroup",
                    format!(
                        "pid={} · comm={} · start_ticks={}",
                        scalar_or(wt, "pid", "-"),
                        text_or(wt, "comm", "-"),
                        scalar_or(wt, "start_ticks", "-")
                    ),
                    cond_met(r, 1),
                    format!("container_id={}", text_or(wt, "container_id", "-")),
                ),
                term(
                    "C",
                    "PodDump Core 일치",
                    "core_input_id == 'core:'||target_id ∧ same node & boot_id",
                    format!(
                        "process_key={} · core={}",
                        text_or(wt, "process_key", "-"),
                        text_or(wt, "core", "-")
                    ),
                    cond_met(r, 2),
                    format!("boot_id={}", r.boot_id.as_deref().unwrap_or("-")),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "API 서버의 Pod 생성 응답(HTTP 201, UID)과 커널 cgroup 태스크, PodDump ELF Core의 프로세스 시작 틱이 일치해 워크로드 배포로 판정했습니다.".into(),
                terms,
            }
        }
        "T1613" | "T1069" if b["url"].is_string() => {
            let audit = &b["audit"];
            let sock = &b["kernel_socket"];
            let has_socket = sock["fd"].is_u64();
            let has_server = audit.is_object();
            let mut terms = vec![
                term(
                    "A",
                    "Go Core 요청·응답 객체 쌍",
                    "response→request pointer ∧ status == 200 ∧ non-empty Audit-Id",
                    format!(
                        "{} {} → HTTP {} (audit_id={})",
                        opt_text(b, "method").unwrap_or("GET"),
                        text_or(b, "url", "-"),
                        scalar_or(b, "response_status", "-"),
                        text_or(b, "response_audit_id", "-")
                    ),
                    true,
                    format!(
                        "req={} · resp={}",
                        address_or(b, "request_address", "-"),
                        address_or(b, "response_address", "-")
                    ),
                ),
                term(
                    "B",
                    "동일 수집본·파드 귀속",
                    "matched process_key & pod_uid & capture/boot scope",
                    format!(
                        "node={} · pod_uid={} · proc={}",
                        r.node,
                        r.pod_uid.as_deref().unwrap_or("-"),
                        text_or(b, "process_key", "-")
                    ),
                    cond_met(r, 0),
                    format!(
                        "boot_id={} · core={}",
                        opt_text(b, "boot_id")
                            .or(r.boot_id.as_deref())
                            .unwrap_or("-"),
                        text_or(b, "core", text_or(b, "target_id", "-"))
                    ),
                ),
            ];
            let mut next_var = b'C';
            if has_socket {
                let var = if next_var == b'C' { "C" } else { "D" };
                next_var += 1;
                terms.push(term(
                    var,
                    "커널 소켓 및 TLS 상태 연결",
                    "unique TLS state ptr -> kernel TCP socket FD",
                    format!(
                        "FD {} · {} → {}",
                        scalar_or(sock, "fd", "-"),
                        text_or(sock, "local_endpoint", "-"),
                        text_or(sock, "remote_endpoint", "-")
                    ),
                    true,
                    format!(
                        "tls={} · sk={}",
                        address_or(sock, "tls_state_address", "-"),
                        text_or(sock, "sock_address", "-")
                    ),
                ));
            }
            if has_server {
                let var = match next_var {
                    b'C' => "C",
                    b'D' => "D",
                    _ => "E",
                };
                terms.push(term(
                    var,
                    "API 서버 감사 이벤트 교차 일치",
                    "audit_id match ∧ bound_pod_uid == pod_uid ∧ 200 OK",
                    format!(
                        "bound_pod={} · uri={}",
                        text_or(audit, "bound_pod_uid", "-"),
                        opt_text(audit, "request_uri")
                            .or_else(|| opt_text(audit, "request_path"))
                            .unwrap_or("-")
                    ),
                    cond_met(r, r.conditions.len().saturating_sub(1)),
                    source_loc(&audit["source"]),
                ));
            }
            let summary = match (has_socket, has_server) {
                (true, true) => "Go 프로세스 Core에서 HTTP 요청·응답 구조체를 복원해 Audit-Id와 200 응답을 추출하고, 커널 소켓 FD 및 API 서버 감사 로그와 교차 검증했습니다.",
                (false, true) => "Go 프로세스 Core에서 HTTP 요청·응답 구조체를 복원하고 API 서버 감사 로그의 동일 Audit-Id 및 인증 파드 UID와 교차 검증했습니다.",
                _ => "Go 프로세스 Core에서 HTTP 요청·응답 구조체를 복원해 요청 URL, HTTP 200 응답, Audit-Id를 확인했습니다 (API 서버 감사 로그 연계 없음).",
            };
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: summary.into(),
                terms,
            }
        }
        "T1612" => {
            let e = &b["local_build_event"];
            let im = &b["runtime_image"];
            let used = r.built_image_used_by_pod == Some(true);
            let mut terms = vec![
                term(
                    "A",
                    "동일 부팅 host_journal 빌드 이벤트",
                    "PODMAN_TYPE=image ∧ PODMAN_EVENT=build ∧ _EXE=/usr/bin/podman ∧ same boot_id",
                    format!(
                        "digest={} · offset={} · usec={}",
                        text_or(e, "config_digest", "-"),
                        scalar_or(e, "entry_offset", "-"),
                        scalar_or(e, "realtime_usec", "-")
                    ),
                    cond_met(r, 0),
                    text_or(e, "journal_path", "-").to_owned(),
                ),
                term(
                    "B",
                    "무결한 SHA-256 설정 다이제스트",
                    "valid sha256:<64hex>",
                    text_or(e, "config_digest", "-").to_owned(),
                    cond_met(r, 2),
                    format!("file_id={}", scalar_or(e, "file_id", "-")),
                ),
            ];
            if used {
                terms.push(term(
                    "C",
                    "동일 노드 실행 파드 이미지 사용",
                    "runtime_image.digest == config_digest",
                    format!(
                        "pod_uid={} · digest={}",
                        r.pod_uid.as_deref().unwrap_or("-"),
                        text_or(im, "digest", "-")
                    ),
                    true,
                    scope_label(r, b),
                ));
            }
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "systemd-journal 캐시에서 동일 부팅의 Podman 빌드 완료 이벤트와 설정 해시를 복원했습니다.".into(),
                terms,
            }
        }
        "T1053.003" => {
            let terms = if b["source"].is_object() {
                vec![
                    term(
                        "A",
                        "동일 부팅 cron 저널 실행 이벤트",
                        "source.type == cron_journal ∧ same boot_id",
                        format!(
                            "user={} · cmd={}",
                            text_or(b, "user", "-"),
                            text_or(b, "command", "-")
                        ),
                        cond_met(r, 0),
                        source_loc(&b["source"]),
                    ),
                    term(
                        "B",
                        "비어 있지 않은 사용자·명령 필드",
                        "non-empty user ∧ non-empty command",
                        format!(
                            "({}) CMD ({})",
                            text_or(b, "user", "-"),
                            text_or(b, "command", "-")
                        ),
                        cond_met(r, 1),
                        src,
                    ),
                ]
            } else {
                vec![
                    term(
                        "A",
                        "커널 cron 부모 프로세스 확인",
                        "parent_exe ∈ {/usr/sbin/cron, /usr/sbin/crond}",
                        format!("parent={}", text_or(b, "parent_process_key", "-")),
                        cond_met(r, 0),
                        src.clone(),
                    ),
                    term(
                        "B",
                        "동일 부팅 살아 있는 자식 프로세스",
                        "child.ppid == parent.pid ∧ child.starttime >= parent.starttime",
                        format!("child={}", text_or(b, "process_key", "-")),
                        cond_met(r, 1),
                        src,
                    ),
                ]
            };
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "동일 부팅 systemd-journal의 cron 실행 로그 또는 커널 cron 부모→자식 태스크 계보를 확인했습니다.".into(),
                terms,
            }
        }
        "T1053.007" if b["pod_to_controller"].is_array() => {
            let chain_txt = b["pod_to_controller"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .rev()
                        .map(|n| {
                            let u = text_or(n, "uid", "-");
                            format!(
                                "{}:{}({})",
                                text_or(n, "kind", "-"),
                                text_or(n, "name", "-"),
                                &u[..u.len().min(8)]
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" → ")
                })
                .unwrap_or_else(|| "-".into());
            let terms = vec![
                term(
                    "A",
                    "수집 파드의 ownerReferences 존재",
                    "source == metadata.ownerReferences ∧ valid pod_uid",
                    format!("pod_uid={}", text_or(b, "pod_uid", "-")),
                    cond_met(r, 0),
                    scope_label(r, b),
                ),
                term(
                    "B",
                    "3단계 소유 계보 일치",
                    "Pod.owner == Job.uid ∧ Job.owner == CronJob.uid",
                    chain_txt,
                    cond_met(r, 1),
                    src.clone(),
                ),
                term(
                    "C",
                    "동일 노드·네임스페이스 및 컨트롤러 일관성",
                    "matching node & namespace across all 3 UIDs",
                    format!(
                        "node={} · ns={} · controller={}:{}",
                        r.node,
                        text_or(b, "controller_namespace", "-"),
                        text_or(b, "controller_kind", "-"),
                        text_or(b, "controller_name", "-")
                    ),
                    cond_met(r, 2),
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "커널 내 Kubernetes 객체 메타데이터의 ownerReferences 포인터를 따라 Pod ← Job ← CronJob 3단계 소유 사슬을 복원했습니다.".into(),
                terms,
            }
        }
        "T1552.001" | "T1552"
            if b["pattern"] == "open_credential_file" || b["pattern"] == "credential_in_error" =>
        {
            if b["pattern"] == "credential_in_error" {
                let terms = vec![
                    term(
                        "A",
                        "환경변수 자격 키 식별",
                        "non-empty environment_key ∧ value len >= 8",
                        text_or(b, "environment_key", "-").to_owned(),
                        true,
                        text_or(b, "core", "-").to_owned(),
                    ),
                    term(
                        "B",
                        "동일 프로세스 Go 오류 객체 값 일치",
                        "same process_key ∧ secret value present inside typed Go error",
                        format!(
                            "type={} · addr={}",
                            text_or(b, "go_type", "-"),
                            address_or(b, "object_address", "-")
                        ),
                        passed,
                        src,
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "프로세스 환경변수의 자격 문자열 전체가 같은 프로세스 내 Go 오류 객체 안에 그대로 복사된 것을 확인했습니다.".into(),
                    terms,
                }
            } else {
                let terms = vec![
                    term(
                        "A",
                        "커널 열린 파일 경로 및 캐시 바이트",
                        "matching process_key kernel_fd ∧ cached dcache bytes",
                        format!(
                            "fd={} · path={} · inode={}",
                            scalar_or(b, "fd", "-"),
                            text_or(b, "path", "-"),
                            text_or(b, "inode", "-")
                        ),
                        cond_met(r, 0),
                        source_loc(&b["source"]),
                    ),
                    term(
                        "B",
                        "프로세스 메모리/Go 객체 값 추출",
                        "matching pod_uid/container ∧ key length > 0 ∧ value >= 8B",
                        format!(
                            "key={} · len={}B · type={}",
                            text_or(b, "key", "-"),
                            scalar_or(b, "length", "-"),
                            text_or(b, "go_type", "raw_mem")
                        ),
                        cond_met(r, 1),
                        text_or(b, "core", "-").to_owned(),
                    ),
                    term(
                        "C",
                        "파일 ↔ 메모리 바이트 동일성",
                        "mem_bytes == file_bytes at verified offset",
                        format!("addr={}", address_or(b, "core_address", "-")),
                        passed,
                        src,
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "커널이 복원한 열린 파일 페이지 캐시 내용과 같은 프로세스 메모리의 자격 값 바이트가 일치했습니다.".into(),
                    terms,
                }
            }
        }
        "T1528" | "T1550" | "T1550.001" if b["pattern"] == "bound_token_cross_pod" => {
            let terms = vec![
                term(
                    "A",
                    "클라이언트 Go Core 요청/응답 복원",
                    "captured request & HTTP 2xx response in client pod",
                    format!(
                        "client_pod={} · url={}",
                        text_or(b, "pod_uid", "-"),
                        text_or(b, "url", "-")
                    ),
                    true,
                    address_or(b, "request_address", "-"),
                ),
                term(
                    "B",
                    "API 서버 토큰 발급 대상(bound_pod) 확인",
                    "audit bound_pod_uid != client pod_uid",
                    format!(
                        "bound_pod={} · sa={}",
                        text_or(b, "bound_pod", "-"),
                        text_or(b, "service_account", "-")
                    ),
                    passed,
                    source_loc(&b["source"]),
                ),
                term(
                    "C",
                    "요청 번호(Audit-Id) 1:1 일치",
                    "client response Audit-Id == server audit_id",
                    text_or(b, "response_audit_id", "-").to_owned(),
                    passed,
                    format!("server_node={}", text_or(b, "audit_node", "-")),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "Go 클라이언트 Core에서 타 파드에 발급된 ServiceAccount 토큰 사용을 포착하고, API 서버 감사 로그의 bound_pod_uid와 교차 확인했습니다.".into(),
                terms,
            }
        }
        "T1528" | "T1550" | "T1550.001" | "T1110.004" | "T1552" | "T1552.007"
            if b["source_pod"].is_string() =>
        {
            let mut terms = vec![term(
                "A",
                "원본 파드 HTTP 응답·자격 추출",
                "200 OK JSON/token response retained in both issuer & client",
                format!(
                    "source_pod={} · req={}",
                    text_or(b, "source_pod", "-"),
                    opt_text(b, "source_request").unwrap_or("-")
                ),
                true,
                format!("src_node={}", text_or(b, "source_node", "-")),
            )];
            if b["target_pod"].is_string() {
                let metric = if let Some(mp) = scalar(b, "matching_pairs") {
                    format!(
                        "matching_pairs={mp} / exported_pairs={}",
                        scalar_or(b, "exported_pairs", "-")
                    )
                } else {
                    format!("response_status={}", scalar_or(b, "response_status", "-"))
                };
                terms.push(term(
                    "B",
                    "상대 파드 재전송 및 서버 수락",
                    if id == "T1110.004" {
                        "target_pod != source_pod ∧ >=2 distinct exported pairs POSTed ∧ 1 authenticated success"
                    } else {
                        "target_pod != source_pod ∧ Authorization token matches exported token ∧ HTTP 2xx"
                    },
                    format!(
                        "target_pod={} · req={} · {}",
                        text_or(b, "target_pod", "-"),
                        text_or(b, "target_request", "-"),
                        metric
                    ),
                    passed,
                    format!("dst_node={}", text_or(b, "target_node", "-")),
                ));
            }
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "파드 간 HTTP 요청/응답 메모리 버퍼와 Go 구조체를 양쪽 프로세스 Core에서 복원해 자격/토큰 이동 경로를 검증했습니다.".into(),
                terms,
            }
        }
        "T1190" => {
            let terms = vec![
                term(
                    "A",
                    "웹 방화벽 GET 200 경로 탈출 요청",
                    "modsecurity ∧ method == GET ∧ status == 200 ∧ path traversal + public_ipv4",
                    format!(
                        "client_ip={} · status={} · event={}",
                        text_or(b, "client_ip", "-"),
                        scalar_or(b, "status", "-"),
                        text_or(b, "event", "-")
                    ),
                    true,
                    source_loc(&b["source"]),
                ),
                term(
                    "B",
                    "커널 TCP 소켓 4-튜플 일치",
                    "socket.owner_pids contains web_pid ∧ matching src/dst ip:port",
                    format!(
                        "sock={} · pid={}",
                        text_or(b, "sock_address", "-"),
                        scalar_or(b, "pid", "-")
                    ),
                    true,
                    format!("FD={}", scalar_or(b, "fd", "-")),
                ),
                term(
                    "C",
                    "응답 본문 == 서버 열린 보호 파일 바이트",
                    "response.body == dcache bytes of opened file",
                    format!(
                        "path={} · len={}B",
                        text_or(b, "path", "-"),
                        scalar_or(b, "response_length", "-")
                    ),
                    passed,
                    format!("inode={}", text_or(b, "inode", "-")),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: format!(
                    "웹 방화벽 거래 기록, 공용 IP 출발지, 커널 소켓, 그리고 웹 서버가 열어 둔 `{}` 바이트가 모두 일치했습니다.",
                    text_or(b, "path", "target_file")
                ),
                terms,
            }
        }
        "T1496" | "T1496.001" if b["pattern"] == "accepted_mining_share" => {
            let terms = vec![
                term(
                    "A",
                    "채굴 작업(mining.notify) 수신 SKB",
                    "kernel_socket_queues ∧ non-empty job_id",
                    format!(
                        "job={} · fd={}",
                        text_or(b, "job", "-"),
                        scalar_or(b, "fd", "-")
                    ),
                    true,
                    text_or(b, "job_skb", "-").to_owned(),
                ),
                term(
                    "B",
                    "동일 job_id Share 제출 SKB",
                    "submit_skb matches job_id & request_id",
                    format!("request_id={}", scalar_or(b, "request_id", "-")),
                    true,
                    text_or(b, "submit_skb", "-").to_owned(),
                ),
                term(
                    "C",
                    "풀 수락 응답(result:true) SKB",
                    "reply_skb id == request_id ∧ accepted",
                    format!(
                        "sock={} · {}:{}",
                        text_or(b, "sock_address", "-"),
                        text_or(b, "endpoint", "-"),
                        scalar_or(b, "port", "-")
                    ),
                    passed,
                    text_or(b, "reply_skb", "-").to_owned(),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "커널 TCP 소켓의 송수신 SKB 큐에서 Stratum 작업 할당 → 동일 작업 제출 → 풀 수락 응답까지 3단계를 복원했습니다.".into(),
                terms,
            }
        }
        "T1496.002" | "T1496" if b["pattern"] == "provided_bandwidth" => {
            let terms = vec![
                term(
                    "A",
                    "Mysterium SessionDTO Go 구조체 복원",
                    "role == provider ∧ Status == Completed",
                    format!(
                        "service={} · session={} · {}s",
                        text_or(b, "service", "-"),
                        text_or(b, "session", "-"),
                        scalar_or(b, "duration_seconds", "-")
                    ),
                    true,
                    address_or(b, "object_address", "-"),
                ),
                term(
                    "B",
                    "제공자 ≠ 이용자 신원 구분",
                    "provider_id != consumer_id",
                    format!(
                        "provider={} · consumer={}",
                        text_or(b, "provider", "-"),
                        text_or(b, "consumer", "-")
                    ),
                    true,
                    text_or(b, "process_key", "-").to_owned(),
                ),
                term(
                    "C",
                    "양방향 전송량(>0) 확인",
                    "received_bytes > 0 ∧ sent_bytes > 0",
                    format!(
                        "rx={} B · tx={} B",
                        scalar_or(b, "received_bytes", "-"),
                        scalar_or(b, "sent_bytes", "-")
                    ),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "Go 프로세스 Core의 Mysterium SessionDTO 구조체를 복원해 제공자/이용자 구분 및 양방향 전송량을 확인했습니다.".into(),
                terms,
            }
        }
        "T1498" if b["source"] == "local_sflow_agent" => {
            let srcs = b["sources"]
                .as_u64()
                .or_else(|| b["sources"].as_array().map(|a| a.len() as u64))
                .unwrap_or(0);
            let terms = vec![
                term(
                    "A",
                    "로컬 sFlow 에이전트 UDP 샘플 추출",
                    "local_sflow_agent UDP collector FD ∧ matching first/last packet",
                    format!(
                        "if={} · agent={} · fd={} · {}ms",
                        scalar_or(b, "interface", "-"),
                        text_or(b, "agent", "-"),
                        scalar_or(b, "fd", "-"),
                        scalar_or(b, "interval_ms", "-")
                    ),
                    true,
                    format!("boot_id={}", text_or(b, "boot_id", "-")),
                ),
                term(
                    "B",
                    "수신 바이트 및 패킷 폐기 증가",
                    "input_bytes saturated ∧ discarded > 0",
                    format!(
                        "input_bytes={} B · discarded={}",
                        scalar_or(b, "input_bytes", "-"),
                        scalar_or(b, "discarded", "-")
                    ),
                    true,
                    format!(
                        "pkts={} → {}",
                        text_or(b, "first_packet", "-"),
                        text_or(b, "last_packet", "-")
                    ),
                ),
                term(
                    "C",
                    "다수 출발지 → 단일 목적지 트래픽 집중",
                    "distinct source IPs >= 3 ∧ top destination concentrated",
                    format!(
                        "destination={} · source_count={srcs}",
                        text_or(b, "destination", "-")
                    ),
                    passed,
                    text_or(b, "process_key", "-").to_owned(),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "로컬 sFlow 에이전트 소켓 큐에서 연속 패킷을 복원해 수신 바이트 포화, 패킷 폐기, 단일 목적지 집중을 확인했습니다.".into(),
                terms,
            }
        }
        "T1498" => {
            let terms = vec![
                term(
                    "A",
                    "동일 인터페이스 연속 sFlow v5 샘플",
                    "if_index match ∧ curr_rx_bps >= high threshold ∧ prev_rx_bps > 0",
                    format!(
                        "if_index={} · rx={}→{} bps",
                        scalar_or(b, "if_index", "-"),
                        scalar_or(b, "prev_if_in_octets_bps", "-"),
                        scalar_or(b, "curr_if_in_octets_bps", "-")
                    ),
                    true,
                    format!("boot_id={}", text_or(b, "boot_id", "-")),
                ),
                term(
                    "B",
                    "수신 패킷 폐기(in_discards) 증가",
                    "in_discards_delta > 0",
                    format!(
                        "in_discards_delta=+{}",
                        scalar_or(b, "in_discards_delta", "-")
                    ),
                    true,
                    "sflow_v5_if_counters".into(),
                ),
                term(
                    "C",
                    "특정 대상 IP로 트래픽 집중",
                    "distinct_src_ips >= 3 ∧ top target_dst concentration >= 0.7",
                    format!(
                        "target_dst={} · srcs={}",
                        text_or(b, "target_dst", "-"),
                        scalar_or(b, "sampled_src_count", "-")
                    ),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "UDP 소켓 큐의 연속 sFlow v5 샘플을 비교해 수신 대역폭 포화, 폐기 증가, 목적지 집중을 확인했습니다.".into(),
                terms,
            }
        }
        "T1499" => {
            let terms = vec![
                term(
                    "A",
                    "커널 TCP LISTEN 백로그 요청 폐기",
                    "SYN queue drop event on matching endpoint",
                    format!(
                        "endpoint={} · kernel_time_ns={}",
                        text_or(b, "endpoint", "-"),
                        scalar_or(b, "kernel_time_ns", "-")
                    ),
                    true,
                    format!("task_start_ns={}", scalar_or(b, "task_start_ns", "-")),
                ),
                term(
                    "B",
                    "커널 소켓 단독 리스너 매칭",
                    "unique Pod TCP LISTEN socket on matching ip:port",
                    format!(
                        "socket={} · pid={}",
                        text_or(b, "socket", "-"),
                        scalar_or(b, "pid", "-")
                    ),
                    true,
                    text_or(b, "core", "-").to_owned(),
                ),
                term(
                    "C",
                    "동일 파드 Core·프로세스 귀속",
                    "matching pod_uid & process_key",
                    format!(
                        "{} · process_key={}",
                        scope_label(r, b),
                        text_or(b, "process_key", "-")
                    ),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "커널 TCP 백로그 요청 폐기 기록과 해당 주소를 단독 수신(LISTEN) 중인 파드 프로세스를 연결했습니다.".into(),
                terms,
            }
        }
        "T1204" | "T1204.003" => {
            let cid = text_or(b, "container_id", "-");
            let terms = vec![
                term(
                    "A",
                    "터미널 키 입력 감사(type=TTY)",
                    "canonical TTY command matches container run with repo@sha256:...",
                    format!(
                        "image={} · terminal={}",
                        text_or(b, "image", "-"),
                        text_or(b, "terminal", "-")
                    ),
                    true,
                    source_loc(&b["terminal_source"]),
                ),
                term(
                    "B",
                    "동일 로그인 세션의 컨테이너 시작 저널",
                    "same (login_uid, session) ∧ valid container_id",
                    format!(
                        "auid={} · ses={} · cid={}",
                        scalar_or(b, "login_uid", "-"),
                        scalar_or(b, "session", "-"),
                        &cid[..cid.len().min(12)]
                    ),
                    true,
                    source_loc(&b["source"]),
                ),
                term(
                    "C",
                    "지정한 이미지 다이제스트 일치",
                    "image_digest == --malicious-image",
                    text_or(b, "digest", "-").to_owned(),
                    passed,
                    text_or(b, "indicator_source", "-").to_owned(),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "Linux TTY 키 입력 로그, 동일 세션 컨테이너 시작 저널, 지정된 이미지 다이제스트 3자가 일치했습니다.".into(),
                terms,
            }
        }
        "T1525" => {
            let terms = vec![
                term(
                    "A",
                    "내부 레지스트리 매니페스트 PUT",
                    "method=PUT ∧ status=201 ∧ valid registry_pod & request_id UUID",
                    format!(
                        "registry_pod={} · status={} · req_id={}",
                        text_or(b, "registry_pod", "-"),
                        scalar_or(b, "status", "-"),
                        text_or(b, "request_id", "-")
                    ),
                    true,
                    source_loc(&b["source"]),
                ),
                term(
                    "B",
                    "저장소 Blob 및 Revision 링크 실재",
                    "registry_blob & registry_revision files present in cache",
                    format!(
                        "repo={} · blob={}",
                        text_or(b, "repository", "-"),
                        source_loc(&b["blob"])
                    ),
                    true,
                    source_loc(&b["repository_link"]),
                ),
                term(
                    "C",
                    "지정한 이미지 다이제스트 일치",
                    "stored manifest digest == --malicious-image",
                    text_or(b, "digest", "-").to_owned(),
                    passed,
                    text_or(b, "indicator_source", "-").to_owned(),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "내부 레지스트리 파드가 수락한 매니페스트 업로드, 저장된 블롭/리비전, 지정된 이미지 다이제스트가 일치했습니다.".into(),
                terms,
            }
        }
        "T1036" | "T1036.005"
            if b["pattern"] == "process_identity_mismatch"
                || b["advertised"].is_string()
                || b["observed_exe"].is_string() =>
        {
            let adv = opt_text(b, "advertised")
                .or_else(|| opt_text(b, "expected_exe"))
                .unwrap_or("-");
            let actual = opt_text(b, "actual")
                .or_else(|| opt_text(b, "observed_exe"))
                .unwrap_or("-");
            let terms = vec![
                term(
                    "A",
                    "위장된 표시 이름/인자 경로 관측",
                    "argv[0] or comm impersonates system utility/daemon name",
                    format!("advertised={adv} · comm={}", text_or(b, "comm", "-")),
                    true,
                    text_or(b, "core", "-").to_owned(),
                ),
                term(
                    "B",
                    "실제 커널 실행 파일 불일치",
                    "kernel actual exe_path != advertised ∧ !legit_wrapper",
                    format!("actual={actual}"),
                    true,
                    text_or(b, "process_key", "-").to_owned(),
                ),
                term(
                    "C",
                    "동일 캡처 프로세스·컨테이너 귀속",
                    "matched Core & kernel task identity",
                    scope_label(r, b),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "프로세스 인자(`argv[0]`)나 커널 `comm`의 표시 이름과 커널이 가리키는 실제 실행 바이너리 경로가 서로 다름을 확인했습니다.".into(),
                terms,
            }
        }
        "T1059" if b["parent_exe"].is_string() => {
            let terms = vec![
                term(
                    "A",
                    "인라인 `-c` 명령 셸 부모 프로세스",
                    "parent_exe ∈ {/bin/sh, /bin/bash, /bin/dash...} ∧ argv contains '-c <cmd>'",
                    format!(
                        "parent={} (PID {})",
                        text_or(b, "parent_exe", "-"),
                        scalar_or(b, "parent_pid", "-")
                    ),
                    true,
                    text_or(b, "parent_process_key", "-").to_owned(),
                ),
                term(
                    "B",
                    "동일 컨테이너/파드 내 살아 있는 자식 프로세스",
                    "child.ppid == parent.pid ∧ child_start >= parent_start ∧ same sandbox",
                    format!(
                        "child_exe={} · pid={}",
                        text_or(b, "child_exe", "-"),
                        scalar_or(b, "pid", "-")
                    ),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "인라인 명령(`-c`)을 받은 셸 프로세스가 동일 컨테이너/파드 안에서 실행한 자식 프로세스 계보를 확인했습니다.".into(),
                terms,
            }
        }
        "T1611" => {
            let terms = vec![
                term(
                    "A",
                    "컨테이너 내 격리된 부모 프로세스",
                    "parent_mntns != host_mntns ∧ parent_root != host_root",
                    format!(
                        "parent={} · mntns={}",
                        text_or(b, "parent_exe", "-"),
                        scalar_or(b, "parent_mount_namespace", "-")
                    ),
                    true,
                    text_or(b, "parent_process_key", "-").to_owned(),
                ),
                term(
                    "B",
                    "호스트와 동일한 자식 마운트 네임스페이스",
                    "child_mntns == host_mntns",
                    format!("host_mntns={}", scalar_or(b, "host_mount_namespace", "-")),
                    true,
                    scope_label(r, b),
                ),
                term(
                    "C",
                    "호스트와 동일한 자식 루트 dentry/mnt",
                    "child_root == host_root",
                    format!(
                        "child={} · dentry={} · mnt={}",
                        text_or(b, "child_exe", "-"),
                        text_or(&b["host_root"], "dentry", "-"),
                        text_or(&b["host_root"], "mnt", "-")
                    ),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "컨테이너 내부에 격리된 부모와 달리 자식 프로세스의 마운트 네임스페이스·루트 dentry가 호스트 루트와 일치했습니다.".into(),
                terms,
            }
        }
        "T1070" if b["pattern"] == "unlinked_log_fd" || b["inode"].is_string() => {
            let terms = vec![
                term(
                    "A",
                    "프로세스 내 열린 로그 파일 FD",
                    "open kernel FD referencing log path",
                    format!(
                        "fd={} · path={}",
                        scalar_or(b, "fd", "-"),
                        text_or(b, "path", "-")
                    ),
                    true,
                    format!(
                        "inode={} ({})",
                        text_or(b, "inode", "-"),
                        text_or(b, "inode_number", "-")
                    ),
                ),
                term(
                    "B",
                    "커널 dentry 링크 해제(unlinked)",
                    "dcache unlinked == 1 while FD remains open",
                    format!("file_addr={}", text_or(b, "file_address", "-")),
                    passed,
                    src,
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "프로세스가 열어 둔 로그 파일의 커널 FD는 남아 있으나 디렉터리 연결이 이미 삭제된 상태를 커널에서 확인했습니다.".into(),
                terms,
            }
        }
        "T1070" if b["pattern"] == "unlinked_active_executable" => {
            let terms = vec![
                term(
                    "A",
                    "실행 중인 바이너리의 디스크 링크 해제/memfd 경로",
                    "kernel mm exe_file marked '(deleted)' or '/memfd:*'",
                    format!(
                        "path={} · anomaly_rowid={}",
                        text_or(b, "path", "-"),
                        scalar_or(b, "anomaly_rowid", "-")
                    ),
                    true,
                    text_or(b, "core", "-").to_owned(),
                ),
                term(
                    "B",
                    "동일 파드·프로세스 실행 신원 일치",
                    "matched process_key & start_ticks in pod",
                    format!(
                        "pid={} · process_key={}",
                        scalar_or(b, "pid", "-"),
                        text_or(b, "process_key", "-")
                    ),
                    passed,
                    scope_label(r, b),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "프로세스가 디스크 연결이 끊어진 실행 파일(`(deleted)` 또는 `memfd`)로 동작 중임을 커널 메모리에서 확인했습니다.".into(),
                terms,
            }
        }
        "T1078" | "T1078.001" if b["pattern"] == "typed_login_session" => {
            let terms = vec![
                term(
                    "A",
                    "Go 인증 상태 구조체 내 로그인 세션 복원",
                    "typed Go AuthHistoryState login session recorded",
                    format!(
                        "account={} (uid={}) · default_account={}",
                        text_or(b, "account", "-"),
                        scalar_or(b, "account_uid", "-"),
                        scalar_or(b, "default_account", "-")
                    ),
                    true,
                    format!(
                        "{} · {}",
                        text_or(b, "go_type", "-"),
                        address_or(b, "object_address", "-")
                    ),
                ),
                term(
                    "B",
                    "서비스·출발지 IP 및 세션 시각 귀속",
                    "non-empty service & source_ip & timestamp_ns in pod core",
                    format!(
                        "service={} · src_ip={} · ts={}",
                        text_or(b, "service", "-"),
                        text_or(b, "source_ip", "-"),
                        scalar_or(b, "timestamp_ns", "-")
                    ),
                    passed,
                    scope_label(r, b),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "프로세스 Go 인증 상태 구조체에서 실제 로그인 세션 계정·UID·출발지 IP를 복원했습니다.".into(),
                terms,
            }
        }
        "T1110" | "T1110.001" | "T1110.003" if b["pattern"] == "typed_password_history" => {
            let accts = join_str_array(&b["accounts"], ", ").unwrap_or_else(|| "-".into());
            let terms = vec![
                term(
                    "A",
                    "Go 인증 이력 구조체에서 반복 암호 실패 복원",
                    "typed Go AuthHistoryState failure count within time window",
                    format!(
                        "failed_events={} · distinct_passwords={} · accounts=[{accts}]",
                        scalar_or(b, "failed_events", "-"),
                        scalar_or(b, "distinct_passwords", "-")
                    ),
                    true,
                    format!(
                        "{} · {}",
                        text_or(b, "go_type", "-"),
                        address_or(b, "object_address", "-")
                    ),
                ),
                term(
                    "B",
                    "출발지·서비스·시간 창 조건 충족",
                    "same (source_ip, service) ∧ (last_ns - first_ns <= 300s)",
                    format!(
                        "service={} · src_ip={} · window={}..{}",
                        text_or(b, "service", "-"),
                        text_or(b, "source_ip", "-"),
                        scalar_or(b, "first_ns", "-"),
                        scalar_or(b, "last_ns", "-")
                    ),
                    passed,
                    scope_label(r, b),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "Go 인증 이력 구조체에서 동일 출발지·서비스에 대한 반복 암호 인증 실패 횟수와 계정/암호 분포를 복원했습니다.".into(),
                terms,
            }
        }
        "T1136" if b["pattern"] == "k8s_serviceaccount_memory_chain" => {
            let terms = vec![
                term(
                    "A",
                    "소스 파드 Go 메모리에서 ServiceAccount 생성(201) 복원",
                    "HTTP POST serviceaccounts -> 201 in source_pod core",
                    format!(
                        "sa={} · by={} · src_pod={}",
                        text_or(b, "service_account", "-"),
                        text_or(b, "source_account", "-"),
                        text_or(b, "source_pod_uid", "-")
                    ),
                    true,
                    format!(
                        "req={} · resp={}",
                        address_or(b, "request_address", "-"),
                        address_or(b, "response_address", "-")
                    ),
                ),
                term(
                    "B",
                    "후속 파드에서 생성된 계정 토큰 재사용",
                    "downstream_pod uses token linked to created service_account",
                    format!(
                        "downstream_pod={} · token_id={}",
                        text_or(b, "downstream_pod_uid", "-"),
                        text_or(b, "token_id", "-")
                    ),
                    passed,
                    format!(
                        "req={} → {}",
                        text_or(b, "source_request_id", "-"),
                        text_or(b, "new_account_request_id", "-")
                    ),
                ),
            ];
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "소스 파드 메모리에서 새 ServiceAccount 생성 요청과 HTTP 201 응답을 복원하고 후속 파드의 토큰 사용과 연결했습니다.".into(),
                terms,
            }
        }
        "T1078" | "T1078.003"
            if b["pattern"] == "unix_account_switch" || b["account_record"].is_object() =>
        {
            let mut terms = vec![
                term(
                    "A",
                    "`su` 부모 인자에서 목표 계정명 추출",
                    "parent ∈ {/usr/bin/su, /bin/su} ∧ parsed target account",
                    format!(
                        "account={} · parent_pid={}",
                        text_or(b, "account", "-"),
                        scalar_or(b, "parent_pid", "-")
                    ),
                    true,
                    text_or(b, "parent_process_key", "-").to_owned(),
                ),
                term(
                    "B",
                    "커널 자식 프로세스 UID/EUID 전환 확인",
                    "child.uid == child.euid ∧ child.uid != parent.euid",
                    format!(
                        "account_uid={} · gid={} · child={}",
                        scalar_or(b, "account_uid", "-"),
                        scalar_or(b, "account_gid", "-"),
                        text_or(b, "child_exe", "-")
                    ),
                    true,
                    text_or(b, "process_key", "-").to_owned(),
                ),
            ];
            if b["account_record"].is_object() {
                let v = &b["account_record"];
                terms.push(term(
                    "C",
                    "Core 내 /etc/passwd·shadow 계정 레코드 1:1 매칭",
                    "su Core account_record (name, uid, gid) == kernel child uid/gid",
                    format!(
                        "{} uid={} gid={}",
                        text_or(v, "account", "-"),
                        scalar_or(v, "uid", "-"),
                        scalar_or(v, "gid", "-")
                    ),
                    passed,
                    format!(
                        "{} · {}",
                        text_or(v, "core", "-"),
                        address_or(v, "core_address", "-")
                    ),
                ));
            }
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: "`su` 부모 프로세스 스택 인자와 메모리 계정 레코드(보유 시), 커널이 부여한 자식 프로세스의 실제/유효 UID를 연결했습니다.".into(),
                terms,
            }
        }
        _ if opt_text(&b["source"], "type") == Some("linux_audit") => {
            let event = text_or(b, "event", "-");
            let exe = text_or(b, "executable", "-");
            if b["pattern"] == "audited_service_probe" || b["events"].is_array() {
                let ep_list = b["events"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .take(4)
                            .map(|ev| {
                                format!(
                                    "{}({})",
                                    text_or(ev, "destination", "-"),
                                    scalar_or(ev, "connected", "-")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "-".into());
                let ev_count = b["events"].as_array().map(|a| a.len()).unwrap_or(0);
                let terms = vec![
                    term(
                        "A",
                        "감사 파일 내 SYSCALL(connect)+SOCKADDR 쌍",
                        "verified auditd file ∧ syscall connect + sockaddr",
                        format!(
                            "exe={exe} · pid={} · total_events={ev_count}",
                            scalar_or(b, "pid_at_event", "-")
                        ),
                        true,
                        src,
                    ),
                    term(
                        "B",
                        "60초 창 내 고유 목적지 3개 이상",
                        "distinct destination endpoints within 60s >= 3",
                        format!("events={ev_count} · sample=[{ep_list}]"),
                        true,
                        format!("auid={}", scalar_or(b, "login_uid", "-")),
                    ),
                    term(
                        "C",
                        "연결 성공과 거부 공존",
                        "any(connected==true) ∧ any(connected==false)",
                        format!(
                            "endpoints=[{ep_list}] · audit_session={}",
                            scalar_or(b, "audit_session", "-")
                        ),
                        passed,
                        format!("ses={}", scalar_or(b, "session", "-")),
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "Linux 감사 로그의 `connect()` 시스템 콜과 `SOCKADDR`을 사건 ID별로 결합해 60초 안에 여러 서비스 엔드포인트를 프로브한 사실을 확인했습니다.".into(),
                    terms,
                }
            } else if id == "T1485" {
                let terms = vec![
                    term(
                        "A",
                        "shred 실행 파일 및 openat(쓰기) 추적",
                        "exe ∈ {/usr/bin/shred, /bin/shred} ∧ writable FD",
                        format!(
                            "exe={exe} · pid={} · path={}",
                            scalar_or(b, "pid_at_event", "-"),
                            text_or(b, "path", "-")
                        ),
                        true,
                        src.clone(),
                    ),
                    term(
                        "B",
                        "파일 시작 위치(offset 0) 기록 확인",
                        "syscall=18 (pwrite64 a3=0) ∨ (syscall=1 write at offset 0)",
                        format!(
                            "syscall={} · write_offset={}",
                            scalar_or(b, "syscall", "-"),
                            scalar_or(b, "write_offset", "-")
                        ),
                        true,
                        format!("inode={}", scalar_or(b, "inode", "-")),
                    ),
                    term(
                        "C",
                        "0 초과 바이트 실제 기록 성공",
                        "success=yes ∧ return_value > 0",
                        format!(
                            "written={} B · auid={} · ses={}",
                            scalar_or(b, "return_value", "-"),
                            scalar_or(b, "login_uid", "-"),
                            scalar_or(b, "session", "-")
                        ),
                        passed,
                        src,
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "Linux 감사 기록의 사건 순서를 복원해 `shred`가 쓰기 모드로 연 파일의 시작 오프셋에 바이트를 덮어쓴 사실을 재구성했습니다.".into(),
                    terms,
                }
            } else if id == "T1685" {
                let extra_cfg = [
                    scalar(b, "enabled").map(|v| format!("audit_enabled={v}")),
                    scalar(b, "old").map(|v| format!("old={v}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
                let terms = vec![
                    term(
                        "A",
                        "감사 정책 변경(CONFIG_CHANGE) 성공",
                        "res == 1 ∧ valid login_uid (auid != MAX)",
                        format!(
                            "auid={} · ses={} · res={}",
                            scalar_or(b, "login_uid", "-"),
                            scalar_or(b, "session", "-"),
                            scalar_or(b, "result", "-")
                        ),
                        true,
                        src,
                    ),
                    term(
                        "B",
                        "규칙 삭제 또는 감사 비활성화 연산",
                        "op == 'remove_rule' ∨ (audit_enabled=='0' ∧ old∈{'1','2'})",
                        if extra_cfg.is_empty() {
                            format!("op={}", text_or(b, "operation", "-"))
                        } else {
                            format!("op={} · {extra_cfg}", text_or(b, "operation", "-"))
                        },
                        passed,
                        format!("event={event}"),
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "Linux `CONFIG_CHANGE` 감사 이벤트를 통해 인증된 세션이 감사 규칙 삭제 또는 감사 비활성화를 성공한 사실을 확인했습니다.".into(),
                    terms,
                }
            } else if b["reference_account"].is_string() {
                let terms = vec![
                    term(
                        "A",
                        "선행 성공 USER_LOGIN 계정 존재",
                        "earlier USER_LOGIN event with distinct exact name",
                        format!(
                            "ref={} ({})",
                            text_or(b, "reference_account", "-"),
                            text_or(b, "reference_event", "-")
                        ),
                        true,
                        format!("ref_offset={}", scalar_or(b, "reference_offset", "-")),
                    ),
                    term(
                        "B",
                        "유사 문자 폴딩(0↔o, 1/i↔l) 일치 ADD_USER",
                        "folded(new_acct) == folded(ref_acct) ∧ new_acct != ref_acct ∧ ordered later",
                        format!(
                            "new={} · event={} · auid={}",
                            text_or(b, "account", "-"),
                            event,
                            scalar_or(b, "login_uid", "-")
                        ),
                        passed,
                        src,
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "먼저 로그인한 계정과 문자 형태가 유사한 다른 계정이 같은 세션 이후에 생성된 감사 이벤트를 결합했습니다.".into(),
                    terms,
                }
            } else {
                let target = opt_text(b, "account")
                    .map(str::to_owned)
                    .or_else(|| opt_text(b, "path").map(str::to_owned))
                    .or_else(|| scalar(b, "account_uid").map(|u| format!("uid={u}")))
                    .unwrap_or_else(|| "-".into());
                let mut b_parts = vec![format!("target={target}")];
                if let Some(uid) = scalar(b, "login_uid") {
                    b_parts.push(format!("auid={uid}"));
                }
                if let Some(ses) = scalar(b, "session") {
                    b_parts.push(format!("ses={ses}"));
                }
                let mut c_parts = vec![format!("success={}", scalar_or(b, "success", "-"))];
                if let Some(ip) = opt_text(b, "remote_address") {
                    c_parts.push(format!("ip={ip}"));
                }
                if let Some(p) = opt_text(b, "path") {
                    c_parts.push(format!("path={p}"));
                }
                let terms = vec![
                    term(
                        "A",
                        "감사 파일 원문·시각·실행 주체",
                        "verified linux_audit source ∧ valid audit(sec.ms:seq) ∧ exe starts_with '/'",
                        format!("event={event} · exe={exe}"),
                        true,
                        src,
                    ),
                    term(
                        "B",
                        "대상 계정 또는 경로 식별",
                        "acct ∨ enriched \\x1d ID (when id=<uid>) ∨ valid inode>0 path",
                        b_parts.join(" · "),
                        true,
                        format!(
                            "type={}",
                            opt_text(b, "event_type")
                                .or_else(|| opt_text(b, "operation"))
                                .unwrap_or("audit")
                        ),
                    ),
                    term(
                        "C",
                        "기법별 필수 행위 성공 조건",
                        match id {
                            "T1133" => "USER_LOGIN ∧ exe=/usr/sbin/sshd ∧ success=true ∧ public_ipv4(remote_address)",
                            "T1136" | "T1136.001" => "ADD_USER ∧ success=true",
                            "T1098" => "USER_CHAUTHTOK ∧ success=true",
                            "T1543" => "audited_file_change on systemd unit dir (*.service)",
                            _ => "success=true ∧ required outcome matched",
                        },
                        c_parts.join(" · "),
                        passed,
                        scope_label(r, b),
                    ),
                ];
                DecisionFormula {
                    expression: expr_for(&terms),
                    passed,
                    analysis_summary: "Linux 감사 로그 원문과 enriched 사용자 식별 필드를 함께 해석해 실제 실행 계정·경로·성공 여부를 확정했습니다.".into(),
                    terms,
                }
            }
        }
        _ => {
            let mut summary_kv: Vec<String> = Vec::new();
            if let Some(obj) = b.as_object() {
                for (k, v) in obj {
                    if matches!(k.as_str(), "observed_behavior" | "source" | "pattern") {
                        continue;
                    }
                    if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                        summary_kv.push(format!("{k}={s}"));
                    } else if v.is_number() || v.is_boolean() {
                        summary_kv.push(format!("{k}={v}"));
                    }
                    if summary_kv.len() >= 4 {
                        break;
                    }
                }
            }
            let actual_summary = if summary_kv.is_empty() {
                format!("evidence_ids=[{}]", r.evidence_ids.join(", "))
            } else {
                summary_kv.join(" · ")
            };
            let terms = r
                .conditions
                .iter()
                .enumerate()
                .map(|(idx, c)| {
                    let var = match idx {
                        0 => "A",
                        1 => "B",
                        2 => "C",
                        3 => "D",
                        _ => "E",
                    };
                    term(
                        var,
                        "기법 검증 조건",
                        c.label,
                        format!(
                            "{} ({actual_summary})",
                            if c.met { "met=true" } else { "met=false" }
                        ),
                        c.met,
                        src.clone(),
                    )
                })
                .collect::<Vec<_>>();
            DecisionFormula {
                expression: expr_for(&terms),
                passed,
                analysis_summary: r.behavior.clone(),
                terms,
            }
        }
    }
}

pub fn template_formula(id: &str) -> DecisionFormula {
    let reqs = attack::requirements(id);
    if reqs.is_empty() {
        return DecisionFormula {
            expression: "—".into(),
            passed: false,
            analysis_summary: "이 기법은 공식 Containers Matrix v20에 포함되어 있으나 rrudrok의 현재 메모리 판정 규칙 범위 밖입니다.".into(),
            terms: vec![],
        };
    }
    let vars = ["A", "B", "C", "D", "E"];
    let terms: Vec<_> = reqs
        .iter()
        .enumerate()
        .map(|(i, (code, ko))| FormulaTerm {
            var: vars.get(i).copied().unwrap_or("X"),
            title: match *code {
                "producer" => "출처·노드 귀속 확인",
                "actor" => "실행 주체·대상 식별",
                _ => "핵심 행위 조건",
            },
            rule: ko,
            actual: "현재 범위에서 이 조건을 충족한 관측값 없음".into(),
            met: false,
            source: "선택 범위 내 미검출".into(),
        })
        .collect();
    DecisionFormula {
        expression: expr_for(&terms),
        passed: false,
        analysis_summary: "아래 논리식의 모든 변수가 동일 수집본의 메모리/커널/감사 기록에서 동시에 충족될 때만 점등됩니다.".into(),
        terms,
    }
}

pub fn describe(r: &AttackMapping) -> String {
    if let Some(s) = r
        .basis
        .as_ref()
        .and_then(|b| opt_text(b, "observed_behavior"))
    {
        return s.into();
    }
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
    if let Some(b) = &r.basis {
        match opt_text(b, "pattern") {
            Some("go_client_response") => {
                return "클라이언트가 받은 응답까지 확인했습니다. 이 결과에 연결된 API 서버의 별도 기록은 없습니다.";
            }
            Some("unlinked_log_fd") => {
                return "열려 있는 로그에서 이름 연결이 사라진 상태입니다. 삭제한 계정이나 이유는 확인되지 않았습니다.";
            }
            Some("cross_service_token_use") => {
                return "같은 토큰이 두 서비스에서 이어집니다. 위임받은 사용인지 판단하려면 운영 기록이 필요합니다.";
            }
            _ => {}
        }
        if b["deletion_complete"] == true && r.technique.id == "T1490" {
            return "복구에 쓰던 Kubernetes 객체의 삭제를 확인했습니다. 저장 장치에 남은 사본까지 지워졌는지는 확인되지 않았습니다.";
        }
    }
    if r.basis
        .as_ref()
        .is_some_and(|b| b["observed_behavior"].is_string())
    {
        return "메모리와 감사 기록에 남은 사실만 표시합니다. 실제 공격 의도와 승인 여부는 운영 기록과 함께 확인해야 합니다.";
    }
    match r.technique.id {
        "T1613" => "조회 목적과 응답 데이터를 이후에 어떻게 썼는지는 알 수 없습니다.",
        "T1610" => "파드를 생성한 계정과 실행 중인 프로세스를 확인했습니다. 배포 목적과 승인 여부는 운영 기록이 필요합니다.",
        "T1053.007" => "소유 관계를 확인했습니다. 예약 작업을 등록한 사람과 명령의 종료 결과는 알 수 없습니다.",
        "T1612" => "빌드 요청자의 신원과 빌드 목적은 이 저널에 남지 않았습니다.",
        _ => "실행 목적과 명령이 끝난 결과는 별도의 기록이 필요합니다.",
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
                    text_or(item, "input_id", "-"),
                    address_or(item, "address", "-"),
                    scalar_or(item, "length", "-"),
                    text_or(item, "kind", "-")
                ),
            });
        }
    }
    out
}
