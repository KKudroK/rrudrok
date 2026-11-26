use rrudrok_storage::attack::{self, AttackMapping, MappingStatus};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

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
    pub var: String,
    pub title: String,
    pub condition: &'static str,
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

fn is_address_key(key: &str) -> bool {
    matches!(
        key,
        "address"
            | "request_address"
            | "response_address"
            | "object_address"
            | "core_address"
            | "tls_state_address"
            | "sock_address"
            | "file_address"
            | "host_mount_namespace"
            | "parent_mount_namespace"
            | "mnt"
            | "dentry"
            | "inode_address"
    )
}

fn format_scalar_value(key: &str, val: &Value) -> Option<String> {
    if val.is_null() {
        return None;
    }
    if let Some(s) = val.as_str() {
        return (!s.is_empty()).then(|| s.to_owned());
    }
    if let Some(n) = val.as_u64() {
        return Some(if is_address_key(key) {
            format!("{n:#x}")
        } else {
            n.to_string()
        });
    }
    if let Some(n) = val.as_i64() {
        return Some(n.to_string());
    }
    if let Some(b) = val.as_bool() {
        return Some(b.to_string());
    }
    None
}

fn push_kv(parts: &mut Vec<String>, key: &str, val: &Value) {
    if let Some(s) = format_scalar_value(key, val) {
        parts.push(format!("{key}={s}"));
    }
}

fn format_source_ref(src: &Value) -> String {
    if let Some(s) = src.as_str().filter(|s| !s.is_empty()) {
        return format!("source={s}");
    }
    let Some(obj) = src.as_object() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for key in ["type", "file_id", "offset", "path", "inode_address"] {
        if let Some(val) = obj.get(key) {
            push_kv(&mut parts, key, val);
        }
    }
    parts.join(" · ")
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
    if let Some(inode) = address(v, "inode_address").or_else(|| scalar(v, "inode")) {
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

fn format_object_ref(obj: &Value) -> Option<String> {
    let m = obj.as_object()?;
    let res = m.get("resource").and_then(Value::as_str).unwrap_or("");
    let sub = m
        .get("subresource")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let ns = m
        .get("namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let name = m
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let mut target = match (ns, name) {
        (Some(ns), Some(name)) => format!("{res} {ns}/{name}"),
        (Some(ns), None) => format!("{res} {ns}"),
        (None, Some(name)) => format!("{res} {name}"),
        (None, None) => res.to_owned(),
    };
    if let Some(sub) = sub {
        if !target.is_empty() {
            target.push('/');
        }
        target.push_str(sub);
    }
    (!target.is_empty()).then_some(target)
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

fn k8s_target(b: &Value) -> String {
    format_object_ref(&b["object"]).unwrap_or_else(|| {
        let ns = opt_text(b, "namespace");
        let name = opt_text(b, "object_name");
        let res = opt_text(b, "resource").unwrap_or("resource");
        match (ns, name) {
            (Some(ns), Some(name)) => format!("{res} {ns}/{name}"),
            (None, Some(name)) => format!("{res} {name}"),
            _ => res.to_owned(),
        }
    })
}

fn variable(i: usize) -> String {
    if i < 26 {
        char::from(b'A' + i as u8).to_string()
    } else {
        format!("C{}", i + 1)
    }
}

fn expr_for(terms: &[FormulaTerm]) -> String {
    if terms.is_empty() {
        "—".into()
    } else {
        terms
            .iter()
            .map(|t| t.var.as_str())
            .collect::<Vec<_>>()
            .join(" ∧ ")
    }
}

fn condition_title(condition: &str) -> &'static str {
    match condition {
        "producer" => "원본 기록 출처·위치",
        "actor" => "수행 주체·대상 객체",
        "action" => "기법별 완료 연산 조건",
        "captured_task" => "커널 프로세스·Core 실행 주체",
        "same_boot" => "동일 노드·부팅 확인",
        "journal_event" => "저널 빌드 완료 위치",
        "image_identity" => "빌드 결과 이미지 해시",
        "owner_links" => "소유 계보 연결 구조",
        "distinct_objects" => "각 객체 고유 번호 구분",
        "captured_pod" => "분석 파드 UID 일치",
        "capture_identity" => "수집 부팅·분석 번호 일치",
        "go_objects" => "Go 요청·응답 메모리 주소",
        "pod_identity" => "파드 UID·이름 식별 일치",
        "request_identity" => "요청 고유 번호 교차 일치",
        "successful_list" => "목록 조회 경로·HTTP 200",
        "created_pod" => "API 서버 파드 생성 완료",
        "workload_task" => "수집된 워크로드 Core 일치",
        "scheduler_origin" => "예약 실행 출처·부팅 확인",
        "dispatched" => "전달 명령 또는 자식 프로세스",
        "bound_token_cross_pod" => "타 파드 발급 토큰 재사용",
        "cross_service_token_use" => "타 파드 토큰 전달·수신 일치",
        "cross_service_credential_reuse" => "유출 자격 다중 서비스 제출",
        "credential_response" => "무인증 자격 응답 복원",
        "init_identity_mismatch" => "초기화 프로그램 경로 사칭",
        "process_identity_mismatch" => "시스템 프로그램 이름·경로 위장",
        "host_root_transition_kernel_child" => "호스트 루트 실행 커널 자식",
        "host_root_transition" => "호스트 마운트·루트 탈출 전환",
        "listener_request_drop" => "SYN 대기열 포화·요청 폐기",
        "kernel_credential_corruption" => "커널 권한 변조 경보·euid=0",
        "container_cron_dispatch" => "컨테이너 cron 자식 실행",
        "shell_dispatch" => "인라인 셸 자식 프로세스 실행",
        "unix_account_switch" => "UNIX 계정 전환 및 UID 변경",
        "provided_bandwidth" => "대역폭 제공 완료 세션·트래픽",
        "typed_login_session" => "Go 로그인 성공·활성 세션 연결",
        "typed_password_history" => "Go 인증 이력 반복 실패 패턴",
        "unlinked_log_fd" => "연결 삭제된 열린 로그·감사 파일",
        "unlinked_active_executable" => "삭제·메모리 전용 실행 이미지",
        "go_client_response" => "Go 클라이언트 HTTP 200 응답",
        "credential_in_error" => "Go 오류 문자열 환경변수 자격 노출",
        "open_credential_file" => "열린 파일·프로세스 메모리 자격 일치",
        "public_file_disclosure" => "외부 요청 시스템 파일 바이트 노출",
        "accepted_mining_share" => "커널 소켓 채굴 작업·수락 왕복",
        _ => "검사 항목 조건",
    }
}

fn condition_rule(tech_id: &str, condition: &str, b: &Value) -> &'static str {
    let src_type = opt_text(&b["source"], "type");
    match condition {
        "producer" => {
            if b["local_build_event"].is_object() {
                "source == \"podman_journal\" ∧ boot_id == capture_boot ∧ entry_offset >= 0"
            } else if src_type == Some("apiserver_audit") {
                "source.type == \"apiserver_audit\" ∧ file_id != \"\" ∧ source.offset >= 0 ∧ uuid(audit_id) ∧ time != \"\""
            } else if src_type == Some("linux_audit") {
                "source.type == \"linux_audit\" ∧ file_id != \"\" ∧ source.offset >= 0"
            } else if b["source"] == "local_sflow_agent" {
                "source == \"local_sflow_agent\" ∧ boot_id == capture_boot ∧ first_packet != last_packet"
            } else if b["terminal_source"].is_object() {
                "source.type == \"podman_journal\" ∧ terminal_source.type == \"linux_audit\" ∧ boot_id == capture_boot"
            } else if b["blob"].is_object() {
                "source.type == \"registry_access\" ∧ blob.type == \"registry_blob\" ∧ repository_link.type == \"registry_revision\""
            } else if b["pattern"] == "k8s_serviceaccount_memory_chain"
                || tech_id == "T1136" && b.get("source_request_id").is_some()
            {
                "api_usage.source == \"go_typed_request\" ∧ source_request_id != \"\" ∧ token_id != \"\" ∧ new_account_request_id != \"\""
            } else {
                "source.type ∈ {apiserver_audit, linux_audit, podman_journal, registry_access, local_sflow_agent} ∧ file_id != \"\""
            }
        }
        "actor" => {
            if tech_id == "T1069" {
                "authenticated_user != \"\" ∧ !(effective_user == authenticated_user ∧ authenticated_user ∈ {system:apiserver, system:k3s-supervisor, system:kube-controller-manager, system:kube-scheduler})"
            } else if tech_id == "T1136"
                && (b["pattern"] == "k8s_serviceaccount_memory_chain"
                    || b.get("source_pod_uid").is_some())
            {
                "source_pod_uid != \"\" ∧ downstream_pod_uid != \"\" ∧ source_pod_uid != downstream_pod_uid ∧ service_account != \"\""
            } else if tech_id == "T1136" && (src_type == Some("apiserver_audit") || b.is_null()) {
                "uuid(object_uid) ∧ object_name != \"\" ∧ !(authenticated_user == \"system:serviceaccount:kube-system:service-account-controller\" ∧ object_name == \"default\")"
            } else if src_type == Some("apiserver_audit") {
                "authenticated_user != \"\" ∧ object.resource == resource ∧ object.subresource == subresource ∧ operation_path(request_path, verb) == true"
            } else if src_type == Some("linux_audit") {
                "event != \"\" ∧ executable != \"\" ∧ (account != \"\" ∨ account_uid < u32::MAX ∨ pid_at_event != \"\")"
            } else if b["source"] == "local_sflow_agent" {
                "boot_id == capture_boot ∧ sources >= 16"
            } else {
                "actor_identity != \"\" ∧ target_object != \"\""
            }
        }
        "action" => match tech_id {
            "T1069" => {
                "group == \"rbac.authorization.k8s.io\" ∧ resource ∈ {roles, clusterroles, rolebindings, clusterrolebindings} ∧ verb ∈ {get, list} ∧ response_code == 200"
            }
            "T1098.006" => {
                "group == \"rbac.authorization.k8s.io\" ∧ resource ∈ {rolebindings, clusterrolebindings} ∧ verb == \"create\" ∧ response_code == 201 ∧ role_ref.kind ∈ {Role, ClusterRole} ∧ len(subjects) >= 1"
            }
            "T1098" => {
                if src_type == Some("linux_audit") {
                    "source.type == \"linux_audit\" ∧ event_type == \"USER_CHAUTHTOK\" ∧ success == true"
                } else {
                    "(resource ∈ {rolebindings, clusterrolebindings} ∧ verb == \"create\" ∧ response_code == 201 ∧ len(subjects) >= 1) ∨ (event_type == \"USER_CHAUTHTOK\" ∧ success == true)"
                }
            }
            "T1136" => {
                if b["pattern"] == "k8s_serviceaccount_memory_chain" {
                    "source_method == \"POST\" ∧ response_status == 201 ∧ token.bound_pod_uid == downstream_pod_uid"
                } else if src_type == Some("linux_audit") {
                    "source.type == \"linux_audit\" ∧ event_type == \"ADD_USER\" ∧ success == true"
                } else {
                    "(resource == \"serviceaccounts\" ∧ verb == \"create\" ∧ response_code == 201) ∨ (event_type == \"ADD_USER\" ∧ success == true)"
                }
            }
            "T1136.001" => "source.type == \"linux_audit\" ∧ event_type == \"ADD_USER\" ∧ success == true",
            "T1059" | "T1059.013" | "T1609" => {
                "resource == \"pods\" ∧ subresource == \"exec\" ∧ verb ∈ {get, create} ∧ response_code == 101 ∧ command_present == true ∧ exec_command[0] != \"\""
            }
            "T1078" => {
                if src_type == Some("linux_audit") {
                    "executable == \"/usr/sbin/sshd\" ∧ event_type == \"USER_LOGIN\" ∧ success == true ∧ public_ipv4(remote_address) == true"
                } else {
                    "(subresource == \"exec\" ∧ response_code == 101 ∧ authenticated_user ∈ system:serviceaccount:* ∧ effective_user == authenticated_user ∧ uuid(bound_pod_uid)) ∨ (event_type == \"USER_LOGIN\" ∧ success == true)"
                }
            }
            "T1078.001" => {
                "subresource == \"exec\" ∧ response_code == 101 ∧ authenticated_user == \"system:serviceaccount:<ns>:default\" ∧ effective_user == authenticated_user ∧ uuid(bound_pod_uid)"
            }
            "T1078.003" => {
                "source.type == \"linux_audit\" ∧ event_type == \"USER_AUTH\" ∧ local_unix_auth == true ∧ success == true"
            }
            "T1053.007" | "T1053" => {
                "group == \"batch\" ∧ resource == \"cronjobs\" ∧ verb == \"create\" ∧ response_code == 201 ∧ scheduled_template == true"
            }
            "T1543.005" => {
                "group == \"apps\" ∧ resource == \"daemonsets\" ∧ verb == \"create\" ∧ response_code == 201 ∧ workload_template == true"
            }
            "T1543" => {
                if src_type == Some("linux_audit") {
                    "operation ∈ {created, wrote, renamed into place} ∧ path ∈ /etc|lib|run/systemd/system/*.service ∧ inode > 0"
                } else {
                    "(group == \"apps\" ∧ resource == \"daemonsets\" ∧ verb == \"create\" ∧ response_code == 201) ∨ (path ∈ systemd_unit_dirs ∧ inode > 0)"
                }
            }
            "T1552.007" | "T1552" => {
                "resource == \"secrets\" ∧ verb ∈ {get, list} ∧ response_code == 200 ∧ credential_field_returned == true"
            }
            "T1552.001" => "inode == source.inode_address ∧ core_address != \"\" ∧ credential_id != \"\"",
            "T1070" => {
                "group ∈ {\"\", \"events.k8s.io\"} ∧ resource == \"events\" ∧ verb == \"delete\" ∧ response_code == 200 ∧ deletion_complete == true"
            }
            "T1490" => {
                "group == \"snapshot.storage.k8s.io\" ∧ resource ∈ {volumesnapshots, volumesnapshotcontents} ∧ verb == \"delete\" ∧ response_code == 200 ∧ deletion_complete == true"
            }
            "T1046" => {
                "distinct(events.destination) >= 3 ∧ any(events.connected == true) ∧ any(events.connected == false)"
            }
            "T1685" => {
                "result == 1 ∧ (operation == \"remove_rule\" ∨ (enabled == \"0\" ∧ old ∈ {\"1\", \"2\"}))"
            }
            "T1485" => {
                "executable ∈ {/usr/bin/shred, /bin/shred} ∧ operation == \"wrote\" ∧ syscall ∈ {1, 18} ∧ write_offset == 0 ∧ return_value > 0 ∧ inode > 0"
            }
            "T1110" => "remote_address != \"\" ∧ distinct(events.id) >= 3",
            "T1110.001" => "distinct(account_passwords) >= 3 ∧ authenticated == false",
            "T1110.003" => "distinct(accounts_for_password) >= 3 ∧ authenticated == false",
            "T1110.004" => "exported_pairs >= 2 ∧ matching_pairs >= 2 ∧ response.authenticated == true",
            "T1036" | "T1036.010" => {
                "account != reference_account ∧ event != \"\" ∧ reference_event != \"\" ∧ reference_offset >= 0"
            }
            "T1036.005" => "spoofed_comm == true ∧ exe_path != advertised_path",
            "T1133" => {
                "executable == \"/usr/sbin/sshd\" ∧ event_type == \"USER_LOGIN\" ∧ success == true ∧ public_ipv4(remote_address) == true"
            }
            "T1498" => "boot_id == capture_boot ∧ sources >= 16 ∧ discarded > 0 ∧ first_packet != last_packet",
            "T1525" => {
                "status == 201 ∧ digest ∈ analyst_indicators ∧ uuid(registry_pod) ∧ uuid(request_id)"
            }
            "T1204" | "T1204.003" => {
                "digest ∈ analyst_indicators ∧ image.digest == digest ∧ len(container_id) == 64 ∧ login_uid >= 0"
            }
            _ => "operation_completed == true ∧ criteria_matched == true",
        },
        "captured_task" => {
            "boot_id == capture_boot ∧ match_status == \"matched\" ∧ cgroup_pod_uid == task.pod_uid ∧ core_input_id == \"core:\" + target_id ∧ starttime_ticks > 0"
        }
        "same_boot" => {
            "source == \"podman_journal\" ∧ local_build_event.boot_id == capture_boot"
        }
        "journal_event" => {
            "source == \"podman_journal\" ∧ file_id != \"\" ∧ entry_offset >= 0 ∧ realtime_usec >= 0"
        }
        "image_identity" => {
            "valid_sha256(local_build_event.config_digest) == true"
        }
        "owner_links" => {
            "source == \"metadata.ownerReferences\" ∧ kinds == [Pod, Job, CronJob] ∧ same_namespace == true"
        }
        "distinct_objects" => "count_distinct([Pod.uid, Job.uid, CronJob.uid]) == 3",
        "captured_pod" => "owner_chain[0].uid == chain.dst_pod_uid ∧ owner_chain[0].uid == pod_uid",
        "capture_identity" => "boot_id == capture_boot ∧ capture_id == run_id",
        "go_objects" => {
            "source == \"go_response_and_apiserver_audit\" ∧ request_address > 0 ∧ response_address > 0 ∧ all(evidence.input_id == core ∧ length > 0)"
        }
        "pod_identity" => {
            if tech_id == "T1610" {
                "object_uid == workload_task.pod_uid ∧ object_name == workload_task.pod_name ∧ namespace == workload_task.namespace"
            } else {
                "pod_uid == chain.dst_pod_uid ∧ pod_uid == audit.bound_pod_uid"
            }
        }
        "request_identity" => {
            "audit.source.type == \"apiserver_audit\" ∧ audit.source.offset >= 0 ∧ response_audit_id == audit.audit_id"
        }
        "successful_list" => {
            "method == \"GET\" ∧ response_status == 200 ∧ audit.verb == \"list\" ∧ audit.response_code == 200 ∧ path(url) == audit.request_uri"
        }
        "created_pod" => {
            "source.type == \"apiserver_audit\" ∧ verb == \"create\" ∧ response_code == 201 ∧ request_uri == \"/api/v1/namespaces/<ns>/pods\" ∧ uuid(audit_id)"
        }
        "workload_task" => {
            "host_pid != pause_pid ∧ match_status == \"matched\" ∧ cgroup_pod_uid == object_uid ∧ container_id != \"\""
        }
        "scheduler_origin" => {
            "(source.type == \"cron_journal\" ∧ boot_id == capture_boot ∧ source.offset >= 0) ∨ (source == \"kernel_parent\" ∧ parent_process_key != process_key)"
        }
        "dispatched" => {
            "(command != \"\" ∧ user != \"\" ∧ any(offset_and_realtime_usec.offset == source.offset)) ∨ (process_key != \"\")"
        }
        "bound_token_cross_pod" => {
            "token.claims.bound_pod_uid != task.pod_uid ∧ audit.bound_pod_uid == token.claims.bound_pod_uid ∧ audit.audit_id == response_audit_id ∧ response_status == 200"
        }
        "cross_service_token_use" => {
            "origin_pod != target_pod ∧ request.bearer_token ∈ issuer.tokens ∧ target.stored_token == origin.stored_token ∧ response_status ∈ 200..299"
        }
        "cross_service_credential_reuse" => {
            "len(exported_pairs) >= 2 ∧ matching_pairs >= 2 ∧ response.authenticated == true ∧ response.username ∈ submitted_users"
        }
        "credential_response" => {
            "request.has_credentials == false ∧ status == 200 ∧ client_wire.raw == server_wire.raw ∧ credential_fields_present(body) == true"
        }
        "init_identity_mismatch" => {
            "argv[0] == init_exe_path ∧ comm == \"systemd\" ∧ spoofed_comm == true ∧ !exe_path.ends_with(\"/systemd\")"
        }
        "process_identity_mismatch" => {
            "spoofed_comm == true ∧ comm != exe_base ∧ system_or_kthread_claim == true ∧ wrapper_excluded == true"
        }
        "host_root_transition_kernel_child" => {
            "parent.mnt_ns != host.mnt_ns ∧ child.ppid == parent.pid ∧ child.mnt_ns == host.mnt_ns ∧ child.root == host.root"
        }
        "host_root_transition" => {
            "parent.container_id == child.container_id ∧ parent.root != host.root ∧ child.mnt_ns == host.mnt_ns ∧ child.root == host.root"
        }
        "listener_request_drop" => {
            "printk_syn_flood == true ∧ tcp_listen_socket_holders == 1 ∧ kernel_time_ns >= task_start_ns"
        }
        "kernel_credential_corruption" => {
            "lkrg_euid_corruption == true ∧ actual_euid == 0 ∧ expected_euid > 0 ∧ kernel_time_ns >= task_start_ns"
        }
        "container_cron_dispatch" => {
            "parent.container_id == child.container_id ∧ parent.exe ∈ cron_bins ∧ child.exe != parent.exe ∧ parent.start <= child.start"
        }
        "shell_dispatch" => {
            "parent.container_id == child.container_id ∧ parent.exe ∈ shells ∧ \"-c\" ∈ parent.argv ∧ cmd != \"\" ∧ child.exe != \"\""
        }
        "unix_account_switch" => {
            "parent.exe ∈ {/usr/bin/su, /bin/su} ∧ child.uid == child.euid ∧ child.euid != parent.euid"
        }
        "provided_bandwidth" => {
            "Direction == \"Provided\" ∧ Status == \"Completed\" ∧ ProviderID != ConsumerID ∧ BytesSent > 0 ∧ BytesReceived > 0"
        }
        "typed_login_session" => {
            "attempt.authenticated == true ∧ session.uid == account.uid ∧ session.source_ip == attempt.source_ip"
        }
        "typed_password_history" => match tech_id {
            "T1110.001" => "window <= 300s ∧ distinct_passwords(same_account) >= 3 ∧ authenticated == false",
            "T1110.003" => "window <= 300s ∧ distinct_accounts(same_password) >= 3 ∧ authenticated == false",
            _ => "window <= 300s ∧ failed_events(same_ip, same_service) >= 3",
        },
        "unlinked_log_fd" => "kernel_fd.unlinked == true ∧ fd_process_key == task.key ∧ inode_address != \"\"",
        "unlinked_active_executable" => {
            "kernel_code_anomaly.kind == \"UNLINKED_EXEC_ACTIVE\" ∧ host_pid == task.pid ∧ backing_path != \"\""
        }
        "go_client_response" => match tech_id {
            "T1069" => {
                "method == \"GET\" ∧ response_status == 200 ∧ group == \"rbac.authorization.k8s.io\" ∧ uuid(response_audit_id)"
            }
            _ => {
                "method == \"GET\" ∧ response_status == 200 ∧ target_resource == \"list\" ∧ uuid(response_audit_id)"
            }
        },
        "credential_in_error" => {
            "secret_sighting.location == \"core_environ\" ∧ errorString.s == key + \"=\" + raw_value ∧ len(raw_value) >= 8"
        }
        "open_credential_file" => {
            "source.type == \"kernel_file_cache\" ∧ inode == source.inode_address ∧ core_address != \"\" ∧ credential_id != \"\""
        }
        "public_file_disclosure" => {
            "source.type == \"modsecurity_transaction\" ∧ status == 200 ∧ response_length >= 32 ∧ fd_inode == disclosed_inode"
        }
        "accepted_mining_share" => {
            "source == \"kernel_socket_queues\" ∧ job_skb != \"\" ∧ submit_skb != \"\" ∧ reply_skb != \"\" ∧ request_id > 0"
        }
        _ => "criteria_matched == true",
    }
}

fn push_string_list(parts: &mut Vec<String>, key: &str, v: &Value) {
    if let Some(arr) = v.as_array() {
        let items: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
        if !items.is_empty() {
            parts.push(format!("{key}=[{}]", items.join(", ")));
        }
    }
}

fn condition_actual(condition: &str, boot_id: Option<&str>, b: &Value) -> String {
    let mut parts = Vec::new();
    match condition {
        "producer" => {
            if let Some(ev) = b.pointer("/local_build_event").filter(|v| v.is_object()) {
                if let Some(src) = b.get("source").and_then(Value::as_str) {
                    parts.push(format!("source={src}"));
                }
                for key in ["file_id", "entry_offset", "realtime_usec", "boot_id"] {
                    if let Some(v) = ev.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
            } else {
                let s = format_source_ref(&b["source"]);
                if !s.is_empty() {
                    parts.push(s);
                }
                let ts = format_source_ref(&b["terminal_source"]);
                if !ts.is_empty() {
                    parts.push(format!("terminal_({ts})"));
                }
                if let Some(blob) = b["blob"].as_object() {
                    if let Some(fid) = blob.get("file_id").and_then(Value::as_str) {
                        parts.push(format!("blob_file_id={fid}"));
                    }
                }
                if let Some(rev) = b["repository_link"].as_object() {
                    if let Some(fid) = rev.get("file_id").and_then(Value::as_str) {
                        parts.push(format!("revision_file_id={fid}"));
                    }
                }
                for key in [
                    "audit_id",
                    "event",
                    "time",
                    "time_seconds",
                    "time_us",
                    "boot_id",
                    "socket",
                    "fd",
                    "first_packet",
                    "last_packet",
                    "source_request_id",
                    "token_id",
                    "new_account_request_id",
                ] {
                    if let Some(v) = b.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
                if !b.get("boot_id").is_some_and(|v| !v.is_null()) {
                    if let Some(bid) = boot_id.filter(|s| !s.is_empty()) {
                        parts.push(format!("boot_id={bid}"));
                    }
                }
            }
        }
        "actor" => {
            if let Some(user) = opt_text(b, "authenticated_user") {
                parts.push(format!("actor={user}"));
            }
            if let Some(sa) = opt_text(b, "source_account") {
                parts.push(format!("source_account={sa}"));
            }
            if let Some(eff) = opt_text(b, "effective_user") {
                if opt_text(b, "authenticated_user") != Some(eff) {
                    parts.push(format!("effective_user={eff}"));
                }
            }
            if let Some(target) = format_object_ref(&b["object"]) {
                parts.push(format!("target={target}"));
            }
            for key in [
                "object_uid",
                "bound_pod_uid",
                "source_pod_uid",
                "downstream_pod_uid",
                "service_account",
                "account",
                "account_uid",
                "reference_account",
                "executable",
                "pid_at_event",
                "ppid_at_event",
                "login_uid",
                "session",
                "euid",
                "uid",
                "remote_address",
                "agent",
                "interface",
                "destination",
                "registry_pod",
                "process_key",
                "container_id",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
        }
        "action" => {
            for key in [
                "verb",
                "request_path",
                "response_code",
                "status",
                "command_present",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            if let Some(arr) = b["exec_command"].as_array() {
                let cmds: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| {
                        if s.is_empty() {
                            "\"\"".to_owned()
                        } else {
                            s.to_owned()
                        }
                    })
                    .collect();
                if !cmds.is_empty() {
                    parts.push(format!("exec_command={}", cmds.join(" ")));
                }
            }
            if let Some(role) = b["role_ref"].as_object() {
                let kind = role.get("kind").and_then(Value::as_str).unwrap_or("");
                let name = role.get("name").and_then(Value::as_str).unwrap_or("");
                if !kind.is_empty() || !name.is_empty() {
                    parts.push(format!("role_ref={kind}:{name}"));
                }
            }
            if let Some(subjs) = b["subjects"].as_array() {
                let list: Vec<String> = subjs
                    .iter()
                    .filter_map(|s| {
                        let k = s.get("kind").and_then(Value::as_str)?;
                        let n = s.get("name").and_then(Value::as_str)?;
                        let ns = s.get("namespace").and_then(Value::as_str);
                        Some(match ns {
                            Some(ns) if !ns.is_empty() => format!("{k}:{ns}/{n}"),
                            _ => format!("{k}:{n}"),
                        })
                    })
                    .collect();
                if !list.is_empty() {
                    parts.push(format!("subjects=[{}]", list.join(", ")));
                }
            }
            for key in [
                "workload_template",
                "scheduled_template",
                "deletion_complete",
                "credential_field_returned",
                "secret_data_returned",
                "event_type",
                "success",
                "local_unix_auth",
                "password_method",
                "operation",
                "enabled",
                "old",
                "result",
                "syscall",
                "write_offset",
                "return_value",
                "inode",
                "path",
                "device",
                "reference_event",
                "reference_offset",
                "sources",
                "interval_ms",
                "input_bytes",
                "discarded",
                "image",
                "digest",
                "repository",
                "request_id",
                "request_address",
                "response_address",
                "host",
                "account_count",
                "event_count",
                "first_second",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            if let Some(ev) = b["events"].as_array() {
                let ok = ev.iter().filter(|e| e["connected"] == true).count();
                let refused = ev.iter().filter(|e| e["connected"] == false).count();
                let dsts: Vec<&str> = ev
                    .iter()
                    .filter_map(|e| e["destination"].as_str())
                    .take(4)
                    .collect();
                if ok + refused > 0 {
                    parts.push(format!(
                        "events={}건 (connected={ok}, refused={refused}) [{}]",
                        ev.len(),
                        dsts.join(", ")
                    ));
                } else {
                    let ids: Vec<&str> = ev.iter().filter_map(|e| e["id"].as_str()).collect();
                    if !ids.is_empty() {
                        parts.push(format!("events={}건 [{}]", ids.len(), ids.join(", ")));
                    }
                }
            }
        }
        "captured_task" => {
            if let Some(bid) = opt_text(b, "boot_id").or(boot_id.filter(|s| !s.is_empty())) {
                parts.push(format!("boot_id={bid}"));
            }
            for key in [
                "process_key",
                "pid",
                "start_ticks",
                "pod_uid",
                "container_id",
                "core",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
        }
        "same_boot" => {
            if let Some(ev) = b.pointer("/local_build_event").filter(|v| v.is_object()) {
                if let Some(v) = ev.get("boot_id") {
                    push_kv(&mut parts, "boot_id", v);
                }
            }
            if let Some(v) = b.get("boot_id") {
                push_kv(&mut parts, "boot_id", v);
            }
            if parts.is_empty() {
                if let Some(bid) = boot_id.filter(|s| !s.is_empty()) {
                    parts.push(format!("boot_id={bid}"));
                }
            }
        }
        "journal_event" => {
            let s = format_source_ref(&b["source"]);
            if !s.is_empty() {
                parts.push(s);
            }
            if let Some(ev) = b.pointer("/local_build_event").filter(|v| v.is_object()) {
                for key in ["file_id", "entry_offset", "realtime_usec"] {
                    if let Some(v) = ev.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
            }
        }
        "image_identity" => {
            if let Some(v) = b.pointer("/local_build_event/config_digest") {
                push_kv(&mut parts, "config_digest", v);
            }
            if let Some(v) = b.pointer("/runtime_image/digest") {
                push_kv(&mut parts, "runtime_image_digest", v);
            }
            if let Some(v) = b.pointer("/runtime_image/digest_kind") {
                push_kv(&mut parts, "digest_kind", v);
            }
        }
        "owner_links" => {
            let s = format_source_ref(&b["source"]);
            if !s.is_empty() {
                parts.push(s);
            }
            if let Some(chain) = b["pod_to_controller"].as_array() {
                let nodes: Vec<String> = chain
                    .iter()
                    .filter_map(|o| {
                        let k = o.get("kind").and_then(Value::as_str)?;
                        let n = o.get("name").and_then(Value::as_str)?;
                        let ns = o.get("namespace").and_then(Value::as_str).unwrap_or("");
                        Some(if ns.is_empty() {
                            format!("{k}:{n}")
                        } else {
                            format!("{k}:{ns}/{n}")
                        })
                    })
                    .collect();
                if !nodes.is_empty() {
                    parts.push(format!("chain={}", nodes.join(" -> ")));
                }
            } else {
                for key in ["controller_kind", "controller_namespace", "controller_name"] {
                    if let Some(v) = b.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
            }
        }
        "distinct_objects" => {
            if let Some(chain) = b["pod_to_controller"].as_array() {
                for o in chain {
                    if let (Some(k), Some(u)) = (
                        o.get("kind").and_then(Value::as_str),
                        o.get("uid").and_then(Value::as_str),
                    ) {
                        parts.push(format!("{k}_uid={u}"));
                    }
                }
            } else if let Some(v) = b.get("controller_uid") {
                push_kv(&mut parts, "controller_uid", v);
            }
        }
        "captured_pod" => {
            if let Some(v) = b.get("pod_uid") {
                push_kv(&mut parts, "pod_uid", v);
            }
            if let Some(v) = b.pointer("/pod_to_controller/0/uid") {
                push_kv(&mut parts, "owner_pod_uid", v);
            }
        }
        "capture_identity" => {
            for key in ["capture_id", "boot_id"] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
        }
        "go_objects" => {
            for key in [
                "target_id",
                "process_key",
                "request_address",
                "response_address",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            if let Some(n) = b["request_evidence"].as_array().map(Vec::len) {
                parts.push(format!("request_evidence={n}건"));
            }
            if let Some(n) = b["response_evidence"].as_array().map(Vec::len) {
                parts.push(format!("response_evidence={n}건"));
            }
        }
        "pod_identity" => {
            if b.get("object_uid").is_some() {
                for key in ["object_uid", "object_name", "namespace", "audit_node"] {
                    if let Some(v) = b.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
            } else {
                if let Some(v) = b.get("pod_uid") {
                    push_kv(&mut parts, "pod_uid", v);
                }
                if let Some(v) = b.pointer("/audit/bound_pod_uid") {
                    push_kv(&mut parts, "audit_bound_pod_uid", v);
                }
                if let Some(v) = b.pointer("/audit/authenticated_user") {
                    push_kv(&mut parts, "authenticated_user", v);
                }
            }
        }
        "request_identity" => {
            for key in ["response_audit_id", "api_request_id"] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            if let Some(v) = b.pointer("/audit/audit_id") {
                push_kv(&mut parts, "audit_id", v);
            }
            let src = format_source_ref(&b["audit"]["source"]);
            if !src.is_empty() {
                parts.push(format!("audit_source=({src})"));
            }
        }
        "successful_list" => {
            for key in ["method", "url", "response_status"] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            for (ptr, k) in [
                ("/audit/verb", "audit_verb"),
                ("/audit/response_code", "audit_code"),
                ("/audit/request_uri", "audit_uri"),
            ] {
                if let Some(v) = b.pointer(ptr) {
                    push_kv(&mut parts, k, v);
                }
            }
        }
        "created_pod" => {
            for key in [
                "verb",
                "request_uri",
                "response_code",
                "audit_id",
                "time",
                "authenticated_user",
            ] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            let s = format_source_ref(&b["source"]);
            if !s.is_empty() {
                parts.push(s);
            }
        }
        "workload_task" => {
            if let Some(wt) = b["workload_task"].as_object() {
                for key in [
                    "process_key",
                    "pid",
                    "start_ticks",
                    "core",
                    "container_id",
                    "comm",
                ] {
                    if let Some(v) = wt.get(key) {
                        push_kv(&mut parts, key, v);
                    }
                }
            } else if let Some(v) = b.get("workload_task") {
                push_kv(&mut parts, "workload_task", v);
            }
        }
        "scheduler_origin" => {
            let s = format_source_ref(&b["source"]);
            if !s.is_empty() {
                parts.push(s);
            }
            for key in ["boot_id", "parent_process_key"] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
        }
        "dispatched" => {
            for key in ["user", "command", "dispatch_count", "process_key"] {
                if let Some(v) = b.get(key) {
                    push_kv(&mut parts, key, v);
                }
            }
            if let Some(first) = b.pointer("/offset_and_realtime_usec/0") {
                if let (Some(off), Some(ts)) = (first[0].as_u64(), first[1].as_u64()) {
                    parts.push(format!("offset={off} · realtime_usec={ts}"));
                }
            }
            push_string_list(&mut parts, "argv", &b["argv"]);
        }
        _ => {
            let Some(obj) = b.as_object() else {
                return "이 조건의 세부 값이 저장되지 않았습니다.".into();
            };
            const TASK_KEYS: &[&str] = &[
                "process_key",
                "pid",
                "start_ticks",
                "pod_uid",
                "container_id",
                "core",
                "boot_id",
                "observed_behavior",
                "pattern",
                "origin_capture_id",
            ];
            for (k, v) in obj {
                if v.is_null() || TASK_KEYS.contains(&k.as_str()) {
                    continue;
                }
                match k.as_str() {
                    "source" => {
                        let s = format_source_ref(v);
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                    "audit" => {
                        for (ptr, name) in [
                            ("/audit/audit_id", "audit_id"),
                            ("/audit/authenticated_user", "audit_user"),
                            ("/audit/request_uri", "audit_uri"),
                            ("/audit/response_code", "audit_code"),
                        ] {
                            if let Some(av) = b.pointer(ptr) {
                                push_kv(&mut parts, name, av);
                            }
                        }
                    }
                    "host_root" => {
                        if let (Some(mnt), Some(dentry)) = (v["mnt"].as_u64(), v["dentry"].as_u64())
                        {
                            parts.push(format!("host_root=mnt:{mnt:#x},dentry:{dentry:#x}"));
                        }
                    }
                    "account_record" => {
                        for ak in ["account", "uid", "gid", "core_address"] {
                            if let Some(av) = v.get(ak) {
                                push_kv(&mut parts, ak, av);
                            }
                        }
                    }
                    "request_evidence" | "response_evidence" => {
                        if let Some(n) = v.as_array().map(Vec::len) {
                            parts.push(format!("{k}={n}건"));
                        }
                    }
                    "accounts" => push_string_list(&mut parts, k, v),
                    _ => push_kv(&mut parts, k, v),
                }
            }
        }
    }
    if parts.is_empty() {
        "이 조건의 세부 값이 저장되지 않았습니다.".into()
    } else {
        parts.join(" · ")
    }
}

pub fn formula(r: &AttackMapping) -> DecisionFormula {
    let b = r.basis.as_ref().unwrap_or(&Value::Null);
    let terms: Vec<_> = r
        .conditions
        .iter()
        .enumerate()
        .map(|(i, c)| FormulaTerm {
            var: variable(i),
            title: condition_title(c.condition).into(),
            condition: c.condition,
            rule: condition_rule(r.technique.id, c.condition, b),
            actual: condition_actual(c.condition, r.boot_id.as_deref(), b),
            met: c.met,
            source: r.evidence_ids.join(", "),
        })
        .collect();
    DecisionFormula {
        expression: expr_for(&terms),
        passed: r.status == MappingStatus::Observed
            && !terms.is_empty()
            && terms.iter().all(|c| c.met),
        analysis_summary:
            "각 변수는 분석기가 실제 검사한 연산 조건과 관측 값입니다. 모든 조건이 참일 때만 관측됨으로 확정합니다."
                .into(),
        terms,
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
                    "커널 dcache/페이지 캐시에 남은 API 서버 감사 기록({})에서 완료 이벤트를 읽었습니다.",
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
        if b["pattern"].as_str() == Some("audited_service_probe") || b["events"].is_array() {
            out.push(step(
                "2단계 · 다중 TCP 연결 시도(성공·거부) 사건 집계",
                "사건 집합과 대상 주소를 비교해 실제 연결 성공과 거부가 함께 기록된 동작을 확인했습니다.".into(),
                format!("events={}", b["events"].as_array().map_or(0, Vec::len)),
            ));
        } else if b["operation"].is_string() && b["path"].is_string() {
            out.push(step(
                "2단계 · 감사 대상 파일 쓰기·변경 작업 확인",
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
                    "로컬 sFlow 에이전트(`{}`)의 UDP 소켓(FD `{}`)에 남은 연속 패킷(interface `{}`)을 파싱했습니다.",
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
    if let Some(out) = step_list_for_basis(r, b) {
        return out;
    }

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
                "1단계 · 원본 파드 응답과 메모리 버퍼 비교",
                format!(
                    "파드 {source}의 응답({} {})이 클라이언트 메모리 버퍼와 연결됐습니다.",
                    opt_text(b, "source_request").unwrap_or("-"),
                    text_or(b, "source_ip", "")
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
                    "2단계 · 후속 파드 요청·응답 상관 검증",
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
        } else if b["pattern"] == "k8s_serviceaccount_memory_chain" {
            out.push(step(
                "1단계 · 소스 파드 메모리에서 ServiceAccount 생성 요청 복원",
                format!(
                    "파드 `{}`(PID `{}`)의 HTTP 요청·응답 구조체에서 `{}` 계정 생성(HTTP 201)을 확인했습니다.",
                    opt_text(b, "source_pod_uid").unwrap_or("-"),
                    scalar_or(b, "pid", "-"),
                    text_or(b, "service_account", "-")
                ),
                format!(
                    "req={} · resp={} · source_request_id={}",
                    address_or(b, "request_address", "-"),
                    address_or(b, "response_address", "-"),
                    text_or(b, "source_request_id", "-")
                ),
            ));
            out.push(step(
                "2단계 · 후속 파드의 생성 토큰 사용 이력 연결",
                format!(
                    "파드 `{}`가 같은 토큰 식별자(`{}`)로 후속 API 요청을 전송했습니다.",
                    text_or(b, "downstream_pod_uid", "-"),
                    text_or(b, "token_id", "-")
                ),
                format!(
                    "new_account_request_id={}",
                    text_or(b, "new_account_request_id", "-")
                ),
            ));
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
                address_or(v, "core_address", "-"),
            ));
            out.push(step(
                "2단계 · 커널 자식 task 자격 변경 대조",
                action.to_owned(),
                format!("parent_pid={}", scalar_or(b, "parent_pid", "-")),
            ));
        } else {
            let mut detail_parts = Vec::new();
            for k in [
                "url",
                "response_audit_id",
                "response_status",
                "bound_pod",
                "service_account",
                "endpoint",
                "socket",
                "parent_exe",
                "child_exe",
                "advertised",
                "actual",
                "environment_key",
                "go_type",
                "session",
                "provider",
                "consumer",
                "received_bytes",
                "sent_bytes",
                "path",
                "fd",
                "inode",
                "anomaly_rowid",
                "account",
                "account_uid",
                "source_ip",
                "service",
                "failed_events",
                "distinct_passwords",
                "request_id",
            ] {
                if let Some(v) = b.get(k) {
                    push_kv(&mut detail_parts, k, v);
                }
            }
            if let Some(req) = address(b, "request_address") {
                detail_parts.push(format!("request_address={req}"));
            }
            if let Some(res) = address(b, "response_address") {
                detail_parts.push(format!("response_address={res}"));
            }
            out.push(step(
                if b["go_type"].is_string() || b["request_address"].is_u64() {
                    "Go · 복원한 구조체·메모리 교차 검증"
                } else {
                    "커널 · 프로세스/메모리 상관 분석"
                },
                if detail_parts.is_empty() {
                    action.to_owned()
                } else {
                    format!("{action} ({})", detail_parts.join(" · "))
                },
                address(b, "object_address")
                    .or_else(|| address(b, "core_address"))
                    .or_else(|| address(b, "file_address"))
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
                        text_or(b, "target_id", "-").to_owned()
                    } else {
                        ranges.join(" ")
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
                        address_or(socket, "sock_address", "-")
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
                        format!(
                            "Job `{}`의 ownerReference가 위 CronJob UID를 가리킵니다.",
                            text_or(job, "name", "-")
                        ),
                        format!("Job UID={}", text_or(job, "uid", "-")),
                    ));
                }
                if let Some(pod) = it.next() {
                    out.push(step(
                        "3단계 · Job → 실행 파드 UID 대조",
                        format!(
                            "수집 파드 `{}`의 owner가 위 Job임을 확정했습니다.",
                            text_or(pod, "name", "-")
                        ),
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

fn template_requirements(id: &str) -> Vec<&'static str> {
    let from_engine = attack::requirements(id);
    if !from_engine.is_empty() {
        return from_engine.iter().map(|&(code, _)| code).collect();
    }
    match id {
        "T1611" => vec!["captured_task", "host_root_transition"],
        "T1068" => vec!["captured_task", "kernel_credential_corruption"],
        "T1499" => vec!["captured_task", "listener_request_drop"],
        "T1190" => vec!["captured_task", "public_file_disclosure"],
        "T1496.001" => vec!["captured_task", "accepted_mining_share"],
        "T1496.002" => vec!["captured_task", "provided_bandwidth"],
        "T1528" | "T1550" | "T1550.001" => vec!["captured_task", "bound_token_cross_pod"],
        "T1110.004" => vec!["captured_task", "cross_service_credential_reuse"],
        "T1110.001" | "T1110.003" => vec!["captured_task", "typed_password_history"],
        "T1036.005" => vec!["captured_task", "process_identity_mismatch"],
        "T1552.001" => vec!["captured_task", "open_credential_file"],
        _ => Vec::new(),
    }
}

pub fn template_formula(id: &str) -> DecisionFormula {
    let reqs = template_requirements(id);
    if reqs.is_empty() {
        return DecisionFormula {
            expression: "—".into(),
            passed: false,
            analysis_summary: "이 기법은 공식 Containers Matrix v20에 포함되어 있으나 rrudrok의 현재 메모리 판정 규칙 범위 밖입니다.".into(),
            terms: vec![],
        };
    }

    let terms: Vec<_> = reqs
        .into_iter()
        .enumerate()
        .map(|(i, code)| FormulaTerm {
            var: variable(i),
            title: condition_title(code).into(),
            condition: code,
            rule: condition_rule(id, code, &Value::Null),
            actual: "현재 범위에서 이 조건을 충족한 관측값 없음".into(),
            met: false,
            source: "판정 기록 없음".into(),
        })
        .collect();
    DecisionFormula {
        expression: expr_for(&terms),
        passed: false,
        analysis_summary:
            "이 범위에는 판정 기록이 없습니다. 아래는 이 기법의 연산 기반 판정 공식입니다.".into(),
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
    if r.status != MappingStatus::Observed {
        return "판정에 필요한 근거가 부족합니다.".into();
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
                return if b["audit"].is_object() {
                    "클라이언트의 응답과 API 서버 감사 기록을 연결했습니다. 조회 목적은 알 수 없습니다."
                } else {
                    "클라이언트가 받은 응답까지 확인했습니다. 이 결과에 연결된 API 서버의 별도 기록은 없습니다."
                };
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
    for (pointer, label, ko, is_addr) in [
        ("/process_key", "Process identity", "프로세스 식별값", false),
        ("/url", "Request URL", "요청 주소", false),
        (
            "/response_audit_id",
            "Response audit ID",
            "응답의 요청 번호",
            false,
        ),
        ("/request_address", "Request object", "요청 객체 주소", true),
        (
            "/response_address",
            "Response object",
            "응답 객체 주소",
            true,
        ),
        ("/object_address", "Go object", "Go 객체 주소", true),
        ("/core_address", "Core address", "Core 메모리 주소", true),
        ("/kernel_socket/fd", "Socket FD", "소켓 파일 번호", false),
        (
            "/kernel_socket/sock_address",
            "Kernel socket",
            "커널 소켓 주소",
            true,
        ),
        (
            "/audit/audit_id",
            "Server audit ID",
            "서버의 요청 번호",
            false,
        ),
        (
            "/audit/source/offset",
            "Audit file byte offset",
            "감사 파일 바이트 위치",
            false,
        ),
        (
            "/local_build_event/config_digest",
            "Built image",
            "빌드 이미지 식별값",
            false,
        ),
        (
            "/local_build_event/entry_offset",
            "Journal byte offset",
            "저널 바이트 위치",
            false,
        ),
        ("/pod_uid", "Pod UID", "파드 고유 번호", false),
        (
            "/object_uid",
            "Created Pod UID",
            "대상 객체 고유 번호",
            false,
        ),
        (
            "/workload_task/process_key",
            "Workload task",
            "일반 컨테이너의 프로세스 식별값",
            false,
        ),
        (
            "/workload_task/core",
            "Pod core input",
            "파드 Core 입력",
            false,
        ),
        ("/command", "Dispatched command", "전달한 명령", false),
        (
            "/source/offset",
            "Source byte offset",
            "원본 바이트 위치",
            false,
        ),
    ] {
        if let Some(v) = b.pointer(pointer) {
            let formatted = if is_addr {
                v.as_u64()
                    .map(|n| format!("{n:#x}"))
                    .or_else(|| v.as_str().map(str::to_owned))
            } else if v.is_string() || v.is_number() {
                Some(
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string()),
                )
            } else {
                None
            };
            if let Some(value) = formatted {
                out.push(EvidenceLine { label, ko, value });
            }
        }
    }
    let mut seen_ranges = BTreeSet::new();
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
            let value = format!(
                "{} · {} · {} B · {}",
                text_or(item, "input_id", "-"),
                address_or(item, "address", "-"),
                scalar_or(item, "length", "-"),
                text_or(item, "kind", "-")
            );
            if seen_ranges.insert((key, value.clone())) {
                out.push(EvidenceLine { label, ko, value });
            }
        }
    }
    out
}
