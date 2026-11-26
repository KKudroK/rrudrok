//! Required observations for each supported behavior. A missing check never implies a benign capture.
use super::{field, image_key, manifest_digest, same_boot, ChainView, Value};
use serde::Serialize;
use std::collections::BTreeSet;
#[derive(Debug, Serialize)]
pub struct Check {
    pub condition: &'static str,
    pub label: &'static str,
    pub met: bool,
}
type Requirement = (&'static str, &'static str);

pub(super) const CAPTURED_TASK: &str = "같은 부팅의 실제 프로세스·시작 번호·파드 UID와 Core가 일치";
pub(super) const BOUND_TOKEN_CROSS_POD: &str = "클라이언트 파드가 다른 파드에 발급된 토큰으로 요청했고 API 서버가 같은 요청 번호와 발급 대상 UID로 인증했습니다.";
pub(super) const CROSS_SERVICE_TOKEN_USE: &str = "한 파드의 응답에 있던 애플리케이션 토큰이 다른 서비스로 보낸 인증 헤더와 일치했고 클라이언트가 성공 응답을 받았습니다.";
pub(super) const CROSS_SERVICE_CREDENTIAL_REUSE: &str = "한 서비스에서 받은 계정·암호 목록 중 서로 다른 두 쌍 이상이 다른 서비스로 제출됐고, 그중 한 계정의 로그인 성공 응답도 확인했습니다.";
pub(super) const CREDENTIAL_RESPONSE: &str =
    "요청에 인증 헤더가 없었고 클라이언트와 상대 파드에서 자격 값이 든 같은 응답을 복원했습니다.";
pub(super) const INIT_IDENTITY_MISMATCH: &str = "실제 호스트 초기화 프로그램과 같은 이름과 절대 경로를 표시하지만 커널이 확인한 실행 파일은 다릅니다.";
pub(super) const PROCESS_IDENTITY_MISMATCH: &str = "프로세스의 이름·인자 경로가 정상 시스템 프로그램이나 커널 스레드 형식을 띄지만 커널이 확인한 실제 실행 파일과 다릅니다.";
pub(super) const HOST_ROOT_TRANSITION_KERNEL_CHILD: &str = "컨테이너 내부 프로세스의 자식 프로세스가 호스트 마운트 이름공간과 호스트 루트에서 실행 중인 것을 커널에서 확인했습니다.";
pub(super) const LISTENER_REQUEST_DROP: &str = "TCP 연결 대기열이 차서 커널이 요청을 버렸습니다. 당시 주소를 듣는 소켓과 파드 프로세스가 하나로 연결됩니다.";
pub(super) const KERNEL_CREDENTIAL_CORRUPTION: &str = "커널 무결성 감시기가 예상과 다른 관리자 권한을 기록했고 같은 실행 프로세스에서도 유효 사용자 번호 0을 확인했습니다.";
pub(super) const CONTAINER_CRON_DISPATCH: &str = "같은 컨테이너에서 예약 실행 프로그램 cron과 이 프로그램이 시작한 자식 프로세스를 확인했습니다.";
pub(super) const SHELL_DISPATCH: &str =
    "명령을 인자로 받은 셸과 같은 컨테이너에서 셸이 실행한 자식 프로세스를 확인했습니다.";
pub(super) const UNIX_ACCOUNT_SWITCH: &str = "계정 전환 프로그램이 지정한 계정으로 자식 프로세스를 시작했고 커널에서 부모와 다른 사용자 번호를 확인했습니다.";
pub(super) const HOST_ROOT_TRANSITION: &str = "같은 컨테이너의 부모는 파드 파일시스템 안에 있지만 자식의 마운트 공간과 루트가 호스트와 일치합니다.";
pub(super) const PROVIDED_BANDWIDTH: &str = "대역폭 제공 프로그램에서 서로 다른 제공자와 이용자 사이의 완료된 세션 및 양방향 전송량을 복원했습니다.";
pub(super) const TYPED_LOGIN_SESSION: &str =
    "인증 성공 기록의 계정·출발지와 같은 계정 번호의 세션이 Go 메모리에서 이어집니다.";
pub(super) const TYPED_PASSWORD_HISTORY_T1110: &str =
    "같은 출발지와 서비스에서 5분 안에 암호 인증 실패가 반복됐습니다.";
pub(super) const TYPED_PASSWORD_HISTORY_T1110_001: &str =
    "한 계정에 서로 다른 암호를 3개 이상 제출했고 인증이 실패했습니다.";
pub(super) const TYPED_PASSWORD_HISTORY_T1110_003: &str =
    "같은 암호를 서로 다른 계정 3개 이상에 제출했고 인증이 실패했습니다.";
pub(super) const UNLINKED_LOG_FD: &str = "파드 프로세스가 이름 연결이 삭제된 로그 또는 감사 파일을 여전히 열고 있습니다. 삭제한 주체는 확인되지 않았습니다.";
pub(super) const UNLINKED_ACTIVE_EXECUTABLE: &str =
    "파드 프로세스가 디스크 연결이 끊어진 실행 파일 또는 memfd 이미지로 실행 중입니다.";
pub(super) const GO_CLIENT_RESPONSE_T1069: &str =
    "Go 클라이언트가 역할 또는 권한 연결을 조회하고 HTTP 200과 요청 번호를 받았습니다.";
pub(super) const GO_CLIENT_RESPONSE_T1613: &str =
    "Go 클라이언트가 Kubernetes API로 리소스 목록을 요청하고 HTTP 200과 요청 번호를 받았습니다.";
pub(super) const CREDENTIAL_IN_ERROR: &str =
    "환경변수의 자격 값 전체가 같은 프로세스의 Go 오류 메시지에 그대로 복사되어 있었습니다.";
pub(super) const OPEN_CREDENTIAL_FILE: &str =
    "프로세스가 연 파일의 메모리 캐시와 같은 프로세스의 메모리에서 같은 자격 값을 확인했습니다.";
pub(super) const PUBLIC_FILE_DISCLOSURE: &str = "외부 요청이 웹 루트 밖의 시스템 파일을 가리켰고 응답 본문이 서버가 연 파일의 원본 바이트와 일치했습니다.";
pub(super) const ACCEPTED_MINING_SHARE: &str =
    "커널 소켓에서 채굴 작업과 같은 번호의 결과 제출, 풀의 수락 응답을 확인했습니다.";

pub fn local_requirement(id: &str, pattern: &str) -> Option<Requirement> {
    Some(match (id, pattern) {
        (_, "captured_task") => ("captured_task", CAPTURED_TASK),
        ("T1528" | "T1550" | "T1550.001", "bound_token_cross_pod") => {
            ("bound_token_cross_pod", BOUND_TOKEN_CROSS_POD)
        }
        ("T1528" | "T1550" | "T1550.001", "cross_service_token_use") => {
            ("cross_service_token_use", CROSS_SERVICE_TOKEN_USE)
        }
        ("T1110.004", "cross_service_credential_reuse") => (
            "cross_service_credential_reuse",
            CROSS_SERVICE_CREDENTIAL_REUSE,
        ),
        ("T1552" | "T1552.007", "credential_response") => {
            ("credential_response", CREDENTIAL_RESPONSE)
        }
        ("T1036" | "T1036.005", "init_identity_mismatch") => {
            ("init_identity_mismatch", INIT_IDENTITY_MISMATCH)
        }
        ("T1036" | "T1036.005", "process_identity_mismatch") => {
            ("process_identity_mismatch", PROCESS_IDENTITY_MISMATCH)
        }
        ("T1611", "host_root_transition_kernel_child") => (
            "host_root_transition_kernel_child",
            HOST_ROOT_TRANSITION_KERNEL_CHILD,
        ),
        ("T1499", "listener_request_drop") => ("listener_request_drop", LISTENER_REQUEST_DROP),
        ("T1068", "kernel_credential_corruption") => {
            ("kernel_credential_corruption", KERNEL_CREDENTIAL_CORRUPTION)
        }
        ("T1053", "container_cron_dispatch") => {
            ("container_cron_dispatch", CONTAINER_CRON_DISPATCH)
        }
        ("T1059", "shell_dispatch") => ("shell_dispatch", SHELL_DISPATCH),
        ("T1078" | "T1078.003", "unix_account_switch") => {
            ("unix_account_switch", UNIX_ACCOUNT_SWITCH)
        }
        ("T1611", "host_root_transition") => ("host_root_transition", HOST_ROOT_TRANSITION),
        ("T1496" | "T1496.002", "provided_bandwidth") => ("provided_bandwidth", PROVIDED_BANDWIDTH),
        ("T1078" | "T1078.001", "typed_login_session") => {
            ("typed_login_session", TYPED_LOGIN_SESSION)
        }
        ("T1110", "typed_password_history") => {
            ("typed_password_history", TYPED_PASSWORD_HISTORY_T1110)
        }
        ("T1110.001", "typed_password_history") => {
            ("typed_password_history", TYPED_PASSWORD_HISTORY_T1110_001)
        }
        ("T1110.003", "typed_password_history") => {
            ("typed_password_history", TYPED_PASSWORD_HISTORY_T1110_003)
        }
        ("T1070", "unlinked_log_fd") => ("unlinked_log_fd", UNLINKED_LOG_FD),
        ("T1070", "unlinked_active_executable") => {
            ("unlinked_active_executable", UNLINKED_ACTIVE_EXECUTABLE)
        }
        ("T1069", "go_client_response") => ("go_client_response", GO_CLIENT_RESPONSE_T1069),
        ("T1613", "go_client_response") => ("go_client_response", GO_CLIENT_RESPONSE_T1613),
        ("T1552", "credential_in_error") => ("credential_in_error", CREDENTIAL_IN_ERROR),
        ("T1552" | "T1552.001", "open_credential_file") => {
            ("open_credential_file", OPEN_CREDENTIAL_FILE)
        }
        ("T1190", "public_file_disclosure") => ("public_file_disclosure", PUBLIC_FILE_DISCLOSURE),
        ("T1496" | "T1496.001", "accepted_mining_share") => {
            ("accepted_mining_share", ACCEPTED_MINING_SHARE)
        }
        _ => return None,
    })
}

const BUILD: [Requirement; 3] = [
    (
        "same_boot",
        "메모리에서 읽은 빌드 저널과 수집 노드의 부팅 번호가 일치",
    ),
    (
        "journal_event",
        "빌드 완료 항목의 파일 번호·바이트 위치·기록 시각 확인",
    ),
    (
        "image_identity",
        "완료 항목에서 빌드 결과의 이미지 식별값 확인",
    ),
];
const SCHEDULE: [Requirement; 3] = [
    (
        "owner_links",
        "같은 네임스페이스에서 Pod → Job → CronJob 소유 관계 확인",
    ),
    ("distinct_objects", "세 객체 각각의 고유 번호 확인"),
    (
        "captured_pod",
        "소유 관계의 파드 UID와 분석 대상 파드 UID 일치",
    ),
];
const LIST: [Requirement; 5] = [
    (
        "capture_identity",
        "같은 노드의 부팅 번호와 해당 수집본 번호 일치",
    ),
    (
        "go_objects",
        "같은 프로세스 Core에서 Go 요청·응답 객체 주소와 원본 바이트 위치 확인",
    ),
    (
        "pod_identity",
        "프로세스의 파드 UID와 API 서버가 인증한 파드 UID 일치",
    ),
    (
        "request_identity",
        "Go 응답과 서버 감사 이벤트의 고유 요청 번호 일치",
    ),
    (
        "successful_list",
        "두 기록에서 같은 네임스페이스의 파드 목록 경로와 HTTP 200 확인",
    ),
];
const DEPLOY: [Requirement; 3] = [
    (
        "created_pod",
        "API 서버의 실제 파드 생성 완료 기록과 HTTP 201·감사 파일 위치 확인",
    ),
    (
        "pod_identity",
        "서버가 반환한 파드 UID·이름·네임스페이스와 커널에서 찾은 파드 일치",
    ),
    (
        "workload_task",
        "같은 노드·파드에서 수집된 일반 컨테이너의 Core와 커널 프로세스 시작 식별값 확인",
    ),
];
const CRON: [Requirement; 2] = [
    (
        "scheduler_origin",
        "동일 부팅의 cron 저널 항목 또는 커널의 직접 부모·자식 관계 확인",
    ),
    (
        "dispatched",
        "해당 항목에서 전달된 명령 또는 실제 자식 프로세스를 식별",
    ),
];
pub fn requirements(id: &str) -> &'static [Requirement] {
    match id {
        "T1612" => &BUILD,
        "T1053.007" => &SCHEDULE,
        "T1613" => &LIST,
        "T1610" => &DEPLOY,
        "T1053.003" => &CRON,
        id => super::operations::requirements(id),
    }
}
fn checks<const N: usize>(names: &[Requirement; N], values: [bool; N]) -> Vec<Check> {
    names
        .iter()
        .zip(values)
        .map(|(&(condition, label), met)| Check {
            condition,
            label,
            met,
        })
        .collect()
}
pub(super) fn build(b: &Value, boot: Option<&str>) -> Vec<Check> {
    let event = &b["local_build_event"];
    checks(
        &BUILD,
        [
            same_boot(event, boot),
            b["source"] == "podman_journal"
                && field(event, "file_id").is_some()
                && event["entry_offset"].is_u64()
                && event["realtime_usec"].is_u64(),
            field(event, "config_digest")
                .and_then(manifest_digest)
                .is_some(),
        ],
    )
}
pub(super) fn owners(c: &ChainView, b: &Value) -> Vec<Check> {
    let path = b["pod_to_controller"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [pod, job, cron, ..] = path else {
        return checks(&SCHEDULE, [false, false, false]);
    };
    let objects = [pod, job, cron];
    let uids = objects
        .iter()
        .filter_map(|v| field(v, "uid"))
        .collect::<BTreeSet<_>>();
    let links = b["source"] == "metadata.ownerReferences"
        && pod["kind"] == "Pod"
        && job["kind"] == "Job"
        && cron["kind"] == "CronJob"
        && field(pod, "namespace").is_some()
        && objects
            .iter()
            .all(|v| v["namespace"] == pod["namespace"] && field(v, "name").is_some());
    checks(
        &SCHEDULE,
        [
            links,
            uids.len() == 3,
            field(pod, "uid").is_some_and(|uid| Some(uid) == c.dst_pod_uid.as_deref())
                && pod["uid"] == b["pod_uid"],
        ],
    )
}
pub(super) fn list(
    c: &ChainView,
    b: &Value,
    boot: Option<&str>,
    capture: Option<&str>,
    task_matches: bool,
) -> Vec<Check> {
    let audit = &b["audit"];
    let src = &audit["source"];
    let source = src["type"] == "apiserver_audit"
        && field(src, "file_id").is_some()
        && src["offset"].is_u64();
    let core = field(b, "target_id").map(|target| format!("core:{target}"));
    let ranges = |records: &Value| {
        records.as_array().is_some_and(|rs| {
            !rs.is_empty()
                && rs.iter().all(|r| {
                    r["length"].as_u64().is_some_and(|n| n > 0)
                        && core.is_some()
                        && field(r, "input_id") == core.as_deref()
                        && r["address"].as_u64().is_some_and(|n| n > 0)
                })
        })
    };
    let client = task_matches
        && b["source"] == "go_response_and_apiserver_audit"
        && field(b, "process_key").is_some()
        && field(b, "target_id").is_some()
        && b["request_address"].as_u64().is_some_and(|n| n > 0)
        && b["response_address"].as_u64().is_some_and(|n| n > 0)
        && ranges(&b["request_evidence"])
        && ranges(&b["response_evidence"]);
    let uid = field(b, "pod_uid");
    let uri = field(audit, "request_uri");
    let url = field(b, "url")
        .and_then(|u| {
            u.strip_prefix("https://")
                .or_else(|| u.strip_prefix("http://"))
        })
        .and_then(|s| s.find('/').map(|i| &s[i..]));
    let listing = field(&audit["object"], "namespace").is_some_and(|ns| {
        uri.is_some_and(|u| {
            u.split('?').next() == Some(format!("/api/v1/namespaces/{ns}/pods").as_str())
        })
    }) && uri == url
        && b["method"] == "GET"
        && b["response_status"] == 200
        && audit["response_code"] == 200
        && audit["verb"] == "list"
        && audit["object"]["resource"] == "pods";
    checks(
        &LIST,
        [
            same_boot(b, boot) && capture.is_some() && field(b, "capture_id") == capture,
            client,
            uid.is_some()
                && uid == c.dst_pod_uid.as_deref()
                && uid == field(audit, "bound_pod_uid"),
            source
                && field(b, "response_audit_id")
                    .is_some_and(|id| Some(id) == field(audit, "audit_id")),
            listing,
        ],
    )
}
pub(super) fn deployment(
    c: &ChainView,
    b: &Value,
    task: Option<&Value>,
    boot: Option<&str>,
) -> Vec<Check> {
    let src = &b["source"];
    let uid = field(b, "object_uid");
    let namespace = field(b, "namespace");
    let audit = namespace.is_some_and(|ns| {
        field(b, "request_uri").and_then(|s| s.split('?').next())
            == Some(format!("/api/v1/namespaces/{ns}/pods").as_str())
    }) && src["type"] == "apiserver_audit"
        && field(src, "file_id").is_some()
        && src["offset"].is_u64()
        && field(b, "audit_id").is_some()
        && b["verb"] == "create"
        && b["response_code"] == 201
        && field(b, "authenticated_user").is_some();
    let identity = uid.is_some()
        && uid == c.dst_pod_uid.as_deref()
        && task.is_some_and(|t| {
            uid == field(t, "pod_uid")
                && field(b, "object_name").is_some()
                && b["object_name"] == t["pod_name"]
                && namespace.is_some()
                && b["namespace"] == t["namespace"]
        });
    checks(&DEPLOY, [audit, identity, boot.is_some() && task.is_some()])
}
pub(super) fn cron(b: &Value, boot: Option<&str>) -> Vec<Check> {
    let src = &b["source"];
    let parent = field(b, "parent_process_key");
    let child = field(b, "process_key");
    if src == "kernel_parent" {
        return checks(
            &CRON,
            [
                parent.is_some() && child.is_some() && parent != child,
                child.is_some(),
            ],
        );
    }
    let origin = src["type"] == "cron_journal"
        && same_boot(b, boot)
        && field(src, "file_id").is_some()
        && src["offset"].is_u64();
    let dispatch = field(b, "command").is_some()
        && field(b, "user").is_some()
        && b["offset_and_realtime_usec"].as_array().is_some_and(|rs| {
            rs.iter()
                .any(|r| r[0].is_u64() && r[0] == src["offset"] && r[1].is_u64())
        });
    checks(&CRON, [origin, dispatch])
}
// An OCI document alone cannot attribute an image to a local build or a Pod.
pub(super) fn pod_uses_build<'a>(c: &'a ChainView, b: &'a Value) -> Option<super::ImageKey<'a>> {
    let image = &b["runtime_image"];
    let key = image_key(c, image)?;
    let matched = match key.3 {
        "manifest" => field(image, "drift_id").is_some(),
        _ => b["local_build_event"]["config_digest"] == key.2,
    };
    matched.then_some(key)
}
