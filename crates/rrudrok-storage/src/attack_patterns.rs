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
