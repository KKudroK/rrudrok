//! Map completed, attributed operations. A technique label or configuration alone is never input.
use super::{field, technique, AttackMapping, ChainView, Check, MappingStatus, QueryFilter};
use serde_json::Value;
use std::collections::BTreeSet;

type Requirement = (&'static str, &'static str);
const ORIGIN: Requirement = (
    "producer",
    "같은 수집 노드에서 확인된 기록 작성자와 원본 위치",
);
const ACTOR: Requirement = ("actor", "기록에 남은 계정 또는 프로세스와 대상이 확인됨");
const fn action(label: &'static str) -> [Requirement; 3] {
    [ORIGIN, ACTOR, ("action", label)]
}
pub fn requirements(id: &str) -> &'static [Requirement] {
    match id {
        "T1053.007" => {
            &const {
                action("API 서버가 일정과 컨테이너 정의가 있는 CronJob 생성을 완료")
            }
        }
        "T1069" => &const { action("역할 또는 권한 연결 목록의 조회 성공") },
        "T1098.006" => {
            &const { action("생성된 권한 연결의 역할과 권한을 받은 주체 확인") }
        }
        "T1098" => &const { action("계정의 암호 또는 권한이 실제로 변경됨") },
        "T1136" | "T1136.001" => &const { action("계정 생성 성공 및 생성 대상 확인") },
        "T1059" | "T1059.013" | "T1609" => {
            &const {
                action("컨테이너 명령 실행 요청의 대상·명령 인자와 서버의 연결 수락 확인")
            }
        }
        "T1078" | "T1078.001" | "T1078.003" => {
            &const {
                action("실제로 사용된 계정과 성공한 로그인 또는 인증된 명령 실행 확인")
            }
        }
        "T1110.004" => {
            &const {
                action("한 서비스가 제공한 목록에서 서로 다른 계정·암호 쌍 두 개 이상의 제출과 한 계정의 로그인 성공 확인")
            }
        }
        "T1528" | "T1550" | "T1550.001" => {
            &const {
                action("한 파드에서 얻은 앱 토큰이 다른 서비스에 실제로 제출되고 같은 요청에 성공 응답이 연결됨")
            }
        }
        "T1110.001" => {
            &const {
                action("같은 계정에 서로 다른 암호 후보를 제출한 인증 실패 기록")
            }
        }
        "T1110.003" => &const { action("같은 암호를 여러 계정에 제출한 인증 기록") },
        "T1110" => {
            &const {
                action("같은 인증 서비스와 출발지에서 5분 이내 서로 다른 암호 인증 실패 사건이 3회 이상")
            }
        }
        "T1036" | "T1036.010" => {
            &const {
                action("기존 로그인 계정과 이름이 닮은 별도 계정의 생성 성공 확인")
            }
        }
        "T1070" => {
            &const {
                action("Kubernetes 이벤트 삭제 완료 또는 열린 로그 파일의 연결 해제 확인")
            }
        }
        "T1036.005" => {
            &const {
                action("프로세스 표시 경로가 실제 호스트 초기화 프로그램과 일치하나 커널 실행 파일은 서로 다름")
            }
        }
        "T1068" => {
            &const {
                action(
                    "커널 무결성 감시기가 탐지한 비정상 권한 상승이 같은 실행의 커널 자격과 일치",
                )
            }
        }
        "T1611" => {
            &const {
                action("같은 컨테이너의 부모와 자식을 비교해 자식의 루트와 마운트 공간이 호스트와 일치")
            }
        }
        "T1496.002" => {
            &const {
                action("대역폭 제공 역할의 완료된 세션에서 서로 다른 이용자·제공자 및 양방향 전송량 확인")
            }
        }
        "T1525" => {
            &const {
                action("내부 레지스트리의 업로드 완료·저장 바이트 해시와 분석자가 지정한 악성 이미지 해시가 일치")
            }
        }
        "T1204" | "T1204.003" => {
            &const {
                action("터미널에 입력한 이미지 실행 명령·같은 로그인 세션의 실제 시작·지정한 악성 이미지 해시 일치")
            }
        }
        "T1498" => {
            &const {
                action("같은 인터페이스의 연속 측정에서 수신 대역폭 포화·폐기 증가와 같은 목적지로 집중된 다수 출발지 확인")
            }
        }
        "T1499" => {
            &const {
                action("커널의 TCP 연결 요청 폐기와 대상 주소를 단독으로 듣는 파드 프로세스 확인")
            }
        }
        "T1190" => {
            &const {
                action("외부 요청의 성공 응답 본문, 같은 웹 서버가 연 시스템 파일의 실제 바이트와 커널 소켓이 일치")
            }
        }
        "T1496" | "T1496.001" => {
            &const {
                action("같은 커널 소켓의 채굴 작업 번호·제출 메시지·풀의 수락 응답이 일치")
            }
        }
        "T1046" => {
            &const {
                action("동일 감사 주체가 1분 안에 서로 다른 서비스 주소 3개 이상에 연결하고 성공과 거부를 모두 기록")
            }
        }
        "T1685" => {
            &const {
                action("Linux 감사 설정 변경 성공 및 기존 규칙 제거 또는 감사 기능 해제 확인")
            }
        }
        "T1485" => {
            &const {
                action("덮어쓰기 도구가 대상 파일의 시작 위치에 데이터를 실제로 기록한 감사 이벤트")
            }
        }
        "T1133" => &const { action("외부 IP에서 SSH 서비스로 성공한 로그인 확인") },
        "T1552.007" | "T1552" => {
            &const {
                action("컨테이너 API에서 자격 정보가 든 Secret을 읽었거나 파일·프로세스에서 같은 값 확인")
            }
        }
        "T1552.001" => {
            &const {
                action("열린 파일의 복원된 내용과 같은 프로세스 메모리에서 동일한 자격 값 확인")
            }
        }
        "T1543" | "T1543.005" => {
            &const {
                action("컨테이너 서비스 생성 성공 또는 호스트 서비스 설정의 실제 변경 확인")
            }
        }
        "T1053" => {
            &const { action("예약 관리자의 실행 또는 예약 객체의 생성 성공 확인") }
        }
        "T1490" => &const { action("복구 스냅샷의 고유 번호와 삭제 완료 확인") },
        _ => &[],
    }
}
pub(super) struct Behavior {
    pub id: &'static str,
    pub english: &'static str,
    pub korean: &'static str,
    pub conditions: Vec<Check>,
}
fn success_login_ip(b: &Value) -> bool {
    let Some(std::net::IpAddr::V4(ip)) = field(b, "remote_address").and_then(|s| s.parse().ok())
    else {
        return false;
    };
    crate::attribution::public_ipv4(ip)
}
pub(super) const INTERNAL_RECONCILERS: &[&str] = &[
    "system:apiserver",
    "system:k3s-supervisor",
    "system:kube-controller-manager",
    "system:kube-scheduler",
];
pub(super) fn internal_rbac_reconciler(user: &str) -> bool {
    INTERNAL_RECONCILERS.contains(&user)
}
pub(super) fn route<'a>(kind: &'a str, b: &Value) -> &'a str {
    if kind == "linux_account_event" && b["event_type"] == "USER_AUTH" {
        "linux_unix_auth"
    } else {
        kind
    }
}
pub(super) fn facts(kind: &str, b: &Value, boot: &str, indicators: &[String]) -> Value {
    use serde_json::json;
    let events = b["events"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    match kind {
        "k8s_resource_operation" => {
            let obj = &b["object"];
            let user = field(b, "authenticated_user");
            let direct = user.is_some_and(|u| b["effective_user"].as_str().is_none_or(|e| e == u));
            let group = b["group"].as_str().unwrap_or("");
            json!({"group":group,"subresource":b["subresource"].as_str().unwrap_or(""),"object_group":obj["apiGroup"].as_str().unwrap_or(""),"object_subresource":obj["subresource"].as_str().unwrap_or(""),
                "path_matches_object":field(b,"request_path").zip(field(b,"verb")).is_some_and(|(p,v)|crate::attribution::operation_path(p,group,obj["apiVersion"].as_str().unwrap_or("v1"),obj,v)),
                "has_named_subject":b["subjects"].as_array().is_some_and(|a|a.iter().any(|s|matches!(s["kind"].as_str(),Some("User"|"Group"|"ServiceAccount")) && field(s,"name").is_some())),
                "direct_user":direct, "exec_command_present":b.get("exec_command").is_some(),
                "first_argument":b["exec_command"].as_array().and_then(|args|args.first()).and_then(Value::as_str),
                "all_arguments_strings":b["exec_command"].as_array().is_some_and(|args|args.iter().all(Value::is_string)),
                "is_default_account":user.and_then(|s|s.strip_prefix("system:serviceaccount:")).and_then(|s|s.split_once(':')).is_some_and(|(ns,sa)|!ns.is_empty() && sa=="default")
            })
        }
        "sampled_link_pressure" => json!({"capture_boot":boot}),
        "registry_manifest_put" | "terminal_image_start" => {
            json!({"capture_boot":boot,"image_digest":field(b,"image").and_then(|v|v.rsplit_once('@')).map(|(_,d)|d),"matched_indicator":field(b,"digest").and_then(|d|indicators.iter().find(|i|i.as_str()==d))})
        }
        "audited_file_change" => {
            json!({"write_offset_bytes":field(b,"write_offset").and_then(|s|u64::from_str_radix(s,16).ok()),"bytes_written":field(b,"return_value").and_then(|v|v.parse::<u64>().ok()),"system_service_path":field(b,"path").is_some_and(|p|p.ends_with(".service") && ["/etc/systemd/system/","/run/systemd/system/","/usr/lib/systemd/system/","/lib/systemd/system/"].iter().any(|s|p.starts_with(s)))})
        }
        "audited_service_probe" => {
            json!({"distinct_destinations":events.iter().filter_map(|e|field(e,"destination")).collect::<BTreeSet<_>>().len(),"complete_event_offsets":events.iter().all(|e|e["event"].is_string() && e["syscall_offset"].is_u64() && e["sockaddr_offset"].is_u64()),"connected_events":events.iter().filter(|e|e["connected"]==true).count(),"refused_events":events.iter().filter(|e|e["connected"]==false).count()})
        }
        "linux_account_event" | "linux_unix_auth" => json!({"public_ipv4":success_login_ip(b)}),
        "linux_password_pattern" => {
            json!({"distinct_event_ids":events.iter().filter_map(|e|field(e,"id")).collect::<BTreeSet<_>>().len()})
        }
        _ => Value::Null,
    }
}

struct Candidate {
    kind: &'static str,
    ids: &'static [&'static str],
    english: &'static str,
    korean: &'static str,
}
const CANDIDATES:&[Candidate]=&[
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1069"],
        english:"The API server completed a role or binding query.",
        korean:"API 서버가 역할 또는 권한 연결 조회에 성공 응답을 보냈습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1098", "T1098.006"],
        english:"The API server created a role binding with named subjects.",
        korean:"API 서버가 권한을 받을 주체와 역할이 명시된 권한 연결을 생성했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1136"],
        english:"The API server created a service account.",
        korean:"API 서버가 서비스 계정을 만들고 새 계정의 고유 번호를 반환했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1059.013", "T1609", "T1059"],
        english:"The API server accepted a command execution stream for a named Pod.",
        korean:"API 서버가 파드 이름과 명령 인자가 담긴 실행 연결을 수락했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1078", "T1078.001"],
        english:"A bound service account authenticated a Pod command stream.",
        korean:"API 서버가 서비스 계정을 인증하고 파드 명령 실행 연결을 수락했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1552", "T1552.007"],
        english:"A Secret response included a populated credential field.",
        korean:"API 서버가 암호나 개인 키 값이 들어 있는 Secret을 반환했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1070"],
        english:"The API server confirmed deletion of an Event.",
        korean:"API 서버가 이벤트를 삭제한 결과와 대상의 고유 번호를 확인했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1490"],
        english:"The API server confirmed removal of a snapshot resource.",
        korean:"API 서버에서 복구용 스냅샷 객체의 삭제가 완료됐습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1543", "T1543.005"],
        english:"The API server created a DaemonSet with a container template.",
        korean:"API 서버가 컨테이너 실행 설정이 든 DaemonSet을 생성했습니다.",
    },
    Candidate {
        kind:"k8s_resource_operation",
        ids:&["T1053", "T1053.007"],
        english:"The API server created a CronJob with a schedule and a workload.",
        korean:"일정과 실행할 컨테이너가 명시된 CronJob을 API 서버가 생성했습니다.",
    },
    Candidate {
        kind:"audited_service_probe",
        ids:&["T1046"],
        english:"One audit subject probed multiple TCP endpoints with successful and refused connections.",
        korean:"같은 실행 주체가 서로 다른 서비스 주소를 검사했고 연결 성공과 거부가 모두 기록됐습니다.",
    },
    Candidate {
        kind:"audit_policy_reduced",
        ids:&["T1685"],
        english:"Linux audited successful removal of an audit rule or disabling of auditing.",
        korean:"Linux 감사 기록에서 감사 규칙 삭제 또는 감사 기능 해제의 성공을 확인했습니다.",
    },
    Candidate {
        kind:"audited_file_change",
        ids:&["T1485"],
        english:"Linux audited a successful overwrite at offset zero by the file overwrite utility.",
        korean:"파일 덮어쓰기 도구가 대상 파일의 시작 위치에 실제로 기록한 바이트를 확인했습니다.",
    },
    Candidate {
        kind:"linux_account_event",
        ids:&["T1136", "T1136.001"],
        english:"Linux audited a successful local account creation.",
        korean:"Linux 감사 기록에서 로컬 계정 생성 성공을 확인했습니다.",
    },
    Candidate {
        kind:"linux_account_event",
        ids:&["T1098"],
        english:"Linux audited a successful account credential change.",
        korean:"Linux 감사 기록에 계정 인증 정보 변경 성공이 남았습니다.",
    },
    Candidate {
        kind:"linux_unix_auth",
        ids:&["T1078", "T1078.003"],
        english:"The local UNIX authentication module accepted the account.",
        korean:"로컬 계정 인증 모듈이 해당 계정을 인증했습니다.",
    },
    Candidate {
        kind:"linux_account_event",
        ids:&["T1078", "T1133"],
        english:"SSH recorded a successful login from a routable external address.",
        korean:"SSH 서비스가 외부 IP에서 온 로그인을 성공으로 기록했습니다.",
    },
    Candidate {
        kind:"linux_password_pattern",
        ids:&["T1110"],
        english:"A single client repeatedly failed password authentication at one service.",
        korean:"한 출발지에서 같은 서비스의 암호 인증에 짧은 시간 안에 반복해서 실패했습니다.",
    },
    Candidate {
        kind:"similar_account_creation",
        ids:&["T1036", "T1036.010"],
        english:"A newly created account resembles another account with an earlier login.",
        korean:"먼저 로그인한 계정과 이름이 닮은 다른 계정이 생성됐습니다.",
    },
    Candidate {
        kind:"audited_file_change",
        ids:&["T1543"],
        english:"Linux audited a change to a service unit file.",
        korean:"Linux 감사 기록에서 서비스를 정의하는 파일의 변경을 확인했습니다.",
    },
    Candidate {
        kind:"sampled_link_pressure",
        ids:&["T1498"],
        english:"A local sFlow agent measured concentrated inbound UDP traffic, high link utilization and growing discards.",
        korean:"노드의 트래픽 측정 프로그램이 한 주소에 집중된 UDP 유입과 같은 인터페이스의 대역폭 포화·패킷 폐기를 기록했습니다.",
    },
];
pub(super) fn template_route(id: &str) -> Option<&'static str> {
    CANDIDATES
        .iter()
        .find(|c| c.ids.contains(&id))
        .map(|c| c.kind)
}
#[cfg(test)]
fn operation(b: &Value) -> Vec<Behavior> {
    actions("k8s_resource_operation", b, "")
}
#[cfg(test)]
fn linux(kind: &str, b: &Value) -> Vec<Behavior> {
    actions(kind, b, "")
}
fn actions(kind: &str, b: &Value, boot: &str) -> Vec<Behavior> {
    if kind == "linux_unix_auth" {
        return Vec::new();
    }
    let route = route(kind, b);
    let mut out = Vec::new();
    let mut facts = None;
    for candidate in CANDIDATES.iter().filter(|c| c.kind == route) {
        let facts = facts.get_or_insert_with(|| self::facts(route, b, boot, &[]));
        for &id in candidate.ids {
            let conditions = super::formula::checks(id, route, requirements(id), b, facts);
            if conditions.iter().all(|c| c.met) {
                out.push(Behavior {
                    id,
                    english: candidate.english,
                    korean: candidate.korean,
                    conditions,
                });
            }
        }
    }
    out
}
pub fn stored_operation_checks(
    kind: &str,
    b: &Value,
    boot: &str,
    id: &str,
    indicators: &[String],
) -> Option<Vec<Check>> {
    if matches!(
        (kind, id),
        ("registry_manifest_put", "T1525") | ("terminal_image_start", "T1204" | "T1204.003")
    ) {
        let conditions = super::formula::checks(
            id,
            kind,
            requirements(id),
            b,
            &facts(kind, b, boot, indicators),
        );
        return conditions.iter().all(|c| c.met).then_some(conditions);
    }
    actions(kind, b, boot)
        .into_iter()
        .find(|a| a.id == id)
        .map(|a| a.conditions)
}
pub fn stored_operation_matches(kind: &str, b: &Value, boot: &str, id: &str) -> bool {
    actions(kind, b, boot).iter().any(|a| a.id == id)
}

pub(super) fn map(
    chain: &ChainView,
    b: &Value,
    boot: &str,
    run: &str,
    selected: Option<&str>,
    f: &QueryFilter,
    out: &mut Vec<AttackMapping>,
) {
    // These records identify a server-side account, not its originating process.
    if f.pod.is_some()
        || f.pid.is_some()
        || f.target_id.is_some()
        || f.node.as_deref().is_some_and(|n| {
            !chain
                .src_node
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(&n.to_lowercase())
        })
    {
        return;
    }
    let actions = actions(&chain.chain_kind, b, boot);
    for a in actions {
        if selected.is_some_and(|id| id != a.id) {
            continue;
        }
        let mut basis = b.clone();
        basis["observed_behavior"] = a.korean.into();
        out.push(AttackMapping{technique:technique(a.id).expect("registered technique"),status:MappingStatus::Observed,
            behavior:a.english.into(),limitation:"The event records an operation. Its purpose and authorization require separate context.",
            run_id:run.into(),node:chain.src_node.clone().unwrap_or_default(),boot_id:Some(boot.into()),pod_uid:None,pod_name:None,
            built_image_used_by_pod:None,evidence_ids:vec![chain.chain_id.clone()],
            conditions:a.conditions,basis:f.detail.then_some(basis)});
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn known_image(
    chain: &ChainView,
    b: &Value,
    boot: &str,
    run: &str,
    want: Option<&str>,
    f: &QueryFilter,
    indicators: &[String],
    out: &mut Vec<AttackMapping>,
) {
    let Some(digest) = field(b, "digest") else {
        return;
    };
    if b["boot_id"] != boot
        || !indicators.iter().any(|s| s == digest)
        || f.pid.is_some()
        || f.target_id.is_some()
        || f.pod.is_some()
        || f.node.as_deref().is_some_and(|n| {
            !chain
                .src_node
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(&n.to_lowercase())
        })
    {
        return;
    }
    let (ids,ko,en):(&[&'static str],_,_)=match chain.chain_kind.as_str(){
        "terminal_image_start" =>
            (&["T1204","T1204.003"],"터미널에서 입력한 이미지와 같은 세션에서 시작한 컨테이너 이미지가 분석자가 지정한 악성 해시와 일치합니다.","Terminal input and a container start in the same login session reference a confirmed malicious manifest."),
        "registry_manifest_put" =>
            (&["T1525"],"클러스터 내부 레지스트리가 업로드를 수락했고 저장한 원본 이미지 명세의 해시가 지정한 악성 해시와 일치합니다.","The cluster registry accepted and stored a manifest with the supplied malicious digest."),
        _=>return
    };
    for id in ids
        .iter()
        .copied()
        .filter(|id| want.is_none_or(|w| w == *id))
    {
        let mut basis = b.clone();
        basis["observed_behavior"] = ko.into();
        let conditions = super::formula::checks(
            id,
            &chain.chain_kind,
            requirements(id),
            b,
            &facts(&chain.chain_kind, b, boot, indicators),
        );
        if conditions.iter().any(|c| !c.met) {
            continue;
        }
        basis["indicator_source"] = "analyst_supplied_manifest_digest".into();
        out.push(AttackMapping{technique:technique(id).unwrap(),status:MappingStatus::Observed,behavior:en.into(),limitation:"The supplied image classification is external. The capture establishes the operation and digest.",run_id:run.into(),node:chain.src_node.clone().unwrap_or_default(),boot_id:Some(boot.into()),pod_uid:None,pod_name:None,built_image_used_by_pod:None,evidence_ids:vec![chain.chain_id.clone(),format!("indicator:{digest}")],conditions,basis:f.detail.then_some(basis)});
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn linux_ids(kind: &str, b: &Value) -> Vec<&'static str> {
        linux(kind, b).into_iter().map(|m| m.id).collect()
    }
    #[test]
    fn linux_patterns_need_attributed_records_and_completed_actions() {
        let src = json!({"type":"linux_audit","file_id":"inode-18","offset":20});
        let cases = [
            (
                "audited_file_change",
                json!({"event":"10","executable":"/usr/bin/shred","operation":"wrote","syscall":"18",
                "write_offset":"0","return_value":"4096","inode":128}),
                vec!["T1485"],
            ),
            (
                "audited_service_probe",
                json!({"executable":"/usr/bin/check","pid_at_event":"45","events":[
                {"destination":"127.0.0.1:31000","event":"11","connected":true,"syscall_offset":12,"sockaddr_offset":15},
                {"destination":"127.0.0.1:31001","event":"12","connected":true,"syscall_offset":25,"sockaddr_offset":28},
                {"destination":"127.0.0.1:31002","event":"13","connected":false,"syscall_offset":42,"sockaddr_offset":45}]}),
                vec!["T1046"],
            ),
            (
                "linux_account_event",
                json!({"success":true,"event":"15","account":"reader","executable":"/usr/sbin/useradd","event_type":"ADD_USER"}),
                vec!["T1136", "T1136.001"],
            ),
            (
                "linux_account_event",
                json!({"success":true,"event":"16","account":"writer","executable":"/usr/bin/passwd","event_type":"USER_CHAUTHTOK"}),
                vec!["T1098"],
            ),
            (
                "linux_account_event",
                json!({"success":true,"event":"17","account":"writer","executable":"/usr/sbin/sshd","event_type":"USER_LOGIN","remote_address":"1.1.1.1"}),
                vec!["T1078", "T1133"],
            ),
            (
                "similar_account_creation",
                json!({"account":"operat0r","reference_account":"operator","event":"19","reference_event":"17","reference_offset":6}),
                vec!["T1036", "T1036.010"],
            ),
            (
                "audited_file_change",
                json!({"event":"20","executable":"/usr/bin/cp","inode":192,"operation":"created","path":"/etc/systemd/system/local.service"}),
                vec!["T1543"],
            ),
            (
                "audit_policy_reduced",
                json!({"event":"21","login_uid":"1000","operation":"remove_rule","result":1}),
                vec!["T1685"],
            ),
        ];
        for (kind, mut b, expected) in cases {
            b["source"] = src.clone();
            assert_eq!(linux_ids(kind, &b), expected);
            b["source"]["offset"] = Value::Null;
            assert!(linux_ids(kind, &b).is_empty());
        }
    }
    #[test]
    fn snapshot_deletion_and_exec_have_different_success_conditions() {
        let mut b = json!({"source":{"type":"apiserver_audit","file_id":"audit","offset":4},"audit_id":"edd1824b-f8af-46c3-826a-4bbdb7d1b182","time":"2026-01-01T00:00:00Z","verb":"delete","resource":"volumesnapshots","group":"snapshot.storage.k8s.io","response_code":200,"object_name":"snap","object_uid":"edd1824b-f8af-46c3-826a-4bbdb7d1b183","authenticated_user":"operator","deletion_complete":true,"request_path":"/apis/snapshot.storage.k8s.io/v1/namespaces/work/volumesnapshots/snap","object":{"apiGroup":"snapshot.storage.k8s.io","apiVersion":"v1","resource":"volumesnapshots","name":"snap","namespace":"work"}});
        assert_eq!(operation(&b)[0].id, "T1490");
        b["deletion_complete"] = false.into();
        assert!(operation(&b).is_empty());
        let mut exec = json!({"source":b["source"],"audit_id":b["audit_id"],"time":b["time"],"verb":"create","resource":"pods","subresource":"exec","response_code":101,"object_name":"target","authenticated_user":"operator","command_present":true,"request_path":"/api/v1/namespaces/work/pods/target/exec","object":{"apiVersion":"v1","resource":"pods","namespace":"work","name":"target","subresource":"exec"}});
        assert_eq!(
            operation(&exec)
                .into_iter()
                .map(|a| a.id)
                .collect::<Vec<_>>(),
            ["T1059.013", "T1609", "T1059"]
        );
        exec["response_code"] = 403.into();
        assert!(operation(&exec).is_empty());
    }
    #[test]
    fn catalogue_has_one_criterion_set_per_supported_id() {
        let all = super::super::SUPPORTED;
        let set = all.iter().map(|t| t.id).collect::<BTreeSet<_>>();
        assert_eq!(set.len(), 49);
        assert_eq!(all.len(), 49);
        for id in set {
            assert!(super::super::native_rule(id), "{id}");
        }
    }

    #[test]
    fn internal_reconcilers_and_default_sa_controller_do_not_trigger_discovery_or_account_creation()
    {
        let base_role_query = json!({
            "source": {"type": "apiserver_audit", "file_id": "audit", "offset": 100},
            "audit_id": "11111111-1111-4111-8111-111111111111",
            "time": "2026-11-26T00:00:00Z",
            "verb": "list",
            "group": "rbac.authorization.k8s.io",
            "resource": "clusterroles",
            "subresource": "",
            "response_code": 200,
            "request_path": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "object": {"apiGroup": "rbac.authorization.k8s.io", "apiVersion": "v1", "resource": "clusterroles"}
        });
        for user in [
            "system:apiserver",
            "system:k3s-supervisor",
            "system:kube-controller-manager",
            "system:kube-scheduler",
        ] {
            let mut ev = base_role_query.clone();
            ev["authenticated_user"] = user.into();
            assert!(operation(&ev).is_empty(), "expected exclusion for {user}");
        }
        for user in ["operator", "system:serviceaccount:work:app"] {
            let mut ev = base_role_query.clone();
            ev["authenticated_user"] = user.into();
            let hits: Vec<_> = operation(&ev).into_iter().map(|b| b.id).collect();
            assert_eq!(hits, vec!["T1069"], "expected T1069 for {user}");
        }

        let base_sa_create = json!({
            "source": {"type": "apiserver_audit", "file_id": "audit", "offset": 200},
            "audit_id": "22222222-2222-4222-8222-222222222222",
            "time": "2026-11-26T00:00:00Z",
            "verb": "create",
            "group": "",
            "resource": "serviceaccounts",
            "subresource": "",
            "namespace": "work",
            "object_uid": "33333333-3333-4333-8333-333333333333",
            "response_code": 201,
            "request_path": "/api/v1/namespaces/work/serviceaccounts",
            "object": {"apiVersion": "v1", "namespace": "work", "resource": "serviceaccounts"}
        });
        let mut default_sa = base_sa_create.clone();
        default_sa["authenticated_user"] =
            "system:serviceaccount:kube-system:service-account-controller".into();
        default_sa["object_name"] = "default".into();
        assert!(operation(&default_sa).is_empty());

        let mut custom_sa = base_sa_create;
        custom_sa["authenticated_user"] = "system:serviceaccount:work:app".into();
        custom_sa["object_name"] = "evil-sa".into();
        let sa_hits: Vec<_> = operation(&custom_sa).into_iter().map(|b| b.id).collect();
        assert_eq!(sa_hits, vec!["T1136"]);
    }
}
