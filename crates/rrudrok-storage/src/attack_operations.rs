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
}
fn behavior(id: &'static str, english: &'static str, korean: &'static str) -> Behavior {
    Behavior {
        id,
        english,
        korean,
    }
}
fn source(b: &Value, kind: &str) -> bool {
    b["source"]["type"] == kind
        && field(&b["source"], "file_id").is_some()
        && b["source"]["offset"].is_u64()
}
fn success_login_ip(b: &Value) -> bool {
    let Some(std::net::IpAddr::V4(ip)) = field(b, "remote_address").and_then(|s| s.parse().ok())
    else {
        return false;
    };
    crate::attribution::public_ipv4(ip)
}
pub(super) fn internal_rbac_reconciler(user: &str) -> bool {
    matches!(
        user,
        "system:apiserver"
            | "system:k3s-supervisor"
            | "system:kube-controller-manager"
            | "system:kube-scheduler"
    )
}
fn operation(b: &Value) -> Vec<Behavior> {
    let mut out = Vec::new();
    let (Some(verb), Some(resource), Some(code), Some(path), Some(user)) = (
        field(b, "verb"),
        field(b, "resource"),
        b["response_code"].as_u64(),
        field(b, "request_path"),
        field(b, "authenticated_user"),
    ) else {
        return out;
    };
    let obj = &b["object"];
    let group = b["group"].as_str().unwrap_or("");
    let sub = b["subresource"].as_str().unwrap_or("");
    if !source(b, "apiserver_audit")
        || !field(b, "audit_id").is_some_and(super::super::attribution::audit_uuid)
        || field(b, "time").is_none()
        || obj["resource"] != resource
        || obj["apiGroup"].as_str().unwrap_or("") != group
        || obj["subresource"].as_str().unwrap_or("") != sub
        || !super::super::attribution::operation_path(
            path,
            group,
            obj["apiVersion"].as_str().unwrap_or("v1"),
            obj,
            verb,
        )
    {
        return out;
    }
    let uid = field(b, "object_uid").is_some_and(super::super::attribution::audit_uuid);
    let named = field(b, "object_name").is_some();
    let direct_user = b["effective_user"]
        .as_str()
        .is_none_or(|effective| effective == user);
    match (group, resource, sub, verb, code) {
        (
            "rbac.authorization.k8s.io",
            "roles" | "clusterroles" | "rolebindings" | "clusterrolebindings",
            "",
            "get" | "list",
            200,
        ) if !(direct_user && internal_rbac_reconciler(user)) => out.push(behavior(
            "T1069",
            "The API server completed a role or binding query.",
            "API 서버가 역할 또는 권한 연결 조회에 성공 응답을 보냈습니다.",
        )),
        (
            "rbac.authorization.k8s.io",
            "rolebindings" | "clusterrolebindings",
            "",
            "create",
            201,
        ) if uid
            && named
            && b["role_ref"]["apiGroup"] == "rbac.authorization.k8s.io"
            && matches!(b["role_ref"]["kind"].as_str(), Some("Role" | "ClusterRole"))
            && field(&b["role_ref"], "name").is_some()
            && b["subjects"].as_array().is_some_and(|a| {
                a.iter().any(|s| {
                    matches!(
                        s["kind"].as_str(),
                        Some("User" | "Group" | "ServiceAccount")
                    ) && field(s, "name").is_some()
                })
            }) =>
        {
            for id in ["T1098", "T1098.006"] {
                out.push(behavior(
                    id,
                    "The API server created a role binding with named subjects.",
                    "API 서버가 권한을 받을 주체와 역할이 명시된 권한 연결을 생성했습니다.",
                ));
            }
        }
        ("", "serviceaccounts", "", "create", 201)
            if uid
                && named
                && !(direct_user
                    && user == "system:serviceaccount:kube-system:service-account-controller"
                    && b["object_name"] == "default") =>
        {
            out.push(behavior(
                "T1136",
                "The API server created a service account.",
                "API 서버가 서비스 계정을 만들고 새 계정의 고유 번호를 반환했습니다.",
            ))
        }
        ("", "pods", "exec", "get" | "create", 101)
            if named
                && b["command_present"] == true
                && b.get("exec_command").is_none_or(|v| {
                    v.as_array().is_some_and(|args| {
                        args.first()
                            .and_then(|a| a.as_str())
                            .is_some_and(|s| !s.is_empty())
                            && args.iter().all(|a| a.is_string())
                    })
                }) =>
        {
            for id in ["T1059.013", "T1609", "T1059"] {
                out.push(behavior(
                    id,
                    "The API server accepted a command execution stream for a named Pod.",
                    "API 서버가 파드 이름과 명령 인자가 담긴 실행 연결을 수락했습니다.",
                ));
            }
            if user.starts_with("system:serviceaccount:")
                && b["effective_user"] == user
                && field(b, "bound_pod_uid").is_some_and(super::super::attribution::audit_uuid)
            {
                for id in ["T1078", "T1078.001"] {
                    if id == "T1078"
                        || user
                            .strip_prefix("system:serviceaccount:")
                            .and_then(|s| s.split_once(':'))
                            .is_some_and(|(ns, sa)| !ns.is_empty() && sa == "default")
                    {
                        out.push(behavior(
                            id,
                            "A bound service account authenticated a Pod command stream.",
                            "API 서버가 서비스 계정을 인증하고 파드 명령 실행 연결을 수락했습니다.",
                        ));
                    }
                }
            }
        }
        ("", "secrets", "", "get" | "list", 200) if b["credential_field_returned"] == true => {
            for id in ["T1552", "T1552.007"] {
                out.push(behavior(
                    id,
                    "A Secret response included a populated credential field.",
                    "API 서버가 암호나 개인 키 값이 들어 있는 Secret을 반환했습니다.",
                ));
            }
        }
        ("" | "events.k8s.io", "events", "", "delete", 200)
            if uid && named && b["deletion_complete"] == true =>
        {
            out.push(behavior(
                "T1070",
                "The API server confirmed deletion of an Event.",
                "API 서버가 이벤트를 삭제한 결과와 대상의 고유 번호를 확인했습니다.",
            ))
        }
        (
            "snapshot.storage.k8s.io",
            "volumesnapshots" | "volumesnapshotcontents",
            "",
            "delete",
            200,
        ) if uid && named && b["deletion_complete"] == true => out.push(behavior(
            "T1490",
            "The API server confirmed removal of a snapshot resource.",
            "API 서버에서 복구용 스냅샷 객체의 삭제가 완료됐습니다.",
        )),
        ("apps", "daemonsets", "", "create", 201)
            if uid && named && b["workload_template"] == true =>
        {
            for id in ["T1543", "T1543.005"] {
                out.push(behavior(
                    id,
                    "The API server created a DaemonSet with a container template.",
                    "API 서버가 컨테이너 실행 설정이 든 DaemonSet을 생성했습니다.",
                ));
            }
        }
        ("batch", "cronjobs", "", "create", 201)
            if uid && named && b["scheduled_template"] == true =>
        {
            for id in ["T1053", "T1053.007"] {
                out.push(behavior(
                    id,
                    "The API server created a CronJob with a schedule and a workload.",
                    "일정과 실행할 컨테이너가 명시된 CronJob을 API 서버가 생성했습니다.",
                ));
            }
        }
        _ => {}
    }
    out
}
fn linux(kind: &str, b: &Value) -> Vec<Behavior> {
    if !source(b, "linux_audit") {
        return vec![];
    }
    match kind{
        "audited_service_probe" if field(b,"executable").is_some() && field(b,"pid_at_event").is_some() && b["events"].as_array().is_some_and(|es|{
            es.iter().filter_map(|e|field(e,"destination")).collect::<BTreeSet<_>>().len()>=3 && es.iter().all(|e|e["event"].is_string() && e["syscall_offset"].is_u64() && e["sockaddr_offset"].is_u64()) && es.iter().any(|e|e["connected"]==true) && es.iter().any(|e|e["connected"]==false) })=>
            vec![behavior("T1046","One audit subject probed multiple TCP endpoints with successful and refused connections.","같은 실행 주체가 서로 다른 서비스 주소를 검사했고 연결 성공과 거부가 모두 기록됐습니다.")],
        "audit_policy_reduced" if field(b,"event").is_some() && field(b,"login_uid").is_some() && b["result"]==1 &&
            (b["operation"]=="remove_rule" || (b["enabled"]=="0" && matches!(b["old"].as_str(),Some("1"|"2"))))=>
            vec![behavior("T1685","Linux audited successful removal of an audit rule or disabling of auditing.","Linux 감사 기록에서 감사 규칙 삭제 또는 감사 기능 해제의 성공을 확인했습니다.")],
        "audited_file_change" if field(b,"event").is_some() && matches!(b["executable"].as_str(),Some("/usr/bin/shred"|"/bin/shred")) &&
            b["operation"]=="wrote" && matches!(b["syscall"].as_str(), Some("1" | "18")) && field(b,"write_offset").and_then(|s|u64::from_str_radix(s,16).ok())==Some(0) &&
            field(b,"return_value").and_then(|v|v.parse::<u64>().ok()).is_some_and(|n|n>0) && b["inode"].as_u64().is_some_and(|n|n>0)=>
            vec![behavior("T1485","Linux audited a successful overwrite at offset zero by the file overwrite utility.","파일 덮어쓰기 도구가 대상 파일의 시작 위치에 실제로 기록한 바이트를 확인했습니다.")],
        "linux_account_event" if b["success"]==true && field(b,"event").is_some() && (field(b,"account").is_some() || (b["event_type"]=="ADD_USER" && b["account_uid"].as_u64().is_some_and(|n| n<u32::MAX as u64))) && field(b,"executable").is_some()=>{
            match b["event_type"].as_str(){
                Some("ADD_USER")=>["T1136","T1136.001"].map(|id|behavior(id,"Linux audited a successful local account creation.","Linux 감사 기록에서 로컬 계정 생성 성공을 확인했습니다.")).into(),
                Some("USER_CHAUTHTOK")=>vec![behavior("T1098","Linux audited a successful account credential change.","Linux 감사 기록에 계정 인증 정보 변경 성공이 남았습니다.")],
                Some("USER_AUTH") if b["local_unix_auth"]==true=>
                    ["T1078","T1078.003"].map(|id|behavior(id,"The local UNIX authentication module accepted the account.","로컬 계정 인증 모듈이 해당 계정을 인증했습니다.")).into(),
                Some("USER_LOGIN") if b["executable"]=="/usr/sbin/sshd" && success_login_ip(b)=>
                    ["T1078","T1133"].map(|id|behavior(id,"SSH recorded a successful login from a routable external address.","SSH 서비스가 외부 IP에서 온 로그인을 성공으로 기록했습니다.")).into(),
                _=>vec![]
            }
        }
        "linux_password_pattern" if field(b,"remote_address").is_some() && b["events"].as_array().is_some_and(|a|a.iter().filter_map(|e|field(e,"id")).collect::<BTreeSet<_>>().len()>=3)=>
            vec![behavior("T1110","A single client repeatedly failed password authentication at one service.","한 출발지에서 같은 서비스의 암호 인증에 짧은 시간 안에 반복해서 실패했습니다.")],
        "similar_account_creation" if field(b,"account").is_some() && field(b,"reference_account").is_some() && b["account"]!=b["reference_account"] && field(b,"event").is_some() && field(b,"reference_event").is_some() && b["reference_offset"].is_u64()=>
            ["T1036","T1036.010"].map(|id|behavior(id,"A newly created account resembles another account with an earlier login.","먼저 로그인한 계정과 이름이 닮은 다른 계정이 생성됐습니다.")).into(),
        "audited_file_change" if field(b,"event").is_some() && field(b,"executable").is_some() && b["inode"].as_u64().is_some_and(|n|n>0) &&
            matches!(b["operation"].as_str(),Some("created"|"wrote"|"renamed into place")) &&
            field(b,"path").is_some_and(|p|p.ends_with(".service") && ["/etc/systemd/system/","/run/systemd/system/","/usr/lib/systemd/system/","/lib/systemd/system/"].iter().any(|s|p.starts_with(s)))=>
            vec![behavior("T1543","Linux audited a change to a service unit file.","Linux 감사 기록에서 서비스를 정의하는 파일의 변경을 확인했습니다.")],
        _=>vec![]
    }
}
fn actions(kind: &str, b: &Value, boot: &str) -> Vec<Behavior> {
    if kind == "k8s_resource_operation" {
        operation(b)
    } else if kind == "sampled_link_pressure"
        && b["boot_id"] == boot
        && b["source"] == "local_sflow_agent"
        && b["discarded"].as_u64().is_some_and(|n| n > 0)
        && b["sources"].as_u64().is_some_and(|n| n >= 16)
        && field(b, "first_packet")
            .zip(field(b, "last_packet"))
            .is_some_and(|(a, c)| a != c)
    {
        vec![behavior("T1498","A local sFlow agent measured concentrated inbound UDP traffic, high link utilization and growing discards.","노드의 트래픽 측정 프로그램이 한 주소에 집중된 UDP 유입과 같은 인터페이스의 대역폭 포화·패킷 폐기를 기록했습니다.")]
    } else {
        linux(kind, b)
    }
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
            conditions:requirements(a.id).iter().map(|&(condition,label)|Check{condition,label,met:true}).collect(),basis:f.detail.then_some(basis)});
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
        "terminal_image_start" if source(b,"podman_journal") && b["terminal_source"]["type"]=="linux_audit" && b["terminal_source"]["offset"].is_u64()
            && b["terminal_source"]["file_id"].is_string() && b["login_uid"].is_u64() && b["session"].is_u64()
            && field(b,"container_id").is_some_and(|v|v.len()==64 && v.bytes().all(|b|b.is_ascii_hexdigit())) && field(b,"image").and_then(|v|v.rsplit_once('@')).is_some_and(|(_,d)|d==digest) =>
            (&["T1204","T1204.003"],"터미널에서 입력한 이미지와 같은 세션에서 시작한 컨테이너 이미지가 분석자가 지정한 악성 해시와 일치합니다.","Terminal input and a container start in the same login session reference a confirmed malicious manifest."),
        "registry_manifest_put" if source(b,"registry_access") && b["blob"]["type"]=="registry_blob" && b["blob"]["file_id"].is_string() && b["repository_link"]["type"]=="registry_revision" && b["repository_link"]["file_id"].is_string() && b["status"]==201
            && field(b,"registry_pod").is_some_and(crate::attribution::audit_uuid) && field(b,"request_id").is_some_and(crate::attribution::audit_uuid) =>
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
        basis["indicator_source"] = "analyst_supplied_manifest_digest".into();
        out.push(AttackMapping{technique:technique(id).unwrap(),status:MappingStatus::Observed,behavior:en.into(),limitation:"The supplied image classification is external. The capture establishes the operation and digest.",run_id:run.into(),node:chain.src_node.clone().unwrap_or_default(),boot_id:Some(boot.into()),pod_uid:None,pod_name:None,built_image_used_by_pod:None,evidence_ids:vec![chain.chain_id.clone(),format!("indicator:{digest}")],conditions:requirements(id).iter().map(|&(condition,label)|Check{condition,label,met:true}).collect(),basis:f.detail.then_some(basis)});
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
