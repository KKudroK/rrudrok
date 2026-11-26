use anyhow::{bail, Context, Result};
use rrudrok_storage::attack::{
    self, AttackBehaviorChain, AttackMapping, ChainPivot, ChainStage, Check, MappingStatus,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
};

#[derive(Deserialize)]
struct Catalog {
    source: String,
    tactics: Vec<Tactic>,
}

#[derive(Deserialize)]
struct Tactic {
    id: String,
    name: String,
    techniques: BTreeMap<String, String>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn json_for_script_tag(value: &Value) -> Result<String> {
    let raw = serde_json::to_string(value)?;
    Ok(raw
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

fn scope_title(r: &AttackMapping) -> String {
    if let Some(name) = r.pod_name.as_deref() {
        return name.to_owned();
    }
    if let Some(uid) = r.pod_uid.as_deref() {
        return uid.to_owned();
    }
    if let Some(cid) = r
        .basis
        .as_ref()
        .and_then(|b| b["container_id"].as_str())
        .filter(|s| !s.is_empty())
    {
        return format!("container:{}", &cid[..cid.len().min(12)]);
    }
    format!("host:{}", r.node)
}

fn diag_reason(code: &str, message: &str) -> Option<(&'static str, &'static str)> {
    let label = match code {
        "K8S_AUDIT_COVERAGE" => "API 서버 감사 기록",
        "LINUX_AUDIT_COVERAGE" => "Linux 감사 기록",
        _ => return None,
    };
    let reason = if message.contains("verified host service writer unavailable") {
        "작성한 호스트 서비스를 식별하지 못했습니다."
    } else if message.contains("writable files unavailable") {
        "서비스가 연 감사 파일의 위치를 복원하지 못했습니다."
    } else if message.contains("no complete supported records") {
        "감사 파일에서 해석 가능한 완전한 이벤트를 복원하지 못했습니다."
    } else if message.contains("complete records recovered") {
        "완전한 이벤트가 복원됐습니다. 이 기법에 필요한 조건 전체를 충족한 결과는 없습니다."
    } else {
        return None;
    };
    Some((label, reason))
}

pub fn build_payload(
    rows: &[AttackMapping],
    chains: &[AttackBehaviorChain],
    selected_pod: Option<&str>,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
) -> Result<Value> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let ids: BTreeSet<_> = catalog
        .tactics
        .iter()
        .flat_map(|t| t.techniques.keys().map(String::as_str))
        .collect();
    let names: BTreeMap<_, _> = catalog
        .tactics
        .iter()
        .flat_map(|t| {
            t.techniques
                .iter()
                .map(|(id, name)| (id.as_str(), name.split(" (").next().unwrap_or(name)))
        })
        .collect();

    let mut tactics_by_id = BTreeMap::<&str, Vec<String>>::new();
    for t in &catalog.tactics {
        for id in t.techniques.keys() {
            tactics_by_id
                .entry(id.as_str())
                .or_default()
                .push(t.name.clone());
        }
    }

    let mut by_tech = BTreeMap::<&str, Vec<(usize, &AttackMapping)>>::new();
    let mut pod_siblings = BTreeMap::<String, BTreeSet<String>>::new();
    for (i, r) in rows.iter().enumerate() {
        by_tech.entry(r.technique.id).or_default().push((i, r));
        if let Some(uid) = r.pod_uid.as_deref().filter(|s| !s.is_empty()) {
            pod_siblings
                .entry(uid.to_owned())
                .or_default()
                .insert(r.technique.id.to_owned());
        }
    }

    let mut diag_by_tech = BTreeMap::<&str, Vec<Value>>::new();
    for id in ids.iter().copied() {
        let sources: &[&str] = match id {
            "T1053.007" | "T1069" | "T1098.006" | "T1609" | "T1059.013" | "T1552.007" | "T1610"
            | "T1490" | "T1543.005" => &["K8S_AUDIT_COVERAGE"],
            "T1046" | "T1133" | "T1136.001" | "T1485" | "T1685" | "T1036.010" | "T1204"
            | "T1204.003" => &["LINUX_AUDIT_COVERAGE"],
            "T1098" | "T1136" | "T1543" => &["K8S_AUDIT_COVERAGE", "LINUX_AUDIT_COVERAGE"],
            _ => &[],
        };
        let list: Vec<_> = diagnostics
            .iter()
            .filter(|d| sources.contains(&d.code.as_str()))
            .filter_map(|d| {
                let (label, reason) = diag_reason(&d.code, &d.message)?;
                Some(json!({"node": d.node_name, "label": label, "reason": reason}))
            })
            .collect();
        if !list.is_empty() {
            diag_by_tech.insert(id, list);
        }
    }

    let mut techniques_json = serde_json::Map::new();
    for id in ids
        .iter()
        .copied()
        .chain(by_tech.keys().copied().filter(|id| !ids.contains(id)))
    {
        let tech_meta = attack::technique(id);
        let title = tech_meta
            .map(|t| t.name)
            .or_else(|| names.get(id).copied())
            .unwrap_or(id);
        let native = attack::native_rule(id);
        let found = by_tech.get(id);
        let best_status = found
            .and_then(|rs| rs.iter().map(|(_, r)| &r.status).min())
            .map(|s| match s {
                MappingStatus::Observed => "seen",
                MappingStatus::InsufficientEvidence => "pending",
            })
            .unwrap_or("empty");

        let records: Vec<Value> = found
            .map(|rs| {
                rs.iter()
                    .map(|(row_idx, r)| {
                        let formula = crate::attack_evidence::formula(r);
                        let steps: Vec<Value> = crate::attack_evidence::steps(r)
                            .into_iter()
                            .map(|s| json!({"layer": s.layer, "text": s.text, "source": s.source}))
                            .collect();
                        let locations: Vec<Value> = crate::attack_evidence::explain(r)
                            .into_iter()
                            .map(|l| json!({"label": l.ko, "value": l.value}))
                            .collect();
                        let siblings: Vec<String> = r
                            .pod_uid
                            .as_deref()
                            .and_then(|uid| pod_siblings.get(uid))
                            .map(|s| s.iter().cloned().collect())
                            .unwrap_or_default();
                        json!({
                            "row_id": row_idx,
                            "status": if r.status == MappingStatus::Observed { "seen" } else { "pending" },
                            "scope": scope_title(r),
                            "node": r.node,
                            "boot_id": r.boot_id,
                            "pod_uid": r.pod_uid,
                            "run_id": r.run_id,
                            "behavior": crate::attack_evidence::describe(r),
                            "limitation": crate::attack_evidence::limitation(r),
                            "formula": formula,
                            "steps": steps,
                            "locations": locations,
                            "evidence_ids": r.evidence_ids,
                            "siblings": siblings,
                            "raw_basis": r.basis,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        techniques_json.insert(
            id.to_owned(),
            json!({
                "id": id,
                "name": title,
                "tactics": tactics_by_id.get(id).cloned().unwrap_or_else(|| vec!["Host Out-of-Matrix".into()]),
                "native_rule": native,
                "status": best_status,
                "url": format!("https://attack.mitre.org/versions/v20/techniques/{}/", id.replace('.', "/")),
                "template_formula": crate::attack_evidence::template_formula(id),
                "diagnostics": diag_by_tech.get(id).cloned().unwrap_or_default(),
                "records": records,
            }),
        );
    }

    let observed_count = ids
        .iter()
        .filter(|id| {
            by_tech
                .get(**id)
                .is_some_and(|rs| rs.iter().any(|(_, r)| r.status == MappingStatus::Observed))
        })
        .count();
    let native_count = ids.iter().filter(|id| attack::native_rule(id)).count();
    let run_id = rows.first().map(|r| r.run_id.clone()).unwrap_or_default();
    let nodes: Vec<String> = rows
        .iter()
        .map(|r| r.node.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(json!({
        "source": catalog.source,
        "run_id": run_id,
        "nodes": nodes,
        "selected_pod": selected_pod,
        "matrix_total": ids.len(),
        "observed_count": observed_count,
        "native_count": native_count,
        "techniques": techniques_json,
        "chains": chains,
    }))
}

pub fn render_html(
    rows: &[AttackMapping],
    chains: &[AttackBehaviorChain],
    selected_pod: Option<&str>,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
) -> Result<String> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let payload = build_payload(rows, chains, selected_pod, diagnostics)?;
    let ids: BTreeSet<_> = catalog
        .tactics
        .iter()
        .flat_map(|t| t.techniques.keys().map(String::as_str))
        .collect();
    let names: BTreeMap<_, _> = catalog
        .tactics
        .iter()
        .flat_map(|t| {
            t.techniques
                .iter()
                .map(|(id, name)| (id.as_str(), name.split(" (").next().unwrap_or(name)))
        })
        .collect();
    let mut by_tech = BTreeMap::<&str, Vec<&AttackMapping>>::new();
    for row in rows {
        by_tech.entry(row.technique.id).or_default().push(row);
    }

    let observed = payload["observed_count"].as_u64().unwrap_or(0);
    let native = payload["native_count"].as_u64().unwrap_or(0);
    let total = ids.len();

    let mut page = String::from(
        r#"<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>rrudrok · Containers Matrix</title><style>"#,
    );
    page.push_str(include_str!("attack_matrix.css"));
    page.push_str("</style></head><body><header><h1>MITRE ATT&amp;CK® · Containers Matrix</h1>");
    if let Some(row) = rows.first() {
        let nodes: BTreeSet<_> = rows.iter().map(|r| r.node.as_str()).collect();
        let node = if nodes.len() == 1 {
            esc(&row.node)
        } else {
            format!("{}개", nodes.len())
        };
        write!(page, "<p>분석 {} · 노드 {node}</p>", esc(&row.run_id))?;
    } else {
        page.push_str("<p>선택한 범위에서 일치하는 근거가 없습니다.</p>");
    }
    if let Some(pod) = selected_pod {
        write!(page, "<p>선택한 파드 <code>{}</code></p>", esc(pod))?;
    }

    page.push_str("</header><main><div class=\"tools\"><div class=\"stats\">");
    write!(
        page,
        "<span>관측된 기법 <strong>{observed} / {total}</strong></span><span>지원 규칙 <strong>{native}</strong></span>"
    )?;
    if let Some(cron_rows) = by_tech.get("T1053.003") {
        let cls = if cron_rows
            .iter()
            .any(|r| r.status == MappingStatus::Observed)
        {
            "seen"
        } else {
            "pending"
        };
        write!(
            page,
            "<button type=\"button\" class=\"pill {cls}\" data-tech=\"T1053.003\">호스트 T1053.003 Cron</button>"
        )?;
    }
    page.push_str("</div><div class=\"toolbar-right\">");
    if !chains.is_empty() {
        page.push_str(
            "<div class=\"chain-bar\"><select id=\"chain-select\" aria-label=\"행동 체인 선택\">",
        );
        for c in chains {
            let seq = c
                .stages
                .iter()
                .map(|s| s.technique_id.as_str())
                .collect::<Vec<_>>()
                .join(" → ");
            write!(
                page,
                "<option value=\"{}\">{} ({}단계): {}</option>",
                esc(&c.chain_id),
                esc(&c.chain_id),
                c.stages.len(),
                esc(&seq)
            )?;
        }
        page.push_str("</select><button type=\"button\" id=\"chain-highlight\">Matrix 강조</button><button type=\"button\" id=\"chain-inspect\">체인 흐름 보기</button></div>");
    }
    write!(
        page,
        "<a href=\"{}\" target=\"_blank\" rel=\"noreferrer\">공식 Matrix</a></div></div>",
        esc(&catalog.source)
    )?;

    page.push_str("<div class=\"board\"><div class=\"viewport\" tabindex=\"0\" aria-label=\"컨테이너 전술과 기법\"><div class=\"matrix\">");
    for tactic in &catalog.tactics {
        write!(
            page,
            "<section class=\"tactic\" data-name=\"{}\"><h3>{}<small>{} · 기법 {}개</small></h3>",
            esc(&tactic.name),
            esc(&tactic.name),
            esc(&tactic.id),
            tactic.techniques.len()
        )?;
        for (id, name) in &tactic.techniques {
            let class = by_tech
                .get(id.as_str())
                .and_then(|rs| rs.iter().map(|r| &r.status).min())
                .map(|s| match s {
                    MappingStatus::Observed => "seen",
                    MappingStatus::InsufficientEvidence => "pending",
                })
                .unwrap_or("empty");
            let child = if id.contains('.') { " child" } else { "" };
            let name = names.get(id.as_str()).copied().unwrap_or(name);
            write!(
                page,
                "<button type=\"button\" class=\"cell {class}{child}\" data-tech=\"{id}\"><b>{id}</b><span class=\"name\">{}</span></button>",
                esc(name)
            )?;
        }
        page.push_str("</section>");
    }
    page.push_str("</div></div><div class=\"legend\"><span class=\"empty\">미검출</span><span class=\"pending\">추가 근거 필요</span><span class=\"seen\">관측됨</span><span class=\"hint\">기법을 누르면 판정 공식·변수 실제값·메모리 근거가 열립니다</span></div></div>");

    let embedded = json_for_script_tag(&payload)?;
    write!(
        page,
        "</main><dialog aria-labelledby=\"drawer-heading\"><button class=\"close\" autofocus aria-label=\"닫기\">×</button><div class=\"contents\"></div></dialog><script id=\"matrix-data\" type=\"application/json\">{embedded}</script><script>"
    )?;
    page.push_str(include_str!("attack_matrix.js"));
    page.push_str("</script></body></html>");
    Ok(page)
}

pub fn write(
    path: &Path,
    rows: &[AttackMapping],
    chains: &[AttackBehaviorChain],
    selected_pod: Option<&str>,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
) -> Result<()> {
    let page = render_html(rows, chains, selected_pod, diagnostics)?;
    let mut handle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("refusing to write Matrix report {}", path.display()))?;
    handle.write_all(page.as_bytes())?;
    Ok(())
}

#[derive(Deserialize)]
struct SavedTechnique {
    id: String,
}

#[derive(Deserialize)]
struct SavedCheck {
    condition: String,
    label: String,
    met: bool,
}

#[derive(Deserialize)]
struct SavedMapping {
    technique: SavedTechnique,
    status: String,
    behavior: String,
    limitation: String,
    run_id: String,
    node: String,
    boot_id: Option<String>,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    built_image_used_by_pod: Option<bool>,
    evidence_ids: Vec<String>,
    conditions: Vec<SavedCheck>,
    basis: Option<Value>,
}

#[derive(Deserialize)]
struct SavedChainStage {
    step_index: usize,
    technique_id: String,
    technique_name: String,
    tactic: String,
    node: String,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    process_key: Option<String>,
    host_pid: Option<i64>,
    behavior: String,
    evidence_ids: Vec<String>,
}

#[derive(Deserialize)]
struct SavedChainPivot {
    kind: String,
    from_stage: usize,
    to_stage: usize,
    summary: String,
    anchor_id: String,
}

#[derive(Deserialize)]
struct SavedChain {
    chain_id: String,
    nodes: Vec<String>,
    pod_uids: Vec<String>,
    tactics: Vec<String>,
    technique_ids: Vec<String>,
    order_status: String,
    stages: Vec<SavedChainStage>,
    pivots: Vec<SavedChainPivot>,
    limitation: String,
}

fn static_mapping_limitation(s: &str) -> Result<&'static str> {
    match s {
        "A successful list does not identify intent or later use of the response." => Ok("A successful list does not identify intent or later use of the response."),
        "Dispatch does not identify the schedule entry or prove the command outcome." => Ok("Dispatch does not identify the schedule entry or prove the command outcome."),
        "Ownership does not identify the scheduler or the command outcome." => Ok("Ownership does not identify the scheduler or the command outcome."),
        "The audit identifies the submitting account. Deployment intent is unknown." => Ok("The audit identifies the submitting account. Deployment intent is unknown."),
        "The build record does not identify the requesting person or intent." => Ok("The build record does not identify the requesting person or intent."),
        "The client retained a completed response. Independent server confirmation and user intent are unknown." => Ok("The client retained a completed response. Independent server confirmation and user intent are unknown."),
        "The event records an operation. Its purpose and authorization require separate context." => Ok("The event records an operation. Its purpose and authorization require separate context."),
        "The supplied image classification is external. The capture establishes the operation and digest." => Ok("The supplied image classification is external. The capture establishes the operation and digest."),
        "This evidence identifies the observed operation. It does not establish intent or identify a person." => Ok("This evidence identifies the observed operation. It does not establish intent or identify a person."),
        "Token cryptographic signature and exact creation-to-use ordering are not proven from memory alone." => Ok("Token cryptographic signature and exact creation-to-use ordering are not proven from memory alone."),
        other => bail!("unsupported saved mapping limitation: {other}"),
    }
}

fn static_requirement(
    tech_id: &str,
    cond: &str,
    label: &str,
) -> Result<(&'static str, &'static str)> {
    if let Some(&(c, l)) = attack::requirements(tech_id)
        .iter()
        .find(|&&(c, l)| c == cond && l == label)
    {
        return Ok((c, l));
    }
    for t in attack::SUPPORTED {
        if let Some(&(c, l)) = attack::requirements(t.id)
            .iter()
            .find(|&&(c, l)| c == cond && l == label)
        {
            return Ok((c, l));
        }
    }
    const EXTRA_CHECKS: &[(&str, &str)] = &[
        ("accepted_mining_share", "커널 소켓에서 채굴 작업과 같은 번호의 결과 제출, 풀의 수락 응답을 확인했습니다."),
        ("action", "API 서버가 일정과 컨테이너 정의가 있는 CronJob 생성을 완료"),
        ("action", "Kubernetes 이벤트 삭제 완료 또는 열린 로그 파일의 연결 해제 확인"),
        ("action", "Linux 감사 설정 변경 성공 및 기존 규칙 제거 또는 감사 기능 해제 확인"),
        ("action", "같은 인터페이스의 연속 측정에서 수신 대역폭 포화·폐기 증가와 같은 목적지로 집중된 다수 출발지 확인"),
        ("action", "계정 생성 성공 및 생성 대상 확인"),
        ("action", "계정의 암호 또는 권한이 실제로 변경됨"),
        ("action", "기존 로그인 계정과 이름이 닮은 별도 계정의 생성 성공 확인"),
        ("action", "내부 레지스트리의 업로드 완료·저장 바이트 해시와 분석자가 지정한 악성 이미지 해시가 일치"),
        ("action", "덮어쓰기 도구가 대상 파일의 시작 위치에 데이터를 실제로 기록한 감사 이벤트"),
        ("action", "동일 감사 주체가 1분 안에 서로 다른 서비스 주소 3개 이상에 연결하고 성공과 거부를 모두 기록"),
        ("action", "복구 스냅샷의 고유 번호와 삭제 완료 확인"),
        ("action", "생성된 권한 연결의 역할과 권한을 받은 주체 확인"),
        ("action", "실제로 사용된 계정과 성공한 로그인 또는 인증된 명령 실행 확인"),
        ("action", "역할 또는 권한 연결 목록의 조회 성공"),
        ("action", "예약 관리자의 실행 또는 예약 객체의 생성 성공 확인"),
        ("action", "외부 IP에서 SSH 서비스로 성공한 로그인 확인"),
        ("action", "컨테이너 API에서 자격 정보가 든 Secret을 읽었거나 파일·프로세스에서 같은 값 확인"),
        ("action", "컨테이너 명령 실행 요청의 대상·명령 인자와 서버의 연결 수락 확인"),
        ("action", "컨테이너 서비스 생성 성공 또는 호스트 서비스 설정의 실제 변경 확인"),
        ("action", "터미널에 입력한 이미지 실행 명령·같은 로그인 세션의 실제 시작·지정한 악성 이미지 해시 일치"),
        ("actor", "기록에 남은 계정 또는 프로세스와 대상이 확인됨"),
        ("bound_token_cross_pod", "클라이언트 파드가 다른 파드에 발급된 토큰으로 요청했고 API 서버가 같은 요청 번호와 발급 대상 UID로 인증했습니다."),
        ("capture_identity", "같은 노드의 부팅 번호와 해당 수집본 번호 일치"),
        ("captured_pod", "소유 관계의 파드 UID와 분석 대상 파드 UID 일치"),
        ("captured_task", "같은 부팅의 실제 프로세스·시작 번호·파드 UID와 Core가 일치"),
        ("created_pod", "API 서버의 실제 파드 생성 완료 기록과 HTTP 201·감사 파일 위치 확인"),
        ("credential_in_error", "환경변수의 자격 값 전체가 같은 프로세스의 Go 오류 메시지에 그대로 복사되어 있었습니다."),
        ("cross_service_credential_reuse", "한 서비스에서 받은 계정·암호 목록 중 서로 다른 두 쌍 이상이 다른 서비스로 제출됐고, 그중 한 계정의 로그인 성공 응답도 확인했습니다."),
        ("cross_service_token_use", "한 파드의 응답에 있던 애플리케이션 토큰이 다른 서비스로 보낸 인증 헤더와 일치했고 클라이언트가 성공 응답을 받았습니다."),
        ("dispatched", "해당 항목에서 전달된 명령 또는 실제 자식 프로세스를 식별"),
        ("distinct_objects", "세 객체 각각의 고유 번호 확인"),
        ("go_client_response", "Go 클라이언트가 Kubernetes API로 리소스 목록을 요청하고 HTTP 200과 요청 번호를 받았습니다."),
        ("go_client_response", "Go 클라이언트가 역할 또는 권한 연결을 조회하고 HTTP 200과 요청 번호를 받았습니다."),
        ("go_objects", "같은 프로세스 Core에서 Go 요청·응답 객체 주소와 원본 바이트 위치 확인"),
        ("host_root_transition", "같은 컨테이너의 부모는 파드 파일시스템 안에 있지만 자식의 마운트 공간과 루트가 호스트와 일치합니다."),
        ("image_identity", "완료 항목에서 빌드 결과의 이미지 식별값 확인"),
        ("journal_event", "빌드 완료 항목의 파일 번호·바이트 위치·기록 시각 확인"),
        ("listener_request_drop", "TCP 연결 대기열이 차서 커널이 요청을 버렸습니다. 당시 주소를 듣는 소켓과 파드 프로세스가 하나로 연결됩니다."),
        ("open_credential_file", "프로세스가 연 파일의 메모리 캐시와 같은 프로세스의 메모리에서 같은 자격 값을 확인했습니다."),
        ("owner_links", "같은 네임스페이스에서 Pod → Job → CronJob 소유 관계 확인"),
        ("pod_identity", "서버가 반환한 파드 UID·이름·네임스페이스와 커널에서 찾은 파드 일치"),
        ("pod_identity", "프로세스의 파드 UID와 API 서버가 인증한 파드 UID 일치"),
        ("process_identity_mismatch", "프로세스의 이름·인자 경로가 정상 시스템 프로그램이나 커널 스레드 형식을 띄지만 커널이 확인한 실제 실행 파일과 다릅니다."),
        ("producer", "같은 수집 노드에서 확인된 기록 작성자와 원본 위치"),
        ("provided_bandwidth", "대역폭 제공 프로그램에서 서로 다른 제공자와 이용자 사이의 완료된 세션 및 양방향 전송량을 복원했습니다."),
        ("public_file_disclosure", "외부 요청이 웹 루트 밖의 시스템 파일을 가리켰고 응답 본문이 서버가 연 파일의 원본 바이트와 일치했습니다."),
        ("request_identity", "Go 응답과 서버 감사 이벤트의 고유 요청 번호 일치"),
        ("same_boot", "메모리에서 읽은 빌드 저널과 수집 노드의 부팅 번호가 일치"),
        ("scheduler_origin", "동일 부팅의 cron 저널 항목 또는 커널의 직접 부모·자식 관계 확인"),
        ("shell_dispatch", "명령을 인자로 받은 셸과 같은 컨테이너에서 셸이 실행한 자식 프로세스를 확인했습니다."),
        ("successful_list", "두 기록에서 같은 네임스페이스의 파드 목록 경로와 HTTP 200 확인"),
        ("typed_login_session", "인증 성공 기록의 계정·출발지와 같은 계정 번호의 세션이 Go 메모리에서 이어집니다."),
        ("typed_password_history", "같은 암호를 서로 다른 계정 3개 이상에 제출했고 인증이 실패했습니다."),
        ("typed_password_history", "같은 출발지와 서비스에서 5분 안에 암호 인증 실패가 반복됐습니다."),
        ("typed_password_history", "한 계정에 서로 다른 암호를 3개 이상 제출했고 인증이 실패했습니다."),
        ("unix_account_switch", "계정 전환 프로그램이 지정한 계정으로 자식 프로세스를 시작했고 커널에서 부모와 다른 사용자 번호를 확인했습니다."),
        ("unlinked_active_executable", "파드 프로세스가 디스크 연결이 끊어진 실행 파일 또는 memfd 이미지로 실행 중입니다."),
        ("unlinked_log_fd", "파드 프로세스가 이름 연결이 삭제된 로그 또는 감사 파일을 여전히 열고 있습니다. 삭제한 주체는 확인되지 않았습니다."),
        ("workload_task", "같은 노드·파드에서 수집된 일반 컨테이너의 Core와 커널 프로세스 시작 식별값 확인"),
    ];
    if let Some(&(c, l)) = EXTRA_CHECKS.iter().find(|&&(c, l)| c == cond && l == label) {
        return Ok((c, l));
    }
    bail!("unsupported saved condition '{cond}' for {tech_id}")
}

fn static_tactic(s: &str) -> Result<&'static str> {
    match s {
        "Initial Access" => Ok("Initial Access"),
        "Execution" => Ok("Execution"),
        "Persistence" => Ok("Persistence"),
        "Privilege Escalation" => Ok("Privilege Escalation"),
        "Stealth" => Ok("Stealth"),
        "Defense Impairment" => Ok("Defense Impairment"),
        "Credential Access" => Ok("Credential Access"),
        "Discovery" => Ok("Discovery"),
        "Lateral Movement" => Ok("Lateral Movement"),
        "Impact" => Ok("Impact"),
        "Other" => Ok("Other"),
        other => bail!("unsupported saved tactic: {other}"),
    }
}

fn static_pivot_kind(s: &str) -> Result<&'static str> {
    match s {
        "process_lineage" => Ok("process_lineage"),
        "pod_sandbox" => Ok("pod_sandbox"),
        "container_sandbox" => Ok("container_sandbox"),
        "cross_pod_credential_or_session" => Ok("cross_pod_credential_or_session"),
        "host_to_workload_image" => Ok("host_to_workload_image"),
        "control_plane_to_workload" => Ok("control_plane_to_workload"),
        "image_supply_chain" => Ok("image_supply_chain"),
        "host_audit_session" => Ok("host_audit_session"),
        other => bail!("unsupported saved pivot kind: {other}"),
    }
}

fn static_order_status(s: &str) -> Result<&'static str> {
    match s {
        "partially_ordered" => Ok("partially_ordered"),
        "ordered" => Ok("ordered"),
        "unordered" => Ok("unordered"),
        other => bail!("unsupported saved chain order_status: {other}"),
    }
}

fn static_chain_limitation(s: &str) -> Result<&'static str> {
    match s {
        "Chain links reflect shared process ancestry, pod sandbox, controller UID, token lineage, or corroborated HTTP/audit pivots; they do not establish single-actor intent." => Ok("Chain links reflect shared process ancestry, pod sandbox, controller UID, token lineage, or corroborated HTTP/audit pivots; they do not establish single-actor intent."),
        other => bail!("unsupported saved chain limitation: {other}"),
    }
}

pub fn load_saved(out_dir: &Path) -> Result<(Vec<AttackMapping>, Vec<AttackBehaviorChain>)> {
    let attack_path = out_dir.join("attack.json");
    let chains_path = out_dir.join("chains.json");
    let attack_raw = fs::read_to_string(&attack_path)
        .with_context(|| format!("missing saved mappings at {}", attack_path.display()))?;
    let chains_raw = fs::read_to_string(&chains_path)
        .with_context(|| format!("missing saved chains at {}", chains_path.display()))?;
    let saved_rows: Vec<SavedMapping> = serde_json::from_str(&attack_raw)
        .with_context(|| format!("invalid JSON in {}", attack_path.display()))?;
    let saved_chains: Vec<SavedChain> = serde_json::from_str(&chains_raw)
        .with_context(|| format!("invalid JSON in {}", chains_path.display()))?;

    let mut rows = Vec::with_capacity(saved_rows.len());
    for row in saved_rows {
        let tech = attack::technique(&row.technique.id)
            .with_context(|| format!("unknown saved technique {}", row.technique.id))?;
        let status = match row.status.as_str() {
            "observed" => MappingStatus::Observed,
            "insufficient_evidence" => MappingStatus::InsufficientEvidence,
            other => bail!("unsupported saved mapping status: {other}"),
        };
        let mut conditions = Vec::with_capacity(row.conditions.len());
        for c in row.conditions {
            let (condition, label) = static_requirement(tech.id, &c.condition, &c.label)?;
            conditions.push(Check {
                condition,
                label,
                met: c.met,
            });
        }
        rows.push(AttackMapping {
            technique: tech,
            status,
            behavior: row.behavior,
            limitation: static_mapping_limitation(&row.limitation)?,
            run_id: row.run_id,
            node: row.node,
            boot_id: row.boot_id,
            pod_uid: row.pod_uid,
            pod_name: row.pod_name,
            built_image_used_by_pod: row.built_image_used_by_pod,
            evidence_ids: row.evidence_ids,
            conditions,
            basis: row.basis,
        });
    }

    let mut chains = Vec::with_capacity(saved_chains.len());
    for ch in saved_chains {
        let mut stages = Vec::with_capacity(ch.stages.len());
        for st in ch.stages {
            stages.push(ChainStage {
                step_index: st.step_index,
                technique_id: st.technique_id,
                technique_name: st.technique_name,
                tactic: static_tactic(&st.tactic)?,
                node: st.node,
                pod_uid: st.pod_uid,
                pod_name: st.pod_name,
                process_key: st.process_key,
                host_pid: st.host_pid,
                behavior: st.behavior,
                evidence_ids: st.evidence_ids,
            });
        }
        let mut pivots = Vec::with_capacity(ch.pivots.len());
        for pv in ch.pivots {
            pivots.push(ChainPivot {
                kind: static_pivot_kind(&pv.kind)?,
                from_stage: pv.from_stage,
                to_stage: pv.to_stage,
                summary: pv.summary,
                anchor_id: pv.anchor_id,
            });
        }
        chains.push(AttackBehaviorChain {
            chain_id: ch.chain_id,
            nodes: ch.nodes,
            pod_uids: ch.pod_uids,
            tactics: ch.tactics,
            technique_ids: ch.technique_ids,
            order_status: static_order_status(&ch.order_status)?,
            stages,
            pivots,
            limitation: static_chain_limitation(&ch.limitation)?,
        });
    }

    Ok((rows, chains))
}
