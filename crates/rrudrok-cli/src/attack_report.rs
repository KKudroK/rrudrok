use anyhow::{Context, Result};
use rrudrok_storage::attack::{self, AttackBehaviorChain, AttackMapping, MappingStatus};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::OpenOptions,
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

fn state(status: &MappingStatus) -> (&'static str, &'static str) {
    match status {
        MappingStatus::Observed => ("seen", "행동 확인"),
        MappingStatus::InsufficientEvidence => ("pending", "추가 확인 필요"),
    }
}

pub fn write(
    path: &Path,
    rows: &[AttackMapping],
    chains: &[AttackBehaviorChain],
    selected_pod: Option<&str>,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
) -> Result<()> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let ids: BTreeSet<_> = catalog
        .tactics
        .iter()
        .flat_map(|t| t.techniques.keys().map(String::as_str))
        .collect();
    let mut by_tech = BTreeMap::<&str, Vec<(usize, &AttackMapping)>>::new();
    let mut groups = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        by_tech.entry(row.technique.id).or_default().push((i, row));
        groups
            .entry((&row.node, &row.boot_id, &row.pod_uid))
            .or_insert_with(Vec::new)
            .push((i, row));
    }
    let mut page = String::from(
        r#"<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>rrudrok · Containers Matrix</title><style>"#,
    );
    page.push_str(include_str!("attack_matrix.css"));
    page.push_str("</style></head><body><header><h1>MITRE ATT&amp;CK® · Containers Matrix</h1>");
    let observed = ids
        .iter()
        .filter(|id| {
            by_tech
                .get(**id)
                .is_some_and(|rs| rs.iter().any(|(_, r)| r.status == MappingStatus::Observed))
        })
        .count();
    let names: BTreeMap<_, _> = catalog
        .tactics
        .iter()
        .flat_map(|t| {
            t.techniques
                .iter()
                .map(|(id, name)| (id.as_str(), name.split(" (").next().unwrap_or(name)))
        })
        .collect();
    let native = ids.iter().filter(|id| attack::native_rule(id)).count();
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
    write!(page,"</header><main><div class=\"tools\"><div class=\"stats\"><span>행동 확인 <strong>{observed}</strong>개</span><span>확인할 수 있는 기법 <strong>{native} / {}</strong></span></div><span><a href=\"#evidence\">파드별 근거</a> · <a href=\"{}\">공식 Matrix</a></span></div>",ids.len(),esc(&catalog.source))?;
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
            let (class, label) = by_tech
                .get(id.as_str())
                .and_then(|rs| rs.iter().map(|(_, r)| &r.status).min())
                .map(state)
                .unwrap_or(if attack::native_rule(id) {
                    ("empty", "일치 기록 없음")
                } else {
                    ("empty", "판정 범위 밖")
                });
            let child = if id.contains('.') { " child" } else { "" };
            let name = names.get(id.as_str()).copied().unwrap_or(name);
            write!(page,"<a class=\"cell {class}{child}\" href=\"#tech-{id}\"><b>{id}</b>{}<small>{label}</small></a>",esc(name))?;
        }
        page.push_str("</section>");
    }
    page.push_str("</div></div><div class=\"legend\"><span class=\"empty\">일치 기록 없음</span><span class=\"seen\">행동 확인</span></div></div>");
    if !chains.is_empty() {
        write!(
            page,
            "<section class=\"chains-panel\"><h2>연결된 다단계 행동 체인 ({}개)</h2><p class=\"muted\">동일 프로세스 계보·파드 샌드박스·컨트롤러 소유·토큰/HTTP 대조 근거로 이어진 기법 흐름입니다.</p>",
            chains.len()
        )?;
        for c in chains {
            let tech_list: Vec<_> = c.technique_ids.iter().map(String::as_str).collect();
            let chain_seq = c
                .stages
                .iter()
                .map(|s| s.technique_id.as_str())
                .collect::<Vec<_>>()
                .join(" → ");
            write!(
                page,
                "<article class=\"chain-card\" data-techniques=\"{}\"><div class=\"chain-head\"><strong>{}</strong><span class=\"badge seen\">{}</span><small>노드 {} · 파드 {}개 · {}</small><button type=\"button\" class=\"chain-focus\">Matrix 강조</button></div><p class=\"chain-seq\">{}</p><ol class=\"chain-stages\">",
                esc(&tech_list.join(",")),
                esc(&c.chain_id),
                esc(c.order_status),
                esc(&c.nodes.join(", ")),
                c.pod_uids.len(),
                esc(&c.tactics.join(" → ")),
                esc(&chain_seq)
            )?;
            for s in &c.stages {
                write!(
                    page,
                    "<li><a href=\"#tech-{}\"><b>{}</b> {}</a> <small>[{}] · {} · {}</small></li>",
                    esc(&s.technique_id),
                    esc(&s.technique_id),
                    esc(&s.technique_name),
                    esc(s.tactic),
                    esc(&s.node),
                    esc(s
                        .pod_name
                        .as_deref()
                        .or(s.pod_uid.as_deref())
                        .unwrap_or("host"))
                )?;
            }
            page.push_str("</ol>");
            if !c.pivots.is_empty() {
                page.push_str("<ul class=\"chain-pivots\">");
                for p in &c.pivots {
                    write!(
                        page,
                        "<li><code>{}</code> 단계 {} → {} · {} <code>{}</code></li>",
                        esc(p.kind),
                        p.from_stage,
                        p.to_stage,
                        esc(&p.summary),
                        esc(&p.anchor_id)
                    )?;
                }
                page.push_str("</ul>");
            }
            page.push_str("</article>");
        }
        page.push_str("</section>");
    }
    page.push_str("<h2 id=\"evidence\">파드와 노드별 근거</h2>");
    if groups.is_empty() {
        page.push_str("<p>선택한 범위에서 규칙과 일치한 기록이 없습니다. 수집하지 못한 동작도 있을 수 있습니다.</p>");
    }
    for ((node, boot, uid), items) in groups {
        let cid = items.iter().find_map(|(_, r)| {
            r.basis
                .as_ref()
                .and_then(|b| b["container_id"].as_str())
                .filter(|s| !s.is_empty())
        });
        let fallback_container = cid.map(|c| format!("container:{}", &c[..c.len().min(12)]));
        let title = uid
            .as_deref()
            .map(|uid| {
                items
                    .iter()
                    .find_map(|(_, r)| r.pod_name.as_deref())
                    .unwrap_or(uid)
            })
            .or(fallback_container.as_deref())
            .unwrap_or("노드 기록");
        write!(page,"<section class=\"scope\" data-pod=\"{}\"><h3>{}</h3><small>노드 {} · 부팅 {} · 파드 UID {} · 분석 {}</small>",esc(uid.as_deref().unwrap_or("")),esc(title),esc(node),esc(boot.as_deref().unwrap_or("미확인")),esc(uid.as_deref().unwrap_or("귀속 미확인")),esc(&items[0].1.run_id))?;
        for (i, r) in items {
            let (class, label) = state(&r.status);
            write!(page,"<article class=\"evidence\" id=\"row-{i}\"><h4><a href=\"#tech-{}\">{}</a> · {} <span class=\"badge {class}\">{label}</span></h4><p class=\"behavior\">{}</p>",r.technique.id,r.technique.id,esc(r.technique.name),esc(&crate::attack_evidence::describe(r)))?;
            page.push_str("<ol class=\"steps\">");
            for step in crate::attack_evidence::steps(r) {
                write!(
                    page,
                    "<li><h5>{}</h5><p>{}</p><code>{}</code></li>",
                    esc(step.layer),
                    esc(&step.text),
                    esc(&step.source)
                )?;
            }
            page.push_str("</ol><ul class=\"checks\">");
            for check in &r.conditions {
                write!(
                    page,
                    "<li>{} · {}</li>",
                    if check.met {
                        "확인"
                    } else {
                        "근거 미복원"
                    },
                    esc(check.label)
                )?;
            }
            page.push_str("</ul>");
            write!(page,"<p class=\"assessment muted\">{}</p><details class=\"locations\"><summary>원본 근거 위치</summary><dl>",esc(crate::attack_evidence::limitation(r)))?;
            for line in crate::attack_evidence::explain(r) {
                write!(page, "<dt>{}</dt><dd>{}</dd>", line.ko, esc(&line.value))?;
            }
            for id in &r.evidence_ids {
                write!(
                    page,
                    "<dt>분석 기록 번호</dt><dd><code>{}</code></dd>",
                    esc(id)
                )?;
            }
            page.push_str("</dl></details></article>");
        }
        page.push_str("</section>");
    }
    page.push_str("<h2>기법별 확인 기준</h2>");
    for id in ids
        .iter()
        .copied()
        .chain(by_tech.keys().copied().filter(|id| !ids.contains(id)))
    {
        let tech = attack::technique(id);
        let name = tech
            .map(|t| t.name)
            .or_else(|| names.get(id).copied())
            .unwrap_or(id);
        write!(
            page,
            "<section class=\"index\" id=\"tech-{id}\"><h3>{id} · {}</h3>",
            esc(name)
        )?;
        page.push_str(if attack::native_rule(id){"<p>이 수집본에서 해당 행동에 필요한 근거를 확인합니다. 서로 다른 관측 경로는 결과의 근거에서 구분합니다.</p>"}else{"<p>이 기법은 공식 Containers Matrix에 포함됩니다. rrudrok가 이 기법을 판정하는 메모리 패턴은 아직 없습니다.</p>"});
        page.push_str("<ol class=\"criteria\">");
        for (_, ko) in attack::requirements(id) {
            write!(page, "<li>{}</li>", esc(ko))?;
        }
        page.push_str("</ol>");
        if let Some(alternative)=match id{
            "T1613"=>Some("클라이언트 경로에서는 같은 파드 Core에서 Kubernetes API의 목록 요청, 이 요청을 가리키는 HTTP 200 응답, 요청 번호를 확인합니다. 서버의 독립 기록 유무는 결과에 표시합니다."),
            "T1053.007"=>Some("생성 경로에서는 API 서버가 실제 CronJob의 일정과 컨테이너 정의를 반환했는지 확인합니다. 예약 등록과 예약에 따른 파드 실행을 구분합니다."),
            "T1204"|"T1204.003"|"T1525"=>Some("이 판정에는 분석자가 따로 확인한 악성 이미지의 SHA-256 해시가 필요합니다."),
            _=>None}{write!(page,"<p class=\"rule-alternative\">{}</p>",esc(alternative))?;}
        if !by_tech.contains_key(id) {
            let sources: &[&str] = match id {
                "T1053.007" | "T1069" | "T1098.006" | "T1609" | "T1059.013" | "T1552.007"
                | "T1610" | "T1490" | "T1543.005" => &["K8S_AUDIT_COVERAGE"],
                "T1046" | "T1133" | "T1136.001" | "T1485" | "T1685" | "T1036.010" | "T1204"
                | "T1204.003" => &["LINUX_AUDIT_COVERAGE"],
                "T1098" | "T1136" | "T1543" => &["K8S_AUDIT_COVERAGE", "LINUX_AUDIT_COVERAGE"],
                _ => &[],
            };
            for d in diagnostics
                .iter()
                .filter(|d| sources.contains(&d.code.as_str()))
            {
                let label = if d.code == "K8S_AUDIT_COVERAGE" {
                    "API 서버 감사 기록"
                } else {
                    "Linux 감사 기록"
                };
                let reason = if d
                    .message
                    .contains("verified host service writer unavailable")
                {
                    "작성한 호스트 서비스를 식별하지 못했습니다."
                } else if d.message.contains("writable files unavailable") {
                    "서비스가 연 감사 파일의 위치를 복원하지 못했습니다."
                } else if d.message.contains("no complete supported records") {
                    "감사 파일에서 해석 가능한 완전한 이벤트를 복원하지 못했습니다."
                } else if d.message.contains("complete records recovered") {
                    "완전한 이벤트가 복원됐습니다. 이 기법에 필요한 조건 전체를 충족한 결과는 없습니다."
                } else {
                    continue;
                };
                write!(
                    page,
                    "<p class=\"capture-note\">{} · {} · {}</p>",
                    esc(&d.node_name),
                    label,
                    reason
                )?;
            }
        }
        if let Some(found) = by_tech.get(id) {
            page.push_str("<ul>");
            for (i, r) in found {
                write!(
                    page,
                    "<li><a href=\"#row-{i}\">{} · {} · {}</a></li>",
                    esc(r
                        .pod_name
                        .as_deref()
                        .or(r.pod_uid.as_deref())
                        .unwrap_or(&r.node)),
                    state(&r.status).1,
                    esc(&crate::attack_evidence::describe(r))
                )?;
            }
            page.push_str("</ul>");
        } else {
            page.push_str("<p>이번 선택 범위에서 일치한 기록이 없습니다.</p>");
        }
        write!(
            page,
            "<a href=\"{}\">공식 기법 정의</a></section>",
            esc(&format!(
                "https://attack.mitre.org/versions/v20/techniques/{}/",
                id.replace('.', "/")
            ))
        )?;
    }
    page.push_str("</main><dialog aria-labelledby=\"drawer-heading\"><button class=\"close\" autofocus aria-label=\"닫기\">×</button><div class=\"contents\"></div></dialog><script>");
    page.push_str(include_str!("attack_matrix.js"));
    page.push_str("</script></body></html>");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Cannot create {}", path.display()))?
        .write_all(page.as_bytes())?;
    Ok(())
}
