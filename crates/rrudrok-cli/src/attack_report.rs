use anyhow::{bail, Context, Result};
use rrudrok_storage::attack::{self, AttackBehaviorChain, AttackMapping, Check, MappingStatus};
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
        return format!("container:{}", cid.chars().take(12).collect::<String>());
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
    from_saved: bool,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
    fallback_run_id: &str,
    fallback_nodes: &[String],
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
    let mut pod_siblings = BTreeMap::<(&str, Option<&str>, &str), BTreeSet<String>>::new();
    for (i, r) in rows.iter().enumerate() {
        by_tech.entry(r.technique.id).or_default().push((i, r));
        if let Some(uid) = r.pod_uid.as_deref().filter(|s| !s.is_empty()) {
            pod_siblings
                .entry((r.node.as_str(), r.boot_id.as_deref(), uid))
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
                            .filter(|s| !s.is_empty())
                            .and_then(|uid| {
                                pod_siblings.get(&(r.node.as_str(), r.boot_id.as_deref(), uid))
                            })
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
    let run_id = rows
        .first()
        .map(|r| r.run_id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_run_id.to_owned());
    let mut node_set: BTreeSet<String> = rows
        .iter()
        .map(|r| r.node.clone())
        .filter(|s| !s.is_empty())
        .collect();
    node_set.extend(fallback_nodes.iter().cloned());
    let nodes: Vec<String> = node_set.into_iter().collect();

    Ok(json!({
        "source": catalog.source,
        "record_source": if from_saved {"saved_export"} else {"live_analysis"},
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
    from_saved: bool,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
    fallback_run_id: &str,
    fallback_nodes: &[String],
) -> Result<String> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let payload = build_payload(
        rows,
        chains,
        selected_pod,
        from_saved,
        diagnostics,
        fallback_run_id,
        fallback_nodes,
    )?;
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
    if from_saved {
        page.push_str("<p>저장된 판정 기록을 표시합니다. 원본 덤프에서 판정 조건을 다시 검사하지 않았습니다. 기록 사이의 연결은 현재 기준으로 다시 계산했습니다.</p>");
    }
    if let Some(run_text) = payload["run_id"].as_str().filter(|s| !s.is_empty()) {
        let mut nodes: BTreeSet<&str> = rows.iter().map(|r| r.node.as_str()).collect();
        nodes.extend(fallback_nodes.iter().map(String::as_str));
        let node = match nodes.len() {
            0 => "미확인".to_owned(),
            1 => esc(nodes.iter().next().unwrap()),
            n => format!("{n}개"),
        };
        write!(page, "<p>분석 {} · 노드 {node}</p>", esc(run_text))?;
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
                .join(" · ");
            write!(
                page,
                "<option value=\"{}\">{} ({}단계): {}</option>",
                esc(&c.chain_id),
                esc(&c.chain_id),
                c.stages.len(),
                esc(&seq)
            )?;
        }
        page.push_str("</select><button type=\"button\" id=\"chain-highlight\">Matrix 강조</button><button type=\"button\" id=\"chain-inspect\">연결 근거 보기</button></div>");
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

#[allow(clippy::too_many_arguments)]
pub fn write(
    path: &Path,
    rows: &[AttackMapping],
    chains: &[AttackBehaviorChain],
    selected_pod: Option<&str>,
    from_saved: bool,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
    fallback_run_id: &str,
    fallback_nodes: &[String],
) -> Result<()> {
    let page = render_html(
        rows,
        chains,
        selected_pod,
        from_saved,
        diagnostics,
        fallback_run_id,
        fallback_nodes,
    )?;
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
    evaluation: Option<attack::Evaluation>,
}

#[derive(Deserialize)]
struct SavedMapping {
    technique: SavedTechnique,
    status: String,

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
struct SavedStage {
    step_index: usize,
    technique_id: String,
    node: String,
    pod_uid: Option<String>,
    evidence_ids: Vec<String>,
}

#[derive(Deserialize)]
struct SavedPivot {
    from_stage: usize,
    to_stage: usize,
    kind: String,
}

#[derive(Deserialize)]
struct SavedChain {
    chain_id: String,
    stages: Vec<SavedStage>,
    pivots: Vec<SavedPivot>,
    technique_ids: Vec<String>,
    order_status: String,
}

fn archive(path: &Path, digest: Option<&String>) -> Result<Value> {
    use std::io::Read;
    const LIMIT: u64 = 64 * 1024 * 1024;
    let file = fs::File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "Saved JSON exceeds 64 MiB");
    if let Some(expected) = digest {
        use sha2::{Digest, Sha256};
        anyhow::ensure!(
            hex::encode(Sha256::digest(&bytes)).eq_ignore_ascii_case(expected),
            "Saved file does not match the independently supplied digest: {}",
            path.display()
        );
    }
    serde_json::from_slice(&bytes)
        .with_context(|| format!("Invalid saved data at {}", path.display()))
}

fn saved_requirements(row: &SavedMapping) -> Result<Vec<(&'static str, &'static str)>> {
    let id = &row.technique.id;
    let b = row
        .basis
        .as_ref()
        .filter(|v| v.is_object())
        .context("Saved mappings require detailed basis fields")?;
    let expected = if let Some(pattern) = b["pattern"]
        .as_str()
        .filter(|p| *p != "k8s_serviceaccount_memory_chain")
    {
        anyhow::ensure!(
            pattern != "captured_task",
            "Invalid saved observation pattern"
        );
        vec![
            attack::local_requirement(id, "captured_task").context("Unknown local technique")?,
            attack::local_requirement(id, pattern)
                .context("Unknown observation for this technique")?,
        ]
    } else if row
        .conditions
        .first()
        .is_some_and(|c| c.condition == "producer")
    {
        attack::operation_requirements(id).to_vec()
    } else {
        attack::requirements(id).to_vec()
    };
    anyhow::ensure!(
        !expected.is_empty() && expected.len() == row.conditions.len(),
        "Invalid saved condition count for {id}"
    );
    expected
        .into_iter()
        .zip(&row.conditions)
        .map(|((condition, label), c)| {
            anyhow::ensure!(
                condition == c.condition && label == c.label,
                "Unexpected saved condition for {id}"
            );
            Ok((condition, label))
        })
        .collect()
}

fn validate_saved_basis(
    reader: &rrudrok_storage::reader::AnalysisReader,
    row: &SavedMapping,
    reqs: &[(&'static str, &'static str)],
) -> Result<Vec<Check>> {
    use rusqlite::OptionalExtension;
    let b = row.basis.as_ref().context("Missing saved basis")?;
    let local = row
        .conditions
        .first()
        .is_some_and(|c| c.condition == "captured_task");
    let sub = reader
        .sub_nodes
        .iter()
        .find(|sub| sub.node_name == row.node);
    let conn = sub.map_or(&reader.conn, |s| &s.conn);
    let caps = sub.map_or(&reader.caps, |s| &s.caps);
    if local {
        let matched: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM processes WHERE node_name=?1 AND (process_key=?2 OR process_key=?1||':'||?2) AND host_pid=?3 AND starttime_ticks=?4 AND (core_input_id=?5 OR core_input_id=?1||':'||?5) AND IFNULL(pod_uid,'')=IFNULL(?6,'') AND match_status='matched')",
            rusqlite::params![
                row.node,
                b["process_key"].as_str(),
                b["pid"].as_i64(),
                b["start_ticks"].as_i64(),
                b["core"].as_str(),
                row.pod_uid
            ],
            |r| r.get(0),
        )?;
        anyhow::ensure!(matched, "Saved process identity does not match analysis.db");
    }
    let ev0 = &row.evidence_ids[0];
    let audit_node = b["audit_node"].as_str().unwrap_or(&row.node);
    let prefixed_ev0 = format!("{audit_node}:{ev0}");
    type ChainDbRow = (String, String, Option<String>, Option<i64>, String);
    let lookup = |db: &rusqlite::Connection,
                  c: &rrudrok_storage::reader::DbCapabilities|
     -> Result<Option<ChainDbRow>> {
        if !c.has_table("cross_layer_chains") {
            return Ok(None);
        }
        db.query_row(
            "SELECT chain_kind,src_node,dst_pod_uid,dst_pid,basis_json FROM cross_layer_chains WHERE chain_id=?1 OR chain_id=?2 LIMIT 1",
            [ev0.as_str(), prefixed_ev0.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(Into::into)
    };
    let found = match lookup(&reader.conn, &reader.caps)? {
        Some(hit) => Some(hit),
        None => lookup(conn, caps)?,
    };
    if let Some((kind, node, db_dst_pod_uid, db_dst_pid, raw)) = found {
        let stored: Value = serde_json::from_str(&raw)?;
        let fields = stored.as_object().context("Invalid database evidence")?;
        anyhow::ensure!(
            node == audit_node && fields.iter().all(|(k, v)| b.get(k) == Some(v)),
            "Saved record conflicts with analysis.db"
        );
        if row.conditions[0].condition == "producer" {
            anyhow::ensure!(
                row.node == node && row.pod_uid.is_none() && row.pod_name.is_none(),
                "Saved operation identity conflicts with analysis.db"
            );
            let indicators = row
                .evidence_ids
                .iter()
                .filter_map(|s| s.strip_prefix("indicator:").map(str::to_owned))
                .collect::<Vec<_>>();
            let checks = attack::stored_operation_checks(
                &kind,
                &stored,
                row.boot_id.as_deref().unwrap_or(""),
                &row.technique.id,
                &indicators,
            )
            .context("Saved mapping differs from the stored operation")?;
            let image = matches!(
                kind.as_str(),
                "registry_manifest_put" | "terminal_image_start"
            );
            anyhow::ensure!(
                if image {
                    row.evidence_ids[1..]
                        .iter()
                        .all(|eid| eid.starts_with("indicator:"))
                } else {
                    row.evidence_ids.len() == 1
                },
                "Unexpected saved operation evidence references"
            );
            anyhow::ensure!(
                b.as_object()
                    .is_some_and(|obj| obj.keys().all(|k| fields.contains_key(k)
                        || k == "observed_behavior"
                        || (image && k == "indicator_source"))),
                "Unexpected saved operation fields"
            );
            return Ok(checks);
        } else if !local {
            let expected = match kind.as_str() {
                "k8s_pod_created" => "T1610",
                "host_cron_chain" => "T1053.003",
                "host_image_build_chain" => "T1612",
                "go_k8s_pod_list" => "T1613",
                "k8s_controller_chain" => "T1053.007",
                _ => bail!("Unexpected evidence kind for saved mapping"),
            };
            anyhow::ensure!(
                row.technique.id == expected,
                "Saved technique differs from the database record type"
            );
            anyhow::ensure!(
                if kind == "host_image_build_chain" {
                    row.pod_uid.is_none() || row.pod_uid == db_dst_pod_uid
                } else {
                    row.pod_uid == db_dst_pod_uid
                },
                "Saved Pod UID conflicts with analysis.db"
            );
            let verified = reader.verify_saved_non_op(
                &kind,
                &row.node,
                audit_node,
                row.boot_id.as_deref(),
                db_dst_pod_uid.as_deref(),
                db_dst_pid,
                row.pod_name.as_deref(),
                &stored,
            )?;
            let extra_refs_ok = match kind.as_str() {
                "host_cron_chain" | "k8s_controller_chain" => row.evidence_ids.len() == 1,
                "k8s_pod_created" => {
                    if let Some(pk) = b.pointer("/workload_task/process_key").and_then(Value::as_str)
                    {
                        row.evidence_ids.len() == 2 && row.evidence_ids[1] == pk
                    } else {
                        row.evidence_ids.len() == 1
                    }
                }
                "go_k8s_pod_list" => {
                    row.evidence_ids.len() == 1
                        || (row.evidence_ids.len() == 2 && {
                            let ev1 = &row.evidence_ids[1];
                            let prefixed_ev1 = format!("{audit_node}:{ev1}");
                            let has_audit_chain =
                                |db: &rusqlite::Connection,
                                 c: &rrudrok_storage::reader::DbCapabilities|
                                 -> Result<bool> {
                                    if !c.has_table("cross_layer_chains") {
                                        return Ok(false);
                                    }
                                    db.query_row(
                                        "SELECT EXISTS(SELECT 1 FROM cross_layer_chains WHERE chain_kind='k8s_pod_list_audit' AND src_node=?1 AND (chain_id=?2 OR chain_id=?3))",
                                        rusqlite::params![audit_node, ev1, prefixed_ev1],
                                        |r| r.get(0),
                                    )
                                    .map_err(Into::into)
                                };
                            has_audit_chain(&reader.conn, &reader.caps)?
                                || has_audit_chain(conn, caps)?
                        })
                }
                "host_image_build_chain" => {
                    row.evidence_ids[1..].iter().try_fold(true, |acc, eid| -> Result<bool> {
                        if !acc {
                            return Ok(false);
                        }
                        let prefixed = format!("{}:{}", row.node, eid);
                        let has_match =
                            |db: &rusqlite::Connection,
                             c: &rrudrok_storage::reader::DbCapabilities|
                             -> Result<bool> {
                                if !c.has_table("cross_layer_chains") {
                                    return Ok(false);
                                }
                                db.query_row(
                                    "SELECT EXISTS(SELECT 1 FROM cross_layer_chains WHERE chain_kind='runtime_image_match' AND src_node=?1 AND (chain_id=?2 OR chain_id=?3))",
                                    rusqlite::params![row.node, eid, prefixed],
                                    |r| r.get(0),
                                )
                                .map_err(Into::into)
                            };
                        Ok(has_match(&reader.conn, &reader.caps)? || has_match(conn, caps)?)
                    })?
                }
                _ => false,
            };
            anyhow::ensure!(
                extra_refs_ok,
                "Unexpected saved evidence references for non-operation record"
            );
            anyhow::ensure!(
                verified.len() == row.conditions.len()
                    && verified
                        .iter()
                        .zip(&row.conditions)
                        .all(|(v, s)| v.condition == s.condition && v.met == s.met),
                "Saved non-operation status conflicts with analysis.db"
            );
            return Ok(verified);
        } else {
            let key = b["process_key"].as_str().context("Missing process key")?;
            let valid_refs = if let Some(gor) = b["go_object_record"].as_str() {
                row.evidence_ids.len() == 3
                    && row.evidence_ids[1] == gor
                    && row.evidence_ids[2] == key
            } else {
                row.evidence_ids.len() == 2 && row.evidence_ids[1] == key
            };
            anyhow::ensure!(
                valid_refs,
                "Unexpected saved local chain evidence references"
            );
            let task = reader.saved_task_check(
                &row.node,
                row.boot_id.as_deref().context("Missing boot")?,
                key,
            )?;
            let check =
                attack::saved_chain_observation(&row.technique.id, &kind, &stored, &task, key)
                    .context("Unrecognized local chain evidence")?;
            return Ok(vec![task, check]);
        }
    } else if !local
        && b["pattern"] == "k8s_serviceaccount_memory_chain"
        && row.technique.id == "T1136"
    {
        anyhow::ensure!(
            caps.has_table("api_usage_records")
                && row.evidence_ids.len() == 3
                && b["source_request_id"].as_str() == Some(row.evidence_ids[0].as_str())
                && b["token_id"].as_str() == Some(row.evidence_ids[1].as_str())
                && b["new_account_request_id"].as_str() == Some(row.evidence_ids[2].as_str()),
            "Saved T1136 memory chain lacks complete evidence references"
        );
        let matched = reader
            .account_chains(&rrudrok_storage::reader::QueryFilter {
                all: true,
                node: Some(row.node.clone()),
                ..Default::default()
            })?
            .into_iter()
            .find(|c| {
                c.serviceaccount_creation == "named_request_with_201_response"
                    && c.relation == "named_create_and_token_use_memory_correlation"
                    && c.source_request.node_name == row.node
                    && Some(c.source_request.boot_id.as_str()) == row.boot_id.as_deref()
                    && c.source_request.request_id == row.evidence_ids[0]
                    && c.new_account_request.token_id == row.evidence_ids[1]
                    && c.new_account_request.request_id == row.evidence_ids[2]
                    && c.source_request.pod_uid == row.pod_uid
                    && c.source_request.pod_uid.as_deref() == b["source_pod_uid"].as_str()
                    && c.new_account_request.pod_uid.as_deref() == b["downstream_pod_uid"].as_str()
                    && b["service_account"]
                        == format!("{}/{}", c.namespace, c.new_account_candidate)
                    && b["namespace"] == c.namespace
                    && b["source_account"] == c.source_account
                    && b["pid"] == c.source_request.host_pid
                    && b["request_address"].as_u64() == c.source_request.request_address
                    && b["response_address"].as_u64() == c.source_request.response_address
            });
        let chain =
            matched.context("Saved service account creation differs from the API evidence")?;
        return Ok(attack::account_checks(&chain, b));
    } else if local {
        let verified = if ev0.starts_with("api:") && caps.has_table("api_usage_records") {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM api_usage_records WHERE id=?1 AND node_name=?2 AND boot_id IS ?3)",
                rusqlite::params![ev0, row.node, row.boot_id],
                |r| r.get::<_, bool>(0),
            )?
        } else if (ev0.starts_with("runtime:") || ev0.starts_with("kernel:"))
            && caps.has_table("record_refs")
        {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM record_refs WHERE record_id=?1)",
                [ev0],
                |r| r.get::<_, bool>(0),
            )?
        } else if ev0.starts_with("isolation:") && caps.has_table("isolation_tasks") {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM isolation_tasks WHERE id=?1 AND node_name=?2 AND boot_id IS ?3)",
                rusqlite::params![ev0, row.node, row.boot_id],
                |r| r.get::<_, bool>(0),
            )?
        } else if let Some(aid) = ev0
            .strip_prefix("kernel_code_anomalies:")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|_| caps.has_table("kernel_code_anomalies"))
        {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM kernel_code_anomalies WHERE rowid=?1 AND node_name=?2)",
                rusqlite::params![aid, row.node],
                |r| r.get::<_, bool>(0),
            )?
        } else if b["pattern"] == "unlinked_log_fd" && caps.has_table("kernel_fds") {
            let pk = b["process_key"].as_str().unwrap_or("");
            let prefixed_pk = format!("{}:{pk}", row.node);
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM kernel_fds WHERE (process_key=?1 OR process_key=?2) AND fd=?3 AND inode_address=?4)",
                rusqlite::params![pk, prefixed_pk, b["fd"].as_i64(), b["inode"].as_str()],
                |r| r.get::<_, bool>(0),
            )?
        } else {
            false
        };
        anyhow::ensure!(
            verified,
            "Saved local observation is missing verified database evidence"
        );
        let key = b["process_key"].as_str().context("Missing process key")?;
        let legacy_dup_unlinked = b["pattern"] == "unlinked_active_executable"
            && row.evidence_ids.len() == 3
            && row.evidence_ids[1] == key
            && row.evidence_ids[2] == key;
        anyhow::ensure!(
            legacy_dup_unlinked
                || (row.evidence_ids.len() >= 2
                    && row.evidence_ids.last().map(String::as_str) == Some(key)),
            "Unexpected saved local observation evidence references"
        );
    } else {
        bail!("Saved observation is missing its database evidence");
    }
    let [_, pattern] = reqs else {
        bail!("Unknown saved observation");
    };
    let task = reader.saved_task_check(
        &row.node,
        row.boot_id.as_deref().context("Missing boot")?,
        b["process_key"].as_str().context("Missing process key")?,
    )?;
    let observed = match reader.replay_saved_local(
        &row.technique.id,
        &row.node,
        row.boot_id.as_deref().context("Missing boot")?,
        b,
        &row.evidence_ids,
    )? {
        Some(verified) => verified,
        None => attack::archived_check(&row.technique.id, *pattern, b, row.conditions[1].met)
            .context("Unknown saved pattern")?,
    };
    Ok(vec![task, observed])
}

pub fn load_saved(
    reader: &rrudrok_storage::reader::AnalysisReader,
    digests: &[String],
) -> Result<(Vec<AttackMapping>, Vec<AttackBehaviorChain>)> {
    anyhow::ensure!(
        digests.is_empty() || digests.len() == 2,
        "Supply both trusted SHA-256 digests in attack.json,chains.json order"
    );
    let records = archive(&reader.out_dir.join("attack.json"), digests.first())?;
    let archived_chains = archive(&reader.out_dir.join("chains.json"), digests.get(1))?;
    anyhow::ensure!(
        records.as_array().is_some_and(|rows| rows.len() <= 512),
        "Expected up to 512 saved observations"
    );
    if digests.is_empty() {
        let filter = rrudrok_storage::reader::QueryFilter {
            all: true,
            detail: true,
            ..Default::default()
        };
        let rows=reader.attack_mappings(&filter, None).context("Cannot independently verify saved observations. For a stripped archive supply --saved-digests from a trusted copy")?;
        let chains = attack::chains_from_records(reader, &rows)?;
        let mut current = serde_json::to_value(&rows)?;
        // A complete legacy export predates traces. Compare every field that existed then;
        // if even one trace is supplied it must exactly match the live calculation.
        if let (Some(now), Some(old)) = (current.as_array_mut(), records.as_array()) {
            let legacy_without_traces = old.iter().all(|b| {
                b["conditions"]
                    .as_array()
                    .is_some_and(|bc| bc.iter().all(|prior| prior.get("evaluation").is_none()))
            });
            if legacy_without_traces {
                for a in now.iter_mut() {
                    if let Some(ac) = a["conditions"].as_array_mut() {
                        for c in ac.iter_mut() {
                            c.as_object_mut()
                                .context("Invalid current condition")?
                                .remove("evaluation");
                        }
                    }
                }
            }
        }
        anyhow::ensure!(current==records && serde_json::to_value(&chains)?==archived_chains,
            "Saved export contradicts the current full analysis. Historical exports require independently trusted --saved-digests");
        return Ok((rows, chains));
    }
    let saved: Vec<SavedMapping> = serde_json::from_value(records)?;
    // The chain builder compares every pair. Bound work before accepting external exports.
    anyhow::ensure!(
        saved.len() <= 512,
        "Saved dashboard exceeds 512 observations; use live analysis or a scoped export"
    );
    let archived: Vec<SavedChain> = serde_json::from_value(archived_chains)?;
    let run: String = reader
        .conn
        .query_row("SELECT run_id FROM analysis_runs", [], |r| r.get(0))?;
    let mut stmt = reader
        .conn
        .prepare("SELECT node_name,boot_id FROM capture_nodes")?;
    let scopes = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut rows = Vec::new();
    let mut identities = BTreeSet::new();
    for row in saved {
        let tech = attack::technique(&row.technique.id).context("Unknown saved technique")?;
        let reqs = saved_requirements(&row)?;
        let status = match row.status.as_str() {
            "observed" if row.conditions.iter().all(|c| c.met) => MappingStatus::Observed,
            "insufficient_evidence" if row.conditions.iter().any(|c| !c.met) => {
                MappingStatus::InsufficientEvidence
            }
            _ => bail!("Saved status contradicts conditions"),
        };
        anyhow::ensure!(
            row.run_id == run
                && scopes.contains(&(row.node.clone(), row.boot_id.clone()))
                && !row.evidence_ids.is_empty()
                && row.evidence_ids.iter().all(|id| !id.is_empty()),
            "Saved record does not identify evidence in this analysis"
        );
        let mut conditions = validate_saved_basis(reader, &row, &reqs)?;
        anyhow::ensure!(
            conditions.len() == row.conditions.len(),
            "Saved condition count differs"
        );
        for (verified, saved) in conditions.iter_mut().zip(&row.conditions) {
            anyhow::ensure!(
                verified.condition == saved.condition && verified.met == saved.met,
                "Saved assessment differs from the evidence"
            );
            if let Some(trace) = &saved.evaluation {
                anyhow::ensure!(
                    attack::validate_retained_trace(
                        &row.technique.id,
                        row.basis
                            .as_ref()
                            .and_then(|b| b["pattern"].as_str())
                            .unwrap_or(""),
                        verified,
                        trace
                    ),
                    "Saved evaluation contradicts its rule or operands"
                );
            }
        }
        anyhow::ensure!(
            identities.insert((
                tech.id.to_owned(),
                row.node.clone(),
                row.pod_uid.clone(),
                row.evidence_ids.clone(),
            )),
            "Duplicate saved observation"
        );
        let mut mapping = AttackMapping {
            technique: tech,
            status,
            behavior: String::new(),
            conditions,
            limitation: "Stored assessment. Original evidence was not re-evaluated.",
            run_id: row.run_id,
            node: row.node,
            boot_id: row.boot_id,
            pod_uid: row.pod_uid,
            pod_name: row.pod_name,
            built_image_used_by_pod: row.built_image_used_by_pod,
            evidence_ids: row.evidence_ids,
            basis: row.basis,
        };
        mapping.behavior = crate::attack_evidence::describe(&mapping);
        rows.push(mapping);
    }
    let mut chain_ids = BTreeSet::new();
    for ch in archived {
        let n = ch.stages.len();
        let valid_ids: BTreeSet<_> = ch.stages.iter().map(|s| s.technique_id.as_str()).collect();
        anyhow::ensure!(
            n >= 2
                && !ch.pivots.is_empty()
                && !ch.chain_id.is_empty()
                && chain_ids.insert(ch.chain_id)
                && matches!(
                    ch.order_status.as_str(),
                    "partially_ordered" | "unordered_concurrent" | "unordered"
                )
                && valid_ids == ch.technique_ids.iter().map(String::as_str).collect(),
            "Invalid saved chain metadata"
        );
        for (i, st) in ch.stages.into_iter().enumerate() {
            anyhow::ensure!(
                st.step_index == i + 1
                    && identities.contains(&(
                        st.technique_id,
                        st.node,
                        st.pod_uid,
                        st.evidence_ids
                    )),
                "Saved chain stage has no matching observation"
            );
        }
        for p in ch.pivots {
            anyhow::ensure!(
                (1..=n).contains(&p.from_stage)
                    && (1..=n).contains(&p.to_stage)
                    && p.from_stage != p.to_stage
                    && matches!(
                        p.kind.as_str(),
                        "process_lineage"
                            | "pod_sandbox"
                            | "container_sandbox"
                            | "cross_pod_credential_or_session"
                            | "host_to_workload_image"
                            | "control_plane_to_workload"
                            | "image_supply_chain"
                            | "host_audit_session"
                    ),
                "Invalid saved chain link"
            );
        }
    }
    let chains = attack::chains_from_records(reader, &rows)?;
    Ok((rows, chains))
}
