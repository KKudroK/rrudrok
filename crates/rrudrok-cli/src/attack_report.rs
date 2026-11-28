use anyhow::{Context, Result};
use rrudrok_storage::attack::{self, AttackBehaviorChain, AttackMapping, MappingStatus};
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
    source: &str,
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
        "record_source": source,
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
    source: &str,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
    fallback_run_id: &str,
    fallback_nodes: &[String],
) -> Result<String> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let payload = build_payload(
        rows,
        chains,
        selected_pod,
        source,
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
    if source == "saved_export" {
        page.push_str(
            "<p>저장된 판정 기록을 표시합니다. 분석 결과와 대조한 내보내기 파일을 읽었습니다.</p>",
        );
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
    source: &str,
    diagnostics: &[rrudrok_storage::reader::DiagnosticView],
    fallback_run_id: &str,
    fallback_nodes: &[String],
) -> Result<()> {
    let page = render_html(
        rows,
        chains,
        selected_pod,
        source,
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
        let rows=reader.attack_mappings(&filter, None).context("This database has no saved assessment. Supply the trusted archive digests or run analyze in a new output directory")?;
        let chains = reader.attack_chains(&filter, &[])?;
        let mut current = serde_json::to_value(&rows)?;
        // A complete legacy export predates traces. Compare every field that existed then;
        // if even one trace is supplied it must exactly match the stored evaluation.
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
    // The digests authenticate a historical export independently of today's rules.
    // Display the archived decisions and links. Older exports may lack operand traces.
    let mut records = records;
    for row in records.as_array_mut().context("Expected saved findings")? {
        for check in row["conditions"]
            .as_array_mut()
            .context("Missing saved conditions")?
        {
            if check.get("evaluation").is_none() {
                check["evaluation"] =
                    json!({"rule":"not recorded","origin":"archived","operands":[]});
            }
        }
    }
    let rows: Vec<AttackMapping> = serde_json::from_value(records)?;
    let chains: Vec<AttackBehaviorChain> = serde_json::from_value(archived_chains)?;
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
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let mut identities = BTreeSet::new();
    for row in &rows {
        anyhow::ensure!(
            !row.conditions.is_empty()
                && (row.status == MappingStatus::Observed) == row.conditions.iter().all(|c| c.met),
            "Saved verdict contradicts conditions"
        );
        anyhow::ensure!(
            identities.insert((&row.node, row.technique.id, &row.pod_uid, &row.evidence_ids)),
            "Duplicate saved finding"
        );
        anyhow::ensure!(
            row.run_id == run
                && scopes.contains(&(row.node.clone(), row.boot_id.clone()))
                && !row.evidence_ids.is_empty(),
            "Saved assessment has a different capture or no evidence"
        );
    }
    let mut chain_ids = BTreeSet::new();
    for chain in &chains {
        let stages = chain.stages.len();
        anyhow::ensure!(
            stages >= 2
                && !chain.chain_id.is_empty()
                && chain_ids.insert(&chain.chain_id)
                && !chain.pivots.is_empty(),
            "Invalid saved chain"
        );
        for pivot in &chain.pivots {
            anyhow::ensure!(
                (1..=stages).contains(&pivot.from_stage)
                    && (1..=stages).contains(&pivot.to_stage)
                    && pivot.from_stage != pivot.to_stage,
                "Invalid saved chain link"
            );
        }
        for (index, stage) in chain.stages.iter().enumerate() {
            anyhow::ensure!(stage.step_index == index + 1, "Invalid saved stage index");
            anyhow::ensure!(
                stage.run_id == run
                    && rows.iter().any(|r| r.node == stage.node
                        && r.pod_uid == stage.pod_uid
                        && r.technique.id == stage.technique_id
                        && r.evidence_ids == stage.evidence_ids),
                "Saved stage has no matching finding"
            );
        }
    }
    Ok((rows, chains))
}
