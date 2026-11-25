use anyhow::{Context, Result};
use rrudrok_storage::attack::{AttackMapping, MappingStatus, SUPPORTED};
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

// Each arrow follows a recorded relationship within one behavior, not a timeline.
fn evidence_path(row: &AttackMapping) -> Vec<String> {
    if row.status != MappingStatus::Observed {
        return Vec::new();
    }
    let Some(b) = row.basis.as_ref() else {
        return Vec::new();
    };
    match row.technique.id {
        "T1053.007" => b["pod_to_controller"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .take(3)
            .rev()
            .filter_map(|v| Some(format!("{} {}", v["kind"].as_str()?, v["name"].as_str()?)))
            .collect(),
        "T1612" => {
            let mut path = vec!["Podman build record".into()];
            if let Some(digest) = b["local_build_event"]["config_digest"].as_str() {
                path.push(digest.into());
            }
            if let Some(pod) = row
                .pod_name
                .as_deref()
                .filter(|_| row.built_image_used_by_pod == Some(true))
            {
                path.push(format!("Pod {pod}"));
            }
            path
        }
        "T1613" => {
            let mut path = vec![
                format!("Go process {}", b["process_key"].as_str().unwrap_or("?")),
                "GET Pod list".into(),
                format!(
                    "HTTP {} · Audit-ID {}",
                    b["response_status"],
                    b["response_audit_id"].as_str().unwrap_or("?")
                ),
                "API server audit record".into(),
            ];
            if let Some(fd) = b["kernel_socket"]["fd"].as_i64() {
                path[0].push_str(&format!(" · socket FD {fd}"));
            }
            path
        }
        _ => Vec::new(),
    }
}

pub fn write(path: &Path, rows: &[AttackMapping]) -> Result<()> {
    let catalog: Catalog = serde_json::from_str(include_str!("containers_v20.json"))?;
    let ids: BTreeSet<_> = catalog
        .tactics
        .iter()
        .flat_map(|c| c.techniques.keys())
        .collect();
    let observed: BTreeSet<_> = rows
        .iter()
        .filter(|r| r.status == MappingStatus::Observed)
        .map(|r| r.technique.id)
        .collect();
    let mut page = String::from(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>rrudrok · Containers Matrix</title>
<style>*{box-sizing:border-box}body{margin:0 auto;max-width:1500px;padding:3vw;color:#152b38;font:16px/1.5 system-ui,sans-serif;background:#fafbf9}h1,h2,h3{line-height:1.2}a{color:#175865}code,pre{overflow-wrap:anywhere}pre{white-space:pre-wrap;font-size:.84rem}header,.scope{padding:1.2rem 1.5rem;background:white;border:1px solid #c5d0ce;border-radius:.55rem;margin-bottom:1rem}.matrix{display:grid;grid-template-columns:repeat(auto-fit,minmax(225px,1fr));gap:.65rem}.tactic{padding:.65rem;background:#edf1ef;border-radius:.4rem}.tactic h3{margin:.3rem 0 .8rem}.cell{display:block;border-left:4px solid #a9b4b7;padding:.4rem .55rem;background:white;margin:.35rem 0}.cell small{display:block}.seen{border-color:#147055;background:#e0f4e9}.pending{border-color:#b0751a;background:#fff2d6}.empty{border-color:#447c99}.evidence{border-left:2px solid #9bb6b1;padding:.25rem 1rem 1rem;margin:.7rem 0 .5rem 1rem}.scope{scroll-margin-top:1rem}.scope:target,.evidence:target{outline:3px solid #498cb0}summary{cursor:pointer}small{color:#40535c}.path{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem;margin:.55rem 0}.step{font-size:.86rem;background:#eef5f4;border:1px solid #a1c2b8;border-radius:.35rem;padding:.25rem .6rem;overflow-wrap:anywhere;max-width:100%}</style>
<header><h1>Containers Matrix</h1>"#,
    );
    let supported = ids
        .iter()
        .filter(|id| SUPPORTED.iter().any(|t| t.id == id.as_str()))
        .count();
    let seen = ids
        .iter()
        .filter(|id| observed.contains(id.as_str()))
        .count();
    write!(page,"<p><strong>{seen}</strong> observed in this selection · <strong>{supported} / {}</strong> technique IDs have mapping rules · {} tactics</p><p>Observed means the behavior was reconstructed. Intent requires separate assessment. An empty result can reflect the capture policy, a missing source, or an action outside the capture window.</p><a href=\"#evidence\">Explore evidence by Pod and node</a> · <a href=\"{}\">MITRE ATT&amp;CK v20 catalog</a></header><main><div class=\"matrix\">",ids.len(),catalog.tactics.len(),esc(&catalog.source))?;
    for tactic in &catalog.tactics {
        write!(
            page,
            "<section class=\"tactic\"><h3>{}</h3>",
            esc(&tactic.name)
        )?;
        for (id, name) in &tactic.techniques {
            let has = rows.iter().any(|r| r.technique.id == id);
            let (class, status) = if observed.contains(id.as_str()) {
                ("seen", "Observed")
            } else if has {
                ("pending", "Insufficient evidence")
            } else if SUPPORTED.iter().any(|t| t.id == id) {
                ("empty", "No matching evidence")
            } else {
                ("", "Rule unavailable")
            };
            let label = format!("<b>{}</b> {}<small>{status}</small>", esc(id), esc(name));
            if has {
                write!(
                    page,
                    "<a class=\"cell {class}\" href=\"#tech-{id}\">{label}</a>"
                )?;
            } else {
                write!(page, "<div class=\"cell {class}\">{label}</div>")?;
            }
        }
        page.push_str("</section>");
    }
    page.push_str("</div><h2 id=\"evidence\">Evidence by Pod and node</h2>");
    let mut groups = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        groups
            .entry((&r.node, &r.boot_id, &r.pod_uid))
            .or_insert_with(Vec::new)
            .push((i, r));
    }
    if groups.is_empty() {
        page.push_str("<p>No behavior records matched the selection.</p>");
    }
    for ((node, boot, uid), items) in groups {
        let pod = items
            .iter()
            .find_map(|(_, r)| r.pod_name.as_deref())
            .or(uid.as_deref())
            .unwrap_or("Node evidence");
        write!(page,"<section class=\"scope\"><h3>{}</h3><small>Node {} · boot {} · Pod UID {} · run {}</small>",esc(pod),esc(node),esc(boot.as_deref().unwrap_or("unavailable")),esc(uid.as_deref().unwrap_or("unattributed")),esc(&items[0].1.run_id))?;
        for (i, r) in &items {
            let nodes = evidence_path(r);
            if nodes.is_empty() {
                continue;
            }
            write!(
                page,
                "<div class=\"path\"><a href=\"#row-{i}\"><strong>{}</strong></a>",
                r.technique.id
            )?;
            for (j, node) in nodes.iter().enumerate() {
                if j > 0 {
                    page.push_str("<span aria-hidden=\"true\">→</span>");
                }
                write!(page, "<span class=\"step\">{}</span>", esc(node))?;
            }
            page.push_str("</div>");
        }
        for (i, r) in items {
            let state = if r.status == MappingStatus::Observed {
                "Observed"
            } else {
                "Insufficient evidence"
            };
            write!(page,"<article class=\"evidence\" id=\"row-{i}\"><h4>{} · {} · {state}</h4><p>{}</p><p><small>{}</small></p><details><summary>Trace evidence ({})</summary>",r.technique.id,esc(r.technique.name),esc(&r.behavior),esc(r.limitation),r.evidence_ids.len())?;
            for id in &r.evidence_ids {
                write!(page, "<p><code>{}</code></p>", esc(id))?;
            }
            if let Some(b) = &r.basis {
                write!(
                    page,
                    "<pre>{}</pre>",
                    esc(&serde_json::to_string_pretty(b)?)
                )?;
            }
            page.push_str("</details></article>");
        }
        page.push_str("</section>");
    }
    page.push_str("<h2>Technique index</h2>");
    for technique in SUPPORTED {
        let matching: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.technique.id == technique.id)
            .collect();
        if matching.is_empty() {
            continue;
        }
        write!(
            page,
            "<section id=\"tech-{}\"><h3>{} · {}</h3><ul>",
            technique.id,
            technique.id,
            esc(technique.name)
        )?;
        for (i, r) in matching {
            write!(
                page,
                "<li><a href=\"#row-{i}\">{} · {}</a></li>",
                esc(&r.node),
                esc(&r.behavior)
            )?;
        }
        page.push_str("</ul></section>");
    }
    page.push_str("</main></html>");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Cannot create {}", path.display()))?
        .write_all(page.as_bytes())?;
    Ok(())
}
