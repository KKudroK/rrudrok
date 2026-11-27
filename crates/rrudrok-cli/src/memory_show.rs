//! Direct lookup of retained process-memory objects in a Pod dossier.

use crate::render::Colorizer;
use crate::ShowCmd;
use anyhow::{Context, Result};
use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::{reader::CaseRuntimeObjectEntry, AnalysisReader};

fn retained_text(object: &CaseRuntimeObjectEntry) -> Vec<&str> {
    object
        .detail
        .as_ref()
        .and_then(|detail| detail.get("text"))
        .and_then(|text| text.as_array())
        .map(|texts| {
            texts
                .iter()
                .filter_map(|item| item.get("text").and_then(|text| text.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn show(
    reader: &AnalysisReader,
    cmd: &ShowCmd,
    query: &str,
    json_out: bool,
    col: &Colorizer,
) -> Result<()> {
    let pod = cmd
        .pod
        .as_deref()
        .context("Memory search requires --pod <POD>")?;
    let case = reader.pod_case_on_node(pod, cmd.node.as_deref())?;
    let needle = query.to_lowercase();
    let matches: Vec<_> = case
        .runtime_objects
        .iter()
        .filter(|object| {
            cmd.target_id
                .as_deref()
                .is_none_or(|tid| object.target_id == tid)
        })
        .filter(|object| {
            object
                .address
                .as_deref()
                .is_some_and(|s| s.to_lowercase().contains(&needle))
                || object.object_id.to_lowercase().contains(&needle)
                || object.summary_text.to_lowercase().contains(&needle)
                || retained_text(object)
                    .iter()
                    .any(|text| text.to_lowercase().contains(&needle))
        })
        .collect();
    let total = matches.len();
    let limit = if cmd.all {
        total
    } else {
        cmd.limit.map_or(if json_out { 50 } else { 8 }, |n| n.get())
    };
    let selected: Vec<_> = matches.into_iter().skip(cmd.offset).take(limit).collect();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&selected)?);
        return Ok(());
    }
    println!(
        "{}: {} of {} matches (offset {})",
        col.bold("Memory objects"),
        selected.len(),
        total,
        cmd.offset
    );
    if selected.is_empty() {
        if total == 0 {
            println!("No matching retained memory objects.");
        } else {
            println!("0 matches in requested slice (total {total}).");
        }
        return Ok(());
    }
    for object in &selected {
        println!(
            "{}  {}  {}  {}  {}",
            col.cyan(object.address.as_deref().unwrap_or("-")),
            safe_text(object.comm.as_deref().unwrap_or("-")),
            safe_text(object.runtime_family.as_deref().unwrap_or("-")),
            safe_text(&object.object_kind),
            col.badge(&object.status)
        );
        println!("  ID: {}", safe_text(&object.object_id));
        if !object.target_id.is_empty() {
            println!("  Target: {}", safe_text(&object.target_id));
        }
        if let Some(ty) = object.type_name.as_deref() {
            println!("  Type: {}", safe_text(ty));
        }
        let texts = retained_text(object);
        if texts.is_empty() {
            println!("  {}", safe_text(&object.summary_text));
        } else {
            for text in texts {
                println!("  {}", safe_text(text));
            }
        }
    }
    if cmd.offset + selected.len() < total {
        println!(
            "{}",
            col.dim(&format!(
                "Next: --offset {}   |   All matches: --all",
                cmd.offset + selected.len()
            ))
        );
    }
    Ok(())
}
