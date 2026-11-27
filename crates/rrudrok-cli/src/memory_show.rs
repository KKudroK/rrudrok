//! Direct lookup of retained process-memory objects in a Pod dossier.

use crate::ShowCmd;
use anyhow::{Context, Result};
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
        "Memory objects: {} of {} matches (offset {})",
        selected.len(),
        total,
        cmd.offset
    );
    for object in selected {
        println!(
            "{}  {}  {}  {}",
            object.address.as_deref().unwrap_or("-"),
            object.comm.as_deref().unwrap_or("-"),
            object.object_kind,
            object.status
        );
        println!("  ID: {}", object.object_id);
        let texts = retained_text(object);
        if texts.is_empty() {
            println!(
                "  {}",
                rrudrok_core::elf_image::safe_text(&object.summary_text)
            );
        } else {
            for text in texts {
                println!("  {}", rrudrok_core::elf_image::safe_text(text));
            }
        }
    }
    Ok(())
}
