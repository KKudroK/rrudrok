//! Attribute a recorded action to its actor without inferring an actor from a file owner.
mod audit;
mod config;
mod credential_files;
pub(crate) mod image_operations;
mod link_pressure;
pub(crate) mod local_accounts;
mod network_audit;
mod operations;
mod pool;
mod web_response;
pub(crate) use audit::uuid as audit_uuid;
pub(crate) use operations::path_matches as operation_path;
pub(crate) use web_response::public_ipv4;

use crate::captured_file::CapturedFile;
use crate::evidence::events::{self, Producer};
use anyhow::Result;
use rrudrok_kernel::{dcache::DcacheFileRecord, KernelAnalysisReport};
use rusqlite::{params, Statement};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug)]
pub(super) struct Finding {
    pub(super) kind: &'static str,
    pub(super) actor: String,
    pub(super) subject: String,
    pub(super) summary: String,
    pub(super) basis: Value,
}

fn source(kind: &str, file: &DcacheFileRecord, offset: Option<u64>) -> Value {
    json!({"type":kind,"file_id":file.file_id,"path":file.path,"inode_address":file.inode_address,"offset":offset})
}

pub(super) fn cron_execution(
    user: String,
    command: String,
    file: &DcacheFileRecord,
    observations: Vec<(u64, u64)>,
    boot: &str,
) -> Finding {
    let count = observations.len();
    let first = observations.first().map(|r| r.0);
    Finding {
        kind: "host_cron_chain",
        actor: user.clone(),
        subject: command.clone(),
        summary: format!("Cron dispatched the command as {user} ({count} recorded): {command}"),
        basis: json!({"source":source("cron_journal",file,first),"user":user,"command":command,
            "boot_id":boot,"dispatch_count":count,"offset_and_realtime_usec":observations}),
    }
}

pub(super) fn emit(
    root: &std::path::Path,
    tx: &rusqlite::Transaction<'_>,
    report: &KernelAnalysisReport,
    node: &str,
    mut findings: Vec<Finding>,
    insert: &mut Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    credential_files::collect(tx, report, node, &mut findings)?;
    pool::collect(tx, &events::messages(tx)?, &mut findings)?;
    link_pressure::collect(report, &mut findings);
    web_response::collect(report, &mut findings);
    image_operations::registry(report, &mut findings);
    let writers = events::writer_counts(tx)?;
    let mut records = BTreeMap::<Producer, usize>::new();
    let mut configs = config::Schedules::default();
    for file in &report.dcache_files {
        if file.unlinked != 0 || file.extents.is_empty() {
            continue;
        }
        match events::file_producer(tx, &file.file_id)? {
            Some(Producer::Linux) => {
                let data = events::linux_bytes(tx, root, file)?;
                *records.entry(Producer::Linux).or_default() +=
                    audit::linux(&data, file, node, &mut findings);
                image_operations::terminal(&data, file, node, &mut findings);
                network_audit::collect(&data, file, node, &mut findings);
            }
            Some(Producer::Kubernetes) => {
                let rows = events::api_records(tx, &file.file_id)?;
                *records.entry(Producer::Kubernetes).or_default() +=
                    audit::kubernetes_records(rows, file, &mut findings);
            }
            None => {}
        }
        config::read(report, file, &mut configs, &mut findings);
    }
    for (producer, name, code) in [
        (Producer::Linux, "Linux audit", "LINUX_AUDIT_COVERAGE"),
        (
            Producer::Kubernetes,
            "Kubernetes audit",
            "K8S_AUDIT_COVERAGE",
        ),
    ] {
        let count = records.get(&producer).copied().unwrap_or(0);
        let (observed, files) = writers.get(&producer).copied().unwrap_or_default();
        let status = if !observed {
            "verified host service writer unavailable"
        } else if files == 0 {
            "writer found, writable files unavailable"
        } else if count == 0 {
            "writable files found, no complete supported records recovered"
        } else {
            "complete records recovered"
        };
        let message = format!("{node}: {name}: {status} ({count} records)");
        tx.execute("INSERT INTO diagnostics(engine_name,severity,code,message,detail_json) VALUES ('audit','info',?1,?2,?3)",
            params![code,message,json!({"node":node,"verified_host_writer":observed,"writable_files":files,"complete_records":count,"source_scope":"host_service"}).to_string()])?;
    }
    image_operations::link_terminal(&mut findings);
    configs.attach(&mut findings);
    // A currently executing cron child is still observable when the journal was not captured.
    let parents: BTreeMap<_, _> = report
        .processes
        .iter()
        .filter(|p| {
            p.pod_uid.is_none()
                && p.container_id.is_none()
                && matches!(
                    p.exe_path.as_deref(),
                    Some("/usr/sbin/cron" | "/usr/sbin/crond")
                )
        })
        .map(|p| (p.host_pid, p))
        .collect();
    for p in &report.processes {
        let Some(parent) = parents.get(&p.ppid) else {
            continue;
        };
        let Some(exe) = p.exe_path.as_deref() else {
            continue;
        };
        if p.pod_uid.is_some()
            || p.container_id.is_some()
            || Some(exe) == parent.exe_path.as_deref()
            || p.starttime_ticks < parent.starttime_ticks
        {
            continue;
        }
        findings.push(Finding {
            kind: "host_cron_chain",
            actor: parent.comm.clone(),
            subject: exe.to_owned(),
            summary: format!("Cron has a live child: pid={} {}", p.host_pid, exe),
            basis: json!({"source":"kernel_parent","parent_process_key":parent.process_key,
                "process_key":p.process_key,"argv":p.argv}),
        });
    }
    for mut finding in findings {
        if matches!(
            finding.kind,
            "accepted_mining_share" | "web_file_disclosure" | "open_credential_file"
        ) {
            finding.basis["boot_id"] = json!(report.boot_id);
        }

        let mut paths: Vec<&str> = finding
            .basis
            .pointer("/source/path")
            .and_then(Value::as_str)
            .into_iter()
            .collect();
        if let Some(schedules) = finding.basis["matching_schedules"].as_array() {
            paths.extend(schedules.iter().filter_map(|v| v["path"].as_str()));
        }
        paths.dedup();
        *seq += 1;
        insert.execute(params![
            format!("chain:common:{seq}"),
            "intra_node",
            finding.kind,
            node,
            None::<String>,
            None::<String>, // The node observed the record; the actor's Pod is unknown.
            None::<String>,
            None::<i64>,
            None::<String>,
            finding.actor,
            None::<i64>,
            None::<String>,
            None::<String>,
            node,
            (finding.kind == "k8s_pod_created")
                .then(|| finding.basis["object_uid"].as_str())
                .flatten(),
            (finding.kind == "k8s_pod_created")
                .then(|| finding.basis["object_name"].as_str())
                .flatten(),
            None::<String>,
            None::<i64>,
            None::<String>,
            finding.subject,
            None::<i64>,
            None::<String>,
            json!(paths).to_string(),
            "[]",
            finding.summary,
            "HIGH",
            finding.basis.to_string()
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
