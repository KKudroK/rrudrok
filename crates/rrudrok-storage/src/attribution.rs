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
use anyhow::Result;
use rrudrok_kernel::{dcache::DcacheFileRecord, KernelAnalysisReport};
use rusqlite::{params, Statement};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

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

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Producer {
    Linux,
    Kubernetes,
}

fn audit_writers(
    report: &KernelAnalysisReport,
) -> (BTreeSet<Producer>, BTreeMap<&str, BTreeSet<Producer>>) {
    let mut writers = BTreeMap::new();
    for p in &report.processes {
        let Some(exe) = p.exe_path.as_deref() else {
            continue;
        };
        if p.container_id.is_some() || p.pod_uid.is_some() {
            continue;
        }
        let service = p
            .cgroup_path
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .filter(|s| !s.is_empty());
        let producer = match (service, exe.rsplit('/').next()) {
            (Some("auditd.service"), Some("auditd"))
                if matches!(exe, "/usr/sbin/auditd" | "/sbin/auditd") =>
            {
                Producer::Linux
            }
            (_, Some("auditd"))
                if matches!(exe, "/usr/sbin/auditd" | "/sbin/auditd")
                    && p.ppid == 1
                    && p.comm == "auditd" =>
            {
                Producer::Linux
            }
            (Some("k3s.service"), Some("k3s")) if p.comm == "k3s-server" => Producer::Kubernetes,
            (Some("kube-apiserver.service"), Some("kube-apiserver")) => Producer::Kubernetes,
            _ => continue,
        };
        writers.insert(p.process_key.as_str(), producer);
    }
    let mut files: BTreeMap<&str, BTreeSet<Producer>> = BTreeMap::new();
    let observed = writers.values().copied().collect();
    let Some(flags) = report.kernel.isf.field_offset("file", "f_flags") else {
        return (observed, files);
    };
    for fd in &report.fds {
        let Some(producer) = writers.get(fd.process_key.as_str()) else {
            continue;
        };
        if fd.kind != "file" {
            continue;
        }
        let Some(file) = u64::from_str_radix(fd.file_address.trim_start_matches("0x"), 16)
            .ok()
            .and_then(|p| p.checked_add(flags))
        else {
            continue;
        };
        if !report
            .kernel
            .layer
            .read_u32(file)
            .is_ok_and(|f| matches!(f & 3, 1 | 2))
        {
            continue;
        }
        if let Some(inode) = fd.inode_address.as_deref() {
            files.entry(inode).or_default().insert(*producer);
        }
    }
    (observed, files)
}

// A known binary header can exclude a database. Missing bytes cannot exclude a log.
fn known_binary(report: &KernelAnalysisReport, file: &DcacheFileRecord) -> bool {
    file.extents
        .iter()
        .find(|e| e.file_offset == 0)
        .and_then(|e| {
            report
                .kernel
                .case
                .read_physical(e.phys_addr, e.length.min(16) as usize)
                .ok()
        })
        .is_some_and(|bytes| {
            bytes.starts_with(b"SQLite format 3\0") || bytes.starts_with(b"\x7fELF")
        })
}

pub(super) fn emit(
    tx: &rusqlite::Transaction<'_>,
    report: &KernelAnalysisReport,
    node: &str,
    mut findings: Vec<Finding>,
    insert: &mut Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    credential_files::collect(tx, report, node, &mut findings)?;
    pool::collect(report, &mut findings);
    link_pressure::collect(report, &mut findings);
    web_response::collect(report, &mut findings);
    image_operations::registry(report, &mut findings);
    let (observed, writers) = audit_writers(report);
    let mut records = BTreeMap::<Producer, usize>::new();
    let mut configs = config::Schedules::default();
    let mut seen = BTreeSet::new();
    for file in &report.dcache_files {
        if file.unlinked != 0 || file.extents.is_empty() {
            continue;
        }
        if let Some(producers) = writers.get(file.inode_address.as_str()) {
            if producers.len() == 1
                && !seen.contains(&file.inode_address)
                && !known_binary(report, file)
            {
                seen.insert(&file.inode_address);
                if let Some(data) = CapturedFile::read(report, file) {
                    if producers.contains(&Producer::Linux) {
                        *records.entry(Producer::Linux).or_default() +=
                            audit::linux(&data, file, node, &mut findings);
                        image_operations::terminal(&data, file, node, &mut findings);
                        network_audit::collect(&data, file, node, &mut findings);
                    } else {
                        *records.entry(Producer::Kubernetes).or_default() +=
                            audit::kubernetes(&data, file, &mut findings);
                    }
                }
            }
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
        let files = writers
            .values()
            .filter(|p| p.len() == 1 && p.contains(&producer))
            .count();
        let status = if !observed.contains(&producer) {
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
            params![code,message,json!({"node":node,"verified_host_writer":observed.contains(&producer),"writable_files":files,"complete_records":count,"source_scope":"host_service"}).to_string()])?;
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
