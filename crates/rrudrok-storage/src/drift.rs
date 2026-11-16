//! Post-start container drift classification and kernel page-cache ELF64 reconstruction.

use anyhow::Result;
use rrudrok_core::elf_core::{inspect_elf_bytes, ElfByteClassification};
use rrudrok_kernel::dcache::DcacheFileRecord;
use rrudrok_kernel::page_cache::recover_file_bytes;
use rrudrok_kernel::processes::ProcessRecord;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::{reconstruct_elf_image_bytes, TargetAnalysisResult};
use rusqlite::{params, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::net::{normalize_container_id, normalize_pod_uid, parse_pod_path};
use crate::writer::{BinPackWriter, JsonlPackWriter};

#[derive(Clone, Debug)]
struct ProcOwnerInfo {
    host_pid: i64,
    comm: String,
    pod_uid: Option<String>,
    container_id: Option<String>,
}

fn is_projected_k8s_secret_or_log(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("kubernetes.io~projected")
        || lower.contains("kubernetes.io~secret")
        || lower.contains("/var/log/pods/")
        || lower.contains("/var/log/containers/")
        || lower.contains("/..20")
        || (lower.contains("/serviceaccount/")
            && (lower.ends_with("/token")
                || lower.ends_with("/ca.crt")
                || lower.ends_with("/namespace")))
}

fn is_system_readonly_or_infra_path(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty()
        || p.starts_with("pipe:[")
        || p.starts_with("socket:[")
        || p.starts_with("anon_inode:")
        || p.starts_with("/proc/")
        || p.starts_with("/sys/")
        || p.starts_with("/dev/null")
        || p.starts_with("/dev/ptmx")
        || p.starts_with("/dev/pts/")
        || p.starts_with("/dev/tty")
        || p.starts_with("/dev/zero")
        || p.starts_with("/dev/urandom")
        || p.starts_with("/dev/random")
    {
        return true;
    }
    p.starts_with("/usr/lib/")
        || p.starts_with("/usr/lib64/")
        || p.starts_with("/usr/share/")
        || p.starts_with("/lib/")
        || p.starts_with("/lib64/")
        || p.starts_with("/usr/bin/")
        || p.starts_with("/usr/sbin/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/")
        || p.starts_with("/etc/ld.so")
        || p.starts_with("/etc/ssl/")
        || p.starts_with("/var/lib/containerd/")
        || p.starts_with("/run/containerd/")
        || p.starts_with("/var/lib/kubelet/plugins/")
        || p.starts_with("/var/lib/cni/")
        || p.starts_with("/run/systemd/")
        || p.starts_with("/var/lib/dpkg/")
        || p.starts_with("/var/lib/apt/")
        || p.starts_with("/tmp/runc-process")
        || p.starts_with("/tmp/kubelet")
        || p.starts_with("/tmp/.ICE-unix")
        || p.starts_with("/tmp/.X11-unix")
        || p.starts_with("/tmp/.XIM-unix")
        || p.starts_with("/tmp/.font-unix")
        || p.starts_with("/tmp/systemd-private-")
        || p.starts_with("/var/tmp/dnf-")
        || p.starts_with("/var/tmp/rpm-tmp.")
        || p.starts_with("/var/tmp/cloud-init")
        || p.starts_with("/usr/src/debug/")
        || p.starts_with("/memfd:dbus-broker-log")
        || p.starts_with("/memfd:systemd")
        || (p.starts_with("/tmp/cc")
            && (p.ends_with(".o")
                || p.ends_with(".s")
                || p.ends_with(".c")
                || p.ends_with(".le")
                || p.ends_with(".ld")
                || p.ends_with(".gch")))
}

fn is_workload_dropped_path(path: &str) -> bool {
    let p = path.trim();
    let lower = p.to_ascii_lowercase();
    if lower.starts_with("/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/dev/shm/")
        || lower.starts_with("/data/")
    {
        return true;
    }
    for kw in [
        "stealth", "implant", "exploit", "stolen", "payload", "receipt",
    ] {
        if lower.contains(kw) {
            return true;
        }
    }
    if p.starts_with('/') && !p[1..].contains('/') && p.len() > 2 {
        return lower.ends_with(".txt")
            || lower.ends_with(".bin")
            || lower.ends_with(".sh")
            || lower.ends_with(".py")
            || lower.ends_with(".json")
            || lower.ends_with(".elf");
    }
    false
}

fn classify_drift_candidate(
    path: &str,
    unlinked: i64,
    is_exec_anomaly: bool,
    has_pod_owner: bool,
) -> Option<&'static str> {
    let p = path.trim();
    if p.starts_with("/memfd:dbus-broker-log")
        || p.starts_with("memfd:dbus-broker-log")
        || p.starts_with("/memfd:systemd")
        || p.starts_with("memfd:systemd")
    {
        return None;
    }
    if p.starts_with("memfd:") || p.contains("/memfd:") {
        return Some("memfd_fileless");
    }
    if is_exec_anomaly {
        return Some("modified_exec_vma");
    }
    if is_projected_k8s_secret_or_log(p) {
        return None;
    }
    if is_system_readonly_or_infra_path(p) {
        if unlinked != 0 && has_pod_owner {
            return Some("unlinked_artifact");
        }
        return None;
    }
    let lower = p.to_ascii_lowercase();
    if unlinked != 0 {
        if lower.ends_with(".log")
            || lower.contains("/.cache/")
            || lower.ends_with(".db-wal")
            || lower.ends_with(".db-shm")
            || lower.contains("sqlite")
        {
            return None;
        }
        if has_pod_owner || is_workload_dropped_path(p) || lower.ends_with(".bin") {
            return Some("unlinked_artifact");
        }
        return None;
    }
    if is_workload_dropped_path(p) && !lower.ends_with(".log") {
        return Some("writable_container_artifact");
    }
    if has_pod_owner
        && (p.starts_with("/app/") || p.starts_with("/workspace/"))
        && (lower.ends_with(".txt")
            || lower.ends_with(".json")
            || lower.ends_with(".sh")
            || lower.ends_with(".py")
            || lower.ends_with(".bin"))
    {
        return Some("writable_container_artifact");
    }
    None
}

fn printable_preview_from_bytes(bytes: &[u8], max_chars: usize) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        let trimmed = s.trim_matches('\0').trim();
        if !trimmed.is_empty() && trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
            return Some(trimmed.chars().take(max_chars).collect());
        }
    }
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    for &b in &bytes[..bytes.len().min(4096)] {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 4 {
                runs.push(std::mem::take(&mut cur));
                if runs.iter().map(|r| r.len() + 3).sum::<usize>() >= max_chars {
                    break;
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        runs.push(cur);
    }
    if runs.is_empty() {
        None
    } else {
        Some(runs.join(" | ").chars().take(max_chars).collect())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_container_drift(
    tx: &Transaction,
    node_name: &str,
    kernel_report: &KernelAnalysisReport,
    runtime_results: &[TargetAnalysisResult],
    details_pack: &mut JsonlPackWriter,
    blob_pack: &mut BinPackWriter,
    record_count: &mut usize,
    inserted_records: &mut HashSet<String>,
) -> Result<()> {
    let mut pod_meta_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut s = tx.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pod_inventory")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                pod_meta_by_uid.insert(uid, (r.get(1)?, r.get(2)?));
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcOwnerInfo> = HashMap::new();
    let mut proc_by_pkey: HashMap<String, ProcOwnerInfo> = HashMap::new();
    {
        let mut s =
            tx.prepare("SELECT process_key, host_pid, comm, pod_uid, container_id FROM processes")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pkey: String = r.get(0)?;
            let info = ProcOwnerInfo {
                host_pid: r.get(1)?,
                comm: r.get(2)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref()),
                container_id: normalize_container_id(r.get::<_, Option<String>>(4)?.as_deref()),
            };
            proc_by_pid
                .entry(info.host_pid)
                .or_insert_with(|| info.clone());
            proc_by_pkey.insert(pkey, info);
        }
    }

    let mut dcache_by_inode: HashMap<String, &DcacheFileRecord> = HashMap::new();
    let mut dcache_by_path: HashMap<String, &DcacheFileRecord> = HashMap::new();
    for f in &kernel_report.dcache_files {
        dcache_by_inode.entry(f.inode_address.clone()).or_insert(f);
        dcache_by_path.entry(f.path.clone()).or_insert(f);
    }

    // Track inode/path -> process owner hints from open FDs and VMAs
    let mut owner_by_path: HashMap<String, ProcOwnerInfo> = HashMap::new();
    let mut owner_by_inode: HashMap<String, ProcOwnerInfo> = HashMap::new();
    for fd in &kernel_report.fds {
        if let Some(info) = proc_by_pkey
            .get(&fd.process_key)
            .or_else(|| proc_by_pid.get(&fd.host_pid))
        {
            if !fd.path.is_empty() {
                owner_by_path
                    .entry(fd.path.clone())
                    .or_insert_with(|| info.clone());
            }
            if let Some(ref ino) = fd.inode_address {
                owner_by_inode
                    .entry(ino.clone())
                    .or_insert_with(|| info.clone());
            }
        }
    }
    for vma in &kernel_report.vmas {
        if let Some(info) = proc_by_pkey
            .get(&vma.process_key)
            .or_else(|| proc_by_pid.get(&vma.host_pid))
        {
            if !vma.file_path.is_empty() {
                owner_by_path
                    .entry(vma.file_path.clone())
                    .or_insert_with(|| info.clone());
            }
            if let Some(ref ino) = vma.inode_address {
                owner_by_inode
                    .entry(ino.clone())
                    .or_insert_with(|| info.clone());
            }
        }
    }

    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut drift_idx = 0usize;
    let mut recovered_go_mod_by_pid_path: HashMap<(Option<i64>, String), String> = HashMap::new();

    let mut stmt_drift = tx.prepare(
        "INSERT OR REPLACE INTO container_drift_files(
            drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid, comm,
            drift_kind, backing_source, path, file_id, inode_address, unlinked, is_executable,
            elf_classification, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
            preview_text, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
    )?;
    let mut stmt_rref = tx.prepare(
        "INSERT OR REPLACE INTO record_refs(
            record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256,
            source_file, source_pointer, schema_version
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'records/details.jsonl', ?6, ?7, ?8, 'records/details.jsonl', ?9, 2)",
    )?;
    let mut stmt_blob = tx.prepare(
        "INSERT OR REPLACE INTO blob_refs(
            blob_id, engine, input_id, address_space, address, source_file_offset, path,
            byte_offset, byte_length, sha256
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'blobs/captured.bin', ?7, ?8, ?9)",
    )?;
    let mut stmt_cu = tx.prepare(
        "INSERT OR REPLACE INTO code_units(unit_id, engine, target_id, input_id, module_id, name, kind, record_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    let mut stmt_cr = tx.prepare(
        "INSERT OR REPLACE INTO code_ranges(unit_id, ordinal, address_space, start_addr, end_addr)
         VALUES (?1, 0, 'virtual', ?2, ?3)",
    )?;
    let mut stmt_crep = tx.prepare(
        "INSERT OR REPLACE INTO code_representations(
            representation_id, unit_id, kind, producer, producer_version, status, record_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    let mut persist_drift = |drift_kind: &str,
                             backing_source: &str,
                             path: &str,
                             file_id: Option<&str>,
                             inode_address: Option<&str>,
                             unlinked: i64,
                             owner: Option<&ProcOwnerInfo>,
                             dcache_rec: Option<&DcacheFileRecord>,
                             fallback_size: Option<i64>,
                             fallback_bytes: Option<Vec<u8>>,
                             fallback_preview: Option<String>,
                             extra_basis: Value|
     -> Result<()> {
        let path_pod = parse_pod_path(path);
        let pod_uid = owner
            .and_then(|o| o.pod_uid.clone())
            .or_else(|| path_pod.as_ref().and_then(|p| p.pod_uid.clone()));
        let host_pid = owner.map(|o| o.host_pid);

        let raw_bytes: Option<Vec<u8>> = if let Some(dc) = dcache_rec {
            if !dc.extents.is_empty() && dc.size_bytes <= 32 * 1024 * 1024 {
                recover_file_bytes(
                    &kernel_report.kernel.case,
                    dc.size_bytes.max(0) as u64,
                    &dc.extents,
                )
                .ok()
            } else {
                fallback_bytes
            }
        } else {
            fallback_bytes
        };

        // Suppress unattributed host temp ghosts that yielded no recoverable bytes
        if pod_uid.is_none()
            && drift_kind != "memfd_fileless"
            && drift_kind != "modified_exec_vma"
            && raw_bytes.is_none()
        {
            return Ok(());
        }

        let scope_key = pod_uid
            .clone()
            .or_else(|| file_id.map(str::to_string))
            .or_else(|| inode_address.map(str::to_string))
            .unwrap_or_else(|| host_pid.map(|p| p.to_string()).unwrap_or_default());
        let key = (drift_kind.to_string(), path.to_string(), scope_key);
        if !seen.insert(key) {
            return Ok(());
        }
        drift_idx += 1;
        let drift_id = format!("drift:{drift_idx}");

        let (pod_name, pod_ns) = match pod_uid.as_deref().and_then(|u| pod_meta_by_uid.get(u)) {
            Some((n, ns)) => (n.clone(), ns.clone()),
            None => (
                path_pod.as_ref().and_then(|p| p.pod_name.clone()),
                path_pod.as_ref().and_then(|p| p.pod_namespace.clone()),
            ),
        };
        let container_id = owner.and_then(|o| o.container_id.clone());
        let comm = owner.map(|o| o.comm.clone());

        let size_bytes = dcache_rec.map(|d| d.size_bytes).or(fallback_size);
        let recovered_bytes = raw_bytes
            .as_ref()
            .map(|b| b.len() as i64)
            .or_else(|| dcache_rec.map(|d| d.cached_bytes));
        let sha256 = raw_bytes.as_ref().map(|b| hex::encode(Sha256::digest(b)));

        let mut is_executable =
            if drift_kind == "memfd_fileless" || drift_kind == "modified_exec_vma" {
                1i64
            } else {
                0i64
            };
        let mut elf_classification = "non_elf_data".to_string();
        let mut reconstructed_unit_count = 0i64;
        let mut elf_detail = json!({});

        if let Some(ref bytes) = raw_bytes {
            match inspect_elf_bytes(bytes) {
                ElfByteClassification::ValidElf64X86_64 {
                    e_type,
                    e_entry,
                    phnum,
                    shnum,
                } => {
                    is_executable = 1;
                    elf_classification = "valid_elf64_x86_64".to_string();
                    elf_detail = json!({
                        "e_type": e_type,
                        "e_entry": format!("{e_entry:#x}"),
                        "phnum": phnum,
                        "shnum": shnum,
                    });
                    let allow_recon = bytes.len() <= 32 * 1024 * 1024
                        && (drift_kind == "memfd_fileless"
                            || drift_kind == "unlinked_artifact"
                            || (!path.ends_with(".so") && !path.contains(".so.")));
                    if allow_recon {
                        let recon_tid = format!("kernel_drift:{drift_idx}");
                        if let Ok(Some(rt)) =
                            reconstruct_elf_image_bytes("lime:primary", &recon_tid, path, bytes)
                        {
                            for rec in &rt.records {
                                if rec.kind == "elf_buildinfo" {
                                    elf_detail["go_buildinfo"] = rec.payload.clone();
                                    if let Some(mpath) = rec
                                        .payload
                                        .get("go_module_path")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                    {
                                        recovered_go_mod_by_pid_path.insert(
                                            (host_pid, path.to_string()),
                                            mpath.to_string(),
                                        );
                                    }
                                }
                                let (off, len, rsha) = details_pack.append_value(&rec.payload)?;
                                *record_count += 1;
                                stmt_rref.execute(params![
                                    rec.record_id,
                                    rec.kind,
                                    rt.engine,
                                    rec.target_id,
                                    "lime:primary",
                                    off as i64,
                                    len as i64,
                                    rsha,
                                    rec.json_pointer,
                                ])?;
                                inserted_records.insert(rec.record_id.clone());
                            }
                            for b in &rt.blobs {
                                if b.data.is_empty() {
                                    continue;
                                }
                                let (boff, blen, bsha) = blob_pack.append_bytes(&b.data)?;
                                stmt_blob.execute(params![
                                    b.blob_id,
                                    rt.engine,
                                    "lime:primary",
                                    b.address_space,
                                    b.start_addr.to_be_bytes().as_slice(),
                                    b.file_offset.unwrap_or(0) as i64,
                                    boff as i64,
                                    blen as i64,
                                    bsha,
                                ])?;
                            }
                            for cu in &rt.code_units {
                                let rec_ref = inserted_records
                                    .contains(&cu.record_id)
                                    .then_some(cu.record_id.as_str());
                                stmt_cu.execute(params![
                                    cu.unit_id,
                                    rt.engine,
                                    cu.target_id,
                                    "lime:primary",
                                    cu.module_id,
                                    cu.name,
                                    cu.kind,
                                    rec_ref,
                                ])?;
                                let end_addr = cu.end_addr.max(cu.start_addr);
                                stmt_cr.execute(params![
                                    cu.unit_id,
                                    cu.start_addr.to_be_bytes().as_slice(),
                                    end_addr.to_be_bytes().as_slice(),
                                ])?;
                            }
                            for rep in &rt.code_reps {
                                if !inserted_records.contains(&rep.record_id) {
                                    continue;
                                }
                                stmt_crep.execute(params![
                                    rep.representation_id,
                                    rep.unit_id,
                                    rep.kind,
                                    rep.producer,
                                    rep.producer_version,
                                    rep.status,
                                    rep.record_id,
                                ])?;
                            }
                            reconstructed_unit_count = rt.code_units.len() as i64;
                        }
                    }
                }
                ElfByteClassification::ElfMagicPayloadOnly {
                    reason,
                    printable_runs,
                } => {
                    is_executable = 1;
                    elf_classification = "elf_magic_payload_only".to_string();
                    elf_detail = json!({
                        "reason": reason,
                        "printable_runs": printable_runs,
                    });
                }
                ElfByteClassification::NonElf => {
                    elf_classification = "non_elf_data".to_string();
                }
            }
        } else if drift_kind == "modified_exec_vma" {
            elf_classification = "exec_page_anomaly".to_string();
        } else if file_id.is_none() && dcache_rec.is_none() && fallback_preview.is_none() {
            elf_classification = "unrecovered_backing".to_string();
        }

        let preview_text = raw_bytes
            .as_deref()
            .and_then(|b| printable_preview_from_bytes(b, 240))
            .or(fallback_preview);

        let basis = json!({
            "backing_source": backing_source,
            "elf_classification": elf_classification,
            "elf_detail": elf_detail,
            "reconstructed_unit_count": reconstructed_unit_count,
            "page_cache_issues": dcache_rec.map(|d| &d.issues),
            "contiguous_bytes_available": raw_bytes.is_some(),
            "zero_padded": false,
            "extra": extra_basis,
        });

        stmt_drift.execute(params![
            drift_id,
            node_name,
            pod_uid,
            pod_name,
            pod_ns,
            container_id,
            host_pid,
            comm,
            drift_kind,
            backing_source,
            path,
            file_id,
            inode_address,
            unlinked,
            is_executable,
            elf_classification,
            size_bytes,
            recovered_bytes,
            sha256,
            reconstructed_unit_count,
            preview_text,
            basis.to_string(),
        ])?;
        Ok(())
    };

    // 1. Kernel code anomalies (modified text pages / anonymous exec VMAs)
    for ca in &kernel_report.code_anomalies {
        let owner = proc_by_pkey
            .get(&ca.process_key)
            .or_else(|| proc_by_pid.get(&ca.host_pid));
        let path = if ca.path.is_empty() {
            format!("anon_exec:{:#x}-{:#x}", ca.vm_start, ca.vm_end)
        } else {
            ca.path.clone()
        };
        let dcache_rec = dcache_by_path.get(&ca.path).copied();
        let fallback_bytes = ca
            .preview_hex
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
            .filter(|b| !b.is_empty());
        persist_drift(
            "modified_exec_vma",
            "kernel_code_anomaly",
            &path,
            dcache_rec.map(|d| d.file_id.as_str()),
            dcache_rec.map(|d| d.inode_address.as_str()),
            0,
            owner,
            dcache_rec,
            fallback_bytes.as_ref().map(|b| b.len() as i64),
            fallback_bytes,
            Some(ca.note.clone()),
            json!({
                "anomaly_kind": ca.anomaly_kind,
                "vm_start": format!("{:#x}", ca.vm_start),
                "vm_end": format!("{:#x}", ca.vm_end),
                "perms": ca.perms,
                "page_va": ca.page_va.map(|v| format!("{v:#x}")),
            }),
        )?;
    }

    // 2. Open FDs pointing to memfd / unlinked / dropped workload files
    for fd in &kernel_report.fds {
        let owner = proc_by_pkey
            .get(&fd.process_key)
            .or_else(|| proc_by_pid.get(&fd.host_pid));
        let has_pod = owner.and_then(|o| o.pod_uid.as_ref()).is_some();
        let unlinked = fd.unlinked.unwrap_or(0);
        let Some(kind) = classify_drift_candidate(&fd.path, unlinked, false, has_pod) else {
            continue;
        };
        let dcache_rec = fd
            .inode_address
            .as_deref()
            .and_then(|ino| dcache_by_inode.get(ino).copied())
            .or_else(|| dcache_by_path.get(&fd.path).copied());
        persist_drift(
            kind,
            "open_fd",
            &fd.path,
            dcache_rec.map(|d| d.file_id.as_str()),
            fd.inode_address.as_deref(),
            unlinked,
            owner,
            dcache_rec,
            None,
            None,
            None,
            json!({ "fd": fd.fd, "fd_kind": fd.kind }),
        )?;
    }

    // 3. Executable/mapped VMAs for memfd or unlinked files not already seen via FDs
    for vma in &kernel_report.vmas {
        if vma.file_path.is_empty() && !vma.is_anonymous_exec {
            continue;
        }
        let owner = proc_by_pkey
            .get(&vma.process_key)
            .or_else(|| proc_by_pid.get(&vma.host_pid));
        let has_pod = owner.and_then(|o| o.pod_uid.as_ref()).is_some();
        let unlinked = if vma.is_unlinked_exec { 1 } else { 0 };
        let path = if vma.is_anonymous_exec && vma.file_path.is_empty() {
            format!("anon_exec:{:#x}-{:#x}", vma.vm_start, vma.vm_end)
        } else {
            vma.file_path.clone()
        };
        let Some(kind) = classify_drift_candidate(&path, unlinked, vma.is_anonymous_exec, has_pod)
        else {
            continue;
        };
        let dcache_rec = vma
            .inode_address
            .as_deref()
            .and_then(|ino| dcache_by_inode.get(ino).copied())
            .or_else(|| dcache_by_path.get(&vma.file_path).copied());
        persist_drift(
            kind,
            "task_vma",
            &path,
            dcache_rec.map(|d| d.file_id.as_str()),
            vma.inode_address.as_deref(),
            unlinked,
            owner,
            dcache_rec,
            None,
            None,
            None,
            json!({ "perms": vma.perms, "vm_start": format!("{:#x}", vma.vm_start) }),
        )?;
    }

    // 4. Dcache page-cache files (e.g. stealth_loader.bin, /exploit_plan.txt, /data/*, memfd:)
    for dc in &kernel_report.dcache_files {
        let owner = owner_by_inode
            .get(&dc.inode_address)
            .or_else(|| owner_by_path.get(&dc.path));
        let has_pod = owner.and_then(|o| o.pod_uid.as_ref()).is_some();
        let Some(kind) = classify_drift_candidate(&dc.path, dc.unlinked, false, has_pod) else {
            continue;
        };
        persist_drift(
            kind,
            "kernel_dcache",
            &dc.path,
            Some(dc.file_id.as_str()),
            Some(dc.inode_address.as_str()),
            dc.unlinked,
            owner,
            Some(dc),
            Some(dc.size_bytes),
            None,
            None,
            json!({ "fs_type": dc.fs_type, "status": dc.status }),
        )?;
    }

    // 5. VFS residual files (unlinked tmpfs scripts/files)
    for vf in &kernel_report.slab.vfs_residuals {
        let p = vf.path.as_str();
        if p.is_empty() {
            continue;
        }
        let owner = owner_by_inode
            .get(&vf.inode_address)
            .or_else(|| owner_by_path.get(p));
        let has_pod = owner.and_then(|o| o.pod_uid.as_ref()).is_some();
        let Some(kind) = classify_drift_candidate(p, vf.unlinked, false, has_pod) else {
            continue;
        };
        let dcache_rec = dcache_by_inode
            .get(&vf.inode_address)
            .copied()
            .or_else(|| dcache_by_path.get(p).copied());
        persist_drift(
            kind,
            "vfs_residual",
            p,
            dcache_rec.map(|d| d.file_id.as_str()),
            Some(vf.inode_address.as_str()),
            vf.unlinked,
            owner,
            dcache_rec,
            vf.size_bytes,
            vf.preview_text.as_ref().map(|t| t.as_bytes().to_vec()),
            vf.preview_text.clone(),
            json!({ "fs_kind": vf.fs_kind, "vfs_state": vf.vfs_state }),
        )?;
    }

    // 6. Host mount exposures and process identity mismatches
    let mut pmeta_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut s = tx.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pod_inventory")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                pmeta_by_uid.insert(uid, (r.get(1)?, r.get(2)?));
            }
        }
    }
    populate_process_drift_findings(
        tx,
        node_name,
        &kernel_report.processes,
        runtime_results,
        &recovered_go_mod_by_pid_path,
        &pmeta_by_uid,
        &mut drift_idx,
    )?;

    Ok(())
}

fn path_basename(s: &str) -> String {
    let trimmed = s.trim();
    let no_del = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
    no_del
        .rsplit('/')
        .next()
        .unwrap_or(no_del)
        .to_ascii_lowercase()
}

fn is_system_binary_masquerade_name(name: &str) -> bool {
    let base = path_basename(name);
    matches!(
        base.as_str(),
        "pause"
            | "kube-proxy"
            | "coredns"
            | "sh"
            | "bash"
            | "sleep"
            | "systemd"
            | "runc"
            | "containerd-shim"
            | "containerd-shim-runc-v2"
    ) || base.starts_with("kworker")
}

pub(crate) fn populate_process_drift_findings(
    tx: &Transaction,
    node_name: &str,
    processes: &[ProcessRecord],
    runtime_results: &[TargetAnalysisResult],
    recovered_go_mod_by_pid_path: &HashMap<(Option<i64>, String), String>,
    pod_meta_by_uid: &HashMap<String, (Option<String>, Option<String>)>,
    drift_idx: &mut usize,
) -> Result<()> {
    let mut pid_by_target: HashMap<String, i64> = HashMap::new();
    {
        let mut s =
            tx.prepare("SELECT target_id, host_pid FROM processes WHERE target_id IS NOT NULL")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            pid_by_target.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut go_mod_by_pid: HashMap<i64, String> = HashMap::new();
    let mut stack_argv_by_pid: HashMap<i64, Vec<String>> = HashMap::new();
    for rt in runtime_results {
        let pid_opt = pid_by_target.get(&rt.target_id).copied().or_else(|| {
            rt.target_id
                .split(':')
                .next()
                .and_then(|p| p.parse::<i64>().ok())
        });
        let Some(pid) = pid_opt else {
            continue;
        };
        for rec in &rt.records {
            if rec.kind == "identity" || rec.kind == "go_identification" {
                if let Some(mp) = rec
                    .payload
                    .get("go_module_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    go_mod_by_pid.insert(pid, mp.to_string());
                }
            } else if rec.kind == "native_process_vector" {
                if let Some(arr) = rec.payload.get("argv").and_then(|v| v.as_array()) {
                    let vec_s: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                    if !vec_s.is_empty() {
                        stack_argv_by_pid.insert(pid, vec_s);
                    }
                }
            }
        }
    }

    let mut stmt_drift = tx.prepare(
        "INSERT OR REPLACE INTO container_drift_files(
            drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid, comm,
            drift_kind, backing_source, path, file_id, inode_address, unlinked, is_executable,
            elf_classification, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
            preview_text, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, ?12, ?13, ?14, NULL, NULL, NULL, 0, ?15, ?16)",
    )?;
    let mut seen_proc_drift: HashSet<(String, i64, String)> = HashSet::new();

    for kp in processes {
        let norm_puid = normalize_pod_uid(kp.pod_uid.as_deref());
        let norm_cid = normalize_container_id(kp.container_id.as_deref());
        let (pod_name, pod_ns) = norm_puid
            .as_deref()
            .and_then(|u| pod_meta_by_uid.get(u))
            .cloned()
            .unwrap_or((None, None));

        if let Some(ref puid) = norm_puid {
            let own_pod_prefix = format!("/var/lib/kubelet/pods/{puid}/");
            let own_pod_prefix_lower = own_pod_prefix.to_ascii_lowercase();
            for hm in &kp.host_mounts {
                if hm.exposure_kind == "kubelet_dir"
                    && hm
                        .source_path
                        .to_ascii_lowercase()
                        .starts_with(&own_pod_prefix_lower)
                    && !hm.mountpoint.to_ascii_lowercase().contains("kubelet")
                {
                    continue;
                }
                let path = format!("{} <- {}", hm.mountpoint, hm.source_path);
                if !seen_proc_drift.insert((
                    "host_socket_mount".to_string(),
                    kp.host_pid,
                    path.clone(),
                )) {
                    continue;
                }
                *drift_idx += 1;
                let drift_id = format!("drift:{}", *drift_idx);
                let prev = format!(
                    "kind={} mountpoint={} source={} dev={}",
                    hm.exposure_kind,
                    hm.mountpoint,
                    hm.source_path,
                    hm.devname.as_deref().unwrap_or("-")
                );
                let basis = json!({
                    "backing_source": "mount_namespace",
                    "elf_classification": "mount_exposure",
                    "exposure_kind": hm.exposure_kind,
                    "mountpoint": hm.mountpoint,
                    "source_path": hm.source_path,
                    "devname": hm.devname,
                    "mntns_inum": kp.mntns_inum,
                });
                stmt_drift.execute(params![
                    drift_id,
                    node_name,
                    norm_puid,
                    pod_name,
                    pod_ns,
                    norm_cid,
                    kp.host_pid,
                    kp.comm,
                    "host_socket_mount",
                    "mount_namespace",
                    path,
                    0i64,
                    0i64,
                    "mount_exposure",
                    prev,
                    basis.to_string(),
                ])?;
            }
        }

        let exe_s = kp.exe_path.as_deref().unwrap_or("");
        let mm_arg0 = kp.argv.first().map(String::as_str).unwrap_or("");
        let stack_argv = stack_argv_by_pid.get(&kp.host_pid).cloned();
        let stack_arg0 = stack_argv
            .as_ref()
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("");
        let go_mod = go_mod_by_pid
            .get(&kp.host_pid)
            .cloned()
            .or_else(|| {
                recovered_go_mod_by_pid_path
                    .get(&(Some(kp.host_pid), exe_s.to_string()))
                    .cloned()
            })
            .or_else(|| {
                recovered_go_mod_by_pid_path
                    .iter()
                    .find(|((pid_opt, _), _)| *pid_opt == Some(kp.host_pid))
                    .map(|(_, m)| m.clone())
            });

        let is_k3s_multicall = exe_s.ends_with("/k3s")
            && matches!(
                kp.comm.as_str(),
                "containerd"
                    | "crictl"
                    | "ctr"
                    | "kubectl"
                    | "kubelet"
                    | "runc"
                    | "k3s-server"
                    | "k3s-agent"
            );
        let mut reasons: Vec<&'static str> = Vec::new();
        if kp.spoofed_comm && !is_k3s_multicall {
            reasons.push("kernel_spoofed_comm");
        }
        if !mm_arg0.is_empty()
            && !stack_arg0.is_empty()
            && path_basename(mm_arg0) != path_basename(stack_arg0)
        {
            reasons.push("mm_argv_vs_stack_argv_mismatch");
        }
        let is_memfd_or_unlinked =
            kp.exe_unlinked || exe_s.contains("memfd:") || exe_s.contains("(deleted)");
        if is_memfd_or_unlinked {
            if is_system_binary_masquerade_name(&kp.comm)
                || (!mm_arg0.is_empty() && is_system_binary_masquerade_name(mm_arg0))
            {
                reasons.push("memfd_or_unlinked_system_name_imitation");
            }
            if let Some(ref mp) = go_mod {
                let mod_base = path_basename(mp);
                if !mod_base.is_empty()
                    && !kp.comm.is_empty()
                    && mod_base != path_basename(&kp.comm)
                    && !kp
                        .comm
                        .to_ascii_lowercase()
                        .starts_with(&mod_base.chars().take(6).collect::<String>())
                {
                    reasons.push("go_buildinfo_module_mismatch");
                }
            }
        }

        if !reasons.is_empty() {
            let path = if !exe_s.is_empty() {
                exe_s.to_string()
            } else {
                format!("pid:{}:{}", kp.host_pid, kp.comm)
            };
            if seen_proc_drift.insert(("identity_mismatch".to_string(), kp.host_pid, path.clone()))
            {
                *drift_idx += 1;
                let drift_id = format!("drift:{}", *drift_idx);
                let prev = format!(
                    "comm={} mm_argv[0]={} stack_argv[0]={} go_mod={} reasons={}",
                    kp.comm,
                    if mm_arg0.is_empty() { "-" } else { mm_arg0 },
                    if stack_arg0.is_empty() {
                        "-"
                    } else {
                        stack_arg0
                    },
                    go_mod.as_deref().unwrap_or("-"),
                    reasons.join(",")
                );
                let basis = json!({
                    "backing_source": "process_identity",
                    "elf_classification": "process_masquerade_indicator",
                    "comm": kp.comm,
                    "mm_argv": kp.argv,
                    "stack_argv": stack_argv,
                    "exe_path": kp.exe_path,
                    "exe_unlinked": kp.exe_unlinked,
                    "spoofed_comm": kp.spoofed_comm,
                    "go_module_path": go_mod,
                    "reasons": reasons,
                });
                stmt_drift.execute(params![
                    drift_id,
                    node_name,
                    norm_puid,
                    pod_name,
                    pod_ns,
                    norm_cid,
                    kp.host_pid,
                    kp.comm,
                    "identity_mismatch",
                    "process_identity",
                    path,
                    if kp.exe_unlinked { 1i64 } else { 0i64 },
                    1i64,
                    "process_masquerade_indicator",
                    prev,
                    basis.to_string(),
                ])?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};
    use rrudrok_kernel::processes::HostMountExposure;
    use rrudrok_runtime::EvidenceRecordItem;
    use rusqlite::Connection;

    #[test]
    fn emits_host_socket_mount_and_identity_mismatch_drift_findings() {
        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        db.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, state, confidence, basis_json)
             VALUES ('n1', 'aaaaaaaa-1111-2222-3333-444444444444', 'web-pod', 'default', 'active', 'HIGH', '{}')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO processes(process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, match_status, detail_file, json_pointer)
             VALUES ('p:200', '200:5000', 200, 'kworker/u4:2', 'aaaaaaaa-1111-2222-3333-444444444444', 'web-pod', 'default', 'matched', '', '')",
            [],
        )
        .unwrap();

        let kp = ProcessRecord {
            process_key: "p:200".into(),
            host_pid: 200,
            comm: "kworker/u4:2".into(),
            pod_uid: Some("aaaaaaaa-1111-2222-3333-444444444444".into()),
            exe_path: Some("/memfd:stage2 (deleted)".into()),
            exe_unlinked: true,
            spoofed_comm: true,
            argv: vec!["/usr/bin/kube-proxy".into()],
            host_mounts: vec![
                HostMountExposure {
                    mountpoint: "/etc/hosts".into(),
                    source_path:
                        "/var/lib/kubelet/pods/aaaaaaaa-1111-2222-3333-444444444444/etc-hosts"
                            .into(),
                    devname: Some("/dev/vda1".into()),
                    exposure_kind: "kubelet_dir".into(),
                },
                HostMountExposure {
                    mountpoint: "/var/run/containerd/containerd.sock".into(),
                    source_path: "/run/k3s/containerd/containerd.sock".into(),
                    devname: Some("tmpfs".into()),
                    exposure_kind: "runtime_socket".into(),
                },
            ],
            ..Default::default()
        };
        let rt = TargetAnalysisResult {
            target_id: "200:5000".into(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.8".into()),
            status: "complete".into(),
            records: vec![
                EvidenceRecordItem {
                    record_id: "r:id".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "identity".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({ "go_module_path": "github.com/acme/c2-agent" }),
                },
                EvidenceRecordItem {
                    record_id: "r:pv".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "native_process_vector".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({ "argc": 1, "argv": ["/memfd:stage2"] }),
                },
            ],
            observations: vec![],
            code_units: vec![],
            code_reps: vec![],
            blobs: vec![],
            runtime_objects: vec![],
            goroutines: vec![],
            capabilities: vec![],
            runtime_issues: vec![],
            core_scan: None,
        };

        let tx = db.transaction().unwrap();
        let mut idx = 0usize;
        let pod_meta = HashMap::from([(
            "aaaaaaaa-1111-2222-3333-444444444444".to_string(),
            (Some("web-pod".to_string()), Some("default".to_string())),
        )]);
        populate_process_drift_findings(
            &tx,
            "n1",
            &[kp],
            &[rt],
            &HashMap::new(),
            &pod_meta,
            &mut idx,
        )
        .unwrap();
        tx.commit().unwrap();

        let kinds: Vec<String> = db
            .prepare("SELECT drift_kind FROM container_drift_files ORDER BY drift_kind")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(kinds, vec!["host_socket_mount", "identity_mismatch"]);

        let basis: String = db
            .query_row(
                "SELECT basis_json FROM container_drift_files WHERE drift_kind = 'identity_mismatch'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&basis).unwrap();
        let reasons: Vec<&str> = v["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert!(reasons.contains(&"kernel_spoofed_comm"));
        assert!(reasons.contains(&"mm_argv_vs_stack_argv_mismatch"));
        assert!(reasons.contains(&"memfd_or_unlinked_system_name_imitation"));
        assert!(reasons.contains(&"go_buildinfo_module_mismatch"));
    }
}
