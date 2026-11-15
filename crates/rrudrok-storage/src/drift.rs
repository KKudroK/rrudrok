//! Post-start container drift classification and kernel page-cache ELF64 reconstruction.

use anyhow::Result;
use rrudrok_core::elf_core::{inspect_elf_bytes, ElfByteClassification};
use rrudrok_kernel::dcache::DcacheFileRecord;
use rrudrok_kernel::page_cache::recover_file_bytes;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::reconstruct_elf_image_bytes;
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

pub(crate) fn populate_container_drift(
    tx: &Transaction,
    node_name: &str,
    kernel_report: &KernelAnalysisReport,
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

    Ok(())
}
