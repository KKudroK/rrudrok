use crate::dcache::DcacheFileRecord;
use crate::printk::PrintkEventRecord;
use crate::processes::ProcessRecord;
use crate::slab::{parse_var_log_pods_path, VfsResidualRecord};
use crate::vma::walk_mm_vmas;
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::{extract_pod_uid_from_cgroup, ElfCore};
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::paging::PageTable;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize)]
pub struct CapturePolicySummary {
    pub profile: String,
    pub filter_flags: Vec<String>,
    pub excluded_anon_pages: i64,
    pub excluded_buddy_free_pages: i64,
    pub captured_slab_pages: i64,
    pub captured_pagecache_pages: i64,
    pub ram_bytes_total: i64,
    pub selected_bytes: i64,
    pub policy_excluded_bytes: i64,
    pub policy_status: String, // RECOVERED_FULL | POLICY_EXCLUDED
    pub policy_note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CarvedForensicArtifact {
    pub artifact_kind: String, // k8s_pod_json | k8s_event_json | overlayfs_mount | containerd_bundle | pod_log_path | oom_dmesg | loader_error | pod_uid_path
    pub source: String,        // daemon_core | resident_daemon_ram | kernel_dcache | kernel_printk
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub reason: Option<String>,
    pub observed_utc: Option<String>,
    pub summary: String,
    pub raw_json: Option<String>,
}

pub fn summarize_capture_policy(case: &DumpCase) -> CapturePolicySummary {
    let manifest = &case.manifest;
    let profile = manifest
        .get("profile")
        .or_else(|| manifest.get("capture_profile"))
        .or_else(|| manifest.get("policy"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| case.capture_policy().to_string());

    let mut filter_flags = Vec::new();
    if let Some(arr) = manifest.get("filter_flags").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                filter_flags.push(s.to_string());
            }
        }
    }
    if let Some(obj) = manifest.get("filter").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if v.as_bool() == Some(true) || v.is_string() {
                filter_flags.push(format!("{k}={v}"));
            }
        }
    }

    let stats = manifest.get("page_stats").or_else(|| manifest.get("stats"));
    let stat_i64 = |keys: &[&str]| -> i64 {
        for k in keys {
            if let Some(v) = stats.and_then(|s| s.get(*k)).and_then(|v| v.as_i64()) {
                return v;
            }
            if let Some(v) = manifest.get(*k).and_then(|v| v.as_i64()) {
                return v;
            }
        }
        0
    };

    let excluded_anon_pages = stat_i64(&["excluded_anon_pages", "anon_excluded_pages"]);
    let excluded_buddy_free_pages =
        stat_i64(&["excluded_buddy_free_pages", "buddy_excluded_pages"]);
    let captured_slab_pages = stat_i64(&["captured_slab_pages", "slab_pages"]);
    let captured_pagecache_pages = stat_i64(&["captured_pagecache_pages", "pagecache_pages"]);

    let ram_bytes_total: i64 = case
        .ram_ranges
        .iter()
        .map(|(a, b)| b.saturating_sub(*a) as i64)
        .sum();
    let selected_bytes = case.selected_bytes as i64;
    let policy_excluded_bytes = case.policy_excluded_bytes as i64;

    let policy_excluded =
        policy_excluded_bytes > 0 || profile.contains("focused") || profile.contains("exclude");
    let policy_status = if policy_excluded {
        "POLICY_EXCLUDED"
    } else {
        "RECOVERED_FULL"
    }
    .to_string();

    let policy_note = if policy_excluded {
        let pct = if ram_bytes_total > 0 {
            (policy_excluded_bytes as f64) * 100.0 / (ram_bytes_total as f64)
        } else {
            0.0
        };
        format!(
            "profile={profile}: {policy_excluded_bytes} bytes ({pct:.1}% of RAM) policy-excluded from LiME; uncollected host daemon / user anon pages cannot distinguish kill vs missing pages"
        )
    } else {
        format!("profile={profile}: selected={selected_bytes} bytes")
    };

    CapturePolicySummary {
        profile,
        filter_flags,
        excluded_anon_pages,
        excluded_buddy_free_pages,
        captured_slab_pages,
        captured_pagecache_pages,
        ram_bytes_total,
        selected_bytes,
        policy_excluded_bytes,
        policy_status,
        policy_note,
    }
}

pub fn scan_carved_artifacts(
    kernel: &LinuxKernel,
    processes: &[ProcessRecord],
    dcache_files: &[DcacheFileRecord],
    vfs_residuals: &[VfsResidualRecord],
    printk_events: &[PrintkEventRecord],
    daemon_cores: &[PathBuf],
) -> Vec<CarvedForensicArtifact> {
    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();

    // 1. Optional host daemon ELF cores (--daemon-core <PATH>)
    for core_path in daemon_cores {
        let Ok(core) = ElfCore::open(core_path) else {
            continue;
        };
        let label = core_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("daemon.core")
            .to_string();
        let pid = core.prstatus.first().map(|p| p.pid as i64);
        let mut scanned = 0usize;
        for seg in &core.segments {
            if scanned >= 128 * 1024 * 1024 {
                break;
            }
            let off = seg.p_offset as usize;
            let len = (seg.p_filesz as usize).min(32 * 1024 * 1024);
            if off.saturating_add(len) > core.map.len() {
                continue;
            }
            let slice = &core.map[off..off + len];
            scanned += slice.len();
            carve_byte_buffer(
                slice,
                "daemon_core",
                pid,
                Some(&label),
                &mut seen_keys,
                &mut out,
            );
        }
    }

    // 2. Resident host daemon user pages (only if actually resident in LiME)
    for proc_rec in processes {
        let is_daemon = matches!(
            proc_rec.comm.as_str(),
            "kubelet" | "containerd" | "containerd-shim" | "containerd-shim-" | "crio" | "dockerd"
        ) || proc_rec.comm.starts_with("containerd-shim");
        if !is_daemon {
            continue;
        }
        let Some(pgd) = proc_rec.mm_pgd_phys else {
            continue;
        };
        let vmas = walk_mm_vmas(
            kernel,
            &proc_rec.process_key,
            proc_rec.host_pid,
            proc_rec.mm_address,
        );
        let pt = PageTable::new(Arc::clone(&kernel.case), pgd);
        let mut read_budget = 0usize;
        for vma in &vmas {
            // Only writable private/anon/heap mappings
            if (vma.vm_flags & 0x2) == 0 || read_budget >= 16 * 1024 * 1024 {
                continue;
            }
            if vma.vm_start >= 0x7fff_0000_0000 {
                continue;
            }
            let span = (vma.vm_end - vma.vm_start).min(4 * 1024 * 1024) as usize;
            let mut va = vma.vm_start;
            let mut buf = Vec::new();
            while va < vma.vm_start + span as u64 {
                if let Ok(page) = pt.read(va, 4096) {
                    buf.extend_from_slice(&page);
                } else if !buf.is_empty() {
                    read_budget += buf.len();
                    carve_byte_buffer(
                        &buf,
                        "resident_daemon_ram",
                        Some(proc_rec.host_pid),
                        Some(&proc_rec.comm),
                        &mut seen_keys,
                        &mut out,
                    );
                    buf.clear();
                }
                va = va.saturating_add(4096);
            }
            if !buf.is_empty() {
                read_budget += buf.len();
                carve_byte_buffer(
                    &buf,
                    "resident_daemon_ram",
                    Some(proc_rec.host_pid),
                    Some(&proc_rec.comm),
                    &mut seen_keys,
                    &mut out,
                );
            }
        }
    }

    // 3. Kernel dentry / dcache / VFS residual forensic paths
    let mut path_iter: Vec<&str> = Vec::with_capacity(dcache_files.len() + vfs_residuals.len());
    for f in dcache_files {
        path_iter.push(f.path.as_str());
    }
    for r in vfs_residuals {
        path_iter.push(r.path.as_str());
    }
    for path in path_iter {
        if out.len() >= 1024 {
            break;
        }
        if let Some((ns, pod, uid, container)) = parse_var_log_pods_path(path) {
            let key = format!("pod_log:{path}");
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "pod_log_path".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: Some(uid),
                    pod_namespace: Some(ns),
                    pod_name: Some(pod),
                    container_id: None,
                    container_name: container,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        } else if path.contains("/io.containerd.runtime.v2.task/k8s.io/") {
            let cid = path
                .split("/k8s.io/")
                .nth(1)
                .and_then(|s| s.split('/').next())
                .filter(|s| s.len() >= 12)
                .map(str::to_string);
            let key = format!("bundle:{path}");
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "containerd_bundle".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: extract_pod_uid_from_cgroup(path),
                    pod_namespace: None,
                    pod_name: None,
                    container_id: cid,
                    container_name: None,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        } else if path.contains("/overlayfs/") || path.contains("/snapshots/") {
            let key = format!("ovl:{path}");
            if seen_keys.insert(key) && (path.contains("snapshots") || path.contains("merged")) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "overlayfs_mount".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: extract_pod_uid_from_cgroup(path),
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        }
    }

    // 4. Printk OOM / container exit kernel messages
    for ev in printk_events {
        let low = ev.message.to_ascii_lowercase();
        if low.contains("killed process")
            || low.contains("out of memory")
            || low.contains("oom-kill")
            || low.contains("memory cgroup")
        {
            let key = format!("oom:{}:{}", ev.seq, ev.message);
            if seen_keys.insert(key) {
                let pod_uid = extract_pod_uid_from_cgroup(&ev.message);
                let host_pid = parse_killed_pid(&ev.message);
                out.push(CarvedForensicArtifact {
                    artifact_kind: "oom_dmesg".to_string(),
                    source: "kernel_printk".to_string(),
                    host_pid,
                    comm: None,
                    pod_uid,
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: Some("OOMKilling".to_string()),
                    observed_utc: (!ev.ts_nsec.is_empty())
                        .then(|| format!("boot+{}ns", ev.ts_nsec)),
                    summary: ev.message.clone(),
                    raw_json: None,
                });
            }
        }
    }

    out
}

fn parse_killed_pid(msg: &str) -> Option<i64> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find("killed process ")?;
    let rest = &msg[idx + "killed process ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().ok()
}

fn carve_byte_buffer(
    buf: &[u8],
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    // Search for balanced JSON snippets starting near `"apiVersion":"v1"` or `"kind":"Event"` / `"kind":"Pod"`
    for marker in [
        b"\"apiVersion\"".as_slice(),
        b"\"kind\":\"Event\"".as_slice(),
        b"\"kind\":\"Pod\"".as_slice(),
    ] {
        let mut pos = 0usize;
        while pos + marker.len() < buf.len() && out.len() < 1024 {
            let Some(found) = find_subslice(&buf[pos..], marker) else {
                break;
            };
            let abs = pos + found;
            pos = abs + marker.len();

            // Back up up to 256 bytes to find opening '{'
            let back_start = abs.saturating_sub(256);
            let Some(rel_brace) = buf[back_start..abs].iter().rposition(|&b| b == b'{') else {
                continue;
            };
            let json_start = back_start + rel_brace;
            if let Some(json_slice) = extract_balanced_json(&buf[json_start..], 16384) {
                if let Ok(text) = std::str::from_utf8(json_slice) {
                    if let Ok(val) = serde_json::from_str::<Value>(text) {
                        classify_k8s_json(val, text, source, host_pid, comm, seen_keys, out);
                    }
                }
            }
        }
    }

    // Also scan for loader errors / overlayfs options / /var/log/pods strings
    for marker in [
        b"error while loading shared libraries:".as_slice(),
        b"symbol lookup error:".as_slice(),
        b"lowerdir=".as_slice(),
        b"/var/log/pods/".as_slice(),
    ] {
        let mut pos = 0usize;
        while pos + marker.len() < buf.len() && out.len() < 1024 {
            let Some(found) = find_subslice(&buf[pos..], marker) else {
                break;
            };
            let abs = pos + found;
            pos = abs + marker.len();
            let line_start = buf[abs.saturating_sub(128)..abs]
                .iter()
                .rposition(|&b| b == 0 || b == b'\n')
                .map(|i| abs.saturating_sub(128) + i + 1)
                .unwrap_or(abs);
            let line_end = buf[abs..buf.len().min(abs + 512)]
                .iter()
                .position(|&b| b == 0 || b == b'\n' || b == b'"')
                .map(|i| abs + i)
                .unwrap_or(buf.len().min(abs + 512));
            let s = String::from_utf8_lossy(&buf[line_start..line_end])
                .trim()
                .to_string();
            if s.len() < 8 {
                continue;
            }
            if marker == b"/var/log/pods/" {
                if let Some((ns, pod, uid, container)) = parse_var_log_pods_path(&s) {
                    if seen_keys.insert(format!("carve_log:{s}")) {
                        out.push(CarvedForensicArtifact {
                            artifact_kind: "pod_log_path".to_string(),
                            source: source.to_string(),
                            host_pid,
                            comm: comm.map(str::to_string),
                            pod_uid: Some(uid),
                            pod_namespace: Some(ns),
                            pod_name: Some(pod),
                            container_id: None,
                            container_name: container,
                            reason: None,
                            observed_utc: None,
                            summary: s,
                            raw_json: None,
                        });
                    }
                }
            } else if marker == b"lowerdir=" {
                if seen_keys.insert(format!("carve_ovl:{s}")) {
                    out.push(CarvedForensicArtifact {
                        artifact_kind: "overlayfs_mount".to_string(),
                        source: source.to_string(),
                        host_pid,
                        comm: comm.map(str::to_string),
                        pod_uid: extract_pod_uid_from_cgroup(&s),
                        pod_namespace: None,
                        pod_name: None,
                        container_id: None,
                        container_name: None,
                        reason: None,
                        observed_utc: None,
                        summary: s,
                        raw_json: None,
                    });
                }
            } else if seen_keys.insert(format!("carve_ld:{s}")) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "loader_error".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: None,
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: Some("shared_library_error".to_string()),
                    observed_utc: None,
                    summary: s,
                    raw_json: None,
                });
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_balanced_json(slice: &[u8], max_len: usize) -> Option<&[u8]> {
    let limit = slice.len().min(max_len);
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in slice[..limit].iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&slice[..=i]);
                }
                if depth < 0 {
                    return None;
                }
            }
            b'\0' => return None,
            _ => {}
        }
    }
    None
}

fn classify_k8s_json(
    val: Value,
    raw: &str,
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let meta = val.get("metadata");
    match kind {
        "Event" => {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let msg = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let inv = val.get("involvedObject");
            let uid = inv
                .and_then(|o| o.get("uid"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = inv
                .and_then(|o| o.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let name = inv
                .and_then(|o| o.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ts = val
                .get("lastTimestamp")
                .or_else(|| val.get("eventTime"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let key = format!(
                "ev:{}:{}:{}",
                uid.as_deref().unwrap_or(""),
                reason.as_deref().unwrap_or(""),
                msg
            );
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_event_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: uid,
                    pod_namespace: ns,
                    pod_name: name,
                    container_id: None,
                    container_name: None,
                    reason: reason.clone(),
                    observed_utc: ts,
                    summary: format!("{}: {}", reason.as_deref().unwrap_or("Event"), msg),
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        "Pod" => {
            let uid = meta
                .and_then(|m| m.get("uid"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let name = meta
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let phase = val
                .get("status")
                .and_then(|s| s.get("phase"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let del_ts = meta
                .and_then(|m| m.get("deletionTimestamp"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let key = format!(
                "pod:{}:{}",
                uid.as_deref().unwrap_or(""),
                name.as_deref().unwrap_or("")
            );
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_pod_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: uid,
                    pod_namespace: ns.clone(),
                    pod_name: name.clone(),
                    container_id: None,
                    container_name: None,
                    reason: phase.clone(),
                    observed_utc: del_ts,
                    summary: format!(
                        "Pod {}/{} phase={}",
                        ns.as_deref().unwrap_or("-"),
                        name.as_deref().unwrap_or("-"),
                        phase.as_deref().unwrap_or("-")
                    ),
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        _ => {}
    }
}
