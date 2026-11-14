use crate::processes::{
    extract_container_id_from_cgroup, is_kvaddr, read_cgroup_path, read_kernfs_path,
    resolve_dentry_path,
};
use anyhow::Result;
use rrudrok_core::capture::RangeStatus;
use rrudrok_core::elf_core::extract_pod_uid_from_cgroup;
use rrudrok_core::linux::LinuxKernel;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize)]
pub struct SlabDeadTaskRecord {
    pub task_address: String,
    pub host_pid: Option<i64>,
    pub host_tgid: Option<i64>,
    pub comm: Option<String>,
    pub state: String,
    pub exit_code: Option<i64>,
    pub term_signal: Option<i64>,
    pub exit_status: Option<i64>,
    pub oom_score_adj: Option<i64>,
    pub signal_tty_va: Option<String>,
    pub live_fields_mask: i64,
    pub zeroed_fields_count: i64,
    pub start_boottime_ns: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub container_id: Option<String>,
    pub cgroup_path: Option<String>,
    pub fields_json: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlabNamespaceRecord {
    pub nsproxy_address: String,
    pub nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VfsResidualRecord {
    pub inode_address: String,
    pub fs_kind: String,
    pub path: String,
    pub vfs_state: String,
    pub unlinked: i64,
    pub size_bytes: Option<i64>,
    pub cached_bytes: Option<i64>,
    pub preview_text: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PodPathHint {
    pub pod_uid: String,
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub container_name: Option<String>,
    pub source: String,
    pub path: String,
}

pub struct SlabScanResult {
    pub dead_tasks: Vec<SlabDeadTaskRecord>,
    pub namespaces: Vec<SlabNamespaceRecord>,
    pub vfs_residuals: Vec<VfsResidualRecord>,
    pub pod_hints: Vec<PodPathHint>,
}

pub fn parse_var_log_pods_path(path: &str) -> Option<(String, String, String, Option<String>)> {
    // Pattern: /var/log/pods/<namespace>_<pod_name>_<uid>/<container_name>/...
    let marker = "/var/log/pods/";
    let idx = path.find(marker)?;
    let rest = &path[idx + marker.len()..];
    let mut segs = rest.split('/');
    let pod_dir = segs.next()?;
    let parts: Vec<&str> = pod_dir.rsplitn(3, '_').collect();
    if parts.len() != 3 {
        return None;
    }
    let uid = parts[0].to_string();
    let pod_name = parts[1].to_string();
    let namespace = parts[2].to_string();
    if uid.len() < 32 {
        return None;
    }
    let container_name = segs.next().filter(|s| !s.is_empty()).map(str::to_string);
    Some((namespace, pod_name, uid, container_name))
}

pub fn scan_slab(
    kernel: &LinuxKernel,
    live_tasks: &HashSet<u64>,
    live_nsproxies: &HashSet<u64>,
) -> Result<SlabScanResult> {
    let mut dead_tasks = Vec::new();
    let mut namespaces = Vec::new();
    let mut vfs_residuals = Vec::new();
    let mut pod_hints = Vec::new();
    let mut seen_hint_keys: HashSet<(String, Option<String>)> = HashSet::new();

    let slab_caches_va = match kernel.symbol_va("slab_caches") {
        Some(va) => va,
        None => {
            return Ok(SlabScanResult {
                dead_tasks,
                namespaces,
                vfs_residuals,
                pod_hints,
            })
        }
    };

    let list_off = kernel.isf.field_offset("kmem_cache", "list").unwrap_or(0);
    let name_off = kernel.isf.field_offset("kmem_cache", "name").unwrap_or(0);
    let size_off = kernel.isf.field_offset("kmem_cache", "size").unwrap_or(0);
    let slab_size = kernel
        .isf
        .type_size("slab")
        .or_else(|| kernel.isf.type_size("page"))
        .unwrap_or(64);
    let slab_cache_off = kernel.isf.field_offset("slab", "slab_cache").unwrap_or(8) as usize;
    let slab_oo_off = kernel.isf.nested_offset("kmem_cache", "oo.x");
    let page_compound_head_off = kernel
        .isf
        .field_offset("page", "compound_head")
        .unwrap_or(8) as usize;

    let d_name_name_off = kernel.isf.nested_offset("dentry", "d_name.name");
    let d_name_len_off = kernel.isf.nested_offset("dentry", "d_name.len");
    let d_inode_off = kernel.isf.field_offset("dentry", "d_inode");
    let kn_name_off = kernel.isf.field_offset("kernfs_node", "name");

    let mut cur = match kernel.layer.read_u64(slab_caches_va) {
        Ok(v) if is_kvaddr(v) => v,
        _ => {
            return Ok(SlabScanResult {
                dead_tasks,
                namespaces,
                vfs_residuals,
                pod_hints,
            })
        }
    };

    let mut seen_caches = HashSet::new();
    let mut target_caches: HashMap<u64, (String, u64, u64, u64)> = HashMap::new();

    for _ in 0..1024 {
        if cur == slab_caches_va || !is_kvaddr(cur) {
            break;
        }
        let cache_va = cur.wrapping_sub(list_off);
        if !seen_caches.insert(cache_va) {
            break;
        }

        let name_ptr = kernel.layer.read_u64(cache_va + name_off).unwrap_or(0);
        let cache_name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 64).unwrap_or_default()
        } else {
            String::new()
        };

        if matches!(
            cache_name.as_str(),
            "task_struct" | "nsproxy" | "dentry" | "kernfs_node_cache"
        ) {
            let obj_size = kernel.layer.read_u32(cache_va + size_off).unwrap_or(0) as u64;
            let oo_x = slab_oo_off
                .and_then(|o| kernel.layer.read_u32(cache_va + o).ok())
                .unwrap_or(0);
            let objs_oo = (oo_x & 0xffff) as u64;
            let order = (oo_x >> 16) & 0xf;
            let slab_bytes = (4096u64 << order.min(6)).max(objs_oo * obj_size);
            if obj_size > 0 && obj_size <= slab_bytes {
                let objs_per_slab = if objs_oo > 0 {
                    objs_oo
                } else {
                    slab_bytes / obj_size
                };
                target_caches.insert(cache_va, (cache_name, obj_size, slab_bytes, objs_per_slab));
            }
        }

        cur = match kernel.layer.read_u64(cur) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
    }

    if target_caches.is_empty() {
        return Ok(SlabScanResult {
            dead_tasks,
            namespaces,
            vfs_residuals,
            pod_hints,
        });
    }

    let mut seen_objs = HashSet::new();
    let mut seen_pfns = HashSet::new();
    let step = 16384u64;
    let s_size = slab_size as usize;

    for r in &kernel.case.ranges {
        if r.status != RangeStatus::Selected {
            continue;
        }
        let pfn0 = r.start >> 12;
        let pfn1 = (r.end.saturating_sub(1)) >> 12;
        let count = pfn1.saturating_sub(pfn0) + 1;
        let mut base_idx = 0u64;
        while base_idx < count {
            let take = (count - base_idx).min(step);
            let va = kernel.vmemmap_base + (pfn0 + base_idx) * slab_size;
            if let Ok(buf) = kernel.layer.read(va, (take as usize) * s_size) {
                for (i, chunk) in buf.chunks_exact(s_size).enumerate() {
                    let mut kc_ptr = u64::from_le_bytes(
                        chunk[slab_cache_off..slab_cache_off + 8]
                            .try_into()
                            .unwrap(),
                    );
                    let mut hpfn = pfn0 + base_idx + (i as u64);

                    // Compound slab tail page propagation to head PFN
                    if !target_caches.contains_key(&kc_ptr)
                        && page_compound_head_off + 8 <= chunk.len()
                    {
                        let chead = u64::from_le_bytes(
                            chunk[page_compound_head_off..page_compound_head_off + 8]
                                .try_into()
                                .unwrap(),
                        );
                        if (chead & 1) != 0 {
                            let head_struct_va = chead - 1;
                            if head_struct_va >= kernel.vmemmap_base {
                                let delta = head_struct_va - kernel.vmemmap_base;
                                if delta % slab_size == 0 {
                                    let head_pfn = delta / slab_size;
                                    if !seen_pfns.contains(&head_pfn) {
                                        if let Ok(hk) = kernel
                                            .layer
                                            .read_u64(head_struct_va + slab_cache_off as u64)
                                        {
                                            kc_ptr = hk;
                                            hpfn = head_pfn;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some((cname, obj_size, _slab_bytes, objs_per_slab)) =
                        target_caches.get(&kc_ptr)
                    {
                        if !seen_pfns.insert(hpfn) {
                            continue;
                        }
                        let page_va = kernel.direct_base + (hpfn << 12);
                        for idx in 0..*objs_per_slab {
                            let obj_va = page_va + idx * obj_size;
                            if !seen_objs.insert(obj_va) {
                                continue;
                            }
                            match cname.as_str() {
                                "task_struct" => {
                                    if !live_tasks.contains(&obj_va) {
                                        if let Some(rec) = inspect_dead_task(kernel, obj_va) {
                                            dead_tasks.push(rec);
                                        }
                                    }
                                }
                                "nsproxy" => {
                                    if let Some(rec) = inspect_nsproxy(
                                        kernel,
                                        obj_va,
                                        live_nsproxies.contains(&obj_va),
                                    ) {
                                        namespaces.push(rec);
                                    }
                                }
                                "dentry" => {
                                    let need_residual = vfs_residuals.len() < 2048;
                                    let (maybe_rec, maybe_hint) = inspect_dentry_residual(
                                        kernel,
                                        obj_va,
                                        d_name_name_off,
                                        d_name_len_off,
                                        d_inode_off,
                                        need_residual,
                                    );
                                    if let Some(h) = maybe_hint {
                                        if seen_hint_keys
                                            .insert((h.pod_uid.clone(), h.pod_name.clone()))
                                        {
                                            pod_hints.push(h);
                                        }
                                    }
                                    if need_residual {
                                        if let Some(rec) = maybe_rec {
                                            vfs_residuals.push(rec);
                                        }
                                    }
                                }
                                "kernfs_node_cache" => {
                                    let need_residual = vfs_residuals.len() < 2048;
                                    let (maybe_rec, maybe_hint) = inspect_kernfs_residual(
                                        kernel,
                                        obj_va,
                                        kn_name_off,
                                        need_residual,
                                    );
                                    if let Some(h) = maybe_hint {
                                        if seen_hint_keys
                                            .insert((h.pod_uid.clone(), h.pod_name.clone()))
                                        {
                                            pod_hints.push(h);
                                        }
                                    }
                                    if need_residual {
                                        if let Some(rec) = maybe_rec {
                                            vfs_residuals.push(rec);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            base_idx += take;
        }
    }

    Ok(SlabScanResult {
        dead_tasks,
        namespaces,
        vfs_residuals,
        pod_hints,
    })
}

fn inspect_dead_task(kernel: &LinuxKernel, task_va: u64) -> Option<SlabDeadTaskRecord> {
    let pid_off = kernel.isf.field_offset("task_struct", "pid")?;
    let tgid_off = kernel.isf.field_offset("task_struct", "tgid")?;
    let comm_off = kernel.isf.field_offset("task_struct", "comm")?;
    let exit_code_off = kernel.isf.field_offset("task_struct", "exit_code");
    let start_off = kernel
        .isf
        .field_offset("task_struct", "start_boottime")
        .or_else(|| kernel.isf.field_offset("task_struct", "real_start_time"));
    let cgroups_off = kernel.isf.field_offset("task_struct", "cgroups");
    let nsproxy_off = kernel.isf.field_offset("task_struct", "nsproxy");

    let pid = kernel.layer.read_i32(task_va + pid_off).ok()? as i64;
    let tgid = kernel.layer.read_i32(task_va + tgid_off).ok()? as i64;
    if pid <= 0 || pid > 4_194_304 || tgid <= 0 || tgid > 4_194_304 {
        return None;
    }
    let comm = kernel.layer.read_cstring(task_va + comm_off, 16).ok()?;
    if comm.is_empty() || !comm.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }

    let exit_code = exit_code_off
        .and_then(|o| kernel.layer.read_i32(task_va + o).ok())
        .map(|v| v as i64);
    let term_signal = exit_code.map(|ec| ec & 0x7f).filter(|&s| s > 0);
    let exit_status = exit_code.map(|ec| (ec >> 8) & 0xff);
    let start_boottime_ns = start_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .map(|v| v as i64);
    let cgroup_path = cgroups_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|css| read_cgroup_path(kernel, css));
    let _ns_va = nsproxy_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .unwrap_or(0);

    // 9-field pointer decay audit
    let decay_fields = [
        "mm",
        "active_mm",
        "fs",
        "files",
        "nsproxy",
        "signal",
        "sighand",
        "cred",
        "real_parent",
    ];
    let mut audit_map = serde_json::Map::new();
    let mut live_fields_mask = 0i64;
    let mut zeroed_fields_count = 0i64;
    let mut sig_va_opt = None;
    for (idx, fname) in decay_fields.iter().enumerate() {
        let ptr = kernel
            .isf
            .field_offset("task_struct", fname)
            .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
            .unwrap_or(0);
        if is_kvaddr(ptr) {
            live_fields_mask |= 1i64 << idx;
            audit_map.insert((*fname).to_string(), serde_json::json!(format!("{ptr:#x}")));
            if *fname == "signal" {
                sig_va_opt = Some(ptr);
            }
        } else {
            zeroed_fields_count += 1;
            audit_map.insert((*fname).to_string(), serde_json::json!("ZEROED"));
        }
    }
    audit_map.insert(
        "cgroups".to_string(),
        serde_json::json!(if cgroup_path.is_some() {
            "INTACT"
        } else {
            "ZEROED"
        }),
    );
    audit_map.insert(
        "pid".to_string(),
        serde_json::json!(if pid > 0 { "INTACT" } else { "ZEROED" }),
    );

    let oom_score_adj = sig_va_opt.and_then(|sv| {
        kernel
            .isf
            .field_offset("signal_struct", "oom_score_adj")
            .and_then(|o| kernel.layer.read_u16(sv + o).ok())
            .map(|v| (v as i16) as i64)
    });
    let signal_tty_va = sig_va_opt
        .and_then(|sv| {
            kernel
                .isf
                .field_offset("signal_struct", "tty")
                .and_then(|o| kernel.layer.read_u64(sv + o).ok())
        })
        .filter(|&v| is_kvaddr(v))
        .map(|v| format!("{v:#x}"));

    let pod_uid = cgroup_path.as_deref().and_then(extract_pod_uid_from_cgroup);
    let container_id = cgroup_path
        .as_deref()
        .and_then(extract_container_id_from_cgroup);

    let fields_json = serde_json::Value::Object(audit_map).to_string();

    Some(SlabDeadTaskRecord {
        task_address: format!("{task_va:#x}"),
        host_pid: Some(pid),
        host_tgid: Some(tgid),
        comm: Some(comm),
        state: "EXIT_DEAD".to_string(),
        exit_code,
        term_signal,
        exit_status,
        oom_score_adj,
        signal_tty_va,
        live_fields_mask,
        zeroed_fields_count,
        start_boottime_ns,
        pod_uid,
        pod_name: None,
        container_id,
        cgroup_path,
        fields_json,
    })
}

fn inspect_nsproxy(kernel: &LinuxKernel, ns_va: u64, is_live: bool) -> Option<SlabNamespaceRecord> {
    let uts_off = kernel.isf.field_offset("nsproxy", "uts_ns")?;
    let net_off = kernel.isf.field_offset("nsproxy", "net_ns");
    let mnt_off = kernel.isf.field_offset("nsproxy", "mnt_ns");

    let uts_va = kernel.layer.read_u64(ns_va + uts_off).ok()?;
    if !is_kvaddr(uts_va) {
        return None;
    }
    let nodename_off = kernel.isf.nested_offset("uts_namespace", "name.nodename")?;
    let nodename = kernel
        .layer
        .read_cstring(uts_va + nodename_off, 65)
        .ok()
        .filter(|s| !s.is_empty());
    let netns_inum = net_off
        .and_then(|o| kernel.layer.read_u64(ns_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|v| {
            kernel
                .isf
                .nested_offset("net", "ns.inum")
                .and_then(|io| kernel.layer.read_u32(v + io).ok())
        })
        .map(|v| v as i64);
    let mntns_inum = mnt_off
        .and_then(|o| kernel.layer.read_u64(ns_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|v| {
            kernel
                .isf
                .nested_offset("mnt_namespace", "ns.inum")
                .and_then(|io| kernel.layer.read_u32(v + io).ok())
        })
        .map(|v| v as i64);

    if nodename.is_none() && netns_inum.is_none() {
        return None;
    }

    let status = if is_live {
        "live"
    } else if netns_inum.is_some() {
        "ORPHAN_NETNS"
    } else {
        "residual"
    }
    .to_string();

    Some(SlabNamespaceRecord {
        nsproxy_address: format!("{ns_va:#x}"),
        nodename,
        netns_inum,
        mntns_inum,
        status,
    })
}

fn is_uuid_36_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' && ch != b'_' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn parse_pod_log_leaf(leaf: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = leaf.rsplitn(3, '_').collect();
    if parts.len() != 3 {
        return None;
    }
    let uid_raw = parts[0];
    if !is_uuid_36_like(uid_raw) {
        return None;
    }
    let pod_name = parts[1].trim();
    let ns = parts[2].trim();
    if pod_name.is_empty() || ns.is_empty() {
        return None;
    }
    Some((
        ns.to_string(),
        pod_name.to_string(),
        uid_raw.replace('_', "-").to_ascii_lowercase(),
    ))
}

fn inspect_dentry_residual(
    kernel: &LinuxKernel,
    dentry_va: u64,
    d_name_name_off: Option<u64>,
    d_name_len_off: Option<u64>,
    d_inode_off: Option<u64>,
    need_residual: bool,
) -> (Option<VfsResidualRecord>, Option<PodPathHint>) {
    let Some(name_off) = d_name_name_off else {
        return (None, None);
    };
    let leaf_len = d_name_len_off
        .and_then(|lo| kernel.layer.read_u32(dentry_va + lo).ok())
        .unwrap_or(255);
    if !(1..=255).contains(&leaf_len) {
        return (None, None);
    }
    let name_ptr = match kernel.layer.read_u64(dentry_va + name_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return (None, None),
    };
    let leaf = match kernel.layer.read_cstring(name_ptr, leaf_len as usize) {
        Ok(s) if !s.is_empty() => s,
        _ => return (None, None),
    };

    let unlinked = d_inode_off
        .and_then(|o| kernel.layer.read_u64(dentry_va + o).ok())
        .map(|ino| if !is_kvaddr(ino) { 1 } else { 0 })
        .unwrap_or(0);

    // 1. `/var/log/pods/<ns>_<pod_name>_<uid>` leaf or child path
    if let Some((ns, pod_name, uid)) = parse_pod_log_leaf(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        let full_path = if resolved.len() > 1 {
            resolved
        } else {
            format!("/var/log/pods/{leaf}")
        };
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: Some(ns),
            pod_name: Some(pod_name),
            container_name: None,
            source: "slab_dentry_pod_logs".to_string(),
            path: full_path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{dentry_va:#x}"),
            fs_kind: "dentry_slab".to_string(),
            path: full_path,
            vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
            unlinked,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    // 2. Cgroup Pod slice leaf (`kubepods-...-pod<uid>.slice` or `pod<uid>.slice`)
    if let Some(uid) = extract_pod_uid_from_cgroup(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        let full_path = if resolved.len() > 1 { resolved } else { leaf };
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: None,
            pod_name: None,
            container_name: None,
            source: "slab_dentry_cgroup".to_string(),
            path: full_path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{dentry_va:#x}"),
            fs_kind: "dentry_slab".to_string(),
            path: full_path,
            vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
            unlinked,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    // 3. Standalone UUID leaf (e.g. `/var/lib/kubelet/pods/<uid>`)
    if is_uuid_36_like(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        if resolved.contains("/kubelet/pods/") || resolved.contains("/pods/") {
            let uid = leaf.replace('_', "-").to_ascii_lowercase();
            let hint = PodPathHint {
                pod_uid: uid,
                pod_namespace: None,
                pod_name: None,
                container_name: None,
                source: "slab_dentry_kubelet".to_string(),
                path: resolved.clone(),
            };
            let rec = need_residual.then(|| VfsResidualRecord {
                inode_address: format!("{dentry_va:#x}"),
                fs_kind: "dentry_slab".to_string(),
                path: resolved,
                vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
                unlinked,
                size_bytes: None,
                cached_bytes: None,
                preview_text: None,
            });
            return (rec, Some(hint));
        }
    }

    // 4. General VFS residual recording (bounded by `need_residual`)
    if !need_residual {
        return (None, None);
    }
    let path = resolve_dentry_path(kernel, dentry_va, None);
    if !(path.contains("/var/log/pods/")
        || path.contains("/kubelet/pods/")
        || path.contains("/tmp/")
        || path.contains("/dev/shm/"))
    {
        return (None, None);
    }
    let hint = parse_var_log_pods_path(&path).map(|(ns, pod, uid, container)| PodPathHint {
        pod_uid: uid,
        pod_namespace: Some(ns),
        pod_name: Some(pod),
        container_name: container,
        source: "dentry_var_log_pods".to_string(),
        path: path.clone(),
    });
    let rec = VfsResidualRecord {
        inode_address: format!("{dentry_va:#x}"),
        fs_kind: "dentry_slab".to_string(),
        path,
        vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
        unlinked,
        size_bytes: None,
        cached_bytes: None,
        preview_text: None,
    };
    (Some(rec), hint)
}

fn inspect_kernfs_residual(
    kernel: &LinuxKernel,
    kn_va: u64,
    kn_name_off: Option<u64>,
    need_residual: bool,
) -> (Option<VfsResidualRecord>, Option<PodPathHint>) {
    let Some(name_off) = kn_name_off else {
        return (None, None);
    };
    let name_ptr = match kernel.layer.read_u64(kn_va + name_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return (None, None),
    };
    let kname = match kernel.layer.read_cstring(name_ptr, 128) {
        Ok(s) if !s.is_empty() => s,
        _ => return (None, None),
    };

    if let Some(uid) = extract_pod_uid_from_cgroup(&kname) {
        let path = read_kernfs_path(kernel, kn_va)
            .filter(|p| p.len() > 1)
            .unwrap_or_else(|| format!("/{kname}"));
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: None,
            pod_name: None,
            container_name: None,
            source: "kernfs_node_cache".to_string(),
            path: path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{kn_va:#x}"),
            fs_kind: "kernfs".to_string(),
            path,
            vfs_state: "cached".to_string(),
            unlinked: 0,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    let is_container_leaf = kname.contains("cri-containerd-")
        || (kname.len() == 64 && kname.chars().all(|c| c.is_ascii_hexdigit()));
    if !is_container_leaf {
        return (None, None);
    }

    let Some(path) = read_kernfs_path(kernel, kn_va) else {
        return (None, None);
    };
    let Some(uid) = extract_pod_uid_from_cgroup(&path) else {
        return (None, None);
    };
    let hint = PodPathHint {
        pod_uid: uid,
        pod_namespace: None,
        pod_name: None,
        container_name: None,
        source: "kernfs_node_cache".to_string(),
        path: path.clone(),
    };
    let rec = need_residual.then(|| VfsResidualRecord {
        inode_address: format!("{kn_va:#x}"),
        fs_kind: "kernfs".to_string(),
        path,
        vfs_state: "cached".to_string(),
        unlinked: 0,
        size_bytes: None,
        cached_bytes: None,
        preview_text: None,
    });
    (rec, Some(hint))
}
