//! Reconstruct per-node `pod_inventory`, backfill missing Pod metadata, and derive intra-node relations.

use anyhow::Result;
use rrudrok_core::elf_core::{extract_pod_uid_from_cgroup, PodManifestLoaded};
use rrudrok_kernel::network::SocketQueuePayloadRecord;
use rrudrok_kernel::processes::ProcessRecord;
use rrudrok_kernel::slab::PodPathHint;
use rusqlite::{params, Transaction};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::net::{
    format_capture_timestamp, is_loopback_or_unspecified, normalize_container_id, normalize_ip,
    normalize_pod_uid, parse_pod_path,
};

#[derive(Default, Clone)]
struct PodAccum {
    node_name: String,
    pod_uid: String,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    has_target: bool,
    has_live: bool,
    has_dead: bool,
    pause_pid: Option<i64>,
    netns_inum: Option<i64>,
    mntns_inum: Option<i64>,
    pod_ip: Option<String>,
    live_proc_count: i64,
    non_pause_live_count: i64,
    dead_slab_count: i64,
    target_dump_count: i64,
    containers: HashSet<String>,
    oom_killed: bool,
    dead_signals: Vec<i64>,
    dead_exit_statuses: Vec<i64>,
    has_tty_or_carved: bool,
    sources: HashSet<String>,
}

fn table_exists(tx: &Transaction<'_>, name: &str) -> bool {
    tx.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 LIMIT 1",
        params![name],
        |_| Ok(()),
    )
    .is_ok()
}

fn fill_opt(dst: &mut Option<String>, cand: Option<String>) {
    if dst.is_none() {
        if let Some(c) = cand {
            let trimmed = c.trim();
            if !trimmed.is_empty() && trimmed != "-" {
                *dst = Some(trimmed.to_string());
            }
        }
    }
}

fn get_or_init_pod<'a>(
    pods: &'a mut HashMap<String, PodAccum>,
    uid_raw: &str,
    node: &str,
) -> Option<(String, &'a mut PodAccum)> {
    let uid = normalize_pod_uid(Some(uid_raw))?;
    let entry = pods.entry(uid.clone()).or_insert_with(|| PodAccum {
        node_name: node.to_string(),
        pod_uid: uid.clone(),
        ..Default::default()
    });
    Some((uid, entry))
}

fn scan_pod_path(
    pods: &mut HashMap<String, PodAccum>,
    default_node: &str,
    path_str: &str,
    src: &str,
    pid_opt: Option<i64>,
) {
    if let Some(parsed) = parse_pod_path(path_str) {
        if let Some(uid_raw) = parsed.pod_uid {
            if let Some((_, entry)) = get_or_init_pod(pods, &uid_raw, default_node) {
                fill_opt(&mut entry.pod_namespace, parsed.pod_namespace);
                fill_opt(&mut entry.pod_name, parsed.pod_name);
                if let Some(c) = parsed.container_name {
                    entry.containers.insert(c);
                }
                entry.sources.insert(src.to_string());
                if pid_opt.is_some() {
                    entry.has_live = true;
                }
            }
        }
    }
}

/// Populate `pod_inventory` from live tasks, dead SLAB tasks, CRI payload hints, path hints,
/// UTS namespaces, OOM printk events, and PodDump manifests, then backfill missing `pod_name`/`pod_namespace`.
pub fn populate_pod_inventory_and_backfill(
    tx: &Transaction<'_>,
    default_node: &str,
    manifests: &[PodManifestLoaded],
    slab_hints: &[PodPathHint],
    kernel_processes: &[ProcessRecord],
    socket_payloads: &[SocketQueuePayloadRecord],
) -> Result<()> {
    let mut pods: HashMap<String, PodAccum> = HashMap::new();
    let mut cid_to_uid: HashMap<String, String> = HashMap::new();
    let mut netns_to_uid: HashMap<i64, String> = HashMap::new();
    let mut pid_to_uid: HashMap<i64, String> = HashMap::new();
    let mut target_pids_seen: HashSet<String> = HashSet::new();

    // Index kernel netns / mntns / exe_path by host_pid for enrichment
    let mut kproc_by_pid: HashMap<i64, &ProcessRecord> = HashMap::new();
    for kp in kernel_processes {
        kproc_by_pid.entry(kp.host_pid).or_insert(kp);
    }

    // 1. Live & matched `processes` rows in SQLite
    #[allow(clippy::type_complexity)]
    let proc_rows: Vec<(
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
    )> = {
        let mut stmt = tx.prepare(
            "SELECT host_pid, target_id, pod_uid, pod_name, pod_namespace, container_id, cgroup_path, comm, match_status, node_name FROM processes",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };

    for (host_pid, target_id, p_uid, p_name, p_ns, cid, cgroup, comm, match_status, p_node) in
        &proc_rows
    {
        let uid_opt = p_uid
            .as_deref()
            .and_then(|u| normalize_pod_uid(Some(u)))
            .or_else(|| cgroup.as_deref().and_then(extract_pod_uid_from_cgroup));
        let Some(uid_raw) = uid_opt else {
            continue;
        };
        let n = p_node.as_deref().unwrap_or(default_node);
        let Some((uid, entry)) = get_or_init_pod(&mut pods, &uid_raw, n) else {
            continue;
        };
        fill_opt(&mut entry.pod_name, p_name.clone());
        fill_opt(&mut entry.pod_namespace, p_ns.clone());
        if let Some(tid) = target_id {
            entry.has_target = true;
            entry.sources.insert("poddump".to_string());
            if target_pids_seen.insert(tid.clone()) {
                entry.target_dump_count += 1;
            }
        }
        let is_pause = comm == "pause"
            || kproc_by_pid
                .get(host_pid)
                .and_then(|kp| kp.exe_path.as_deref())
                .map(|p| p == "/pause" || p.ends_with("/pause"))
                .unwrap_or(false);
        pid_to_uid.entry(*host_pid).or_insert_with(|| uid.clone());
        if match_status.as_deref() != Some("core_only") {
            entry.has_live = true;
            entry.live_proc_count += 1;
            if !is_pause {
                entry.non_pause_live_count += 1;
            }
            entry.sources.insert("kernel_task".to_string());
        }
        if let Some(kp) = kproc_by_pid.get(host_pid) {
            if entry.netns_inum.is_none() {
                entry.netns_inum = kp.netns_inum;
            }
            if let Some(ni) = kp.netns_inum {
                netns_to_uid.entry(ni).or_insert_with(|| uid.clone());
            }
            if entry.mntns_inum.is_none() {
                entry.mntns_inum = kp.mntns_inum;
            }
            if is_pause && entry.pause_pid.is_none() {
                entry.pause_pid = Some(*host_pid);
            }
        } else if is_pause && entry.pause_pid.is_none() {
            entry.pause_pid = Some(*host_pid);
        }
        if let Some(c) = normalize_container_id(cid.as_deref()) {
            cid_to_uid.entry(c.clone()).or_insert_with(|| uid.clone());
            entry.containers.insert(c);
        }
    }

    // 2. PodDump manifests
    for m in manifests {
        if let Some(uid_raw) = m.pod_uid.as_deref() {
            let n = m.node.as_deref().unwrap_or(default_node);
            if let Some((_, entry)) = get_or_init_pod(&mut pods, uid_raw, n) {
                fill_opt(&mut entry.pod_name, m.pod_name.clone());
                fill_opt(&mut entry.pod_namespace, m.pod_namespace.clone());
                entry.has_target = true;
                entry.sources.insert("poddump_manifest".to_string());
            }
        }
    }

    // 3. `/var/log/pods` and `/var/lib/kubelet/pods` path hints from slab hints, FDs, dcache files
    for h in slab_hints {
        scan_pod_path(&mut pods, default_node, &h.path, "slab_path_hint", None);
        if !h.pod_uid.is_empty() {
            if let Some((_, entry)) = get_or_init_pod(&mut pods, &h.pod_uid, default_node) {
                fill_opt(&mut entry.pod_namespace, h.pod_namespace.clone());
                fill_opt(&mut entry.pod_name, h.pod_name.clone());
                entry.sources.insert("slab_pod_hint".to_string());
            }
        }
    }

    // 3b. CRI socket queue payload hints
    for sp in socket_payloads {
        if let Some(uid_raw) = sp.cri_pod_uid.as_deref() {
            if let Some((uid, entry)) = get_or_init_pod(&mut pods, uid_raw, default_node) {
                fill_opt(&mut entry.pod_name, sp.cri_pod_name.clone());
                fill_opt(&mut entry.pod_namespace, sp.cri_pod_namespace.clone());
                if let Some(cid) = normalize_container_id(sp.cri_container_id.as_deref()) {
                    cid_to_uid.entry(cid.clone()).or_insert_with(|| uid);
                    entry.containers.insert(cid);
                }
                entry.sources.insert("cri_socket_payload".to_string());
            }
        }
    }

    let fd_paths: Vec<(i64, String)> = {
        let mut stmt =
            tx.prepare("SELECT host_pid, path FROM kernel_fds WHERE path LIKE '%/pods/%'")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };
    for (pid, path) in &fd_paths {
        scan_pod_path(&mut pods, default_node, path, "open_fd_path", Some(*pid));
    }

    let dcache_paths: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT path FROM kernel_files_dcache WHERE path LIKE '%/pods/%' OR path LIKE '%kubepods%'",
        )?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };
    for path in &dcache_paths {
        scan_pod_path(&mut pods, default_node, path, "dcache_path", None);
    }

    // 4. `slab_dead_tasks`
    #[allow(clippy::type_complexity)]
    let dead_rows: Vec<(
        String,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = {
        let mut stmt = tx.prepare(
            "SELECT task_address, host_pid, pod_uid, pod_name, container_id, cgroup_path, fields_json FROM slab_dead_tasks",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };

    for (_taddr, pid_opt, d_uid, d_name, d_cid, d_cg, fjson) in &dead_rows {
        let cid_norm = normalize_container_id(d_cid.as_deref());
        let uid_opt = d_uid
            .as_deref()
            .and_then(|u| normalize_pod_uid(Some(u)))
            .or_else(|| d_cg.as_deref().and_then(extract_pod_uid_from_cgroup))
            .or_else(|| cid_norm.as_deref().and_then(|c| cid_to_uid.get(c).cloned()));
        if let Some(uid_raw) = uid_opt {
            if let Some((uid, entry)) = get_or_init_pod(&mut pods, &uid_raw, default_node) {
                if let Some(pid) = pid_opt {
                    pid_to_uid.entry(*pid).or_insert_with(|| uid.clone());
                }
                fill_opt(&mut entry.pod_name, d_name.clone());
                if let Some(c) = cid_norm {
                    entry.containers.insert(c);
                }
                if let Some(fj) = fjson
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                {
                    if let Some(sig) = fj.get("term_signal").and_then(|v| v.as_i64()) {
                        if sig > 0 && !entry.dead_signals.contains(&sig) {
                            entry.dead_signals.push(sig);
                        }
                    }
                    if let Some(es) = fj.get("exit_status").and_then(|v| v.as_i64()) {
                        if !entry.dead_exit_statuses.contains(&es) {
                            entry.dead_exit_statuses.push(es);
                        }
                    }
                }
                entry.has_dead = true;
                entry.dead_slab_count += 1;
                entry.sources.insert("slab_dead_task".to_string());
            }
        }
    }

    // 5. `slab_namespaces` UTS `nodename` matching pod_name + orphan netns recovery
    type NsRow = (String, Option<String>, Option<i64>, Option<i64>, String);
    let ns_rows: Vec<NsRow> = {
        let mut stmt = tx.prepare(
            "SELECT nsproxy_address, nodename, netns_inum, mntns_inum, COALESCE(status, 'residual') FROM slab_namespaces",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };
    let node_lc = default_node.trim().to_ascii_lowercase();
    for p in pods.values_mut() {
        if let Some(ref pn) = p.pod_name {
            if pn.trim().to_ascii_lowercase() == node_lc {
                p.pod_name = None;
            }
        }
    }
    for (_naddr, nodename_opt, netns_opt, mntns_opt, ns_status) in &ns_rows {
        let nn_opt = nodename_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.to_ascii_lowercase() != node_lc);

        if let Some(ni) = netns_opt {
            if let Some(uid) = netns_to_uid.get(ni).cloned() {
                if let Some(p) = pods.get_mut(&uid) {
                    if let Some(nn) = nn_opt {
                        fill_opt(&mut p.pod_name, Some(nn.to_string()));
                    }
                    if p.mntns_inum.is_none() {
                        p.mntns_inum = *mntns_opt;
                    }
                    p.sources.insert("slab_namespace".to_string());
                }
                continue;
            }
        }

        let Some(nn) = nn_opt else {
            continue;
        };
        let mut matched_any = false;
        for (uid, p) in pods.iter_mut() {
            if p.pod_name.as_deref() == Some(nn) {
                matched_any = true;
                if let Some(ni) = netns_opt {
                    if p.netns_inum.is_none() {
                        p.netns_inum = Some(*ni);
                    }
                    netns_to_uid.entry(*ni).or_insert_with(|| uid.clone());
                }
                if p.mntns_inum.is_none() {
                    p.mntns_inum = *mntns_opt;
                }
                p.sources.insert("slab_namespace".to_string());
            }
        }
        if !matched_any && ns_status == "ORPHAN_NETNS" {
            let syn_uid = match netns_opt {
                Some(ni) => format!("orphan-netns-{ni}"),
                None => format!("orphan-uts-{nn}"),
            };
            let entry = pods.entry(syn_uid.clone()).or_insert_with(|| PodAccum {
                node_name: default_node.to_string(),
                pod_uid: syn_uid,
                ..Default::default()
            });
            fill_opt(&mut entry.pod_name, Some(nn.to_string()));
            if entry.netns_inum.is_none() {
                entry.netns_inum = *netns_opt;
            }
            if entry.mntns_inum.is_none() {
                entry.mntns_inum = *mntns_opt;
            }
            entry.sources.insert("slab_namespace_orphan".to_string());
        }
    }

    // 6. Infer Pod IP + netns_inum from owned `kernel_sockets` or `netns_inum` match
    let owned_sock_rows: Vec<(Option<i64>, Option<String>, Option<String>)> = {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT s.netns_inum, s.src_ip, p.pod_uid
             FROM kernel_sockets s
             JOIN socket_owners o ON o.socket_id = s.id
             JOIN processes p ON p.host_pid = o.host_pid
             WHERE p.pod_uid IS NOT NULL",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };
    for (netns_opt, src_ip_opt, puid_opt) in &owned_sock_rows {
        let Some(uid) = normalize_pod_uid(puid_opt.as_deref()) else {
            continue;
        };
        if let Some(entry) = pods.get_mut(&uid) {
            if entry.netns_inum.is_none() {
                entry.netns_inum = *netns_opt;
            }
            if let Some(ni) = netns_opt {
                netns_to_uid.entry(*ni).or_insert_with(|| uid.clone());
            }
            if entry.pod_ip.is_none() && !is_loopback_or_unspecified(src_ip_opt.as_deref()) {
                entry.pod_ip = normalize_ip(src_ip_opt.as_deref());
            }
        }
    }

    // Also match unowned/timewait sockets by netns_inum -> pod_uid
    if !netns_to_uid.is_empty() {
        let netns_socks: Vec<(Option<i64>, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT netns_inum, src_ip FROM kernel_sockets WHERE netns_inum IS NOT NULL AND src_ip IS NOT NULL",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for (netns_opt, src_ip_opt) in &netns_socks {
            let (Some(ni), false) = (netns_opt, is_loopback_or_unspecified(src_ip_opt.as_deref()))
            else {
                continue;
            };
            if let Some(uid) = netns_to_uid.get(ni) {
                if let Some(entry) = pods.get_mut(uid) {
                    if entry.pod_ip.is_none() {
                        entry.pod_ip = normalize_ip(src_ip_opt.as_deref());
                    }
                }
            }
        }
    }

    // 7. Scan OOM kill messages in `printk_events`
    let printk_msgs: Vec<String> = {
        let mut stmt = tx.prepare("SELECT message FROM printk_events")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };
    for msg in &printk_msgs {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("killed process") || lower.contains("oom-kill") {
            if let Some(uid_start) = msg.find("pod") {
                let candidate = &msg[uid_start + 3..];
                let token: String = candidate
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit() || *c == '-' || *c == '_')
                    .collect();
                if token.len() >= 32 {
                    if let Some(uid) = normalize_pod_uid(Some(&token)) {
                        if let Some(entry) = pods.get_mut(&uid) {
                            entry.oom_killed = true;
                            entry.sources.insert("printk_oom".to_string());
                        }
                    }
                }
            }
            if let Some(kp_idx) = lower.find("killed process ") {
                let after = &lower[kp_idx + "killed process ".len()..];
                let pid_str: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(kpid) = pid_str.parse::<i64>() {
                    if let Some(uid) = pid_to_uid.get(&kpid).cloned() {
                        if let Some(entry) = pods.get_mut(&uid) {
                            entry.oom_killed = true;
                            entry.sources.insert("printk_oom".to_string());
                        }
                    }
                }
            }
        }
    }

    // 7b. Ingest `carved_artifacts` (CRI/daemon payloads, containerd bundles, OOM carved events)
    if table_exists(tx, "carved_artifacts") {
        type CarvedRow = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<String>,
        );
        let carved_rows: Vec<CarvedRow> = {
            let mut stmt = tx.prepare(
                "SELECT kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, detail_json FROM carved_artifacts",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for (kind, src, c_uid, c_name, c_ns, c_cid, c_pid, djson) in carved_rows {
            let cid_norm = normalize_container_id(c_cid.as_deref());
            let resolved_uid = c_uid
                .as_deref()
                .and_then(|u| normalize_pod_uid(Some(u)))
                .or_else(|| cid_norm.as_deref().and_then(|c| cid_to_uid.get(c).cloned()))
                .or_else(|| c_pid.and_then(|pid| pid_to_uid.get(&pid).cloned()));
            if let Some(uid_raw) = resolved_uid {
                if let Some((uid, entry)) = get_or_init_pod(&mut pods, &uid_raw, default_node) {
                    fill_opt(&mut entry.pod_name, c_name);
                    fill_opt(&mut entry.pod_namespace, c_ns);
                    if let Some(c) = cid_norm {
                        cid_to_uid.entry(c.clone()).or_insert_with(|| uid.clone());
                        entry.containers.insert(c);
                    }
                    entry.sources.insert(format!("carved:{src}"));
                    let is_oom = kind == "oom_dmesg"
                        || djson
                            .as_deref()
                            .map(|d| d.contains("OOMKilled"))
                            .unwrap_or(false);
                    if is_oom {
                        entry.oom_killed = true;
                    }
                    let is_daemon_metadata =
                        matches!(src.as_str(), "daemon_core" | "resident_daemon_ram")
                            || matches!(kind.as_str(), "k8s_pod_json" | "k8s_event_json");
                    if is_oom || !is_daemon_metadata {
                        entry.has_tty_or_carved = true;
                    }
                }
            }
        }
    }

    // 7c. Backfill `pod_uid` onto `kernel_tty_buffers` & `kernel_code_anomalies`
    if table_exists(tx, "kernel_tty_buffers") {
        struct TtyBackfillRow {
            id: i64,
            pod_uid: Option<String>,
            pgrp_pid: Option<i64>,
            session_pid: Option<i64>,
            owner_pids_json: Option<String>,
        }
        let tty_rows = {
            let mut stmt = tx.prepare(
                "SELECT id, pod_uid, pgrp_pid, session_pid, owner_pids_json FROM kernel_tty_buffers",
            )?;
            let iter = stmt.query_map([], |r| {
                Ok(TtyBackfillRow {
                    id: r.get(0)?,
                    pod_uid: r.get(1)?,
                    pgrp_pid: r.get(2)?,
                    session_pid: r.get(3)?,
                    owner_pids_json: r.get(4)?,
                })
            })?;
            iter.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for TtyBackfillRow {
            id,
            pod_uid: puid_opt,
            pgrp_pid: pgrp_opt,
            session_pid: sess_opt,
            owner_pids_json: opids_opt,
        } in tty_rows
        {
            let mut uid_found = normalize_pod_uid(puid_opt.as_deref());
            if uid_found.is_none() {
                if let Some(pids) = opids_opt
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<i64>>(s).ok())
                {
                    for pid in pids {
                        if let Some(u) = pid_to_uid.get(&pid) {
                            uid_found = Some(u.clone());
                            break;
                        }
                    }
                }
            }
            if uid_found.is_none() {
                if let Some(spid) = sess_opt {
                    uid_found = pid_to_uid.get(&spid).cloned();
                }
            }
            if uid_found.is_none() {
                if let Some(ppid) = pgrp_opt {
                    uid_found = pid_to_uid.get(&ppid).cloned();
                }
            }
            if let Some(ref u) = uid_found {
                if puid_opt.is_none() {
                    tx.execute(
                        "UPDATE kernel_tty_buffers SET pod_uid = ?1 WHERE id = ?2",
                        params![u, id],
                    )?;
                }
                if let Some(entry) = pods.get_mut(u) {
                    entry.has_tty_or_carved = true;
                }
            }
        }
    }
    if table_exists(tx, "kernel_code_anomalies") {
        let anom_rows: Vec<(i64, i64, Option<String>)> = {
            let mut stmt = tx.prepare("SELECT id, host_pid, pod_uid FROM kernel_code_anomalies")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for (id, pid, puid_opt) in anom_rows {
            if puid_opt.is_none() {
                if let Some(u) = pid_to_uid.get(&pid) {
                    tx.execute(
                        "UPDATE kernel_code_anomalies SET pod_uid = ?1 WHERE id = ?2",
                        params![u, id],
                    )?;
                }
            }
        }
    }

    // 8. Backfill missing pod_name / pod_namespace on `processes` & `slab_dead_tasks`
    for (uid, p) in &pods {
        if let Some(name) = &p.pod_name {
            tx.execute(
                "UPDATE processes SET
                    pod_name = COALESCE(NULLIF(pod_name, ''), ?1),
                    pod_namespace = COALESCE(NULLIF(pod_namespace, ''), ?2)
                 WHERE pod_uid = ?3",
                params![name, p.pod_namespace, uid],
            )?;
            tx.execute(
                "UPDATE slab_dead_tasks SET pod_name = COALESCE(NULLIF(pod_name, ''), ?1) WHERE pod_uid = ?2",
                params![name, uid],
            )?;
        } else if let Some(ns) = &p.pod_namespace {
            tx.execute(
                "UPDATE processes SET pod_namespace = COALESCE(NULLIF(pod_namespace, ''), ?1) WHERE pod_uid = ?2",
                params![ns, uid],
            )?;
        }
    }

    // 9. Insert final `pod_inventory` rows using exact Schema v4 columns
    let mut stmt_inv = tx.prepare(
        "INSERT OR REPLACE INTO pod_inventory(
            node_name, pod_uid, pod_name, pod_namespace, pod_ip, state,
            sandbox_status, pause_pid, netns_inum, mntns_inum,
            live_proc_count, dead_slab_count, target_dump_count,
            death_cause, confidence, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
    )?;
    for p in pods.values() {
        let state = if p.target_dump_count > 0 || p.has_target {
            "target"
        } else if p.live_proc_count > 0 || p.has_live {
            "active"
        } else {
            "dead"
        };
        let sandbox_status = if p.pause_pid.is_some()
            && p.non_pause_live_count == 0
            && (p.dead_slab_count > 0 || p.oom_killed)
        {
            Some("SANDBOX_EMPTY_OR_RESTARTING")
        } else if p.live_proc_count > 0 || p.has_live {
            Some("SANDBOX_ALIVE")
        } else if p.has_dead
            || p.dead_slab_count > 0
            || p.sources.contains("slab_namespace_orphan")
            || p.has_tty_or_carved
            || p.netns_inum.is_some()
        {
            Some("SANDBOX_DEAD_RESIDUAL")
        } else {
            Some("POLICY_BOUNDARY_ONLY")
        };
        let death_cause = if p.oom_killed {
            Some("oom_kill".to_string())
        } else if let Some(&sig) = p.dead_signals.iter().find(|&&s| s > 0) {
            Some(format!("fatal_signal_{sig}"))
        } else if let Some(&es) = p.dead_exit_statuses.first() {
            if es == 0 {
                Some("clean_exit_0".to_string())
            } else {
                Some(format!("nonzero_exit_{es}"))
            }
        } else if p.has_dead || p.dead_slab_count > 0 {
            Some("slab_task_residual".to_string())
        } else {
            None
        };
        let confidence = if p.pod_name.is_some()
            && (p.pod_ip.is_some() || p.has_target || p.target_dump_count > 0)
        {
            "HIGH"
        } else if p.pod_name.is_some() || p.has_live || p.has_dead || p.has_target {
            "MEDIUM"
        } else {
            "LOW"
        };
        let mut cids: Vec<String> = p.containers.iter().cloned().collect();
        cids.sort();
        let mut srcs: Vec<String> = p.sources.iter().cloned().collect();
        srcs.sort();
        let basis_val = json!({
            "sources": srcs,
            "containers": cids,
        });
        stmt_inv.execute(params![
            p.node_name,
            p.pod_uid,
            p.pod_name,
            p.pod_namespace,
            p.pod_ip,
            state,
            sandbox_status,
            p.pause_pid,
            p.netns_inum,
            p.mntns_inum,
            p.live_proc_count,
            p.dead_slab_count,
            p.target_dump_count,
            death_cause,
            confidence,
            serde_json::to_string(&basis_val)?,
        ])?;
    }

    Ok(())
}

pub(crate) fn backfill_snapshot_pod_ips(
    tx: &Transaction<'_>,
    node_name: &str,
    pod_ips: &BTreeMap<String, IpAddr>,
) -> Result<()> {
    if pod_ips.is_empty() {
        return Ok(());
    }
    let mut update = tx.prepare(
        "UPDATE pod_inventory
         SET pod_ip = ?1, basis_json = json_set(basis_json, '$.pod_ip_source', 'snapshot_metadata')
         WHERE node_name = ?2 AND pod_uid = ?3 AND pod_ip IS NULL",
    )?;
    for (uid, ip) in pod_ips {
        update.execute(params![ip.to_string(), node_name, uid])?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn snapshot_ip_fills_only_known_pods_on_the_matching_node() -> Result<()> {
    let mut db = rusqlite::Connection::open_in_memory()?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE pod_inventory(node_name TEXT, pod_uid TEXT, pod_ip TEXT, basis_json TEXT);
         INSERT INTO pod_inventory VALUES ('worker', 'known', NULL, '{\"sources\":[]}'),
            ('worker', 'observed', '10.1.0.2', '{}'), ('other', 'known', NULL, '{}');",
    )?;
    let metadata = BTreeMap::from([
        ("known".into(), IpAddr::from([10, 1, 0, 3])),
        ("observed".into(), IpAddr::from([10, 1, 0, 4])),
        ("missing".into(), IpAddr::from([10, 1, 0, 5])),
    ]);
    backfill_snapshot_pod_ips(&tx, "worker", &metadata)?;
    let mut query = tx.prepare(
        "SELECT pod_ip, json_extract(basis_json, '$.pod_ip_source') FROM pod_inventory ORDER BY rowid",
    )?;
    let rows: Vec<(Option<String>, Option<String>)> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(
        rows,
        vec![
            (Some("10.1.0.3".into()), Some("snapshot_metadata".into())),
            (Some("10.1.0.2".into()), None),
            (None, None),
        ]
    );
    Ok(())
}

/// Populate intra-node pod-to-pod `horizontal_relations` using local sockets & owners.
pub fn derive_intra_node_relations(
    tx: &Transaction<'_>,
    node_name: &str,
    observed_raw: Option<&str>,
) -> Result<()> {
    let mut ip_to_pod: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut host_netns: HashSet<i64> = HashSet::new();
    {
        let mut s_hn = tx.prepare(
            "SELECT DISTINCT s.netns_inum
             FROM kernel_sockets s
             JOIN socket_owners o ON o.socket_id = s.id
             JOIN processes p ON p.host_pid = o.host_pid
             WHERE (p.comm IN ('kube-proxy', 'kubelet') OR p.host_pid = 1)
               AND s.netns_inum IS NOT NULL",
        )?;
        let mut rows = s_hn.query([])?;
        while let Some(r) = rows.next()? {
            if let Ok(Some(ni)) = r.get::<_, Option<i64>>(0) {
                host_netns.insert(ni);
            }
        }
    }
    let mut pod_rows: Vec<(String, Option<String>, String, Option<i64>)> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT pod_uid, pod_name, pod_ip, netns_inum FROM pod_inventory WHERE pod_ip IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let uid: String = r.get(0)?;
            let name: Option<String> = r.get(1)?;
            let ip: String = r.get(2)?;
            let netns: Option<i64> = r.get(3)?;
            if let Some(norm) = normalize_ip(Some(&ip)) {
                *ip_counts.entry(norm.clone()).or_insert(0) += 1;
                pod_rows.push((uid, name, norm, netns));
            }
        }
    }
    for (uid, name, norm, netns) in pod_rows {
        let is_host_net = netns.is_some_and(|ni| host_netns.contains(&ni));
        if ip_counts.get(&norm).copied().unwrap_or(0) == 1 && !is_host_net {
            ip_to_pod.insert(norm, (uid, name));
        }
    }
    if ip_to_pod.is_empty() {
        return Ok(());
    }

    let (domain, disp) = format_capture_timestamp(observed_raw);
    let obs_at = (!disp.is_empty()).then_some(disp);

    let mut stmt_ins = tx.prepare(
        "INSERT OR IGNORE INTO horizontal_relations(
            relation_id, relation_kind, tier,
            src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
            dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint,
            service_vip, observed_clock_domain, observed_at, confidence, basis_json,
            flow_category
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
    )?;

    type SockInvRow = (
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<i64>,
        Option<String>,
    );
    let sockets: Vec<SockInvRow> = {
        let mut stmt = tx.prepare(
            "SELECT protocol, src_ip, src_port, dst_ip, dst_port, owner_pids_json FROM kernel_sockets
             WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL AND dst_port > 0",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows
    };

    let mut rel_idx = 0usize;
    for (proto, sip, sp, dip, dp, owners_json) in &sockets {
        let (Some(s_norm), Some(d_norm)) =
            (normalize_ip(sip.as_deref()), normalize_ip(dip.as_deref()))
        else {
            continue;
        };
        let (Some((s_uid, s_name)), Some((d_uid, d_name))) =
            (ip_to_pod.get(&s_norm), ip_to_pod.get(&d_norm))
        else {
            continue;
        };
        if s_uid == d_uid {
            continue;
        }
        let src_pid: Option<i64> = owners_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<i64>>(s).ok())
            .and_then(|v| v.into_iter().next());
        let src_ep = match sp {
            Some(p) if *p > 0 => format!("{s_norm}:{p}"),
            _ => s_norm.clone(),
        };
        let dst_ep = match dp {
            Some(p) if *p > 0 => format!("{d_norm}:{p}"),
            _ => d_norm.clone(),
        };
        rel_idx += 1;
        let rid = format!("intra:{node_name}:{rel_idx}");
        let is_infra_port = matches!(dp, Some(53 | 9153 | 10250 | 10256))
            || matches!(sp, Some(53 | 9153 | 10250 | 10256));
        let flow_category = if is_infra_port && src_pid.is_none() {
            "cni_infra"
        } else {
            "workload"
        };
        stmt_ins.execute(params![
            rid,
            "direct_tcp_5tuple",
            "tier2",
            node_name,
            s_uid,
            s_name,
            src_pid,
            src_ep,
            node_name,
            d_uid,
            d_name,
            Option::<i64>::None,
            dst_ep,
            Option::<String>::None,
            domain,
            obs_at,
            "HIGH",
            serde_json::to_string(&json!({
                "source": "kernel_sockets",
                "protocol": proto.as_deref().unwrap_or("TCP"),
            }))?,
            flow_category,
        ])?;
    }

    Ok(())
}
