//! Materialized 17-Verb Provenance Activity Engine (`activities` + `activity_evidence`).
//!
//! Runs exclusively during `rrudrok analyze` over Schema v13 tables, deriving fundamental
//! `[Subject] --(Verb + Data + Temporal State)--> [Object]` facts purely from Linux kernel
//! and language-runtime structural invariants (zero scenario-specific hardcoding).

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

use crate::blob_store::{addr_to_blob, blob_to_addr, blob_to_hex, parse_hex_addr};
use crate::net::{is_loopback_or_unspecified, is_pseudo_fs_path, normalize_ip, normalize_pod_uid};

#[derive(Clone, Debug)]
struct ProcMeta {
    node_id: String,
    process_key: String,
    lifecycle: String,
    #[allow(dead_code)]
    target_id: Option<String>,
    host_pid: i64,
    ppid: Option<i64>,
    parent_process_key: Option<String>,
    tracer_pid: Option<i64>,
    comm: String,
    exe_path: Option<String>,
    exe_unlinked: bool,
    spoofed_comm: bool,
    starttime_ticks: Option<i64>,
    start_boottime_ns: Option<i64>,
    task_addr_be: Option<Vec<u8>>,
    cred_differs: bool,
    uid: Option<i64>,
    euid: Option<i64>,
    cap_effective: Option<i64>,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    container_id: Option<String>,
    netns_inum: Option<i64>,
    mntns_inum: Option<i64>,
    pidns_inum: Option<i64>,
    ipcns_inum: Option<i64>,
    utsns_inum: Option<i64>,
    cgroupns_inum: Option<i64>,
    is_shim_exec_child: bool,
    delta_ticks_after_sandbox: Option<i64>,
    exit_status: Option<i64>,
    term_signal: Option<i64>,
    argv_json: String,
}

impl ProcMeta {
    fn label(&self) -> String {
        match &self.pod_name {
            Some(pn) if !pn.is_empty() => {
                format!("{} (pid={}, pod={pn})", self.comm, self.host_pid)
            }
            _ => format!("{} (pid={})", self.comm, self.host_pid),
        }
    }

    fn order_time(&self) -> (Option<i64>, Option<&'static str>) {
        if let Some(ns) = self.start_boottime_ns.filter(|&v| v > 0) {
            (Some(ns), Some("start_boottime_ns"))
        } else if let Some(ticks) = self.starttime_ticks.filter(|&v| v > 0) {
            (ticks.checked_mul(10_000_000), Some("starttime_ticks"))
        } else {
            (None, None)
        }
    }

    fn is_containerized(&self) -> bool {
        self.pod_uid.is_some() || self.container_id.is_some()
    }
}

#[derive(Clone, Debug)]
struct SockMeta {
    node_id: String,
    sock_addr: u64,
    sock_be: Vec<u8>,
    protocol: String,
    state: String,
    netns_inum: Option<i64>,
    src_ip: Option<String>,
    src_port: Option<i64>,
    dst_ip: Option<String>,
    dst_port: Option<i64>,
    unix_path: Option<String>,
    peer_sk_addr: Option<u64>,
    bytes_sent: Option<i64>,
    bytes_received: Option<i64>,
    is_timewait: bool,
    owners: Vec<(String, i64, Option<String>)>, // (process_key, fd, pod_uid)
}

impl SockMeta {
    fn local_label(&self) -> String {
        if let Some(ref up) = self.unix_path {
            if !up.is_empty() {
                return format!("unix:{up}");
            }
        }
        let ip = self.src_ip.as_deref().unwrap_or("*");
        match self.src_port {
            Some(p) if p > 0 => format!("{}:{ip}:{p}", self.protocol.to_ascii_lowercase()),
            _ => format!("{}:{ip}", self.protocol.to_ascii_lowercase()),
        }
    }

    fn remote_label(&self) -> String {
        if let Some(ref up) = self.unix_path {
            if !up.is_empty() {
                return format!("unix:{up}");
            }
        }
        let ip = self.dst_ip.as_deref().unwrap_or("0.0.0.0");
        match self.dst_port {
            Some(p) if p > 0 => format!("{}:{ip}:{p}", self.protocol.to_ascii_lowercase()),
            _ => format!("{}:{ip}", self.protocol.to_ascii_lowercase()),
        }
    }
}

#[derive(Clone, Debug)]
struct OpenFileMeta {
    process_key: String,
    fd: i64,
    file_addr_be: Option<Vec<u8>>,
    #[allow(dead_code)]
    kind: String,
    path: String,
    #[allow(dead_code)]
    inode_addr_be: Option<Vec<u8>>,
    sk_addr: Option<u64>,
    pipe_addr: Option<u64>,
    f_pos: Option<i64>,
    f_mode: Option<i64>,
    unlinked: bool,
}

#[derive(Clone, Debug)]
struct FileBlobMeta {
    #[allow(dead_code)]
    file_id: String,
    content_sha256: Option<Vec<u8>>,
    source_file_offset: Option<i64>,
    phys_addr_be: Option<Vec<u8>>,
    byte_length: i64,
    preview_text: Option<String>,
    source_table: &'static str,
    source_key: String,
}

#[derive(Clone, Debug)]
struct EvidenceItem {
    source_table: &'static str,
    source_key: String,
    node_id: String,
    input_id: Option<String>,
    address_be: Option<Vec<u8>>,
    file_offset: Option<i64>,
    byte_length: Option<i64>,
}

struct ActivitySpec {
    node_id: String,
    dst_node_id: Option<String>,
    subject_kind: &'static str,
    subject_id: String,
    subject_label: String,
    subject_pod_uid: Option<String>,
    verb: &'static str,
    object_kind: &'static str,
    object_id: String,
    object_label: String,
    object_pod_uid: Option<String>,
    temporal_state: &'static str,
    certainty: &'static str,
    basis: String,
    order_ns: Option<i64>,
    time_basis: Option<&'static str>,
    data_buffer_id: Option<i64>,
    session_id: Option<String>,
    content_sha256: Option<Vec<u8>>,
    data_bytes: Option<i64>,
    data_preview: Option<String>,
    detail_json: String,
    evidence: Vec<EvidenceItem>,
}

fn is_tty_path(path: &str) -> bool {
    path.starts_with("/dev/pts/") || path.starts_with("/dev/tty") || path == "/dev/console"
}

fn is_noise_open_path(path: &str) -> bool {
    if path.is_empty()
        || path == "/dev/null"
        || path == "/dev/zero"
        || path == "/dev/urandom"
        || path == "/dev/random"
        || path.starts_with("anon_inode:")
        || path.starts_with("socket:")
        || path.starts_with("pipe:")
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
    {
        return true;
    }
    is_pseudo_fs_path(path) && !path.contains("memfd:")
}

fn is_pseudo_vma_path(path: &str) -> bool {
    path.is_empty()
        || path == "[vdso]"
        || path == "[vsyscall]"
        || path == "[vvar]"
        || path == "[stack]"
        || path == "[heap]"
        || path.starts_with("[anon:")
}

fn is_residual_tcp_state(state: &str, is_timewait: bool) -> bool {
    is_timewait
        || matches!(
            state,
            "TIME_WAIT"
                | "CLOSE"
                | "CLOSE_WAIT"
                | "FIN_WAIT1"
                | "FIN_WAIT2"
                | "LAST_ACK"
                | "CLOSING"
        )
}

fn parse_endpoint_ip_port(ep: &str) -> (Option<String>, Option<i64>) {
    let trimmed = ep.trim();
    let body = trimmed
        .strip_prefix("tcp:")
        .or_else(|| trimmed.strip_prefix("udp:"))
        .unwrap_or(trimmed);
    if let Some(rest) = body.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<i64>().ok());
            return (normalize_ip(Some(ip)), port);
        }
    }
    if let Some((h, p)) = body.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<i64>() {
                return (normalize_ip(Some(h)), Some(port));
            }
        }
    }
    (normalize_ip(Some(body)), None)
}

/// Materialize all 17 provenance verbs into `activities` and `activity_evidence` across all nodes
/// in the unified Schema v13 database.
pub(crate) fn materialize_activities_v13(db: &Connection) -> Result<usize> {
    db.execute("DELETE FROM activity_evidence", [])?;
    db.execute("DELETE FROM activities", [])?;

    // -------------------------------------------------------------------------
    // Load cross-node reference indices
    // -------------------------------------------------------------------------
    let mut node_capture_ns: HashMap<String, Option<i64>> = HashMap::new();
    {
        let mut s = db.prepare("SELECT node_id, capture_started_ns FROM capture_nodes")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            node_capture_ns.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut pod_name_by_uid: HashMap<String, String> = HashMap::new();
    let mut pod_by_ip: HashMap<String, (String, String, Option<String>)> = HashMap::new(); // ip -> (node_id, pod_uid, pod_name)
    let mut pod_ip_counts: HashMap<String, usize> = HashMap::new();
    let mut raw_pods: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
    {
        let mut s = db.prepare("SELECT node_id, pod_uid, pod_name, pod_ip FROM pods")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            let pname: Option<String> = r.get(2)?;
            let pip = normalize_ip(r.get::<_, Option<String>>(3)?.as_deref());
            if let Some(ref n) = pname {
                if !n.is_empty() {
                    pod_name_by_uid
                        .entry(uid.clone())
                        .or_insert_with(|| n.clone());
                }
            }
            if let Some(ref ip) = pip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *pod_ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            raw_pods.push((nid, uid, pname, pip));
        }
    }
    for (nid, uid, pname, pip) in raw_pods {
        if let Some(ip) = pip {
            if pod_ip_counts.get(&ip) == Some(&1) {
                pod_by_ip.insert(ip, (nid, uid, pname));
            }
        }
    }

    let mut procs: Vec<ProcMeta> = Vec::new();
    let mut proc_by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut proc_by_target: HashMap<(String, String), usize> = HashMap::new();
    let mut procs_by_pid: HashMap<(String, i64), Vec<usize>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, lifecycle, target_id, host_pid, ppid, parent_process_key,
                    tracer_pid, comm, exe_path, exe_unlinked, spoofed_comm, starttime_ticks,
                    start_boottime_ns, task_addr_be, cred_differs, uid, euid, cap_effective,
                    pod_uid, pod_name, container_id, netns_inum, mntns_inum, pidns_inum,
                    ipcns_inum, utsns_inum, cgroupns_inum, is_shim_exec_child,
                    delta_ticks_after_sandbox, exit_status, term_signal, argv_json
             FROM processes
             ORDER BY node_id, host_pid, process_key",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let idx = procs.len();
            let nid: String = r.get(0)?;
            let pkey: String = r.get(1)?;
            let tid: Option<String> = r.get(3)?;
            let pid: i64 = r.get(4)?;
            let pm = ProcMeta {
                node_id: nid.clone(),
                process_key: pkey.clone(),
                lifecycle: r.get(2)?,
                target_id: tid.clone(),
                host_pid: pid,
                ppid: r.get(5)?,
                parent_process_key: r.get(6)?,
                tracer_pid: r.get(7)?,
                comm: r.get(8)?,
                exe_path: r.get(9)?,
                exe_unlinked: r.get::<_, i64>(10)? != 0,
                spoofed_comm: r.get::<_, i64>(11)? != 0,
                starttime_ticks: r.get(12)?,
                start_boottime_ns: r.get(13)?,
                task_addr_be: r.get(14)?,
                cred_differs: r.get::<_, i64>(15)? != 0,
                uid: r.get(16)?,
                euid: r.get(17)?,
                cap_effective: r.get(18)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(19)?.as_deref()),
                pod_name: r.get(20)?,
                container_id: r.get(21)?,
                netns_inum: r.get(22)?,
                mntns_inum: r.get(23)?,
                pidns_inum: r.get(24)?,
                ipcns_inum: r.get(25)?,
                utsns_inum: r.get(26)?,
                cgroupns_inum: r.get(27)?,
                is_shim_exec_child: r.get::<_, i64>(28)? != 0,
                delta_ticks_after_sandbox: r.get(29)?,
                exit_status: r.get(30)?,
                term_signal: r.get(31)?,
                argv_json: r.get(32)?,
            };
            proc_by_key.insert((nid.clone(), pkey), idx);
            if let Some(t) = tid {
                proc_by_target.insert((nid.clone(), t), idx);
            }
            procs_by_pid.entry((nid, pid)).or_default().push(idx);
            procs.push(pm);
        }
    }

    let resolve_pid = |node_id: &str, pid: i64| -> Option<&ProcMeta> {
        let list = procs_by_pid.get(&(node_id.to_string(), pid))?;
        list.iter()
            .map(|&i| &procs[i])
            .find(|p| p.lifecycle == "live")
            .or_else(|| list.first().map(|&i| &procs[i]))
    };

    // File & drift content lookup for attaching surviving/cached bytes to execute/read/write/delete
    let mut file_blob_by_path: HashMap<(String, String), FileBlobMeta> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT f.node_id, f.file_id, f.path, f.cached_bytes,
                    fe.content_sha256, fe.source_file_offset, fe.phys_addr_be, fe.byte_length
             FROM files f
             LEFT JOIN file_extents fe
               ON fe.node_id = f.node_id AND fe.file_id = f.file_id AND fe.file_offset = 0
             WHERE fe.content_sha256 IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let fid: String = r.get(1)?;
            let path: String = r.get(2)?;
            let cached_b: i64 = r.get(3)?;
            let sha: Option<Vec<u8>> = r.get(4)?;
            let soff: Option<i64> = r.get(5)?;
            let paddr: Option<Vec<u8>> = r.get(6)?;
            let blen: Option<i64> = r.get(7)?;
            file_blob_by_path
                .entry((nid, path))
                .or_insert_with(|| FileBlobMeta {
                    file_id: fid.clone(),
                    content_sha256: sha,
                    source_file_offset: soff,
                    phys_addr_be: paddr,
                    byte_length: cached_b.max(blen.unwrap_or(0)),
                    preview_text: None,
                    source_table: "file_extents",
                    source_key: format!("{fid}:0"),
                });
        }
    }
    // Prefer decrypted / recovered drift_files blobs when present for a path
    {
        let mut s = db.prepare(
            "SELECT node_id, drift_id, path, recovered_bytes,
                    COALESCE(decrypted_sha256, content_sha256), preview_text
             FROM drift_files
             WHERE COALESCE(decrypted_sha256, content_sha256) IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let did: String = r.get(1)?;
            let path: String = r.get(2)?;
            let rec_b: i64 = r.get(3)?;
            let sha: Option<Vec<u8>> = r.get(4)?;
            let prev: Option<String> = r.get(5)?;
            file_blob_by_path.insert(
                (nid, path),
                FileBlobMeta {
                    file_id: did.clone(),
                    content_sha256: sha,
                    source_file_offset: None,
                    phys_addr_be: None,
                    byte_length: rec_b,
                    preview_text: prev,
                    source_table: "drift_files",
                    source_key: did,
                },
            );
        }
    }

    // Open files index
    let mut open_files: Vec<(String, OpenFileMeta)> = Vec::new();
    let mut open_file_by_key_fd: HashMap<(String, String, i64), usize> = HashMap::new();
    let mut pipe_readers: HashMap<(String, u64), Vec<(String, i64)>> = HashMap::new();
    let mut pipe_writers: HashMap<(String, u64), Vec<(String, i64)>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, fd, file_addr_be, kind, path, inode_addr_be,
                    sk_addr_be, pipe_inode_addr_be, f_pos, f_mode, unlinked
             FROM open_files",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            let fd: i64 = r.get(2)?;
            let sk_blob: Option<Vec<u8>> = r.get(7)?;
            let pipe_blob: Option<Vec<u8>> = r.get(8)?;
            let sk_addr = sk_blob.as_deref().and_then(blob_to_addr);
            let pipe_addr = pipe_blob.as_deref().and_then(blob_to_addr);
            let f_mode: Option<i64> = r.get(10)?;
            if let Some(pa) = pipe_addr {
                let mode = f_mode.unwrap_or(0);
                if (mode & 0x1) != 0 {
                    pipe_readers
                        .entry((nid.clone(), pa))
                        .or_default()
                        .push((pk.clone(), fd));
                }
                if (mode & 0x2) != 0 {
                    pipe_writers
                        .entry((nid.clone(), pa))
                        .or_default()
                        .push((pk.clone(), fd));
                }
            }
            let idx = open_files.len();
            open_file_by_key_fd.insert((nid.clone(), pk.clone(), fd), idx);
            open_files.push((
                nid,
                OpenFileMeta {
                    process_key: pk,
                    fd,
                    file_addr_be: r.get(3)?,
                    kind: r.get(4)?,
                    path: r.get(5)?,
                    inode_addr_be: r.get(6)?,
                    sk_addr,
                    pipe_addr,
                    f_pos: r.get(9)?,
                    f_mode,
                    unlinked: r.get::<_, Option<i64>>(11)?.unwrap_or(0) != 0,
                },
            ));
        }
    }

    // Sockets & socket owners index (across all nodes!)
    type SockOwnerEntry = (String, i64, Option<String>);
    let mut sock_owners_map: HashMap<(String, u64), Vec<SockOwnerEntry>> = HashMap::new();
    {
        let mut s = db
            .prepare("SELECT node_id, sock_addr_be, process_key, fd, pod_uid FROM socket_owners")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let sb: Vec<u8> = r.get(1)?;
            let Some(sa) = blob_to_addr(&sb) else {
                continue;
            };
            sock_owners_map.entry((nid, sa)).or_default().push((
                r.get(2)?,
                r.get(3)?,
                normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
            ));
        }
    }

    let mut sockets: Vec<SockMeta> = Vec::new();
    let mut sock_by_node_addr: HashMap<(String, u64), usize> = HashMap::new();
    let mut listen_ports: HashSet<(String, Option<i64>, String, i64)> = HashSet::new();
    let mut sock_by_5tuple: HashMap<(String, String, i64, String, i64), Vec<usize>> =
        HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, sock_addr_be, protocol, state, netns_inum, src_ip, src_port,
                    dst_ip, dst_port, unix_path, peer_sk_addr_be, bytes_sent, bytes_received, is_timewait
             FROM sockets",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let sb: Vec<u8> = r.get(1)?;
            let Some(sa) = blob_to_addr(&sb) else {
                continue;
            };
            let proto: String = r.get(2)?;
            let state: String = r.get(3)?;
            let netns: Option<i64> = r.get(4)?;
            let sip = normalize_ip(r.get::<_, Option<String>>(5)?.as_deref());
            let sp: Option<i64> = r.get(6)?;
            let dip = normalize_ip(r.get::<_, Option<String>>(7)?.as_deref());
            let dp: Option<i64> = r.get(8)?;
            let peer_blob: Option<Vec<u8>> = r.get(10)?;
            let peer_sk_addr = peer_blob.as_deref().and_then(blob_to_addr);
            let owners = sock_owners_map
                .remove(&(nid.clone(), sa))
                .unwrap_or_default();
            if state == "LISTEN" {
                if let Some(p) = sp.filter(|&v| v > 0) {
                    listen_ports.insert((nid.clone(), netns, proto.to_ascii_lowercase(), p));
                }
            }
            let idx = sockets.len();
            sock_by_node_addr.insert((nid.clone(), sa), idx);
            if let (Some(ref si), Some(p1), Some(ref di), Some(p2)) = (&sip, sp, &dip, dp) {
                if p1 > 0 && p2 > 0 {
                    sock_by_5tuple
                        .entry((proto.to_ascii_lowercase(), si.clone(), p1, di.clone(), p2))
                        .or_default()
                        .push(idx);
                }
            }
            sockets.push(SockMeta {
                node_id: nid,
                sock_addr: sa,
                sock_be: sb,
                protocol: proto,
                state,
                netns_inum: netns,
                src_ip: sip,
                src_port: sp,
                dst_ip: dip,
                dst_port: dp,
                unix_path: r.get(9)?,
                peer_sk_addr,
                bytes_sent: r.get(11)?,
                bytes_received: r.get(12)?,
                is_timewait: r.get::<_, i64>(13)? != 0,
                owners,
            });
        }
    }

    // Helper: resolve peer of a socket to (object_kind, object_id, object_label, object_pod_uid, dst_node_id)
    let resolve_sock_peer =
        |sk: &SockMeta| -> (&'static str, String, String, Option<String>, Option<String>) {
            // 1. AF_UNIX direct kernel peer_sk_addr_be
            if let Some(peer_va) = sk.peer_sk_addr {
                if let Some(&pidx) = sock_by_node_addr.get(&(sk.node_id.clone(), peer_va)) {
                    let peer_sk = &sockets[pidx];
                    if let Some((ppk, _, ppod)) = peer_sk.owners.first() {
                        if let Some(&proc_idx) =
                            proc_by_key.get(&(peer_sk.node_id.clone(), ppk.clone()))
                        {
                            let pm = &procs[proc_idx];
                            return (
                                "process",
                                pm.process_key.clone(),
                                pm.label(),
                                pm.pod_uid.clone().or_else(|| ppod.clone()),
                                Some(pm.node_id.clone()),
                            );
                        }
                    }
                    if let Some(ref up) = peer_sk.unix_path {
                        return (
                            "endpoint",
                            format!("unix:{up}"),
                            format!("unix:{up}"),
                            None,
                            None,
                        );
                    }
                }
            }
            // 2. Reverse TCP/UDP 5-tuple match across ALL nodes
            if let (Some(ref si), Some(sp), Some(ref di), Some(dp)) =
                (&sk.src_ip, sk.src_port, &sk.dst_ip, sk.dst_port)
            {
                if sp > 0 && dp > 0 {
                    if let Some(rev_list) = sock_by_5tuple.get(&(
                        sk.protocol.to_ascii_lowercase(),
                        di.clone(),
                        dp,
                        si.clone(),
                        sp,
                    )) {
                        let is_lo = is_loopback_or_unspecified(Some(di));
                        if let Some(peer_sk) = rev_list.iter().map(|&i| &sockets[i]).find(|cand| {
                            cand.sock_addr != sk.sock_addr
                                && (!is_lo
                                    || (cand.node_id == sk.node_id
                                        && cand.netns_inum == sk.netns_inum))
                        }) {
                            if let Some((ppk, _, ppod)) = peer_sk.owners.first() {
                                if let Some(&proc_idx) =
                                    proc_by_key.get(&(peer_sk.node_id.clone(), ppk.clone()))
                                {
                                    let pm = &procs[proc_idx];
                                    return (
                                        "process",
                                        pm.process_key.clone(),
                                        pm.label(),
                                        pm.pod_uid.clone().or_else(|| ppod.clone()),
                                        Some(pm.node_id.clone()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            // 3. Peer Pod by unique dst_ip across ALL nodes
            if let Some(ref di) = sk.dst_ip {
                if let Some((pnid, puid, pname)) = pod_by_ip.get(di) {
                    let lbl = pname
                        .as_deref()
                        .map(|n| format!("pod:{n} ({})", sk.remote_label()))
                        .unwrap_or_else(|| format!("pod:{puid} ({})", sk.remote_label()));
                    return (
                        "pod",
                        puid.clone(),
                        lbl,
                        Some(puid.clone()),
                        Some(pnid.clone()),
                    );
                }
            }
            let ep = sk.remote_label();
            ("endpoint", ep.clone(), ep, None, None)
        };

    // Host-init namespaces & Pod-owned namespaces index
    let mut host_init_ns: HashSet<(String, String, i64)> = HashSet::new();
    let mut ns_addr_map: HashMap<(String, String, i64), Option<Vec<u8>>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, ns_kind, ns_inum, ns_addr_be, is_host_init FROM namespaces",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let kind: String = r.get(1)?;
            let inum: i64 = r.get(2)?;
            let addr: Option<Vec<u8>> = r.get(3)?;
            let is_host = r.get::<_, i64>(4)? != 0;
            if is_host {
                host_init_ns.insert((nid.clone(), kind.clone(), inum));
            }
            ns_addr_map.insert((nid, kind, inum), addr);
        }
    }
    let mut pod_ns_owner: HashMap<(String, String, i64), String> = HashMap::new();
    {
        let mut s = db.prepare("SELECT node_id, pod_uid, netns_inum, mntns_inum FROM pods")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            if let Some(ni) = r.get::<_, Option<i64>>(2)? {
                pod_ns_owner
                    .entry((nid.clone(), "net".to_string(), ni))
                    .or_insert_with(|| uid.clone());
            }
            if let Some(mi) = r.get::<_, Option<i64>>(3)? {
                pod_ns_owner
                    .entry((nid, "mnt".to_string(), mi))
                    .or_insert(uid);
            }
        }
    }

    // Syscall buffers by (node_id, process_key, tid)
    #[derive(Clone)]
    struct SysBufInfo {
        buffer_id: i64,
        #[allow(dead_code)]
        direction: String,
        fd: Option<i64>,
        byte_length: i64,
        content_sha256: Option<Vec<u8>>,
        preview_text: Option<String>,
        buffer_va_be: Option<Vec<u8>>,
    }
    let mut sysbuf_by_thread: HashMap<(String, String, i64), Vec<SysBufInfo>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT buffer_id, node_id, process_key, tid, direction, fd, byte_length,
                    content_sha256, preview_text, buffer_va_be
             FROM data_buffers
             WHERE buffer_kind = 'syscall_buf' AND process_key IS NOT NULL AND tid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(1)?;
            let pk: String = r.get(2)?;
            let tid: i64 = r.get(3)?;
            sysbuf_by_thread
                .entry((nid, pk, tid))
                .or_default()
                .push(SysBufInfo {
                    buffer_id: r.get(0)?,
                    direction: r.get(4)?,
                    fd: r.get(5)?,
                    byte_length: r.get(6)?,
                    content_sha256: r.get(7)?,
                    preview_text: r.get(8)?,
                    buffer_va_be: r.get(9)?,
                });
        }
    }

    let mut emitted: Vec<ActivitySpec> = Vec::new();
    let mut read_or_write_fds: HashSet<(String, String, i64)> = HashSet::new();
    let mut send_covered_socks: HashSet<(String, String, u64)> = HashSet::new();
    let mut recv_covered_socks: HashSet<(String, String, u64)> = HashSet::new();
    let mut peer_rel_covered: HashSet<(String, String, String)> = HashSet::new();

    // =========================================================================
    // 1. SPAWN, EXECUTE, TRACE, CHANGE_IDENTITY, ENTER, DELETE (from processes)
    // =========================================================================
    for pm in &procs {
        let (ord_ns, tbasis) = pm.order_time();
        let proc_state = match pm.lifecycle.as_str() {
            "live" | "core_only" => "retained",
            _ => "residual",
        };

        // 1a. SPAWN (parent -> child)
        if pm.host_pid > 1 {
            let parent_opt: Option<(&ProcMeta, &'static str)> = pm
                .parent_process_key
                .as_deref()
                .and_then(|pk| proc_by_key.get(&(pm.node_id.clone(), pk.to_string())))
                .map(|&i| (&procs[i], "observed"))
                .or_else(|| {
                    pm.ppid
                        .filter(|&pp| pp > 0 && pp != pm.host_pid)
                        .and_then(|pp| resolve_pid(&pm.node_id, pp))
                        .map(|p| (p, "derived"))
                });
            if let Some((parent, cert)) = parent_opt {
                if parent.process_key != pm.process_key {
                    let mut ev = vec![EvidenceItem {
                        source_table: "processes",
                        source_key: pm.process_key.clone(),
                        node_id: pm.node_id.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: pm.task_addr_be.clone(),
                        file_offset: None,
                        byte_length: None,
                    }];
                    if parent.task_addr_be.is_some() {
                        ev.push(EvidenceItem {
                            source_table: "processes",
                            source_key: parent.process_key.clone(),
                            node_id: parent.node_id.clone(),
                            input_id: Some("lime:primary".to_string()),
                            address_be: parent.task_addr_be.clone(),
                            file_offset: None,
                            byte_length: None,
                        });
                    }
                    let argv_preview: String = serde_json::from_str::<Vec<String>>(&pm.argv_json)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .map(|v| v.join(" "))
                        .unwrap_or_default();
                    emitted.push(ActivitySpec {
                        node_id: pm.node_id.clone(),
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: parent.process_key.clone(),
                        subject_label: parent.label(),
                        subject_pod_uid: parent.pod_uid.clone(),
                        verb: "spawn",
                        object_kind: "process",
                        object_id: pm.process_key.clone(),
                        object_label: pm.label(),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: proc_state,
                        certainty: cert,
                        basis: if cert == "observed" {
                            "task_real_parent".to_string()
                        } else {
                            "process_ppid".to_string()
                        },
                        order_ns: ord_ns,
                        time_basis: tbasis,
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: (!argv_preview.is_empty()).then_some(argv_preview),
                        detail_json: json!({
                            "child_lifecycle": pm.lifecycle,
                            "is_shim_exec_child": pm.is_shim_exec_child,
                            "delta_ticks_after_sandbox": pm.delta_ticks_after_sandbox,
                            "exit_status": pm.exit_status,
                            "term_signal": pm.term_signal,
                        })
                        .to_string(),
                        evidence: ev,
                    });

                    // 14c. CHANGE_IDENTITY: same-mntns parent -> child privilege gain
                    if pm.mntns_inum.is_some() && pm.mntns_inum == parent.mntns_inum {
                        let uid_gain = parent.euid.is_some_and(|pu| pu > 0) && pm.euid == Some(0);
                        let cap_gain = match (parent.cap_effective, pm.cap_effective) {
                            (Some(pc), Some(cc)) => ((cc as u64) & !(pc as u64)) != 0,
                            _ => false,
                        };
                        if uid_gain || cap_gain {
                            emitted.push(ActivitySpec {
                                node_id: pm.node_id.clone(),
                                dst_node_id: None,
                                subject_kind: "process",
                                subject_id: pm.process_key.clone(),
                                subject_label: pm.label(),
                                subject_pod_uid: pm.pod_uid.clone(),
                                verb: "change_identity",
                                object_kind: "process",
                                object_id: pm.process_key.clone(),
                                object_label: pm.label(),
                                object_pod_uid: pm.pod_uid.clone(),
                                temporal_state: proc_state,
                                certainty: "derived",
                                basis: "same_mntns_privilege_gain".to_string(),
                                order_ns: ord_ns,
                                time_basis: tbasis,
                                data_buffer_id: None,
                                session_id: None,
                                content_sha256: None,
                                data_bytes: None,
                                data_preview: Some(format!(
                                    "parent_euid={:?}->euid={:?} parent_cap={:?}->cap={:?}",
                                    parent.euid, pm.euid, parent.cap_effective, pm.cap_effective
                                )),
                                detail_json: json!({
                                    "parent_process_key": parent.process_key,
                                    "parent_euid": parent.euid,
                                    "child_euid": pm.euid,
                                    "parent_cap_effective": parent.cap_effective,
                                    "child_cap_effective": pm.cap_effective,
                                    "mntns_inum": pm.mntns_inum,
                                })
                                .to_string(),
                                evidence: vec![EvidenceItem {
                                    source_table: "processes",
                                    source_key: pm.process_key.clone(),
                                    node_id: pm.node_id.clone(),
                                    input_id: Some("lime:primary".to_string()),
                                    address_be: pm.task_addr_be.clone(),
                                    file_offset: None,
                                    byte_length: None,
                                }],
                            });
                        }
                    }
                }
            }
        }

        // 2. EXECUTE (mm.exe_file)
        if let Some(ref exe) = pm.exe_path {
            if !exe.is_empty() {
                let fb = file_blob_by_path.get(&(pm.node_id.clone(), exe.clone()));
                let mut ev = vec![EvidenceItem {
                    source_table: "processes",
                    source_key: pm.process_key.clone(),
                    node_id: pm.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: pm.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }];
                if let Some(f) = fb {
                    ev.push(EvidenceItem {
                        source_table: f.source_table,
                        source_key: f.source_key.clone(),
                        node_id: pm.node_id.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: f.phys_addr_be.clone(),
                        file_offset: f.source_file_offset,
                        byte_length: Some(f.byte_length),
                    });
                }
                let argv_preview: Option<String> =
                    serde_json::from_str::<Vec<String>>(&pm.argv_json)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .map(|v| v.join(" "));
                emitted.push(ActivitySpec {
                    node_id: pm.node_id.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: pm.process_key.clone(),
                    subject_label: pm.label(),
                    subject_pod_uid: pm.pod_uid.clone(),
                    verb: "execute",
                    object_kind: "file",
                    object_id: exe.clone(),
                    object_label: exe.clone(),
                    object_pod_uid: pm.pod_uid.clone(),
                    temporal_state: proc_state,
                    certainty: "observed",
                    basis: "mm_exe_file".to_string(),
                    order_ns: ord_ns,
                    time_basis: tbasis,
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                    data_bytes: fb.map(|f| f.byte_length),
                    data_preview: argv_preview.or_else(|| fb.and_then(|f| f.preview_text.clone())),
                    detail_json: json!({
                        "exe_unlinked": pm.exe_unlinked,
                        "spoofed_comm": pm.spoofed_comm,
                        "is_memfd": exe.contains("memfd:"),
                        "argv": serde_json::from_str::<Value>(&pm.argv_json).unwrap_or(json!([])),
                    })
                    .to_string(),
                    evidence: ev,
                });

                // 17b. DELETE (unlinked process executable)
                if pm.exe_unlinked {
                    emitted.push(ActivitySpec {
                        node_id: pm.node_id.clone(),
                        dst_node_id: None,
                        subject_kind: "unknown",
                        subject_id: "unknown".to_string(),
                        subject_label: "unknown".to_string(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "delete",
                        object_kind: "file",
                        object_id: exe.clone(),
                        object_label: format!("{exe} (deleted)"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "residual",
                        certainty: "observed",
                        basis: "unlinked_process_executable".to_string(),
                        order_ns: ord_ns,
                        time_basis: tbasis,
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                        data_bytes: fb.map(|f| f.byte_length),
                        data_preview: fb.and_then(|f| f.preview_text.clone()).or_else(|| {
                            Some(format!(
                                "still executing as {} (pid={})",
                                pm.comm, pm.host_pid
                            ))
                        }),
                        detail_json: json!({
                            "observed_via_process_key": pm.process_key,
                            "observed_via_pid": pm.host_pid,
                            "observed_via_comm": pm.comm,
                        })
                        .to_string(),
                        evidence: vec![EvidenceItem {
                            source_table: "processes",
                            source_key: pm.process_key.clone(),
                            node_id: pm.node_id.clone(),
                            input_id: Some("lime:primary".to_string()),
                            address_be: pm.task_addr_be.clone(),
                            file_offset: None,
                            byte_length: None,
                        }],
                    });
                }
            }
        } else if pm.lifecycle == "exited_slab" && !pm.comm.trim().is_empty() {
            // Exited SLAB task_struct whose mm was torn down before capture: preserve residual execution fact.
            emitted.push(ActivitySpec {
                node_id: pm.node_id.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "execute",
                object_kind: "file",
                object_id: format!("comm:{}", pm.comm),
                object_label: pm.comm.clone(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "residual",
                certainty: "observed",
                basis: "exited_slab_task_struct".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: None,
                detail_json: json!({
                    "lifecycle": pm.lifecycle,
                    "exit_status": pm.exit_status,
                    "term_signal": pm.term_signal,
                    "ppid": pm.ppid,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "processes",
                    source_key: pm.process_key.clone(),
                    node_id: pm.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: pm.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }

        // 13a. TRACE (kernel ptrace parent != real_parent)
        if let Some(tpid) = pm.tracer_pid.filter(|&v| v > 0) {
            let (subj_id, subj_lbl, subj_pod) = if let Some(tracer) = resolve_pid(&pm.node_id, tpid)
            {
                (
                    tracer.process_key.clone(),
                    tracer.label(),
                    tracer.pod_uid.clone(),
                )
            } else {
                (format!("pid:{tpid}"), format!("pid={tpid}"), None)
            };
            emitted.push(ActivitySpec {
                node_id: pm.node_id.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: subj_id,
                subject_label: subj_lbl,
                subject_pod_uid: subj_pod,
                verb: "trace",
                object_kind: "process",
                object_id: pm.process_key.clone(),
                object_label: pm.label(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: proc_state,
                certainty: "observed",
                basis: "task_parent_ptrace".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: Some(format!("tracer_pid={tpid} tracing pid={}", pm.host_pid)),
                detail_json: json!({ "tracer_pid": tpid, "target_pid": pm.host_pid }).to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "processes",
                    source_key: pm.process_key.clone(),
                    node_id: pm.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: pm.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }

        // 14a/14b. CHANGE_IDENTITY (cred_differs or euid != uid)
        if pm.cred_differs || (pm.uid.is_some() && pm.euid.is_some() && pm.uid != pm.euid) {
            let basis = if pm.cred_differs {
                "task_cred_differs_from_real_cred"
            } else {
                "euid_differs_from_uid"
            };
            emitted.push(ActivitySpec {
                node_id: pm.node_id.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "change_identity",
                object_kind: "process",
                object_id: pm.process_key.clone(),
                object_label: pm.label(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: proc_state,
                certainty: "observed",
                basis: basis.to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: Some(format!(
                    "uid={:?} euid={:?} cred_differs={}",
                    pm.uid, pm.euid, pm.cred_differs
                )),
                detail_json: json!({
                    "uid": pm.uid,
                    "euid": pm.euid,
                    "cred_differs": pm.cred_differs,
                    "cap_effective": pm.cap_effective,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "processes",
                    source_key: pm.process_key.clone(),
                    node_id: pm.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: pm.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }

        // 15. ENTER (containerized process in host-init namespace or foreign Pod namespace)
        if pm.is_containerized() && pm.lifecycle == "live" {
            let ns_pairs: [(&str, Option<i64>); 6] = [
                ("net", pm.netns_inum),
                ("mnt", pm.mntns_inum),
                ("pid", pm.pidns_inum),
                ("ipc", pm.ipcns_inum),
                ("uts", pm.utsns_inum),
                ("cgroup", pm.cgroupns_inum),
            ];
            for (kind, inum_opt) in ns_pairs {
                let Some(inum) = inum_opt else { continue };
                let is_host = host_init_ns.contains(&(pm.node_id.clone(), kind.to_string(), inum));
                let foreign_pod = if !is_host {
                    pod_ns_owner
                        .get(&(pm.node_id.clone(), kind.to_string(), inum))
                        .filter(|owner_uid| pm.pod_uid.as_deref() != Some(owner_uid.as_str()))
                        .cloned()
                } else {
                    None
                };
                if is_host || foreign_pod.is_some() {
                    let ns_id = format!("{kind}:{inum}");
                    let ns_label = if is_host {
                        format!("host {kind}ns:{inum}")
                    } else {
                        format!(
                            "pod {} {kind}ns:{inum}",
                            foreign_pod
                                .as_deref()
                                .and_then(|u| pod_name_by_uid.get(u).map(String::as_str))
                                .unwrap_or("foreign")
                        )
                    };
                    let ns_addr = ns_addr_map
                        .get(&(pm.node_id.clone(), kind.to_string(), inum))
                        .cloned()
                        .flatten();
                    emitted.push(ActivitySpec {
                        node_id: pm.node_id.clone(),
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "enter",
                        object_kind: "namespace",
                        object_id: ns_id.clone(),
                        object_label: ns_label,
                        object_pod_uid: foreign_pod.clone(),
                        temporal_state: "retained",
                        certainty: if is_host { "observed" } else { "derived" },
                        basis: if is_host {
                            "container_in_host_init_namespace".to_string()
                        } else {
                            "foreign_pod_namespace_membership".to_string()
                        },
                        order_ns: ord_ns,
                        time_basis: tbasis,
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(ns_id.clone()),
                        detail_json: json!({
                            "ns_kind": kind,
                            "ns_inum": inum,
                            "is_host_init": is_host,
                            "foreign_pod_uid": foreign_pod,
                        })
                        .to_string(),
                        evidence: vec![EvidenceItem {
                            source_table: "namespaces",
                            source_key: format!("{kind}:{inum}"),
                            node_id: pm.node_id.clone(),
                            input_id: Some("lime:primary".to_string()),
                            address_be: ns_addr,
                            file_offset: None,
                            byte_length: None,
                        }],
                    });
                }
            }
        }
    }

    // 1b. SPAWN from runtime subprocess objects (`go_exec_cmd` / `rust_process_child`)
    {
        let mut s = db.prepare(
            "SELECT node_id, target_id, object_id, type_name, fields_json
             FROM runtime_objects
             WHERE object_kind IN ('go_exec_cmd', 'rust_process_child')
                OR type_name LIKE '%exec.Cmd%'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let oid: String = r.get(2)?;
            let tname: String = r.get(3)?;
            let fjson: Option<String> = r.get(4)?;
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid.clone())) else {
                continue;
            };
            let parent = &procs[pidx];
            let Some(val) = fjson
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
            else {
                continue;
            };
            let cpid = val
                .get("child_pid")
                .or_else(|| val.pointer("/fields/Process/fields/Pid"))
                .and_then(Value::as_i64)
                .filter(|&p| p > 0);
            let cpath = val
                .get("path")
                .or_else(|| val.pointer("/fields/Path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if cpid.is_none() && cpath.is_none() {
                continue;
            }
            let (obj_id, obj_lbl, obj_pod, state) = if let Some(pid) = cpid {
                if let Some(child) = resolve_pid(&nid, pid) {
                    (
                        child.process_key.clone(),
                        child.label(),
                        child.pod_uid.clone(),
                        if child.lifecycle == "live" {
                            "retained"
                        } else {
                            "residual"
                        },
                    )
                } else {
                    (
                        format!("pid:{pid}"),
                        format!("{} (pid={pid}, exited)", cpath.unwrap_or("child")),
                        parent.pod_uid.clone(),
                        "residual",
                    )
                }
            } else {
                let p = cpath.unwrap_or("child");
                (
                    format!("exec:{oid}"),
                    p.to_string(),
                    parent.pod_uid.clone(),
                    "residual",
                )
            };
            let args_preview = val
                .get("args")
                .or_else(|| val.pointer("/fields/Args"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .filter(|s| !s.is_empty())
                .or_else(|| cpath.map(str::to_string));
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: parent.process_key.clone(),
                subject_label: parent.label(),
                subject_pod_uid: parent.pod_uid.clone(),
                verb: "spawn",
                object_kind: "process",
                object_id: obj_id,
                object_label: obj_lbl,
                object_pod_uid: obj_pod,
                temporal_state: state,
                certainty: "observed",
                basis: format!("runtime_subprocess:{tname}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: args_preview,
                detail_json: val.to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "runtime_objects",
                    source_key: format!("{tid}:{oid}"),
                    node_id: nid,
                    input_id: Some(format!("core:{tid}")),
                    address_be: None,
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }
    }

    // =========================================================================
    // 2. ACTIVE IN-PROGRESS SYSCALLS (from `threads` + `data_buffers`)
    // =========================================================================
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, tid, task_addr_be, syscall_name,
                    arg0, arg1, arg2, path_arg, argv_args_json, sockaddr_arg
             FROM threads
             WHERE syscall_name IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            let tid: i64 = r.get(2)?;
            let taddr: Option<Vec<u8>> = r.get(3)?;
            let sys: String = r.get(4)?;
            let arg0: Option<i64> = r.get(5)?;
            let arg1: Option<i64> = r.get(6)?;
            let arg2: Option<i64> = r.get(7)?;
            let path_arg: Option<String> = r.get(8)?;
            let argv_json: Option<String> = r.get(9)?;
            let sockaddr_arg: Option<String> = r.get(10)?;
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();
            let sbuf = sysbuf_by_thread
                .get(&(nid.clone(), pk.clone(), tid))
                .and_then(|v| v.first());
            let mut base_ev = vec![EvidenceItem {
                source_table: "threads",
                source_key: format!("{pk}:{tid}"),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: taddr,
                file_offset: None,
                byte_length: None,
            }];
            if let Some(sb) = sbuf {
                base_ev.push(EvidenceItem {
                    source_table: "data_buffers",
                    source_key: sb.buffer_id.to_string(),
                    node_id: nid.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: sb.buffer_va_be.clone(),
                    file_offset: None,
                    byte_length: Some(sb.byte_length),
                });
            }

            let resolve_fd_target =
                |fd: i64| -> (&'static str, String, String, Option<String>, Option<String>) {
                    if let Some(&of_idx) = open_file_by_key_fd.get(&(nid.clone(), pk.clone(), fd)) {
                        let of = &open_files[of_idx].1;
                        if let Some(sa) = of.sk_addr {
                            if let Some(&sidx) = sock_by_node_addr.get(&(nid.clone(), sa)) {
                                return resolve_sock_peer(&sockets[sidx]);
                            }
                            return (
                                "socket",
                                format!("sock:{sa:#x}"),
                                format!("sock:{sa:#x}"),
                                None,
                                None,
                            );
                        }
                        if let Some(pa) = of.pipe_addr {
                            return (
                                "pipe",
                                format!("pipe:{pa:#x}"),
                                format!("pipe:{pa:#x}"),
                                None,
                                None,
                            );
                        }
                        if is_tty_path(&of.path) {
                            return (
                                "tty",
                                of.path.clone(),
                                of.path.clone(),
                                pm.pod_uid.clone(),
                                None,
                            );
                        }
                        return (
                            "file",
                            of.path.clone(),
                            of.path.clone(),
                            pm.pod_uid.clone(),
                            None,
                        );
                    }
                    (
                        "file",
                        format!("fd:{fd}"),
                        format!("fd:{fd}"),
                        pm.pod_uid.clone(),
                        None,
                    )
                };

            match sys.as_str() {
                "clone" | "clone3" | "fork" | "vfork" => {
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "spawn",
                        object_kind: "process",
                        object_id: format!("pending_child:{pk}:{tid}"),
                        object_label: format!("child ({sys})"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("tid={tid} {sys}")),
                        detail_json: json!({ "tid": tid, "syscall": sys }).to_string(),
                        evidence: base_ev,
                    });
                }
                "execve" | "execveat" => {
                    let target_path = path_arg.unwrap_or_else(|| "unknown".to_string());
                    let prev = argv_json
                        .as_deref()
                        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                        .filter(|v| !v.is_empty())
                        .map(|v| v.join(" "))
                        .or_else(|| Some(target_path.clone()));
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "execute",
                        object_kind: "file",
                        object_id: target_path.clone(),
                        object_label: target_path,
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: prev,
                        detail_json: json!({ "tid": tid, "syscall": sys }).to_string(),
                        evidence: base_ev,
                    });
                }
                "open" | "openat" | "openat2" | "creat" => {
                    if let Some(p) = path_arg.filter(|p| !is_noise_open_path(p)) {
                        emitted.push(ActivitySpec {
                            node_id: nid,
                            dst_node_id: None,
                            subject_kind: "process",
                            subject_id: pm.process_key.clone(),
                            subject_label: pm.label(),
                            subject_pod_uid: pm.pod_uid.clone(),
                            verb: "open",
                            object_kind: "file",
                            object_id: p.clone(),
                            object_label: p,
                            object_pod_uid: pm.pod_uid.clone(),
                            temporal_state: "in_progress",
                            certainty: "observed",
                            basis: format!("active_syscall:{sys}"),
                            order_ns: cap_ns,
                            time_basis: Some("capture_started_ns"),
                            data_buffer_id: None,
                            session_id: None,
                            content_sha256: None,
                            data_bytes: None,
                            data_preview: None,
                            detail_json: json!({ "tid": tid, "syscall": sys }).to_string(),
                            evidence: base_ev,
                        });
                    }
                }
                "read" | "pread64" | "readv" | "preadv" | "preadv2" => {
                    let fd = arg0.or_else(|| sbuf.and_then(|b| b.fd)).unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid) = resolve_fd_target(fd);
                    if fd >= 0 {
                        read_or_write_fds.insert((nid.clone(), pk.clone(), fd));
                    }
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "read",
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: sbuf.map(|b| b.buffer_id),
                        session_id: None,
                        content_sha256: sbuf.and_then(|b| b.content_sha256.clone()),
                        data_bytes: sbuf.map(|b| b.byte_length).or(arg2),
                        data_preview: sbuf.and_then(|b| b.preview_text.clone()),
                        detail_json: json!({ "tid": tid, "syscall": sys, "fd": fd }).to_string(),
                        evidence: base_ev,
                    });
                }
                "write" | "pwrite64" | "writev" | "pwritev" | "pwritev2" => {
                    let fd = arg0.or_else(|| sbuf.and_then(|b| b.fd)).unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid) = resolve_fd_target(fd);
                    if fd >= 0 {
                        read_or_write_fds.insert((nid.clone(), pk.clone(), fd));
                    }
                    let eff_kind = if matches!(okind, "socket" | "endpoint" | "pod" | "process") {
                        // write() on a socket is semantically send
                        emitted.push(ActivitySpec {
                            node_id: nid,
                            dst_node_id: dnid,
                            subject_kind: "process",
                            subject_id: pm.process_key.clone(),
                            subject_label: pm.label(),
                            subject_pod_uid: pm.pod_uid.clone(),
                            verb: "send",
                            object_kind: okind,
                            object_id: oid,
                            object_label: olbl,
                            object_pod_uid: opod,
                            temporal_state: "in_progress",
                            certainty: "observed",
                            basis: format!("active_syscall:{sys}_on_socket"),
                            order_ns: cap_ns,
                            time_basis: Some("capture_started_ns"),
                            data_buffer_id: sbuf.map(|b| b.buffer_id),
                            session_id: None,
                            content_sha256: sbuf.and_then(|b| b.content_sha256.clone()),
                            data_bytes: sbuf.map(|b| b.byte_length).or(arg2),
                            data_preview: sbuf.and_then(|b| b.preview_text.clone()),
                            detail_json: json!({ "tid": tid, "syscall": sys, "fd": fd })
                                .to_string(),
                            evidence: base_ev,
                        });
                        continue;
                    } else {
                        okind
                    };
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "write",
                        object_kind: eff_kind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: sbuf.map(|b| b.buffer_id),
                        session_id: None,
                        content_sha256: sbuf.and_then(|b| b.content_sha256.clone()),
                        data_bytes: sbuf.map(|b| b.byte_length).or(arg2),
                        data_preview: sbuf.and_then(|b| b.preview_text.clone()),
                        detail_json: json!({ "tid": tid, "syscall": sys, "fd": fd }).to_string(),
                        evidence: base_ev,
                    });
                }
                "connect" => {
                    let ep = sockaddr_arg.unwrap_or_else(|| format!("fd:{}", arg0.unwrap_or(-1)));
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "connect",
                        object_kind: "endpoint",
                        object_id: ep.clone(),
                        object_label: ep,
                        object_pod_uid: None,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: "active_syscall:connect".to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: None,
                        detail_json: json!({ "tid": tid, "fd": arg0 }).to_string(),
                        evidence: base_ev,
                    });
                }
                "accept" | "accept4" => {
                    let ep =
                        sockaddr_arg.unwrap_or_else(|| format!("listen_fd:{}", arg0.unwrap_or(-1)));
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "accept",
                        object_kind: "endpoint",
                        object_id: ep.clone(),
                        object_label: ep,
                        object_pod_uid: None,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: None,
                        detail_json: json!({ "tid": tid, "fd": arg0 }).to_string(),
                        evidence: base_ev,
                    });
                }
                "sendto" | "sendmsg" | "sendmmsg" => {
                    let fd = arg0.unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid) = resolve_fd_target(fd);
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "send",
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: sbuf.map(|b| b.buffer_id),
                        session_id: None,
                        content_sha256: sbuf.and_then(|b| b.content_sha256.clone()),
                        data_bytes: sbuf.map(|b| b.byte_length).or(arg2),
                        data_preview: sbuf.and_then(|b| b.preview_text.clone()),
                        detail_json: json!({ "tid": tid, "syscall": sys, "fd": fd }).to_string(),
                        evidence: base_ev,
                    });
                }
                "recvfrom" | "recvmsg" | "recvmmsg" => {
                    let fd = arg0.unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid) = resolve_fd_target(fd);
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "receive",
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: sbuf.map(|b| b.buffer_id),
                        session_id: None,
                        content_sha256: sbuf.and_then(|b| b.content_sha256.clone()),
                        data_bytes: sbuf.map(|b| b.byte_length).or(arg2),
                        data_preview: sbuf.and_then(|b| b.preview_text.clone()),
                        detail_json: json!({ "tid": tid, "syscall": sys, "fd": fd }).to_string(),
                        evidence: base_ev,
                    });
                }
                "ptrace" | "process_vm_readv" | "process_vm_writev" => {
                    let target_pid = if sys == "ptrace" { arg1 } else { arg0 }.unwrap_or(-1);
                    let (oid, olbl, opod) = if let Some(tp) = resolve_pid(&nid, target_pid) {
                        (tp.process_key.clone(), tp.label(), tp.pod_uid.clone())
                    } else {
                        (
                            format!("pid:{target_pid}"),
                            format!("pid={target_pid}"),
                            None,
                        )
                    };
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "trace",
                        object_kind: "process",
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("{sys}(target_pid={target_pid})")),
                        detail_json:
                            json!({ "tid": tid, "syscall": sys, "target_pid": target_pid })
                                .to_string(),
                        evidence: base_ev,
                    });
                }
                "setuid" | "setgid" | "setreuid" | "setregid" | "setresuid" | "setresgid"
                | "setfsuid" | "setfsgid" | "capset" => {
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "change_identity",
                        object_kind: "process",
                        object_id: pm.process_key.clone(),
                        object_label: pm.label(),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("{sys}(arg0={:?})", arg0)),
                        detail_json: json!({ "tid": tid, "syscall": sys, "arg0": arg0 })
                            .to_string(),
                        evidence: base_ev,
                    });
                }
                "setns" | "unshare" => {
                    let ns_obj = format!("{sys}:arg0={:?}:arg1={:?}", arg0, arg1);
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "enter",
                        object_kind: "namespace",
                        object_id: ns_obj.clone(),
                        object_label: ns_obj,
                        object_pod_uid: None,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: None,
                        detail_json:
                            json!({ "tid": tid, "syscall": sys, "arg0": arg0, "arg1": arg1 })
                                .to_string(),
                        evidence: base_ev,
                    });
                }
                "unlink" | "unlinkat" | "rmdir" => {
                    let target = path_arg.unwrap_or_else(|| "unknown".to_string());
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "delete",
                        object_kind: "file",
                        object_id: target.clone(),
                        object_label: target,
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis: format!("active_syscall:{sys}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: None,
                        detail_json: json!({ "tid": tid, "syscall": sys }).to_string(),
                        evidence: base_ev,
                    });
                }
                _ => {}
            }
        }
    }

    // =========================================================================
    // 3. LOAD (executable file-backed VMAs & ELF file mappings != exe_path)
    // =========================================================================
    {
        let mut seen_load: HashSet<(String, String, String)> = HashSet::new();
        let mut s = db.prepare(
            "SELECT node_id, process_key, start_va_be, end_va_be, perms, path, unlinked
             FROM vmas
             WHERE is_exec = 1 AND is_anonymous = 0 AND path IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            let sva: Vec<u8> = r.get(2)?;
            let eva: Vec<u8> = r.get(3)?;
            let perms: String = r.get(4)?;
            let path: String = r.get(5)?;
            let unlinked = r.get::<_, i64>(6)? != 0;
            if is_pseudo_vma_path(&path) {
                continue;
            }
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            if pm.exe_path.as_deref() == Some(path.as_str()) {
                continue;
            }
            if !seen_load.insert((nid.clone(), pk.clone(), path.clone())) {
                continue;
            }
            let (ord_ns, tbasis) = pm.order_time();
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "load",
                object_kind: "library",
                object_id: path.clone(),
                object_label: path.clone(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "retained",
                certainty: "observed",
                basis: "exec_file_vma".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: None,
                detail_json: json!({
                    "start_va": blob_to_hex(&sva),
                    "end_va": blob_to_hex(&eva),
                    "perms": perms,
                    "unlinked": unlinked,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "vmas",
                    source_key: format!("{pk}:{}", blob_to_hex(&sva).unwrap_or_default()),
                    node_id: nid,
                    input_id: Some("lime:primary".to_string()),
                    address_be: Some(sva),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }
    }

    // =========================================================================
    // 4, 5, 6. READ / WRITE / OPEN (from `open_files`, closed Go os.File,
    //          pipe/stdio/tty `data_buffers`, and writable `drift_files`)
    // =========================================================================
    let mut written_drift_paths: HashSet<(String, String, String)> = HashSet::new();
    let mut seen_deleted_paths: HashSet<(String, String)> = HashSet::new();

    for (nid, of) in &open_files {
        let Some(&pidx) = proc_by_key.get(&(nid.clone(), of.process_key.clone())) else {
            continue;
        };
        let pm = &procs[pidx];
        let (ord_ns, tbasis) = pm.order_time();
        let fb = file_blob_by_path.get(&(nid.clone(), of.path.clone()));

        if of.unlinked
            && !is_noise_open_path(&of.path)
            && seen_deleted_paths.insert((nid.clone(), of.path.clone()))
        {
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "unknown",
                subject_id: "unknown".to_string(),
                subject_label: "unknown".to_string(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "delete",
                object_kind: "file",
                object_id: of.path.clone(),
                object_label: format!("{} (deleted)", of.path),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "residual",
                certainty: "observed",
                basis: "unlinked_open_file".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                data_bytes: fb.map(|f| f.byte_length),
                data_preview: fb.and_then(|f| f.preview_text.clone()),
                detail_json: json!({
                    "held_by_process_key": pm.process_key,
                    "held_by_pid": pm.host_pid,
                    "fd": of.fd,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "open_files",
                    source_key: format!("{}:{}", of.process_key, of.fd),
                    node_id: nid.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: of.file_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }

        if of.sk_addr.is_some() || of.pipe_addr.is_some() || is_noise_open_path(&of.path) {
            continue;
        }
        let obj_kind = if is_tty_path(&of.path) { "tty" } else { "file" };
        let mode = of.f_mode.unwrap_or(0);
        let pos = of.f_pos.unwrap_or(0);
        let mut ev = vec![EvidenceItem {
            source_table: "open_files",
            source_key: format!("{}:{}", of.process_key, of.fd),
            node_id: nid.clone(),
            input_id: Some("lime:primary".to_string()),
            address_be: of.file_addr_be.clone(),
            file_offset: None,
            byte_length: None,
        }];
        if let Some(f) = fb {
            ev.push(EvidenceItem {
                source_table: f.source_table,
                source_key: f.source_key.clone(),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: f.phys_addr_be.clone(),
                file_offset: f.source_file_offset,
                byte_length: Some(f.byte_length),
            });
        }

        let mut emitted_rw = false;
        if pos > 0 && (mode & 0x2) != 0 {
            emitted_rw = true;
            read_or_write_fds.insert((nid.clone(), of.process_key.clone(), of.fd));
            written_drift_paths.insert((nid.clone(), of.process_key.clone(), of.path.clone()));
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "write",
                object_kind: obj_kind,
                object_id: of.path.clone(),
                object_label: of.path.clone(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "retained",
                certainty: "derived",
                basis: "open_file_fmode_write_fpos_gt_0".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                data_bytes: Some(fb.map(|f| f.byte_length.max(pos)).unwrap_or(pos)),
                data_preview: fb.and_then(|f| f.preview_text.clone()),
                detail_json:
                    json!({ "fd": of.fd, "f_pos": pos, "f_mode": mode, "unlinked": of.unlinked })
                        .to_string(),
                evidence: ev.clone(),
            });
        }
        if pos > 0 && (mode & 0x1) != 0 {
            emitted_rw = true;
            read_or_write_fds.insert((nid.clone(), of.process_key.clone(), of.fd));
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "read",
                object_kind: obj_kind,
                object_id: of.path.clone(),
                object_label: of.path.clone(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "retained",
                certainty: "derived",
                basis: "open_file_fmode_read_fpos_gt_0".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                data_bytes: Some(fb.map(|f| f.byte_length.max(pos)).unwrap_or(pos)),
                data_preview: fb.and_then(|f| f.preview_text.clone()),
                detail_json:
                    json!({ "fd": of.fd, "f_pos": pos, "f_mode": mode, "unlinked": of.unlinked })
                        .to_string(),
                evidence: ev.clone(),
            });
        }
        if !emitted_rw && !read_or_write_fds.contains(&(nid.clone(), of.process_key.clone(), of.fd))
        {
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "open",
                object_kind: obj_kind,
                object_id: of.path.clone(),
                object_label: of.path.clone(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "retained",
                certainty: "observed",
                basis: "open_file_descriptor".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                data_bytes: fb.map(|f| f.byte_length),
                data_preview: fb.and_then(|f| f.preview_text.clone()),
                detail_json: json!({ "fd": of.fd, "f_pos": of.f_pos, "f_mode": of.f_mode })
                    .to_string(),
                evidence: ev,
            });
        }
    }

    // Closed Go `os.File` handles (Sysfd == -1) -> residual `open`
    {
        let mut s = db.prepare(
            "SELECT node_id, target_id, object_id, addr_be, fields_json
             FROM runtime_objects
             WHERE (type_name LIKE '%os.File%' OR type_name LIKE '%os.file%')
               AND fields_json IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let oid: String = r.get(2)?;
            let addr_be: Option<Vec<u8>> = r.get(3)?;
            let fjson: String = r.get(4)?;
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let Ok(val) = serde_json::from_str::<Value>(&fjson) else {
                continue;
            };
            let sysfd = val
                .pointer("/fields/file/fields/pfd/fields/Sysfd")
                .or_else(|| val.pointer("/fields/pfd/fields/Sysfd"))
                .or_else(|| val.get("Sysfd"))
                .and_then(Value::as_i64);
            let name = val
                .pointer("/fields/file/fields/name")
                .or_else(|| val.pointer("/fields/name"))
                .or_else(|| val.get("name"))
                .and_then(Value::as_str)
                .filter(|p| !is_noise_open_path(p));
            if sysfd == Some(-1) {
                if let Some(path) = name {
                    emitted.push(ActivitySpec {
                        node_id: nid.clone(),
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "open",
                        object_kind: "file",
                        object_id: path.to_string(),
                        object_label: format!("{path} (closed fd)"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "residual",
                        certainty: "observed",
                        basis: "closed_go_os_file_handle".to_string(),
                        order_ns: node_capture_ns.get(&nid).copied().flatten(),
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("Sysfd=-1 name={path}")),
                        detail_json: json!({ "object_id": oid, "sysfd": -1 }).to_string(),
                        evidence: vec![EvidenceItem {
                            source_table: "runtime_objects",
                            source_key: format!("{tid}:{oid}"),
                            node_id: nid,
                            input_id: Some(format!("core:{tid}")),
                            address_be: addr_be,
                            file_offset: None,
                            byte_length: None,
                        }],
                    });
                }
            }
        }
    }

    // Writable container drift files -> `write` (and unlinked drift files -> `delete`)
    {
        let mut s = db.prepare(
            "SELECT drift_id, node_id, pod_uid, process_key, drift_kind, path,
                    recovered_bytes, unlinked, COALESCE(decrypted_sha256, content_sha256), preview_text
             FROM drift_files",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let did: String = r.get(0)?;
            let nid: String = r.get(1)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
            let pk_opt: Option<String> = r.get(3)?;
            let dk: String = r.get(4)?;
            let path: String = r.get(5)?;
            let rec_b: i64 = r.get(6)?;
            let unlinked = r.get::<_, i64>(7)? != 0;
            let sha: Option<Vec<u8>> = r.get(8)?;
            let prev: Option<String> = r.get(9)?;
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();

            if let Some(ref pk) = pk_opt {
                if matches!(
                    dk.as_str(),
                    "writable_container_artifact" | "memfd_fileless"
                ) && !written_drift_paths.contains(&(nid.clone(), pk.clone(), path.clone()))
                {
                    if let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) {
                        let pm = &procs[pidx];
                        written_drift_paths.insert((nid.clone(), pk.clone(), path.clone()));
                        emitted.push(ActivitySpec {
                            node_id: nid.clone(),
                            dst_node_id: None,
                            subject_kind: "process",
                            subject_id: pm.process_key.clone(),
                            subject_label: pm.label(),
                            subject_pod_uid: pm.pod_uid.clone().or_else(|| puid.clone()),
                            verb: "write",
                            object_kind: "file",
                            object_id: path.clone(),
                            object_label: path.clone(),
                            object_pod_uid: puid.clone(),
                            temporal_state: if unlinked { "residual" } else { "retained" },
                            certainty: "derived",
                            basis: format!("container_drift:{dk}"),
                            order_ns: cap_ns,
                            time_basis: Some("capture_started_ns"),
                            data_buffer_id: None,
                            session_id: None,
                            content_sha256: sha.clone(),
                            data_bytes: (rec_b > 0).then_some(rec_b),
                            data_preview: prev.clone(),
                            detail_json:
                                json!({ "drift_id": did, "drift_kind": dk, "unlinked": unlinked })
                                    .to_string(),
                            evidence: vec![EvidenceItem {
                                source_table: "drift_files",
                                source_key: did.clone(),
                                node_id: nid.clone(),
                                input_id: Some("lime:primary".to_string()),
                                address_be: None,
                                file_offset: None,
                                byte_length: Some(rec_b),
                            }],
                        });
                    }
                }
            }

            if unlinked && seen_deleted_paths.insert((nid.clone(), path.clone())) {
                emitted.push(ActivitySpec {
                    node_id: nid.clone(),
                    dst_node_id: None,
                    subject_kind: "unknown",
                    subject_id: "unknown".to_string(),
                    subject_label: "unknown".to_string(),
                    subject_pod_uid: puid.clone(),
                    verb: "delete",
                    object_kind: "file",
                    object_id: path.clone(),
                    object_label: format!("{path} (deleted)"),
                    object_pod_uid: puid,
                    temporal_state: "residual",
                    certainty: "observed",
                    basis: format!("unlinked_drift_file:{dk}"),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: sha,
                    data_bytes: (rec_b > 0).then_some(rec_b),
                    data_preview: prev,
                    detail_json: json!({ "drift_id": did, "drift_kind": dk }).to_string(),
                    evidence: vec![EvidenceItem {
                        source_table: "drift_files",
                        source_key: did,
                        node_id: nid,
                        input_id: Some("lime:primary".to_string()),
                        address_be: None,
                        file_offset: None,
                        byte_length: Some(rec_b),
                    }],
                });
            }
        }
    }

    // Unlinked files in `files` not already emitted as `delete`
    {
        let mut s = db.prepare(
            "SELECT f.node_id, f.file_id, f.path, f.inode_addr_be, f.cached_bytes,
                    fe.content_sha256, fe.source_file_offset, fe.phys_addr_be
             FROM files f
             LEFT JOIN file_extents fe
               ON fe.node_id = f.node_id AND fe.file_id = f.file_id AND fe.file_offset = 0
             WHERE f.unlinked = 1",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let fid: String = r.get(1)?;
            let path: String = r.get(2)?;
            if is_noise_open_path(&path) || !seen_deleted_paths.insert((nid.clone(), path.clone()))
            {
                continue;
            }
            let ino_be: Option<Vec<u8>> = r.get(3)?;
            let cached_b: i64 = r.get(4)?;
            let sha: Option<Vec<u8>> = r.get(5)?;
            let soff: Option<i64> = r.get(6)?;
            let paddr: Option<Vec<u8>> = r.get(7)?;
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "unknown",
                subject_id: "unknown".to_string(),
                subject_label: "unknown".to_string(),
                subject_pod_uid: None,
                verb: "delete",
                object_kind: "file",
                object_id: path.clone(),
                object_label: format!("{path} (deleted)"),
                object_pod_uid: None,
                temporal_state: "residual",
                certainty: "observed",
                basis: "unlinked_file_in_page_cache".to_string(),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: sha,
                data_bytes: (cached_b > 0).then_some(cached_b),
                data_preview: None,
                detail_json: json!({ "file_id": fid }).to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "files",
                    source_key: fid,
                    node_id: nid,
                    input_id: Some("lime:primary".to_string()),
                    address_be: paddr.or(ino_be),
                    file_offset: soff,
                    byte_length: Some(cached_b),
                }],
            });
        }
    }

    // Pipe, stdio, TTY, and socket `data_buffers` -> `read`, `write`, `send`, `receive`
    {
        let mut s = db.prepare(
            "SELECT buffer_id, node_id, buffer_kind, direction, temporal_state, process_key, fd,
                    sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be,
                    buffer_va_be, phys_addr_be, source_file_offset, byte_length,
                    content_sha256, preview_text
             FROM data_buffers
             WHERE buffer_kind != 'syscall_buf'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let bid: i64 = r.get(0)?;
            let nid: String = r.get(1)?;
            let bkind: String = r.get(2)?;
            let bdir: String = r.get(3)?;
            let tstate_str: String = r.get(4)?;
            let tstate: &'static str = match tstate_str.as_str() {
                "in_progress" => "in_progress",
                "residual" => "residual",
                _ => "retained",
            };
            let pk_opt: Option<String> = r.get(5)?;
            let fd_opt: Option<i64> = r.get(6)?;
            let sock_be: Option<Vec<u8>> = r.get(7)?;
            let peer_be: Option<Vec<u8>> = r.get(8)?;
            let pipe_be: Option<Vec<u8>> = r.get(9)?;
            let skb_be: Option<Vec<u8>> = r.get(10)?;
            let buf_va: Option<Vec<u8>> = r.get(11)?;
            let phys_be: Option<Vec<u8>> = r.get(12)?;
            let soff: Option<i64> = r.get(13)?;
            let blen: i64 = r.get(14)?;
            let sha: Option<Vec<u8>> = r.get(15)?;
            let prev: Option<String> = r.get(16)?;
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();
            let buf_ev = vec![EvidenceItem {
                source_table: "data_buffers",
                source_key: bid.to_string(),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: phys_be.or(skb_be).or(buf_va),
                file_offset: soff,
                byte_length: Some(blen),
            }];

            match bkind.as_str() {
                "pipe_unread" | "pipe_residual" => {
                    let Some(pa) = pipe_be.as_deref().and_then(blob_to_addr) else {
                        continue;
                    };
                    let pipe_id = format!("pipe:{pa:#x}");
                    if bkind == "pipe_unread" {
                        if let Some(writers) = pipe_writers.get(&(nid.clone(), pa)) {
                            for (wpk, wfd) in writers {
                                if let Some(&pidx) = proc_by_key.get(&(nid.clone(), wpk.clone())) {
                                    let pm = &procs[pidx];
                                    emitted.push(ActivitySpec {
                                        node_id: nid.clone(),
                                        dst_node_id: None,
                                        subject_kind: "process",
                                        subject_id: pm.process_key.clone(),
                                        subject_label: pm.label(),
                                        subject_pod_uid: pm.pod_uid.clone(),
                                        verb: "write",
                                        object_kind: "pipe",
                                        object_id: pipe_id.clone(),
                                        object_label: pipe_id.clone(),
                                        object_pod_uid: pm.pod_uid.clone(),
                                        temporal_state: "in_progress",
                                        certainty: "observed",
                                        basis: "pipe_unread_ring_buffer".to_string(),
                                        order_ns: cap_ns,
                                        time_basis: Some("capture_started_ns"),
                                        data_buffer_id: Some(bid),
                                        session_id: None,
                                        content_sha256: sha.clone(),
                                        data_bytes: Some(blen),
                                        data_preview: prev.clone(),
                                        detail_json: json!({ "fd": wfd, "pipe_inode_addr": format!("{pa:#x}") }).to_string(),
                                        evidence: buf_ev.clone(),
                                    });
                                }
                            }
                        }
                    } else if let Some(readers) = pipe_readers.get(&(nid.clone(), pa)) {
                        for (rpk, rfd) in readers {
                            if let Some(&pidx) = proc_by_key.get(&(nid.clone(), rpk.clone())) {
                                let pm = &procs[pidx];
                                emitted.push(ActivitySpec {
                                    node_id: nid.clone(),
                                    dst_node_id: None,
                                    subject_kind: "process",
                                    subject_id: pm.process_key.clone(),
                                    subject_label: pm.label(),
                                    subject_pod_uid: pm.pod_uid.clone(),
                                    verb: "read",
                                    object_kind: "pipe",
                                    object_id: pipe_id.clone(),
                                    object_label: pipe_id.clone(),
                                    object_pod_uid: pm.pod_uid.clone(),
                                    temporal_state: "residual",
                                    certainty: "observed",
                                    basis: "pipe_residual_ring_buffer".to_string(),
                                    order_ns: cap_ns,
                                    time_basis: Some("capture_started_ns"),
                                    data_buffer_id: Some(bid),
                                    session_id: None,
                                    content_sha256: sha.clone(),
                                    data_bytes: Some(blen),
                                    data_preview: prev.clone(),
                                    detail_json:
                                        json!({ "fd": rfd, "pipe_inode_addr": format!("{pa:#x}") })
                                            .to_string(),
                                    evidence: buf_ev.clone(),
                                });
                            }
                        }
                    }
                }
                "stdio_buf" => {
                    let Some(ref pk) = pk_opt else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                        continue;
                    };
                    let pm = &procs[pidx];
                    let verb = if bdir == "write" { "write" } else { "read" };
                    let (okind, oid, olbl) = if let Some(fd) = fd_opt {
                        if let Some(&of_idx) =
                            open_file_by_key_fd.get(&(nid.clone(), pk.clone(), fd))
                        {
                            let of = &open_files[of_idx].1;
                            if of.pipe_addr.is_some() {
                                ("pipe", of.path.clone(), of.path.clone())
                            } else if is_tty_path(&of.path) {
                                ("tty", of.path.clone(), of.path.clone())
                            } else if of.sk_addr.is_some() {
                                ("socket", of.path.clone(), of.path.clone())
                            } else {
                                ("file", of.path.clone(), of.path.clone())
                            }
                        } else {
                            ("file", format!("fd:{fd}"), format!("fd:{fd}"))
                        }
                    } else {
                        (
                            "file",
                            format!("stdio_buf:{bid}"),
                            format!("stdio_buf:{bid}"),
                        )
                    };
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("userspace_stdio_buffer:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: json!({ "fd": fd_opt }).to_string(),
                        evidence: buf_ev,
                    });
                }
                "tty_buf" => {
                    let Some(ref pk) = pk_opt else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                        continue;
                    };
                    let pm = &procs[pidx];
                    let verb = if bdir == "write" { "write" } else { "read" };
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: "tty",
                        object_id: format!("tty_buf:{bid}"),
                        object_label: format!("tty (buf={bid})"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("kernel_tty_buffer:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: json!({ "buffer_id": bid }).to_string(),
                        evidence: buf_ev,
                    });
                }
                "socket_skb" | "control_socket" => {
                    let Some(sa) = sock_be.as_deref().and_then(blob_to_addr) else {
                        continue;
                    };
                    let Some(&sidx) = sock_by_node_addr.get(&(nid.clone(), sa)) else {
                        continue;
                    };
                    let sk = &sockets[sidx];
                    let owner_pk = pk_opt
                        .as_deref()
                        .or_else(|| sk.owners.first().map(|o| o.0.as_str()));
                    let Some(opk) = owner_pk else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), opk.to_string())) else {
                        continue;
                    };
                    let pm = &procs[pidx];

                    let is_send = matches!(bdir.as_str(), "send" | "retransmit" | "peer_receive");
                    let verb = if is_send { "send" } else { "receive" };
                    if is_send {
                        send_covered_socks.insert((nid.clone(), pm.process_key.clone(), sa));
                    } else {
                        recv_covered_socks.insert((nid.clone(), pm.process_key.clone(), sa));
                    }

                    // For `peer_receive`, target peer explicitly via `peer_sk_addr_be` if set
                    let (okind, oid, olbl, opod, dnid) = if bdir == "peer_receive" {
                        if let Some(pa) = peer_be.as_deref().and_then(blob_to_addr) {
                            if let Some(&peer_sidx) = sock_by_node_addr.get(&(nid.clone(), pa)) {
                                let psk = &sockets[peer_sidx];
                                if let Some((ppk, _, ppod)) = psk.owners.first() {
                                    if let Some(&ppidx) =
                                        proc_by_key.get(&(nid.clone(), ppk.clone()))
                                    {
                                        let ppm = &procs[ppidx];
                                        (
                                            "process",
                                            ppm.process_key.clone(),
                                            ppm.label(),
                                            ppm.pod_uid.clone().or_else(|| ppod.clone()),
                                            Some(ppm.node_id.clone()),
                                        )
                                    } else {
                                        resolve_sock_peer(sk)
                                    }
                                } else {
                                    resolve_sock_peer(sk)
                                }
                            } else {
                                resolve_sock_peer(sk)
                            }
                        } else {
                            resolve_sock_peer(sk)
                        }
                    } else {
                        resolve_sock_peer(sk)
                    };

                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("{bkind}:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: json!({
                            "sock_address": format!("{sa:#x}"),
                            "direction": bdir,
                        })
                        .to_string(),
                        evidence: buf_ev,
                    });
                }
                _ => {}
            }
        }
    }

    // =========================================================================
    // 7, 8, 9, 10, 11. LISTEN, CONNECT, ACCEPT, SEND, RECEIVE
    //                  (from `peer_relations`, `sockets`, and `sessions`)
    // =========================================================================

    // Peer relations (cross-node & intra-node) -> `connect`
    {
        let mut s = db.prepare(
            "SELECT relation_id, relation_kind, tier, src_node_id, src_pod_uid, src_process_key,
                    src_pid, src_endpoint, dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key,
                    dst_pid, dst_endpoint, service_vip, protocol, state, confidence
             FROM peer_relations",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let rid: String = r.get(0)?;
            let rkind: String = r.get(1)?;
            let tier: String = r.get(2)?;
            let snid: String = r.get(3)?;
            let spuid = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref());
            let spk_opt: Option<String> = r.get(5)?;
            let spid: Option<i64> = r.get(6)?;
            let sep: String = r.get(7)?;
            let dnid: String = r.get(8)?;
            let dpuid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
            let dpname: Option<String> = r.get(10)?;
            let dpk_opt: Option<String> = r.get(11)?;
            let dpid: Option<i64> = r.get(12)?;
            let dep: String = r.get(13)?;
            let vip: Option<String> = r.get(14)?;
            let proto: String = r.get(15)?;
            let state: Option<String> = r.get(16)?;

            let src_proc = spk_opt
                .as_deref()
                .and_then(|pk| proc_by_key.get(&(snid.clone(), pk.to_string())))
                .map(|&i| &procs[i])
                .or_else(|| spid.and_then(|p| resolve_pid(&snid, p)));
            let Some(spm) = src_proc else { continue };

            let dst_proc = dpk_opt
                .as_deref()
                .and_then(|pk| proc_by_key.get(&(dnid.clone(), pk.to_string())))
                .map(|&i| &procs[i])
                .or_else(|| dpid.and_then(|p| resolve_pid(&dnid, p)));

            let (okind, oid, olbl) = if let Some(dpm) = dst_proc {
                ("process", dpm.process_key.clone(), dpm.label())
            } else if let Some(ref du) = dpuid {
                let name = dpname
                    .as_deref()
                    .or_else(|| pod_name_by_uid.get(du).map(String::as_str))
                    .unwrap_or(du.as_str());
                ("pod", du.clone(), format!("pod:{name} ({dep})"))
            } else {
                ("endpoint", dep.clone(), dep.clone())
            };

            let tstate = if state.as_deref() == Some("SYN_SENT") {
                "in_progress"
            } else if rkind.contains("timewait")
                || state
                    .as_deref()
                    .is_some_and(|st| is_residual_tcp_state(st, false))
            {
                "residual"
            } else {
                "retained"
            };
            peer_rel_covered.insert((snid.clone(), spm.process_key.clone(), dep.clone()));
            emitted.push(ActivitySpec {
                node_id: snid.clone(),
                dst_node_id: Some(dnid.clone()),
                subject_kind: "process",
                subject_id: spm.process_key.clone(),
                subject_label: spm.label(),
                subject_pod_uid: spm.pod_uid.clone().or(spuid),
                verb: "connect",
                object_kind: okind,
                object_id: oid,
                object_label: olbl,
                object_pod_uid: dpuid,
                temporal_state: tstate,
                certainty: if rkind == "conntrack_only" {
                    "derived"
                } else {
                    "observed"
                },
                basis: format!("peer_relation:{rkind}:{tier}"),
                order_ns: node_capture_ns.get(&snid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: Some(match vip {
                    Some(ref v) => format!("{sep} -> {dep} (vip={v})"),
                    None => format!("{sep} -> {dep}"),
                }),
                detail_json: json!({
                    "relation_id": rid,
                    "protocol": proto,
                    "src_endpoint": sep,
                    "dst_endpoint": dep,
                    "service_vip": vip,
                    "state": state,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "peer_relations",
                    source_key: rid,
                    node_id: snid,
                    input_id: Some("lime:primary".to_string()),
                    address_be: None,
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }
    }

    // Sessions -> `send` / `receive` (decrypted TLS/AEAD, HTTP/1, HTTP/2, gRPC, K8s API, CRI, DB, SSH)
    {
        let mut s = db.prepare(
            "SELECT session_id, node_id, process_key, pod_uid, source_kind, protocol, direction,
                    temporal_state, sock_addr_be, local_endpoint, remote_endpoint, method,
                    host_header, path_or_uri, status_code, decrypted, byte_length,
                    content_sha256, preview_text
             FROM sessions
             WHERE process_key IS NOT NULL
               AND protocol NOT IN ('stdio_buffer', 'bufio')",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            let nid: String = r.get(1)?;
            let pk: String = r.get(2)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref());
            let skind: String = r.get(4)?;
            let proto: String = r.get(5)?;
            let dir: String = r.get(6)?;
            let tstate_s: String = r.get(7)?;
            let tstate: &'static str = match tstate_s.as_str() {
                "in_progress" => "in_progress",
                "residual" => "residual",
                _ => "retained",
            };
            let sock_be: Option<Vec<u8>> = r.get(8)?;
            let local_ep: Option<String> = r.get(9)?;
            let remote_ep: Option<String> = r.get(10)?;
            let method: Option<String> = r.get(11)?;
            let host_hdr: Option<String> = r.get(12)?;
            let path_uri: Option<String> = r.get(13)?;
            let status_code: Option<i64> = r.get(14)?;
            let decrypted = r.get::<_, i64>(15)? != 0;
            let blen: i64 = r.get(16)?;
            let sha: Option<Vec<u8>> = r.get(17)?;
            let prev: Option<String> = r.get(18)?;
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];

            let is_send = matches!(
                dir.as_str(),
                "outbound" | "request" | "client" | "cross_node" | "write" | "send"
            );
            let verb = if is_send { "send" } else { "receive" };

            let sock_opt = sock_be.as_deref().and_then(blob_to_addr).and_then(|sa| {
                sock_by_node_addr
                    .get(&(nid.clone(), sa))
                    .map(|&i| &sockets[i])
            });
            if let Some(sk) = sock_opt {
                if is_send {
                    send_covered_socks.insert((nid.clone(), pk.clone(), sk.sock_addr));
                } else {
                    recv_covered_socks.insert((nid.clone(), pk.clone(), sk.sock_addr));
                }
            }

            let (okind, oid, olbl, opod, dnid) = if let Some(sk) = sock_opt {
                resolve_sock_peer(sk)
            } else if let Some(ref rep) = remote_ep {
                let (rip, _) = parse_endpoint_ip_port(rep);
                if let Some((pnid, p_uid, p_name)) = rip.and_then(|ip| pod_by_ip.get(&ip)) {
                    let lbl = p_name
                        .as_deref()
                        .map(|n| format!("pod:{n} ({rep})"))
                        .unwrap_or_else(|| format!("pod:{p_uid} ({rep})"));
                    (
                        "pod",
                        p_uid.clone(),
                        lbl,
                        Some(p_uid.clone()),
                        Some(pnid.clone()),
                    )
                } else {
                    ("endpoint", rep.clone(), rep.clone(), None, None)
                }
            } else if let Some(ref h) = host_hdr {
                ("endpoint", h.clone(), h.clone(), None, None)
            } else {
                let fallback = local_ep.clone().unwrap_or_else(|| format!("{proto}:{sid}"));
                ("endpoint", fallback.clone(), fallback, None, None)
            };

            let summary_preview = prev.or_else(|| {
                let m = method.as_deref().unwrap_or(proto.as_str());
                let u = path_uri.as_deref().unwrap_or("");
                Some(format!("{m} {u}").trim().to_string())
            });
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: dnid,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone().or(puid),
                verb,
                object_kind: okind,
                object_id: oid,
                object_label: olbl,
                object_pod_uid: opod,
                temporal_state: tstate,
                certainty: if decrypted || sock_opt.is_some() {
                    "observed"
                } else {
                    "derived"
                },
                basis: format!("session:{proto}:{skind}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: Some(sid.clone()),
                content_sha256: sha,
                data_bytes: (blen > 0).then_some(blen),
                data_preview: summary_preview,
                detail_json: json!({
                    "protocol": proto,
                    "source_kind": skind,
                    "decrypted": decrypted,
                    "method": method,
                    "host_header": host_hdr,
                    "path_or_uri": path_uri,
                    "status_code": status_code,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "sessions",
                    source_key: sid,
                    node_id: nid,
                    input_id: Some("lime:primary".to_string()),
                    address_be: sock_be,
                    file_offset: None,
                    byte_length: Some(blen),
                }],
            });
        }
    }

    // Sockets -> `listen`, `accept`, `connect`, plus TCP counter fallback for `send`/`receive`
    for sk in &sockets {
        let cap_ns = node_capture_ns.get(&sk.node_id).copied().flatten();
        for (opk, ofd, _opod) in &sk.owners {
            let Some(&pidx) = proc_by_key.get(&(sk.node_id.clone(), opk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let sk_ev = vec![EvidenceItem {
                source_table: "sockets",
                source_key: format!("{:#x}", sk.sock_addr),
                node_id: sk.node_id.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: Some(sk.sock_be.clone()),
                file_offset: None,
                byte_length: None,
            }];

            if sk.state == "LISTEN" {
                let ep = sk.local_label();
                emitted.push(ActivitySpec {
                    node_id: sk.node_id.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: pm.process_key.clone(),
                    subject_label: pm.label(),
                    subject_pod_uid: pm.pod_uid.clone(),
                    verb: "listen",
                    object_kind: "endpoint",
                    object_id: ep.clone(),
                    object_label: ep,
                    object_pod_uid: pm.pod_uid.clone(),
                    temporal_state: "retained",
                    certainty: "observed",
                    basis: "kernel_listen_socket".to_string(),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: None,
                    data_preview: None,
                    detail_json: json!({ "fd": ofd, "protocol": sk.protocol, "sock_address": format!("{:#x}", sk.sock_addr) }).to_string(),
                    evidence: sk_ev,
                });
                continue;
            }

            let has_remote = sk.peer_sk_addr.is_some()
                || (sk.dst_ip.is_some() && sk.dst_port.is_some_and(|p| p > 0));
            if !has_remote {
                continue;
            }

            let is_unix = sk.protocol.eq_ignore_ascii_case("unix");
            let is_server_side = if is_unix {
                sk.unix_path.as_deref().is_some_and(|u| !u.is_empty())
            } else {
                matches!(sk.state.as_str(), "SYN_RECV" | "NEW_SYN_RECV")
                    || sk.src_port.is_some_and(|sp| {
                        listen_ports.contains(&(
                            sk.node_id.clone(),
                            sk.netns_inum,
                            sk.protocol.to_ascii_lowercase(),
                            sp,
                        ))
                    })
            };

            let (okind, oid, olbl, opod, dnid) = resolve_sock_peer(sk);
            let sock_tstate =
                if matches!(sk.state.as_str(), "SYN_SENT" | "SYN_RECV" | "NEW_SYN_RECV") {
                    "in_progress"
                } else if is_residual_tcp_state(&sk.state, sk.is_timewait) {
                    "residual"
                } else {
                    "retained"
                };

            if is_server_side {
                emitted.push(ActivitySpec {
                    node_id: sk.node_id.clone(),
                    dst_node_id: dnid.clone(),
                    subject_kind: "process",
                    subject_id: pm.process_key.clone(),
                    subject_label: pm.label(),
                    subject_pod_uid: pm.pod_uid.clone(),
                    verb: "accept",
                    object_kind: okind,
                    object_id: oid.clone(),
                    object_label: olbl.clone(),
                    object_pod_uid: opod.clone(),
                    temporal_state: sock_tstate,
                    certainty: "observed",
                    basis: if is_unix { "unix_bound_peer_socket" } else { "tcp_server_socket_matches_listener" }.to_string(),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: None,
                    data_preview: Some(format!("{} <- {} [{}]", sk.local_label(), sk.remote_label(), sk.state)),
                    detail_json: json!({ "fd": ofd, "state": sk.state, "sock_address": format!("{:#x}", sk.sock_addr) }).to_string(),
                    evidence: sk_ev.clone(),
                });
            } else {
                let raw_dst_ep = sk
                    .dst_ip
                    .as_deref()
                    .zip(sk.dst_port)
                    .map(|(ip, p)| format!("{ip}:{p}"))
                    .unwrap_or_else(|| sk.remote_label());
                if !peer_rel_covered.contains(&(
                    sk.node_id.clone(),
                    pm.process_key.clone(),
                    raw_dst_ep,
                )) {
                    emitted.push(ActivitySpec {
                        node_id: sk.node_id.clone(),
                        dst_node_id: dnid.clone(),
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "connect",
                        object_kind: okind,
                        object_id: oid.clone(),
                        object_label: olbl.clone(),
                        object_pod_uid: opod.clone(),
                        temporal_state: sock_tstate,
                        certainty: "observed",
                        basis: if is_unix { "unix_client_peer_socket" } else { "kernel_client_socket" }.to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("{} -> {} [{}]", sk.local_label(), sk.remote_label(), sk.state)),
                        detail_json: json!({ "fd": ofd, "state": sk.state, "sock_address": format!("{:#x}", sk.sock_addr) }).to_string(),
                        evidence: sk_ev.clone(),
                    });
                }
            }

            // TCP cumulative byte counter fallbacks for `send` and `receive`
            if let Some(bs) = sk.bytes_sent.filter(|&v| v > 0) {
                if !send_covered_socks.contains(&(
                    sk.node_id.clone(),
                    pm.process_key.clone(),
                    sk.sock_addr,
                )) {
                    emitted.push(ActivitySpec {
                        node_id: sk.node_id.clone(),
                        dst_node_id: dnid.clone(),
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "send",
                        object_kind: okind,
                        object_id: oid.clone(),
                        object_label: olbl.clone(),
                        object_pod_uid: opod.clone(),
                        temporal_state: sock_tstate,
                        certainty: "observed",
                        basis: "tcp_sock_bytes_sent".to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: Some(bs),
                        data_preview: Some(format!("{bs} bytes sent (tcp_sock.bytes_sent)")),
                        detail_json: json!({ "sock_address": format!("{:#x}", sk.sock_addr), "bytes_sent": bs }).to_string(),
                        evidence: sk_ev.clone(),
                    });
                }
            }
            if let Some(br) = sk.bytes_received.filter(|&v| v > 0) {
                if !recv_covered_socks.contains(&(
                    sk.node_id.clone(),
                    pm.process_key.clone(),
                    sk.sock_addr,
                )) {
                    emitted.push(ActivitySpec {
                        node_id: sk.node_id.clone(),
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "receive",
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: sock_tstate,
                        certainty: "observed",
                        basis: "tcp_sock_bytes_received".to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: Some(br),
                        data_preview: Some(format!("{br} bytes received (tcp_sock.bytes_received)")),
                        detail_json: json!({ "sock_address": format!("{:#x}", sk.sock_addr), "bytes_received": br }).to_string(),
                        evidence: sk_ev,
                    });
                }
            }
        }
    }

    // =========================================================================
    // 12. ATTACH (BPF socket filters from `socket_filters`)
    // =========================================================================
    {
        let mut s = db.prepare(
            "SELECT sf.node_id, sf.sock_addr_be, sf.filter_index, sf.prog_addr_be,
                    sf.filter_kind, sf.insn_count, sf.summary, sf.content_sha256
             FROM socket_filters sf",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let sb: Vec<u8> = r.get(1)?;
            let fidx: i64 = r.get(2)?;
            let prog_be: Option<Vec<u8>> = r.get(3)?;
            let fkind: String = r.get(4)?;
            let insns: i64 = r.get(5)?;
            let summary: Option<String> = r.get(6)?;
            let sha: Option<Vec<u8>> = r.get(7)?;
            let Some(sa) = blob_to_addr(&sb) else {
                continue;
            };
            let Some(&sidx) = sock_by_node_addr.get(&(nid.clone(), sa)) else {
                continue;
            };
            let sk = &sockets[sidx];
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();
            let sock_label = format!("sock:{sa:#x} ({})", sk.local_label());
            if sk.owners.is_empty() {
                emitted.push(ActivitySpec {
                    node_id: nid.clone(),
                    dst_node_id: None,
                    subject_kind: "unknown",
                    subject_id: "unknown".to_string(),
                    subject_label: "unknown".to_string(),
                    subject_pod_uid: None,
                    verb: "attach",
                    object_kind: "socket",
                    object_id: format!("sock:{sa:#x}"),
                    object_label: sock_label,
                    object_pod_uid: None,
                    temporal_state: "retained",
                    certainty: "observed",
                    basis: format!("socket_sk_filter:{fkind}"),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: sha,
                    data_bytes: Some(insns * 8),
                    data_preview: summary,
                    detail_json: json!({ "filter_kind": fkind, "insn_count": insns }).to_string(),
                    evidence: vec![EvidenceItem {
                        source_table: "socket_filters",
                        source_key: format!("{sa:#x}:{fidx}"),
                        node_id: nid,
                        input_id: Some("lime:primary".to_string()),
                        address_be: prog_be.or(Some(sb)),
                        file_offset: None,
                        byte_length: Some(insns * 8),
                    }],
                });
            } else {
                for (opk, _, _) in &sk.owners {
                    if let Some(&pidx) = proc_by_key.get(&(nid.clone(), opk.clone())) {
                        let pm = &procs[pidx];
                        emitted.push(ActivitySpec {
                            node_id: nid.clone(),
                            dst_node_id: None,
                            subject_kind: "process",
                            subject_id: pm.process_key.clone(),
                            subject_label: pm.label(),
                            subject_pod_uid: pm.pod_uid.clone(),
                            verb: "attach",
                            object_kind: "socket",
                            object_id: format!("sock:{sa:#x}"),
                            object_label: sock_label.clone(),
                            object_pod_uid: pm.pod_uid.clone(),
                            temporal_state: "retained",
                            certainty: "observed",
                            basis: format!("socket_sk_filter:{fkind}"),
                            order_ns: cap_ns,
                            time_basis: Some("capture_started_ns"),
                            data_buffer_id: None,
                            session_id: None,
                            content_sha256: sha.clone(),
                            data_bytes: Some(insns * 8),
                            data_preview: summary.clone(),
                            detail_json: json!({ "filter_kind": fkind, "insn_count": insns })
                                .to_string(),
                            evidence: vec![EvidenceItem {
                                source_table: "socket_filters",
                                source_key: format!("{sa:#x}:{fidx}"),
                                node_id: nid.clone(),
                                input_id: Some("lime:primary".to_string()),
                                address_be: prog_be.clone().or_else(|| Some(sb.clone())),
                                file_offset: None,
                                byte_length: Some(insns * 8),
                            }],
                        });
                    }
                }
            }
        }
    }

    // =========================================================================
    // 16. MODIFY (every row in `code_anomalies` — zero page truncation!)
    // =========================================================================
    {
        let mut s = db.prepare(
            "SELECT anomaly_id, node_id, process_key, vma_start_va_be, page_va_be, phys_addr_be,
                    anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256
             FROM code_anomalies",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let aid: i64 = r.get(0)?;
            let nid: String = r.get(1)?;
            let pk: String = r.get(2)?;
            let vma_be: Vec<u8> = r.get(3)?;
            let page_be: Vec<u8> = r.get(4)?;
            let phys_be: Option<Vec<u8>> = r.get(5)?;
            let akind: String = r.get(6)?;
            let bpath: Option<String> = r.get(7)?;
            let blen: i64 = r.get(8)?;
            let dbytes: i64 = r.get(9)?;
            let sha: Option<Vec<u8>> = r.get(10)?;
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let page_hex = blob_to_hex(&page_be).unwrap_or_else(|| "0x0".to_string());
            let region_id = format!("{}@{page_hex}", bpath.as_deref().unwrap_or("anon_exec"));
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "modify",
                object_kind: "code_region",
                object_id: region_id.clone(),
                object_label: region_id,
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "retained",
                certainty: "observed",
                basis: format!("code_anomaly:{akind}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: sha,
                data_bytes: (blen > 0).then_some(blen),
                data_preview: Some(format!("{akind} at {page_hex} (diff={dbytes}B)")),
                detail_json: json!({
                    "anomaly_id": aid,
                    "anomaly_kind": akind,
                    "vma_start": blob_to_hex(&vma_be),
                    "page_va": page_hex,
                    "phys_addr": phys_be.as_deref().and_then(blob_to_hex),
                    "diff_bytes": dbytes,
                })
                .to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "code_anomalies",
                    source_key: aid.to_string(),
                    node_id: nid,
                    input_id: Some("lime:primary".to_string()),
                    address_be: phys_be.or(Some(page_be)),
                    file_offset: None,
                    byte_length: Some(blen),
                }],
            });
        }
    }

    // =========================================================================
    // Insert all materialized activities & evidence rows
    // =========================================================================
    let mut ins_act = db.prepare_cached(
        "INSERT INTO activities(
            node_id, dst_node_id, subject_kind, subject_id, subject_label, subject_pod_uid,
            verb, object_kind, object_id, object_label, object_pod_uid,
            temporal_state, certainty, basis, order_ns, time_basis,
            data_buffer_id, session_id, content_sha256, data_bytes, data_preview, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22
         )",
    )?;
    let mut ins_ev = db.prepare_cached(
        "INSERT INTO activity_evidence(
            activity_id, ordinal, source_table, source_key, node_id, input_id,
            address_be, file_offset, byte_length
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;

    // Deduplicate identical (node_id, subject_id, verb, object_id, temporal_state, basis, data_buffer_id, session_id)
    #[allow(clippy::type_complexity)]
    let mut seen_act: HashSet<(
        String,
        String,
        &'static str,
        String,
        &'static str,
        String,
        Option<i64>,
        Option<String>,
    )> = HashSet::new();
    let mut count = 0usize;
    for act in emitted {
        let dedup_key = (
            act.node_id.clone(),
            act.subject_id.clone(),
            act.verb,
            act.object_id.clone(),
            act.temporal_state,
            act.basis.clone(),
            act.data_buffer_id,
            act.session_id.clone(),
        );
        if !seen_act.insert(dedup_key) {
            continue;
        }
        ins_act.execute(params![
            act.node_id,
            act.dst_node_id,
            act.subject_kind,
            act.subject_id,
            act.subject_label,
            act.subject_pod_uid,
            act.verb,
            act.object_kind,
            act.object_id,
            act.object_label,
            act.object_pod_uid,
            act.temporal_state,
            act.certainty,
            act.basis,
            act.order_ns,
            act.time_basis,
            act.data_buffer_id,
            act.session_id,
            act.content_sha256.as_deref(),
            act.data_bytes,
            act.data_preview,
            act.detail_json,
        ])?;
        let aid = db.last_insert_rowid();
        for (ord, ev) in act.evidence.into_iter().enumerate() {
            ins_ev.execute(params![
                aid,
                ord as i64,
                ev.source_table,
                ev.source_key,
                ev.node_id,
                ev.input_id,
                ev.address_be.as_deref(),
                ev.file_offset,
                ev.byte_length,
            ])?;
        }
        count += 1;
    }

    // Keep unused imports silence-free if parse_hex_addr / addr_to_blob aren't needed elsewhere
    let _ = (addr_to_blob, parse_hex_addr);

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::{addr_to_blob, BlobWriter, SCHEMA_V13};

    fn setup_db() -> (Connection, BlobWriter) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('r1', 13, '0.1', 'single', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path, capture_started_ns)
             VALUES ('n1', 'r1', 'node1', 'b1', 'c1', '6.8', 'full', 'ok', 'complete', 'k.isf', 1000000000);
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, mntns_inum, confidence)
             VALUES ('n1', 'pod-a', 'app-a', 'default', '10.244.0.10', 'running', 4026532100, 4026532101, 'HIGH'),
                    ('n1', 'pod-b', 'app-b', 'default', '10.244.0.20', 'running', 4026532200, 4026532201, 'HIGH');
             INSERT INTO namespaces(node_id, ns_kind, ns_inum, is_host_init) VALUES
               ('n1', 'net', 4026531992, 1),
               ('n1', 'net', 4026532100, 0);",
        )
        .unwrap();
        (db, BlobWriter::new())
    }

    #[test]
    fn all_17_verbs_positive_and_negative_controls() {
        let (db, mut blobs) = setup_db();
        let b_hello = blobs.put_bytes(&db, b"hello world").unwrap();
        let b_bpf = blobs
            .put_bytes(&db, &[0x06, 0, 0, 0, 0xff, 0xff, 0, 0])
            .unwrap();
        let b_code = blobs.put_bytes(&db, &[0x90, 0x90, 0xcc, 0xc3]).unwrap();

        // Processes covering: spawn, execute, trace, change_identity, enter, delete(exe_unlinked)
        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, host_pid, ppid, comm, exe_path, exe_unlinked,
                start_boottime_ns, uid, euid, cap_effective, cred_differs, pod_uid, pod_name,
                netns_inum, mntns_inum, tracer_pid
             ) VALUES
             ('n1', 'p1', 'live', 100, 1, 'parent', '/app/parent', 0, 1000, 1000, 1000, 0, 0, 'pod-a', 'app-a', 4026532100, 4026532101, NULL),
             ('n1', 'p2', 'live', 101, 100, 'child', '/tmp/payload', 1, 2000, 1000, 0, 1, 1, 'pod-a', 'app-a', 4026531992, 4026532101, 100),
             ('n1', 'p3', 'live', 200, 1, 'server', '/app/server', 0, 1500, 1000, 1000, 0, 0, 'pod-b', 'app-b', 4026532200, 4026532201, NULL),
             ('n1', 'p_clean', 'live', 300, 1, 'clean', '/app/clean', 0, 1600, 1000, 1000, 0, 0, 'pod-b', 'app-b', 4026532200, 4026532201, NULL)",
            [],
        )
        .unwrap();

        // Load: shared library VMA (plus negative control [vdso] & own exe)
        db.execute(
            "INSERT INTO vmas(node_id, process_key, start_va_be, end_va_be, perms, path, is_exec, is_anonymous) VALUES
             ('n1', 'p2', ?1, ?2, 'r-xp', '/lib/x86_64-linux-gnu/libc.so.6', 1, 0),
             ('n1', 'p2', ?3, ?4, 'r-xp', '[vdso]', 1, 0),
             ('n1', 'p2', ?5, ?6, 'r-xp', '/tmp/payload', 1, 0)",
            params![
                &addr_to_blob(0x7f000000)[..],
                &addr_to_blob(0x7f010000)[..],
                &addr_to_blob(0x7fff0000)[..],
                &addr_to_blob(0x7fff1000)[..],
                &addr_to_blob(0x400000)[..],
                &addr_to_blob(0x410000)[..],
            ],
        )
        .unwrap();

        // Open, Read (f_mode=1, f_pos>0), Write (f_mode=2, f_pos>0), plus negative control (f_pos=0)
        db.execute(
            "INSERT INTO open_files(node_id, process_key, fd, kind, path, f_pos, f_mode, unlinked) VALUES
             ('n1', 'p2', 3, 'file', '/etc/opened_only', 0, 1, 0),
             ('n1', 'p2', 4, 'file', '/var/secret.txt', 128, 1, 0),
             ('n1', 'p2', 5, 'file', '/tmp/out.bin', 64, 2, 0),
             ('n1', 'p_clean', 3, 'file', '/dev/null', 0, 3, 0)",
            [],
        )
        .unwrap();

        // Sockets: listen (p3:8080), accept (p3:8080 <- p2:45000), connect (p2:45000 -> p3:8080)
        // + send/receive skb + attach socket_filter
        let s_listen = addr_to_blob(0xffff888000001000);
        let s_srv = addr_to_blob(0xffff888000002000);
        let s_cli = addr_to_blob(0xffff888000003000);
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, bytes_sent, bytes_received) VALUES
             ('n1', ?1, 'AF_INET', 'TCP', 'LISTEN', 4026532200, '0.0.0.0', 8080, NULL, NULL, 0, 0),
             ('n1', ?2, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532200, '10.244.0.20', 8080, '10.244.0.10', 45000, 0, 11),
             ('n1', ?3, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532100, '10.244.0.10', 45000, '10.244.0.20', 8080, 11, 0)",
            params![&s_listen[..], &s_srv[..], &s_cli[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid) VALUES
             ('n1', ?1, 'p3', 3, 200, 'pod-b'),
             ('n1', ?2, 'p3', 4, 200, 'pod-b'),
             ('n1', ?3, 'p2', 6, 101, 'pod-a')",
            params![&s_listen[..], &s_srv[..], &s_cli[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO data_buffers(node_id, buffer_kind, direction, temporal_state, process_key, sock_addr_be, byte_length, content_sha256, preview_text) VALUES
             ('n1', 'socket_skb', 'send', 'in_progress', 'p2', ?1, 11, ?2, 'hello world'),
             ('n1', 'socket_skb', 'receive', 'in_progress', 'p3', ?3, 11, ?2, 'hello world')",
            params![&s_cli[..], &b_hello[..], &s_srv[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_filters(node_id, sock_addr_be, filter_index, filter_kind, insn_count, summary, content_sha256)
             VALUES ('n1', ?1, 0, 'cbpf', 1, 'ret #0xffff', ?2)",
            params![&s_srv[..], &b_bpf[..]],
        )
        .unwrap();

        // Modify: code_anomalies
        db.execute(
            "INSERT INTO code_anomalies(node_id, process_key, vma_start_va_be, page_va_be, anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256)
             VALUES ('n1', 'p2', ?1, ?1, 'modified_text_page', '/tmp/payload', 4096, 4, ?2)",
            params![&addr_to_blob(0x400000)[..], &b_code[..]],
        )
        .unwrap();

        let total = materialize_activities_v13(&db).unwrap();
        assert!(total >= 17);

        let verbs: HashSet<String> = db
            .prepare("SELECT DISTINCT verb FROM activities")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();

        let expected = [
            "spawn",
            "execute",
            "load",
            "open",
            "read",
            "write",
            "listen",
            "connect",
            "accept",
            "send",
            "receive",
            "attach",
            "trace",
            "change_identity",
            "enter",
            "modify",
            "delete",
        ];
        for v in expected {
            assert!(
                verbs.contains(v),
                "Missing expected verb '{v}' (got {verbs:?})"
            );
        }

        // Negative controls:
        // 1. p_clean has NO enter, NO change_identity, NO open (/dev/null filtered), NO trace
        let clean_bad: i64 = db
            .query_row(
                "SELECT count(*) FROM activities
                 WHERE subject_id = 'p_clean'
                   AND verb IN ('enter', 'change_identity', 'open', 'read', 'write', 'trace', 'modify', 'attach')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            clean_bad, 0,
            "p_clean should not emit false positive activities"
        );

        // 2. [vdso] and own exe must NOT appear in `load`
        let bad_loads: i64 = db
            .query_row(
                "SELECT count(*) FROM activities
                 WHERE verb = 'load' AND object_id IN ('[vdso]', '/tmp/payload')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bad_loads, 0);

        // 3. Every activity must have >= 1 activity_evidence row
        let orphan_acts: i64 = db
            .query_row(
                "SELECT count(*) FROM activities a
                 WHERE NOT EXISTS (SELECT 1 FROM activity_evidence e WHERE e.activity_id = a.activity_id)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(orphan_acts, 0);
    }
}
