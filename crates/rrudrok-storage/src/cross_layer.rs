//! Cross-layer semantic linking, plaintext HTTP/wire session recovery, and dead-pod peer reconstruction.

use anyhow::Result;
use rrudrok_runtime::core_scan::extract_correlation_ids;
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection, OpenFlags, Transaction};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

use crate::net::{
    is_loopback_or_unspecified, is_pseudo_fs_path, normalize_ip, normalize_pod_uid,
    normalize_tcp_state,
};
use crate::writer::JsonlPackWriter;

#[derive(Clone, Debug)]
struct ProcInfo {
    process_key: String,
    target_id: Option<String>,
    host_pid: i64,
    comm: String,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct FdInfo {
    process_key: String,
    host_pid: i64,
    fd: i64,
    kind: String,
    path: String,
    sk_address: Option<String>,
    resource_id: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct SockInfo {
    sock_address: String,
    protocol: String,
    state: String,
    src_ip: Option<String>,
    src_port: Option<i64>,
    dst_ip: Option<String>,
    dst_port: Option<i64>,
    owner_pids: Vec<i64>,
    netns_inum: Option<i64>,
    payload_preview: Option<String>,
    receive_unread: i64,
    send_unsent: i64,
}

#[derive(Clone, Debug)]
struct PodInfo {
    pod_uid: String,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    pod_ip: Option<String>,
    state: String,
    netns_inum: Option<i64>,
}

fn split_host_port(host_hdr: &str) -> (Option<String>, Option<i64>) {
    let s = host_hdr.trim();
    if s.is_empty() {
        return (None, None);
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<i64>().ok());
            return (normalize_ip(Some(ip)), port);
        }
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<i64>() {
                return (normalize_ip(Some(h)), Some(port));
            }
        }
    }
    (normalize_ip(Some(s)), None)
}

fn format_ep(ip: Option<&str>, port: Option<i64>) -> Option<String> {
    let ip = ip?;
    match port {
        Some(p) if p > 0 => Some(format!("{ip}:{p}")),
        _ => Some(ip.to_string()),
    }
}

fn endpoint_matches(endpoint: Option<&str>, ip: Option<&str>, port: Option<i64>) -> bool {
    let Some(endpoint) = endpoint else {
        return false;
    };
    let (observed_ip, observed_port) = split_host_port(endpoint);
    observed_ip.is_some()
        && observed_port.is_some()
        && observed_ip == normalize_ip(ip)
        && observed_port == port
}

fn clean_preview(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.chars().count() >= max_len {
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_interesting_workload_artifact_path(path: &str) -> bool {
    if is_pseudo_fs_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !(lower.starts_with("/usr/")
        || lower.starts_with("/lib/")
        || lower.starts_with("/lib64/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/etc/")
        || lower.starts_with("/run/")
        || lower.starts_with("/var/lib/kubelet/")
        || lower.starts_with("/var/lib/containerd/")
        || lower.starts_with("/var/log/")
        || lower.contains("/..20")
        || lower.contains(".so"))
}

fn classify_text_session(
    text: &str,
) -> (
    &'static str,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let trimmed = text.trim_start();
    let first_line = trimmed.lines().next().unwrap_or("").trim_end_matches('\r');
    for verb in [
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ",
    ] {
        if first_line.starts_with(verb) && first_line.contains(" HTTP/1.") {
            let mut toks = first_line.split_whitespace();
            let method = toks.next().map(str::to_string);
            let uri = toks.next().map(str::to_string);
            let host = trimmed.lines().find_map(|l| {
                let (k, v) = l.trim_end_matches('\r').split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("host")
                    .then(|| v.trim().to_string())
            });
            return ("http", Some("request".to_string()), method, uri, host);
        }
    }
    if first_line.starts_with("HTTP/1.") {
        let code = first_line.split_whitespace().nth(1).map(str::to_string);
        return ("http", Some("response".to_string()), code, None, None);
    }
    if trimmed.starts_with('{') {
        return ("json_wire", None, None, None, None);
    }
    ("wire_payload", None, None, None, None)
}

fn is_trivial_goroutine_func(func: &str) -> bool {
    func.starts_with("runtime.")
        || func.starts_with("internal/runtime/")
        || func.starts_with("internal/sync.")
        || func.starts_with("sync.")
}

fn is_pod_dead_state(state: &str) -> bool {
    matches!(
        state.trim().to_ascii_lowercase().as_str(),
        "dead" | "terminated" | "exited"
    )
}

fn is_infra_pod(ns: Option<&str>, name: Option<&str>) -> bool {
    if let Some(n) = ns.map(|s| s.trim().to_ascii_lowercase()) {
        if matches!(
            n.as_str(),
            "kube-system"
                | "calico-system"
                | "tigera-operator"
                | "calico-apiserver"
                | "local-path-storage"
        ) {
            return true;
        }
    }
    if let Some(nm) = name.map(|s| s.trim().to_ascii_lowercase()) {
        if nm.starts_with("calico-")
            || nm.starts_with("kube-")
            || nm.starts_with("coredns-")
            || nm.starts_with("etcd-")
            || nm.starts_with("tigera-operator-")
        {
            return true;
        }
    }
    false
}

fn endpoint_port(ep: Option<&str>) -> Option<i64> {
    split_host_port(ep?).1
}

fn summarize_runtime_actors_from_db(
    conn: &Connection,
    pod_tids: &[String],
    pod_pkeys: &[String],
) -> Option<String> {
    let mut actors: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if !pod_tids.is_empty() {
        if let Ok(mut stmt) = conn
            .prepare("SELECT target_id, status_label, waitreason, top_func_name FROM goroutines")
        {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tid: String = r.get(0).unwrap_or_default();
                    if !pod_tids.iter().any(|t| t == &tid) {
                        continue;
                    }
                    let func: Option<String> = r.get(3).unwrap_or(None);
                    let wait: Option<String> = r.get(2).unwrap_or(None);
                    if let Some(f) = func {
                        if !is_trivial_goroutine_func(&f) && seen.insert(f.clone()) {
                            let desc = match wait.as_deref().filter(|w| !w.is_empty()) {
                                Some(w) => format!("go:{f} ({w})"),
                                None => format!("go:{f}"),
                            };
                            actors.push(desc);
                            if actors.len() >= 3 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if actors.is_empty() && !pod_tids.is_empty() {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT target_id, object_kind, type_name FROM runtime_objects
             WHERE object_kind IN ('go_value', 'rust_tokio_task', 'cpp_vtable_instance', 'rust_hashmap')",
        ) {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tid: String = r.get(0).unwrap_or_default();
                    if !pod_tids.iter().any(|t| t == &tid) {
                        continue;
                    }
                    let kind: String = r.get(1).unwrap_or_default();
                    let tname: String = r.get::<_, Option<String>>(2).unwrap_or(None).unwrap_or_default();
                    if tname.starts_with("runtime.") || tname.is_empty() {
                        continue;
                    }
                    let label = format!("{kind}:{tname}");
                    if seen.insert(label.clone()) {
                        actors.push(label);
                        if actors.len() >= 3 {
                            break;
                        }
                    }
                }
            }
        }
    }

    if !pod_pkeys.is_empty() {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT process_key, syscall_name, syscall_status, target_fd FROM kernel_thread_activities",
        ) {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let pk: String = r.get(0).unwrap_or_default();
                    if !pod_pkeys.iter().any(|p| p == &pk) {
                        continue;
                    }
                    let sys: Option<String> = r.get(1).unwrap_or(None);
                    let wchan: Option<String> = r.get(2).unwrap_or(None);
                    let fd: Option<i64> = r.get(3).unwrap_or(None);
                    if let Some(s) = sys {
                        let desc = match (fd, wchan.as_deref()) {
                            (Some(f), _) => format!("syscall:{s}(fd={f})"),
                            (None, Some(w)) if !w.is_empty() => format!("syscall:{s}[{w}]"),
                            _ => format!("syscall:{s}"),
                        };
                        if seen.insert(desc.clone()) {
                            actors.push(desc);
                            if actors.len() >= 4 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if actors.is_empty() {
        None
    } else {
        Some(actors.join("; "))
    }
}

pub(crate) fn populate_handles_and_sessions(
    tx: &Transaction,
    node_name: &str,
    runtime_results: &[TargetAnalysisResult],
    target_input_ids: &HashMap<String, String>,
    details_pack: &mut JsonlPackWriter,
    record_count: &mut usize,
    inserted_records: &mut HashSet<String>,
) -> Result<()> {
    let mut valid_inputs: HashSet<String> = HashSet::new();
    {
        let mut s = tx.prepare("SELECT input_id FROM inputs")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            valid_inputs.insert(r.get(0)?);
        }
    }
    let mut valid_resources: HashSet<String> = HashSet::new();
    {
        let mut s = tx.prepare("SELECT resource_id FROM resources")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            valid_resources.insert(r.get(0)?);
        }
    }

    let mut pod_by_uid: HashMap<String, PodInfo> = HashMap::new();
    let mut ip_to_pod: HashMap<String, PodInfo> = HashMap::new();
    let mut netns_to_pod: HashMap<i64, PodInfo> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut netns_counts: HashMap<i64, usize> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum FROM pod_inventory",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) else {
                continue;
            };
            let info = PodInfo {
                pod_uid: uid.clone(),
                pod_name: r.get(1)?,
                pod_namespace: r.get(2)?,
                pod_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                state: r.get(4)?,
                netns_inum: r.get(5)?,
            };
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            if let Some(ni) = info.netns_inum {
                *netns_counts.entry(ni).or_default() += 1;
            }
            pod_by_uid.insert(uid, info);
        }
        for info in pod_by_uid.values() {
            if is_infra_pod(info.pod_namespace.as_deref(), info.pod_name.as_deref()) {
                continue;
            }
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) && ip_counts.get(ip) == Some(&1) {
                    ip_to_pod.insert(ip.clone(), info.clone());
                }
            }
            if let Some(ni) = info.netns_inum {
                if netns_counts.get(&ni) == Some(&1) {
                    netns_to_pod.insert(ni, info.clone());
                }
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcInfo> = HashMap::new();
    let mut proc_by_pkey: HashMap<String, ProcInfo> = HashMap::new();
    let mut proc_by_target: HashMap<String, ProcInfo> = HashMap::new();
    let mut verified_target_ids = HashSet::new();
    {
        let mut s = tx.prepare(
            "SELECT process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, starttime_ticks FROM processes",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let tid: Option<String> = r.get(1)?;
            let pid: i64 = r.get(2)?;
            let info = ProcInfo {
                process_key: pk.clone(),
                target_id: tid.clone(),
                host_pid: pid,
                comm: r.get(3)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
                pod_name: r.get(5)?,
                pod_namespace: r.get(6)?,
            };
            proc_by_pid.entry(pid).or_insert_with(|| info.clone());
            proc_by_pkey.insert(pk, info.clone());
            if let Some(t) = tid {
                let kernel_start: Option<i64> = r.get(7)?;
                let core_start = t.rsplit(':').next().and_then(|s| s.parse::<i64>().ok());
                if kernel_start
                    .zip(core_start)
                    .is_some_and(|(k, c)| k > 0 && c > 0 && (k - c).abs() <= 2)
                {
                    verified_target_ids.insert(t.clone());
                }
                proc_by_target.insert(t, info);
            }
        }
    }

    let mut fds_by_pkey: HashMap<String, Vec<FdInfo>> = HashMap::new();
    let mut fd_by_pkey_sock: HashMap<(String, String), i64> = HashMap::new();
    let mut fd_by_pkey_fd: HashMap<(String, i64), FdInfo> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT f.process_key, f.host_pid, f.fd, COALESCE(f.kind, 'file'), COALESCE(f.path, ''), f.sk_address, ro.resource_id
             FROM kernel_fds f
             LEFT JOIN resource_owners ro ON ro.process_key = f.process_key AND ro.fd = f.fd",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let pid: i64 = r.get(1)?;
            let fd_num: i64 = r.get(2)?;
            let sk: Option<String> = r.get(5)?;
            if let Some(ref sa) = sk {
                fd_by_pkey_sock.insert((pk.clone(), sa.clone()), fd_num);
            }
            let info = FdInfo {
                process_key: pk.clone(),
                host_pid: pid,
                fd: fd_num,
                kind: r.get(3)?,
                path: r.get(4)?,
                sk_address: sk,
                resource_id: r.get(6)?,
            };
            fd_by_pkey_fd.insert((pk.clone(), fd_num), info.clone());
            fds_by_pkey.entry(pk).or_default().push(info);
        }
    }

    let mut socks: Vec<SockInfo> = Vec::new();
    let mut socks_by_pid: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut sock_by_addr: HashMap<String, usize> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT ks.sock_address, ks.protocol, COALESCE(ks.state, st.state, ''), ks.src_ip, ks.src_port,
                    ks.dst_ip, ks.dst_port, ks.owner_pids_json, ks.netns_inum,
                    st.payload_preview_utf8, COALESCE(st.receive_unread_bytes, 0), COALESCE(st.send_not_sent_bytes, 0)
             FROM kernel_sockets ks
             LEFT JOIN kernel_socket_states st ON st.sock_address = ks.sock_address",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let oj: Option<String> = r.get(7)?;
            let pids: Vec<i64> = oj
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let addr: String = r.get(0)?;
            let idx = socks.len();
            sock_by_addr.insert(addr.clone(), idx);
            for &pid in &pids {
                socks_by_pid.entry(pid).or_default().push(idx);
            }
            socks.push(SockInfo {
                sock_address: addr,
                protocol: r.get(1)?,
                state: normalize_tcp_state(r.get::<_, Option<String>>(2)?.as_deref())
                    .unwrap_or_default(),
                src_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                src_port: r.get(4)?,
                dst_ip: normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()),
                dst_port: r.get(6)?,
                owner_pids: pids,
                netns_inum: r.get(8)?,
                payload_preview: r.get(9)?,
                receive_unread: r.get(10)?,
                send_unsent: r.get(11)?,
            });
        }
    }

    let mut stmt_rref = tx.prepare(
        "INSERT OR REPLACE INTO record_refs(
            record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256,
            source_file, source_pointer, schema_version
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'records/details.jsonl', ?6, ?7, ?8, 'records/details.jsonl', ?9, 2)",
    )?;
    let mut stmt_handle = tx.prepare(
        "INSERT OR REPLACE INTO runtime_handles(
            handle_id, engine, target_id, input_id, handle_kind, fd_number, path, laddr, raddr,
            status, complete, object_id, record_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut stmt_art = tx.prepare(
        "INSERT OR REPLACE INTO runtime_artifacts(
            artifact_id, engine, target_id, input_id, artifact_kind, source_object_id, status,
            value_summary, complete, fd_number, laddr, raddr, path, url, method, record_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
    )?;
    let mut stmt_bind = tx.prepare(
        "INSERT OR REPLACE INTO runtime_resource_bindings(
            binding_id, engine, target_id, process_key, resource_id, fd_number, binding_kind,
            status, confidence, reason, artifact_id, object_id, record_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut stmt_sess = tx.prepare(
        "INSERT OR REPLACE INTO session_buffers(
            session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm,
            protocol, direction, source_kind, fd, sock_address, local_endpoint, remote_endpoint,
            peer_node, peer_pod_uid, peer_pod_name, method_or_status, path_or_uri, host_header,
            correlation_ids_json, byte_length, address_or_offset, preview_utf8, preview_hex, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
    )?;

    let mut append_rec = |rid: &str,
                          kind: &str,
                          engine: &str,
                          tid: Option<&str>,
                          iid: Option<&str>,
                          ptr: &str,
                          val: &Value|
     -> Result<()> {
        let (off, len, rsha) = details_pack.append_value(val)?;
        *record_count += 1;
        let valid_iid = iid.filter(|id| valid_inputs.contains(*id));
        stmt_rref.execute(params![
            rid, kind, engine, tid, valid_iid, off as i64, len as i64, rsha, ptr,
        ])?;
        inserted_records.insert(rid.to_string());
        Ok(())
    };

    let mut handle_seq = 0usize;
    let mut art_seq = 0usize;
    let mut bind_seq = 0usize;
    let mut sess_seq = 0usize;
    let mut bound_keys: HashSet<(String, i64)> = HashSet::new();

    for rt in runtime_results {
        let tid = &rt.target_id;
        let Some(input_id) = target_input_ids
            .get(tid)
            .filter(|id| valid_inputs.contains(*id))
        else {
            continue;
        };
        let pmeta = proc_by_target.get(tid);

        // Map runtime_objects handles (`os.File`, `internal/poll.FD`, `net.TCPConn`, `tls.Conn`, `Request`, `TcpStream`, `TokenHandler`)
        let payload_by_id: HashMap<&str, &Value> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), &r.payload))
            .collect();

        for obj in &rt.runtime_objects {
            let tname = obj.type_name.as_str();
            let interesting = matches!(
                obj.object_kind.as_str(),
                "go_value" | "rust_tokio_task" | "cpp_vtable_instance"
            ) && (tname.contains("poll.FD")
                || tname.contains("os.File")
                || tname.contains("TCPConn")
                || tname.contains("tls.Conn")
                || tname.contains("http.Request")
                || tname.contains("Listener")
                || tname.contains("TokenHandler"));
            if !interesting {
                continue;
            }
            let val = payload_by_id
                .get(obj.object_id.as_str())
                .copied()
                .or_else(|| {
                    let s = format!("objrec:{}", obj.object_id);
                    payload_by_id.get(s.as_str()).copied()
                });
            let fields = val.and_then(|v| v.get("fields").or(Some(v)));
            let fd_num = fields.and_then(|f| {
                f.get("Sysfd")
                    .or_else(|| f.get("fd"))
                    .or_else(|| f.pointer("/pfd/Sysfd"))
                    .and_then(|x| x.as_i64())
            });
            let fpath = fields
                .and_then(|f| {
                    f.get("name")
                        .or_else(|| f.get("Name"))
                        .or_else(|| f.get("path"))
                        .and_then(|x| x.as_str())
                })
                .map(str::to_string);
            let laddr = fields
                .and_then(|f| f.get("laddr").and_then(|x| x.as_str()))
                .map(str::to_string);
            let raddr = fields
                .and_then(|f| f.get("raddr").and_then(|x| x.as_str()))
                .map(str::to_string);

            handle_seq += 1;
            let hid = format!("rh:{handle_seq}:{}", tid);
            let rid = format!("rref:rh:{handle_seq}");
            append_rec(
                &rid,
                "runtime_handle",
                &rt.engine,
                Some(tid),
                Some(input_id),
                &format!("/runtime_handles/{handle_seq}"),
                &json!({
                    "object_id": obj.object_id,
                    "type_name": tname,
                    "fd_number": fd_num,
                    "path": fpath,
                    "laddr": laddr,
                    "raddr": raddr,
                }),
            )?;
            stmt_handle.execute(params![
                hid,
                rt.engine,
                tid,
                input_id,
                tname,
                fd_num,
                fpath,
                laddr,
                raddr,
                obj.status,
                if fd_num.is_some() || fpath.is_some() || raddr.is_some() {
                    1i64
                } else {
                    0i64
                },
                obj.object_id,
                rid,
            ])?;

            if let (Some(pm), Some(fnum)) = (pmeta, fd_num) {
                if let Some(fdinfo) = fd_by_pkey_fd.get(&(pm.process_key.clone(), fnum)) {
                    let res_id = fdinfo
                        .resource_id
                        .as_deref()
                        .filter(|id| valid_resources.contains(*id));
                    bind_seq += 1;
                    let bid = format!("rbin:{bind_seq}:{}", pm.host_pid);
                    let brid = format!("rref:rbin:{bind_seq}");
                    append_rec(
                        &brid,
                        "runtime_resource_binding",
                        &rt.engine,
                        Some(tid),
                        Some(input_id),
                        &format!("/runtime_bindings/{bind_seq}"),
                        &json!({
                            "handle_id": hid,
                            "process_key": pm.process_key,
                            "fd": fnum,
                            "kernel_path": fdinfo.path,
                            "resource_id": res_id,
                        }),
                    )?;
                    stmt_bind.execute(params![
                        bid,
                        rt.engine,
                        tid,
                        pm.process_key,
                        res_id,
                        fnum,
                        "handle_fd_match",
                        "linked",
                        "HIGH",
                        format!(
                            "Matched runtime handle {} fd={} to kernel FD {}",
                            tname, fnum, fdinfo.path
                        ),
                        Option::<String>::None,
                        Some(&obj.object_id),
                        brid,
                    ])?;
                    bound_keys.insert((pm.process_key.clone(), fnum));
                }
            }
        }

        // A typed HTTP/1 request is associated with a socket only when the
        // response is still conn.curReq, and BOTH endpoints agree with this
        // process's kernel FD. Reused FDs, strings and process co-residence
        // cannot establish request ownership.
        for rec in rt.records.iter().filter(|r| r.kind == "go_http_request") {
            let v = &rec.payload;
            let fd = v.get("fd").and_then(Value::as_i64);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_address.as_ref())
                .and_then(|a| sock_by_addr.get(a))
                .map(|&i| &socks[i]);
            let matched = sk.filter(|s| {
                verified_target_ids.contains(tid)
                    && v["request_state"] == "current"
                    && s.protocol.eq_ignore_ascii_case("tcp")
                    && s.state != "LISTEN"
                    && s.state != "CLOSE"
                    && pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && endpoint_matches(
                        v["local_endpoint"].as_str(),
                        s.src_ip.as_deref(),
                        s.src_port,
                    )
                    && endpoint_matches(
                        v["remote_endpoint"].as_str(),
                        s.dst_ip.as_deref(),
                        s.dst_port,
                    )
                    && endpoint_matches(
                        v["request_remote"].as_str(),
                        s.dst_ip.as_deref(),
                        s.dst_port,
                    )
            });
            let mut peer_uids = BTreeSet::new();
            if let Some(s) = matched {
                for reverse in socks.iter().filter(|r| {
                    r.protocol.eq_ignore_ascii_case("tcp")
                        && r.src_ip == s.dst_ip
                        && r.src_port == s.dst_port
                        && r.dst_ip == s.src_ip
                        && r.dst_port == s.src_port
                }) {
                    for pid in &reverse.owner_pids {
                        if let Some(uid) = proc_by_pid.get(pid).and_then(|p| p.pod_uid.as_ref()) {
                            peer_uids.insert(uid.clone());
                        }
                    }
                }
            }
            let peer = if peer_uids.len() == 1 {
                peer_uids.first().and_then(|uid| pod_by_uid.get(uid))
            } else {
                None
            };
            let mut basis = v.clone();
            basis["socket_status"] = json!(if matched.is_some() {
                "linked"
            } else if v["request_state"] != "current" {
                "not_current"
            } else {
                "unresolved"
            });
            basis["kernel_match_basis"] = json!("same target process + FD + TCP local/remote endpoints + Request.RemoteAddr; sequential captures, not an atomic snapshot");
            basis["peer_basis"] = json!(if peer.is_some() {
                "unique reverse kernel socket owner Pod UID"
            } else {
                "unresolved; no unique reverse socket owner"
            });
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{sess_seq}:go_http"),
                node_name,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "http",
                "server_request",
                "go_http_request",
                matched.and(fd),
                matched.map(|s| s.sock_address.as_str()),
                matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)),
                matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)),
                peer.map(|_| node_name),
                peer.map(|p| p.pod_uid.as_str()),
                peer.and_then(|p| p.pod_name.as_deref()),
                v["method"].as_str(),
                v["uri"].as_str(),
                v["host"].as_str(),
                "[]",
                0i64,
                v["request_address"].as_str(),
                Option::<String>::None,
                Option::<String>::None,
                basis.to_string()
            ])?;
            if let (Some(p), Some(s), Some(f)) = (pmeta, matched, fd) {
                bind_seq += 1;
                let rid = format!("rref:rbin:{bind_seq}");
                append_rec(
                    &rid,
                    "runtime_resource_binding",
                    &rt.engine,
                    Some(tid),
                    Some(input_id),
                    "/go_http_request",
                    &basis,
                )?;
                stmt_bind.execute(params![format!("rbin:{bind_seq}:{}",p.host_pid),rt.engine,tid,p.process_key,
                    fi.and_then(|f|f.resource_id.as_deref()).filter(|id|valid_resources.contains(*id)),f,
                    "go_http_request_socket","linked","HIGH",format!("Current typed HTTP response/request and both endpoints agree with kernel socket {}",s.sock_address),
                    Option::<String>::None,Option::<String>::None,rid])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        // Convert core_scan.session_hits into `runtime_artifacts` + `runtime_resource_bindings` + `session_buffers`
        if let Some(ref scan) = rt.core_scan {
            let pid = pmeta.map(|p| p.host_pid);
            let pkey = pmeta.map(|p| p.process_key.as_str());
            let pod_uid = pmeta.and_then(|p| p.pod_uid.clone());
            let pod_name = pmeta.and_then(|p| p.pod_name.clone());
            let pod_ns = pmeta.and_then(|p| p.pod_namespace.clone());
            let pod_ip = pod_uid
                .as_deref()
                .and_then(|u| pod_by_uid.get(u))
                .and_then(|p| p.pod_ip.clone());
            for hit in &scan.session_hits {
                // A buffer in process memory does not identify a socket. Link only
                // when its bytes also occur in exactly one owned kernel queue.
                let matched_sock = pid
                    .and_then(|hpid| socks_by_pid.get(&hpid))
                    .and_then(|idxs| {
                        let mut matches = idxs.iter().map(|&i| &socks[i]).filter(|sk| {
                            sk.state != "LISTEN"
                                && hit.preview_utf8.len() >= 16
                                && sk
                                    .payload_preview
                                    .as_deref()
                                    .is_some_and(|payload| payload.contains(&hit.preview_utf8))
                        });
                        let first = matches.next()?;
                        matches.next().is_none().then_some(first)
                    });

                let matched_fd = matched_sock.and_then(|sk| {
                    pkey.and_then(|pk| {
                        fd_by_pkey_sock
                            .get(&(pk.to_string(), sk.sock_address.clone()))
                            .copied()
                    })
                });
                let sock_addr = matched_sock.map(|sk| sk.sock_address.clone());
                let local_ep = matched_sock
                    .and_then(|sk| format_ep(sk.src_ip.as_deref(), sk.src_port))
                    .or_else(|| pod_ip.clone());
                let remote_ep =
                    matched_sock.and_then(|sk| format_ep(sk.dst_ip.as_deref(), sk.dst_port));
                let peer_ip = matched_sock.and_then(|sk| sk.dst_ip.clone());
                let peer_pod = peer_ip.as_deref().and_then(|ip| ip_to_pod.get(ip));
                let peer_node = peer_pod.map(|_| node_name.to_string());

                art_seq += 1;
                let aid = format!("rart:{art_seq}:{}", tid);
                let arid = format!("rref:rart:{art_seq}");
                append_rec(
                    &arid,
                    "runtime_artifact",
                    &rt.engine,
                    Some(tid),
                    Some(input_id),
                    &format!("/runtime_artifacts/{art_seq}"),
                    &json!({
                        "protocol": hit.protocol,
                        "direction": hit.direction,
                        "method_or_status": hit.method_or_status,
                        "path_or_uri": hit.path_or_uri,
                        "host_header": hit.host_header,
                        "correlation_ids": hit.correlation_ids,
                        "preview": hit.preview_utf8,
                    }),
                )?;
                stmt_art.execute(params![
                    aid,
                    rt.engine,
                    tid,
                    input_id,
                    format!("session_{}", hit.protocol),
                    Option::<String>::None,
                    "observed",
                    hit.summary,
                    1i64,
                    matched_fd,
                    local_ep,
                    remote_ep,
                    hit.mapping_path,
                    hit.path_or_uri,
                    hit.method_or_status,
                    arid,
                ])?;

                if let (Some(pk), Some(fnum)) = (pkey, matched_fd) {
                    let res_id = fd_by_pkey_fd
                        .get(&(pk.to_string(), fnum))
                        .and_then(|f| f.resource_id.as_deref())
                        .filter(|id| valid_resources.contains(*id));
                    bind_seq += 1;
                    let bid = format!("rbin:{bind_seq}:{}", pmeta.map(|p| p.host_pid).unwrap_or(0));
                    let brid = format!("rref:rbin:{bind_seq}");
                    append_rec(
                        &brid,
                        "runtime_resource_binding",
                        &rt.engine,
                        Some(tid),
                        Some(input_id),
                        &format!("/runtime_bindings/{bind_seq}"),
                        &json!({
                            "artifact_id": aid,
                            "fd": fnum,
                            "sock_address": sock_addr,
                            "remote_endpoint": remote_ep,
                        }),
                    )?;
                    stmt_bind.execute(params![
                        bid,
                        rt.engine,
                        tid,
                        pk,
                        res_id,
                        fnum,
                        "session_socket_match",
                        "linked",
                        if matched_sock.is_some() {
                            "HIGH"
                        } else {
                            "MEDIUM"
                        },
                        format!(
                            "Linked {} {} to socket {:?} (fd={})",
                            hit.protocol, hit.summary, remote_ep, fnum
                        ),
                        Some(&aid),
                        Option::<String>::None,
                        brid,
                    ])?;
                    bound_keys.insert((pk.to_string(), fnum));
                }

                sess_seq += 1;
                let sid = format!("sess:{sess_seq}:core");
                stmt_sess.execute(params![
                    sid,
                    node_name,
                    pod_uid,
                    pod_name,
                    pod_ns,
                    pkey,
                    Some(tid),
                    pid,
                    pmeta.map(|p| p.comm.as_str()),
                    hit.protocol,
                    Some(&hit.direction),
                    "core_rw_buffer",
                    matched_fd,
                    sock_addr,
                    local_ep,
                    remote_ep,
                    peer_node,
                    peer_pod.map(|p| p.pod_uid.as_str()),
                    peer_pod.and_then(|p| p.pod_name.as_deref()),
                    hit.method_or_status,
                    hit.path_or_uri,
                    hit.host_header,
                    serde_json::to_string(&hit.correlation_ids)?,
                    hit.byte_length as i64,
                    if hit.va != 0 {
                        Some(format!("{:#x}", hit.va))
                    } else {
                        Some(hit.mapping_path.clone())
                    },
                    clean_preview(&hit.preview_utf8, 800),
                    hit.preview_hex,
                    json!({
                        "summary": hit.summary,
                        "mapping": hit.mapping_path,
                        "socket_attribution": if matched_sock.is_some() { "unique_queue_payload_match" } else { "unresolved" },
                    })
                    .to_string(),
                ])?;
            }

            // Also bind active non-pseudo workload FDs for targets with runtime evidence
            if let Some(pm) = pmeta {
                if let Some(fd_list) = fds_by_pkey.get(&pm.process_key) {
                    for fdi in fd_list {
                        if bound_keys.contains(&(pm.process_key.clone(), fdi.fd)) {
                            continue;
                        }
                        if fdi.sk_address.is_none()
                            && !is_interesting_workload_artifact_path(&fdi.path)
                        {
                            continue;
                        }
                        let res_id = fdi
                            .resource_id
                            .as_deref()
                            .filter(|id| valid_resources.contains(*id));
                        if res_id.is_none() {
                            continue;
                        }
                        bind_seq += 1;
                        let bid = format!("rbin:{bind_seq}:{}", pm.host_pid);
                        let brid = format!("rref:rbin:{bind_seq}");
                        append_rec(
                            &brid,
                            "runtime_resource_binding",
                            &rt.engine,
                            Some(tid),
                            Some(input_id),
                            &format!("/runtime_bindings/{bind_seq}"),
                            &json!({
                                "fd": fdi.fd,
                                "kind": fdi.kind,
                                "path": fdi.path,
                                "resource_id": res_id,
                            }),
                        )?;
                        stmt_bind.execute(params![
                            bid,
                            rt.engine,
                            tid,
                            pm.process_key,
                            res_id,
                            fdi.fd,
                            if fdi.sk_address.is_some() {
                                "process_socket_fd"
                            } else {
                                "process_data_fd"
                            },
                            "observed",
                            "MEDIUM",
                            format!(
                                "Active runtime process {} holds FD {} -> {}",
                                pm.comm, fdi.fd, fdi.path
                            ),
                            Option::<String>::None,
                            Option::<String>::None,
                            brid,
                        ])?;
                        bound_keys.insert((pm.process_key.clone(), fdi.fd));
                    }
                }
            }
        }
    }

    // Kernel socket queue payloads -> session_buffers
    for sk in &socks {
        let Some(ref prev) = sk.payload_preview else {
            continue;
        };
        if prev.trim().is_empty() {
            continue;
        }
        let pmeta = sk.owner_pids.iter().find_map(|pid| proc_by_pid.get(pid));
        let pod = pmeta
            .and_then(|p| p.pod_uid.as_deref())
            .and_then(|u| pod_by_uid.get(u))
            .or_else(|| sk.netns_inum.and_then(|ni| netns_to_pod.get(&ni)))
            .or_else(|| sk.src_ip.as_deref().and_then(|ip| ip_to_pod.get(ip)));
        let peer_pod = sk.dst_ip.as_deref().and_then(|ip| ip_to_pod.get(ip));
        let fd_num = pmeta.and_then(|pm| {
            fd_by_pkey_sock
                .get(&(pm.process_key.clone(), sk.sock_address.clone()))
                .copied()
        });
        let (proto, dir, method, uri, host) = classify_text_session(prev);
        let corr = extract_correlation_ids(prev);
        sess_seq += 1;
        stmt_sess.execute(params![
            format!("sess:{sess_seq}:kqueue"),
            node_name,
            pod.map(|p| p.pod_uid.as_str())
                .or_else(|| pmeta.and_then(|p| p.pod_uid.as_deref())),
            pod.and_then(|p| p.pod_name.as_deref())
                .or_else(|| pmeta.and_then(|p| p.pod_name.as_deref())),
            pod.and_then(|p| p.pod_namespace.as_deref())
                .or_else(|| pmeta.and_then(|p| p.pod_namespace.as_deref())),
            pmeta.map(|p| p.process_key.as_str()),
            pmeta.and_then(|p| p.target_id.as_deref()),
            pmeta.map(|p| p.host_pid),
            pmeta.map(|p| p.comm.as_str()),
            proto,
            dir,
            "kernel_socket_queue",
            fd_num,
            sk.sock_address,
            format_ep(sk.src_ip.as_deref(), sk.src_port),
            format_ep(sk.dst_ip.as_deref(), sk.dst_port),
            peer_pod.map(|_| node_name),
            peer_pod.map(|p| p.pod_uid.as_str()),
            peer_pod.and_then(|p| p.pod_name.as_deref()),
            method,
            uri,
            host,
            serde_json::to_string(&corr)?,
            prev.len() as i64,
            sk.sock_address,
            clean_preview(prev, 800),
            hex::encode(&prev.as_bytes()[..prev.len().min(96)]),
            json!({
                "tcp_state": sk.state,
                "receive_unread_bytes": sk.receive_unread,
                "send_not_sent_bytes": sk.send_unsent,
            })
            .to_string(),
        ])?;
    }

    // Kernel syscall buffers -> session_buffers
    {
        let mut s = tx.prepare(
            "SELECT process_key, tid, fd, argument, role, requested_bytes, recovered_bytes, preview_utf8, preview_hex
             FROM kernel_syscall_buffers WHERE preview_utf8 IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let tid_num: i64 = r.get(1)?;
            let fd_num: Option<i64> = r.get(2)?;
            let arg: Option<String> = r.get(3)?;
            let role: Option<String> = r.get(4)?;
            let prev: String = r.get(7)?;
            if prev.trim().is_empty() {
                continue;
            }
            let pmeta = proc_by_pkey.get(&pk);
            let sk_addr = fd_num
                .and_then(|f| fd_by_pkey_fd.get(&(pk.clone(), f)))
                .and_then(|fi| fi.sk_address.as_deref())
                .map(str::to_string);
            let sock = sk_addr
                .as_deref()
                .and_then(|sa| sock_by_addr.get(sa))
                .map(|&i| &socks[i]);
            let peer_pod = sock
                .and_then(|sk| sk.dst_ip.as_deref())
                .and_then(|ip| ip_to_pod.get(ip));
            let (proto, dir_cls, method, uri, host) = classify_text_session(&prev);
            let dir = dir_cls.or(role.clone());
            let corr = extract_correlation_ids(&prev);
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{sess_seq}:ksys"),
                node_name,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                Some(pk.as_str()),
                pmeta.and_then(|p| p.target_id.as_deref()),
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                proto,
                dir,
                "kernel_syscall_buffer",
                fd_num,
                sk_addr,
                sock.and_then(|sk| format_ep(sk.src_ip.as_deref(), sk.src_port)),
                sock.and_then(|sk| format_ep(sk.dst_ip.as_deref(), sk.dst_port)),
                peer_pod.map(|_| node_name),
                peer_pod.map(|p| p.pod_uid.as_str()),
                peer_pod.and_then(|p| p.pod_name.as_deref()),
                method,
                uri,
                host,
                serde_json::to_string(&corr)?,
                prev.len() as i64,
                format!("tid={tid_num} sys={}", arg.as_deref().unwrap_or("-")),
                clean_preview(&prev, 800),
                r.get::<_, Option<String>>(8)?,
                json!({
                    "role": role,
                    "requested_bytes": r.get::<_, Option<i64>>(5)?,
                    "recovered_bytes": r.get::<_, Option<i64>>(6)?,
                })
                .to_string(),
            ])?;
        }
    }

    Ok(())
}

pub(crate) fn populate_cross_layer_chains(tx: &Transaction, node_name: &str) -> Result<()> {
    let mut pod_by_uid: HashMap<String, PodInfo> = HashMap::new();
    let mut ip_to_pod: HashMap<String, PodInfo> = HashMap::new();
    let mut dead_pods: Vec<PodInfo> = Vec::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut netns_counts: HashMap<i64, usize> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum FROM pod_inventory",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) else {
                continue;
            };
            let info = PodInfo {
                pod_uid: uid.clone(),
                pod_name: r.get(1)?,
                pod_namespace: r.get(2)?,
                pod_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                state: r.get(4)?,
                netns_inum: r.get(5)?,
            };
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            if let Some(ni) = info.netns_inum {
                *netns_counts.entry(ni).or_default() += 1;
            }
            if is_pod_dead_state(&info.state) {
                dead_pods.push(info.clone());
            }
            pod_by_uid.insert(uid, info);
        }
        for info in pod_by_uid.values() {
            if is_infra_pod(info.pod_namespace.as_deref(), info.pod_name.as_deref()) {
                continue;
            }
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) && ip_counts.get(ip) == Some(&1) {
                    ip_to_pod.insert(ip.clone(), info.clone());
                }
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcInfo> = HashMap::new();
    let mut tids_by_pod: HashMap<String, Vec<String>> = HashMap::new();
    let mut pkeys_by_pod: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace FROM processes",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let tid: Option<String> = r.get(1)?;
            let pid: i64 = r.get(2)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref());
            if let Some(ref u) = puid {
                pkeys_by_pod.entry(u.clone()).or_default().push(pk.clone());
                if let Some(ref t) = tid {
                    tids_by_pod.entry(u.clone()).or_default().push(t.clone());
                }
            }
            proc_by_pid.entry(pid).or_insert(ProcInfo {
                process_key: pk,
                target_id: tid,
                host_pid: pid,
                comm: r.get(3)?,
                pod_uid: puid,
                pod_name: r.get(5)?,
                pod_namespace: r.get(6)?,
            });
        }
    }

    let mut artifacts_by_pod: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT p.pod_uid, f.path FROM kernel_fds f
             JOIN processes p ON p.process_key = f.process_key
             WHERE p.pod_uid IS NOT NULL AND f.path IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) else {
                continue;
            };
            let p: String = r.get(1)?;
            if is_interesting_workload_artifact_path(&p) {
                let list = artifacts_by_pod.entry(uid).or_default();
                if !list.contains(&p) {
                    list.push(p);
                }
            }
        }
    }
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, path, elf_classification FROM container_drift_files WHERE pod_uid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) else {
                continue;
            };
            let label = format!(
                "{} [{}]",
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?.unwrap_or_default()
            );
            let list = artifacts_by_pod.entry(uid).or_default();
            if !list.contains(&label) {
                list.push(label);
            }
        }
    }

    #[allow(dead_code)]
    struct SessBrief {
        pod_uid: Option<String>,
        host_pid: Option<i64>,
        fd: Option<i64>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
        method_or_status: Option<String>,
        path_or_uri: Option<String>,
        correlation_ids: Vec<String>,
        preview: Option<String>,
    }
    let mut sessions = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, host_pid, fd, local_endpoint, remote_endpoint, method_or_status, path_or_uri, correlation_ids_json, preview_utf8
             FROM session_buffers",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let cj: Option<String> = r.get(7)?;
            let corr: Vec<String> = cj
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            sessions.push(SessBrief {
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                host_pid: r.get(1)?,
                fd: r.get(2)?,
                local_ep: r.get(3)?,
                remote_ep: r.get(4)?,
                method_or_status: r.get(5)?,
                path_or_uri: r.get(6)?,
                correlation_ids: corr,
                preview: r.get(8)?,
            });
        }
    }

    let mut actor_by_pod: HashMap<String, String> = HashMap::new();
    for uid in pod_by_uid.keys() {
        let tids = tids_by_pod.get(uid).map(|v| v.as_slice()).unwrap_or(&[]);
        let pks = pkeys_by_pod.get(uid).map(|v| v.as_slice()).unwrap_or(&[]);
        if let Some(a) = summarize_runtime_actors_from_db(tx, tids, pks) {
            actor_by_pod.insert(uid.clone(), a);
        }
    }

    let mut fd_by_pid_sock: HashMap<(i64, String), i64> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT host_pid, sk_address, fd FROM kernel_fds WHERE sk_address IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            fd_by_pid_sock.insert((r.get(0)?, r.get(1)?), r.get(2)?);
        }
    }

    let mut stmt_chain = tx.prepare(
        "INSERT OR REPLACE INTO cross_layer_chains(
            chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
            src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
            dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
            dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
            payload_summary, confidence, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
    )?;
    let mut chain_seq = 0usize;
    type ChainPairKey = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let mut seen_pair_keys: HashSet<ChainPairKey> = HashSet::new();

    // 1. Socket + Session + Pod semantic chains (including external peer endpoints & dead peer sockets)
    {
        let mut s = tx.prepare(
            "SELECT ks.sock_address, COALESCE(ks.state, st.state, ''), ks.src_ip, ks.src_port, ks.dst_ip, ks.dst_port,
                    ks.owner_pids_json, st.payload_preview_utf8, COALESCE(st.receive_unread_bytes, 0),
                    COALESCE(st.send_not_sent_bytes, 0)
             FROM kernel_sockets ks
             LEFT JOIN kernel_socket_states st ON st.sock_address = ks.sock_address
             WHERE ks.src_ip IS NOT NULL AND ks.dst_ip IS NOT NULL AND ks.dst_port IS NOT NULL AND ks.dst_port > 0",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let sock_addr: String = r.get(0)?;
            let st_norm =
                normalize_tcp_state(r.get::<_, Option<String>>(1)?.as_deref()).unwrap_or_default();
            if st_norm == "LISTEN" {
                continue;
            }
            let src_ip = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref());
            let src_port: Option<i64> = r.get(3)?;
            let dst_ip = normalize_ip(r.get::<_, Option<String>>(4)?.as_deref());
            let dst_port: Option<i64> = r.get(5)?;
            if is_loopback_or_unspecified(src_ip.as_deref())
                || is_loopback_or_unspecified(dst_ip.as_deref())
            {
                continue;
            }
            let oj: Option<String> = r.get(6)?;
            let owner_pid = oj
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<i64>>(s).ok())
                .and_then(|v| v.into_iter().next());
            let payload_prev: Option<String> = r.get(7)?;
            let recv_unread: i64 = r.get(8)?;

            let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
            let src_pod = pmeta
                .and_then(|p| p.pod_uid.as_deref())
                .and_then(|u| pod_by_uid.get(u))
                .or_else(|| src_ip.as_deref().and_then(|ip| ip_to_pod.get(ip)));
            let Some(spod) = src_pod else {
                continue;
            };
            let dst_pod = dst_ip.as_deref().and_then(|ip| ip_to_pod.get(ip));
            if dst_pod.map(|d| d.pod_uid == spod.pod_uid).unwrap_or(false) {
                continue;
            }
            let involves_target = spod.state.eq_ignore_ascii_case("target")
                || dst_pod
                    .map(|d| d.state.eq_ignore_ascii_case("target"))
                    .unwrap_or(false);
            if !involves_target
                && (is_infra_pod(spod.pod_namespace.as_deref(), spod.pod_name.as_deref())
                    || src_port == Some(5473)
                    || dst_port == Some(5473))
            {
                continue;
            }
            let src_ep = format_ep(src_ip.as_deref(), src_port);
            let dst_ep = format_ep(dst_ip.as_deref(), dst_port);
            let src_fd =
                owner_pid.and_then(|pid| fd_by_pid_sock.get(&(pid, sock_addr.clone())).copied());

            let matching_sess: Vec<&SessBrief> = sessions
                .iter()
                .filter(|sb| {
                    (sb.pod_uid.as_deref() == Some(spod.pod_uid.as_str())
                        || sb.host_pid == owner_pid)
                        && (sb.remote_ep == dst_ep
                            || dst_ep
                                .as_deref()
                                .map(|de| sb.remote_ep.as_deref() == Some(de))
                                .unwrap_or(false))
                })
                .collect();

            let mut corr_set: BTreeSet<String> = BTreeSet::new();
            let mut sess_msgs: Vec<String> = Vec::new();
            for sb in &matching_sess {
                for c in &sb.correlation_ids {
                    corr_set.insert(c.clone());
                }
                if let (Some(m), Some(u)) = (&sb.method_or_status, &sb.path_or_uri) {
                    sess_msgs.push(format!("{m} {u}"));
                } else if let Some(ref p) = sb.preview {
                    sess_msgs.push(clean_preview(p, 120));
                }
            }
            if let Some(ref pp) = payload_prev {
                if !pp.trim().is_empty() {
                    sess_msgs.push(format!("kqueue({})", clean_preview(pp, 120)));
                }
            }

            let peer_missing_live = dst_pod.map(|d| is_pod_dead_state(&d.state)).unwrap_or(true);
            let is_dead_peer = matches!(
                st_norm.as_str(),
                "CLOSE_WAIT" | "FIN_WAIT1" | "FIN_WAIT2" | "LAST_ACK" | "CLOSING"
            ) && (peer_missing_live || recv_unread > 0 || !sess_msgs.is_empty());

            if sess_msgs.is_empty() && dst_pod.is_none() && !is_dead_peer {
                continue;
            }

            if !seen_pair_keys.insert((
                Some(spod.pod_uid.clone()),
                dst_pod.map(|d| d.pod_uid.clone()),
                src_ep.clone(),
                dst_ep.clone(),
            )) {
                continue;
            }

            let chain_kind = if is_dead_peer {
                "dead_pod_peer_reconstruction"
            } else if dst_pod.is_some() {
                "direct_peer_chain"
            } else {
                "cross_layer_flow"
            };

            let data_arts = artifacts_by_pod
                .get(&spod.pod_uid)
                .cloned()
                .unwrap_or_default();
            chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                chain_kind,
                node_name,
                spod.pod_uid,
                spod.pod_name,
                spod.state,
                owner_pid,
                pmeta.map(|p| p.comm.as_str()),
                actor_by_pod.get(&spod.pod_uid).cloned(),
                src_fd,
                src_ep,
                Option::<String>::None,
                dst_pod.map(|_| node_name),
                dst_pod.map(|d| d.pod_uid.as_str()),
                dst_pod.and_then(|d| d.pod_name.as_deref()),
                dst_pod
                    .map(|d| d.state.as_str())
                    .unwrap_or(if is_dead_peer {
                        "TERMINATED_OR_EXTERNAL_PEER"
                    } else {
                        "EXTERNAL_OR_UNRESOLVED"
                    }),
                Option::<i64>::None,
                Option::<String>::None,
                dst_pod.and_then(|d| actor_by_pod.get(&d.pod_uid)).cloned(),
                Option::<i64>::None,
                dst_ep,
                serde_json::to_string(&data_arts)?,
                serde_json::to_string(&corr_set.into_iter().collect::<Vec<_>>())?,
                if sess_msgs.is_empty() {
                    None
                } else {
                    Some(sess_msgs.join(" | "))
                },
                if !matching_sess.is_empty() || payload_prev.is_some() {
                    "HIGH"
                } else {
                    "MEDIUM"
                },
                json!({
                    "tcp_state": st_norm,
                    "sock_address": sock_addr,
                    "receive_unread_bytes": recv_unread,
                    "session_buffer_matches": matching_sess.len(),
                })
                .to_string(),
            ])?;
        }
    }

    // 2. Dead pod reconstruction via TIME_WAIT, dead SLAB tasks, or shared secrets when socket is gone
    for dpod in &dead_pods {
        let dead_has_chain = seen_pair_keys.iter().any(|(sp, dp, _, _)| {
            sp.as_deref() == Some(dpod.pod_uid.as_str())
                || dp.as_deref() == Some(dpod.pod_uid.as_str())
        });
        if dead_has_chain {
            continue;
        }
        // Check sessions referencing dpod.pod_uid or TIME_WAIT referencing dpod.netns_inum / dpod.pod_ip
        let mut s_tw = tx.prepare(
            "SELECT src_ip, src_port, dst_ip, dst_port, netns_inum FROM kernel_timewait_sockets",
        )?;
        let mut rows = s_tw.query([])?;
        while let Some(r) = rows.next()? {
            let sip = normalize_ip(r.get::<_, Option<String>>(0)?.as_deref());
            let sport: Option<i64> = r.get(1)?;
            let dip = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref());
            let dport: Option<i64> = r.get(3)?;
            let ni: Option<i64> = r.get(4)?;
            let unique_netns_match = dpod.netns_inum.is_some()
                && dpod.netns_inum == ni
                && ni.is_some_and(|n| netns_counts.get(&n) == Some(&1));
            let unique_ip_match = dpod.pod_ip.is_some()
                && dpod
                    .pod_ip
                    .as_deref()
                    .is_some_and(|ip| ip_counts.get(ip) == Some(&1))
                && (sip == dpod.pod_ip || dip == dpod.pod_ip);
            if !unique_netns_match && !unique_ip_match {
                continue;
            }
            let peer_ip = if (dpod.pod_ip.is_some() && dpod.pod_ip == sip) || unique_netns_match {
                dip.as_deref()
            } else {
                sip.as_deref()
            };
            let peer_pod = peer_ip.and_then(|ip| ip_to_pod.get(ip));
            chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                "dead_pod_peer_reconstruction",
                node_name,
                dpod.pod_uid,
                dpod.pod_name,
                dpod.state,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                Option::<i64>::None,
                format_ep(sip.as_deref(), sport),
                Option::<String>::None,
                peer_pod.map(|_| node_name),
                peer_pod.map(|p| p.pod_uid.as_str()),
                peer_pod.and_then(|p| p.pod_name.as_deref()),
                peer_pod.map(|p| p.state.as_str()),
                Option::<i64>::None,
                Option::<String>::None,
                peer_pod.and_then(|p| actor_by_pod.get(&p.pod_uid)).cloned(),
                Option::<i64>::None,
                format_ep(dip.as_deref(), dport),
                serde_json::to_string(
                    &artifacts_by_pod
                        .get(&dpod.pod_uid)
                        .cloned()
                        .unwrap_or_default()
                )?,
                "[]",
                Some(
                    "TIME_WAIT residual linking terminated pod namespace to peer endpoint"
                        .to_string()
                ),
                "HIGH",
                json!({ "timewait_netns": ni }).to_string(),
            ])?;
        }
    }

    populate_typed_request_chains(tx)?;
    Ok(())
}

/// Populate cluster `container_drift_files`, cross-node-enriched `session_buffers`,
/// and cluster-wide + multi-hop `cross_layer_chains`.
pub(crate) fn populate_cluster_cross_layer(
    tx: &Transaction,
    node_dirs: &[(String, PathBuf)],
) -> Result<()> {
    #[derive(Clone)]
    struct ClusterPod {
        node_name: String,
        pod_uid: String,
        pod_name: Option<String>,
        pod_namespace: Option<String>,
        state: String,
        pod_ip: Option<String>,
    }

    let mut pods_by_uid: HashMap<String, ClusterPod> = HashMap::new();
    let mut ip_to_pod: HashMap<String, ClusterPod> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT node_name, pod_uid, pod_name, pod_namespace, pod_ip, state FROM pod_inventory",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(1)?)) else {
                continue;
            };
            let cp = ClusterPod {
                node_name: r.get(0)?,
                pod_uid: uid.clone(),
                pod_name: r.get(2)?,
                pod_namespace: r.get(3)?,
                pod_ip: normalize_ip(r.get::<_, Option<String>>(4)?.as_deref()),
                state: r.get(5)?,
            };
            if let Some(ref ip) = cp.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            pods_by_uid.insert(uid, cp);
        }
        for cp in pods_by_uid.values() {
            if is_infra_pod(cp.pod_namespace.as_deref(), cp.pod_name.as_deref()) {
                continue;
            }
            if let Some(ref ip) = cp.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) && ip_counts.get(ip) == Some(&1) {
                    ip_to_pod.insert(ip.clone(), cp.clone());
                }
            }
        }
    }

    let mut ct_dnat: HashMap<(String, i64), (String, i64)> = HashMap::new();
    let mut actors_by_pod: HashMap<String, String> = HashMap::new();
    let mut fds_by_pod_sk: HashMap<(String, String), i64> = HashMap::new();
    let mut fds_by_pod: HashMap<String, Vec<String>> = HashMap::new();
    let mut procs_by_pod_pid: HashMap<(String, i64), String> = HashMap::new();
    let mut first_proc_by_pod: HashMap<String, (i64, String)> = HashMap::new();

    for (slug, dir) in node_dirs {
        let Ok(ndb) =
            Connection::open_with_flags(dir.join("analysis.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            continue;
        };
        let has_table = |name: &str| -> bool {
            ndb.query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
                [name],
                |_| Ok(()),
            )
            .is_ok()
        };

        if has_table("kernel_conntrack") {
            if let Ok(mut s) = ndb.prepare(
                "SELECT orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port
                 FROM kernel_conntrack WHERE orig_dst_ip IS NOT NULL AND reply_src_ip IS NOT NULL",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let (Some(oi), Some(op), Some(ri), Some(rp)) = (
                            normalize_ip(r.get::<_, Option<String>>(0).unwrap_or(None).as_deref()),
                            r.get::<_, Option<i64>>(1).unwrap_or(None),
                            normalize_ip(r.get::<_, Option<String>>(2).unwrap_or(None).as_deref()),
                            r.get::<_, Option<i64>>(3).unwrap_or(None),
                        ) {
                            ct_dnat.entry((oi, op)).or_insert((ri, rp));
                        }
                    }
                }
            }
        }

        if has_table("processes") {
            let mut tids_by_uid: HashMap<String, Vec<String>> = HashMap::new();
            let mut pks_by_uid: HashMap<String, Vec<String>> = HashMap::new();
            if let Ok(mut s) = ndb.prepare(
                "SELECT process_key, target_id, host_pid, comm, pod_uid FROM processes WHERE pod_uid IS NOT NULL",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk: String = r.get(0).unwrap_or_default();
                        let tid: Option<String> = r.get(1).unwrap_or(None);
                        let pid: i64 = r.get(2).unwrap_or(0);
                        let comm: String = r.get(3).unwrap_or_default();
                        let Some(uid) = normalize_pod_uid(
                            r.get::<_, Option<String>>(4).unwrap_or(None).as_deref(),
                        ) else {
                            continue;
                        };
                        procs_by_pod_pid.insert((uid.clone(), pid), comm.clone());
                        first_proc_by_pod
                            .entry(uid.clone())
                            .and_modify(|(ep, ec)| {
                                if ec == "pause" && !comm.is_empty() && comm != "pause" {
                                    *ep = pid;
                                    *ec = comm.clone();
                                }
                            })
                            .or_insert_with(|| (pid, comm.clone()));
                        pks_by_uid.entry(uid.clone()).or_default().push(pk);
                        if let Some(t) = tid {
                            tids_by_uid.entry(uid).or_default().push(t);
                        }
                    }
                }
            }
            for (uid, pks) in &pks_by_uid {
                let tids = tids_by_uid.get(uid).map(|v| v.as_slice()).unwrap_or(&[]);
                if let Some(act) = summarize_runtime_actors_from_db(&ndb, tids, pks) {
                    actors_by_pod.insert(uid.clone(), act);
                }
            }
        }

        if has_table("kernel_fds") && has_table("processes") {
            if let Ok(mut s) = ndb.prepare(
                "SELECT p.pod_uid, f.fd, f.path, f.sk_address FROM kernel_fds f
                 JOIN processes p ON p.process_key = f.process_key
                 WHERE p.pod_uid IS NOT NULL",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let Some(uid) = normalize_pod_uid(
                            r.get::<_, Option<String>>(0).unwrap_or(None).as_deref(),
                        ) else {
                            continue;
                        };
                        let fd_num: i64 = r.get(1).unwrap_or(0);
                        let path: String = r
                            .get::<_, Option<String>>(2)
                            .unwrap_or(None)
                            .unwrap_or_default();
                        let sk: Option<String> = r.get(3).unwrap_or(None);
                        if let Some(sa) = sk {
                            fds_by_pod_sk.insert((uid.clone(), sa), fd_num);
                        }
                        if is_interesting_workload_artifact_path(&path) {
                            let list = fds_by_pod.entry(uid).or_default();
                            if !list.contains(&path) {
                                list.push(path);
                            }
                        }
                    }
                }
            }
        }

        // Copy `container_drift_files`
        if has_table("container_drift_files") {
            if let Ok(mut s) = ndb.prepare(
                "SELECT drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid, comm,
                        drift_kind, backing_source, path, file_id, inode_address, unlinked, is_executable,
                        elf_classification, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
                        preview_text, basis_json
                 FROM container_drift_files",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let did: String = r.get(0)?;
                        let fid: Option<String> = r.get(11)?;
                        let uid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
                        let path: String = r.get(10)?;
                        let elf_cls: Option<String> = r.get(15)?;
                        if let Some(ref u) = uid {
                            let label = format!("{path} [{}]", elf_cls.as_deref().unwrap_or("drift"));
                            let list = fds_by_pod.entry(u.clone()).or_default();
                            if !list.contains(&label) {
                                list.push(label);
                            }
                        }
                        tx.execute(
                            "INSERT OR REPLACE INTO container_drift_files(
                                drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid, comm,
                                drift_kind, backing_source, path, file_id, inode_address, unlinked, is_executable,
                                elf_classification, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
                                preview_text, basis_json
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                            params![
                                format!("{slug}:{did}"),
                                r.get::<_, String>(1)?,
                                uid,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<i64>>(6)?,
                                r.get::<_, Option<String>>(7)?,
                                r.get::<_, String>(8)?,
                                r.get::<_, String>(9)?,
                                path,
                                fid.map(|f| format!("{slug}:{f}")),
                                r.get::<_, Option<String>>(12)?,
                                r.get::<_, i64>(13)?,
                                r.get::<_, i64>(14)?,
                                elf_cls,
                                r.get::<_, Option<i64>>(16)?,
                                r.get::<_, Option<i64>>(17)?,
                                r.get::<_, Option<String>>(18)?,
                                r.get::<_, i64>(19)?,
                                r.get::<_, Option<String>>(20)?,
                                r.get::<_, Option<String>>(21)?,
                            ],
                        )?;
                    }
                }
            }
        }

        // Copy `session_buffers` with cross-node peer resolution
        if has_table("session_buffers") {
            if let Ok(mut s) = ndb.prepare(
                "SELECT session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id,
                        host_pid, comm, protocol, direction, source_kind, fd, sock_address,
                        local_endpoint, remote_endpoint, peer_node, peer_pod_uid, peer_pod_name,
                        method_or_status, path_or_uri, host_header, correlation_ids_json, byte_length,
                        address_or_offset, preview_utf8, preview_hex, basis_json
                 FROM session_buffers",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let sid: String = r.get(0)?;
                        let pk: Option<String> = r.get(5)?;
                        let tid: Option<String> = r.get(6)?;
                        let remote_ep: Option<String> = r.get(15)?;
                        let host_hdr: Option<String> = r.get(21)?;
                        let mut peer_node: Option<String> = r.get(16)?;
                        let mut peer_uid: Option<String> =
                            normalize_pod_uid(r.get::<_, Option<String>>(17)?.as_deref());
                        let mut peer_name: Option<String> = r.get(18)?;

                        if peer_uid.is_none() && r.get::<_, String>(11)? != "go_http_request" {
                            let (ep_ip, ep_port) = remote_ep
                                .as_deref()
                                .or(host_hdr.as_deref())
                                .map(split_host_port)
                                .unwrap_or((None, None));
                            let resolved_ip = ep_ip.and_then(|ip| {
                                if let Some(p) = ep_port {
                                    ct_dnat.get(&(ip.clone(), p)).map(|(ri, _)| ri.clone()).or(Some(ip))
                                } else {
                                    Some(ip)
                                }
                            });
                            if let Some(cp) = resolved_ip.as_deref().and_then(|ip| ip_to_pod.get(ip))
                            {
                                peer_node = Some(cp.node_name.clone());
                                peer_uid = Some(cp.pod_uid.clone());
                                peer_name = cp.pod_name.clone();
                            }
                        }

                        tx.execute(
                            "INSERT OR REPLACE INTO session_buffers(
                                session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id,
                                host_pid, comm, protocol, direction, source_kind, fd, sock_address,
                                local_endpoint, remote_endpoint, peer_node, peer_pod_uid, peer_pod_name,
                                method_or_status, path_or_uri, host_header, correlation_ids_json, byte_length,
                                address_or_offset, preview_utf8, preview_hex, basis_json
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
                            params![
                                format!("{slug}:{sid}"),
                                r.get::<_, String>(1)?,
                                normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref()),
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                pk.map(|p| format!("{slug}:{p}")),
                                tid.map(|t| format!("{slug}:{t}")),
                                r.get::<_, Option<i64>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, String>(9)?,
                                r.get::<_, Option<String>>(10)?,
                                r.get::<_, String>(11)?,
                                r.get::<_, Option<i64>>(12)?,
                                r.get::<_, Option<String>>(13)?,
                                r.get::<_, Option<String>>(14)?,
                                remote_ep,
                                peer_node,
                                peer_uid,
                                peer_name,
                                r.get::<_, Option<String>>(19)?,
                                r.get::<_, Option<String>>(20)?,
                                host_hdr,
                                r.get::<_, Option<String>>(22)?,
                                r.get::<_, i64>(23)?,
                                r.get::<_, Option<String>>(24)?,
                                r.get::<_, Option<String>>(25)?,
                                r.get::<_, Option<String>>(26)?,
                                r.get::<_, Option<String>>(27)?,
                            ],
                        )?;
                    }
                }
            }
        }
    }

    // Load cluster session_buffers for enrichment & correlation-ID multi-hop stitching
    #[derive(Clone)]
    struct CSess {
        node_name: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        fd: Option<i64>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
        method_or_status: Option<String>,
        path_or_uri: Option<String>,
        correlation_ids: Vec<String>,
        preview: Option<String>,
    }
    let mut csessions = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT node_name, pod_uid, pod_name, host_pid, comm, fd, local_endpoint, remote_endpoint, peer_pod_uid,
                    method_or_status, path_or_uri, correlation_ids_json, preview_utf8
             FROM session_buffers",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let cj: Option<String> = r.get(11)?;
            let corr: Vec<String> = cj
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            csessions.push(CSess {
                node_name: r.get(0)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                pod_name: r.get(2)?,
                host_pid: r.get(3)?,
                comm: r.get(4)?,
                fd: r.get(5)?,
                local_ep: r.get(6)?,
                remote_ep: r.get(7)?,
                method_or_status: r.get(9)?,
                path_or_uri: r.get(10)?,
                correlation_ids: corr,
                preview: r.get(12)?,
            });
        }
    }

    let mut stmt_chain = tx.prepare(
        "INSERT OR REPLACE INTO cross_layer_chains(
            chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
            src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
            dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
            dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
            payload_summary, confidence, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
    )?;
    let mut chain_seq = 0usize;
    let mut workload_adj: HashMap<String, HashSet<String>> = HashMap::new();

    // 1. Build rich semantic chains from workload `horizontal_relations`
    {
        let mut s = tx.prepare(
            "SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                    dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                    confidence, basis_json, COALESCE(flow_category, 'workload')
             FROM horizontal_relations",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let flow_cat: String = r.get(16)?;
            if flow_cat == "infra" {
                continue;
            }
            let rel_kind: String = r.get(1)?;
            let src_node: Option<String> = r.get(3)?;
            let src_uid = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref());
            let src_name: Option<String> = r.get(5)?;
            let src_pid_raw: Option<i64> = r.get(6)?;
            let src_ep: Option<String> = r.get(7)?;
            let dst_node: Option<String> = r.get(8)?;
            let dst_uid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
            let dst_name: Option<String> = r.get(10)?;
            let dst_pid_raw: Option<i64> = r.get(11)?;
            let dst_ep: Option<String> = r.get(12)?;
            let vip: Option<String> = r.get(13)?;
            let conf: String = r.get(14)?;

            let s_pod = src_uid.as_deref().and_then(|u| pods_by_uid.get(u));
            let d_pod = dst_uid.as_deref().and_then(|u| pods_by_uid.get(u));
            let involves_target = s_pod
                .map(|p| p.state.eq_ignore_ascii_case("target"))
                .unwrap_or(false)
                || d_pod
                    .map(|p| p.state.eq_ignore_ascii_case("target"))
                    .unwrap_or(false);
            let src_infra = is_infra_pod(
                s_pod.and_then(|p| p.pod_namespace.as_deref()),
                s_pod
                    .and_then(|p| p.pod_name.as_deref())
                    .or(src_name.as_deref()),
            );
            let dst_infra = is_infra_pod(
                d_pod.and_then(|p| p.pod_namespace.as_deref()),
                d_pod
                    .and_then(|p| p.pod_name.as_deref())
                    .or(dst_name.as_deref()),
            );
            if !involves_target
                && (src_infra
                    || dst_infra
                    || endpoint_port(src_ep.as_deref()) == Some(5473)
                    || endpoint_port(dst_ep.as_deref()) == Some(5473))
            {
                continue;
            }
            if let (Some(su), Some(du)) = (src_uid.as_deref(), dst_uid.as_deref()) {
                workload_adj
                    .entry(su.to_string())
                    .or_default()
                    .insert(du.to_string());
                workload_adj
                    .entry(du.to_string())
                    .or_default()
                    .insert(su.to_string());
            }
            let s_pid = src_pid_raw.or_else(|| {
                src_uid
                    .as_deref()
                    .and_then(|u| first_proc_by_pod.get(u).map(|(p, _)| *p))
            });
            let d_pid = dst_pid_raw.or_else(|| {
                dst_uid
                    .as_deref()
                    .and_then(|u| first_proc_by_pod.get(u).map(|(p, _)| *p))
            });
            let s_comm = src_uid.as_deref().and_then(|u| {
                s_pid
                    .and_then(|p| procs_by_pod_pid.get(&(u.to_string(), p)))
                    .or_else(|| first_proc_by_pod.get(u).map(|(_, c)| c))
                    .cloned()
            });
            let d_comm = dst_uid.as_deref().and_then(|u| {
                d_pid
                    .and_then(|p| procs_by_pod_pid.get(&(u.to_string(), p)))
                    .or_else(|| first_proc_by_pod.get(u).map(|(_, c)| c))
                    .cloned()
            });

            let mut data_arts = Vec::new();
            for uid in [src_uid.as_deref(), dst_uid.as_deref()]
                .into_iter()
                .flatten()
            {
                if let Some(files) = fds_by_pod.get(uid) {
                    let pname = pods_by_uid
                        .get(uid)
                        .and_then(|p| p.pod_name.as_deref())
                        .unwrap_or(uid);
                    for f in files {
                        let tagged = format!("{pname}:{f}");
                        if !data_arts.contains(&tagged) {
                            data_arts.push(tagged);
                        }
                    }
                }
            }

            let mut corr_set: BTreeSet<String> = BTreeSet::new();
            let mut pay_msgs: Vec<String> = Vec::new();
            let mut src_fd: Option<i64> = None;
            let mut dst_fd: Option<i64> = None;
            for sb in &csessions {
                let s_match = src_uid.is_some()
                    && sb.pod_uid == src_uid
                    && sb.fd.is_some()
                    && sb.local_ep == src_ep
                    && (sb.remote_ep == dst_ep || sb.remote_ep == vip);
                let d_match = dst_uid.is_some()
                    && sb.pod_uid == dst_uid
                    && sb.fd.is_some()
                    && sb.local_ep == dst_ep
                    && sb.remote_ep == src_ep;
                if s_match || d_match {
                    if s_match && src_fd.is_none() {
                        src_fd = sb.fd;
                    }
                    if d_match && dst_fd.is_none() {
                        dst_fd = sb.fd;
                    }
                    for c in &sb.correlation_ids {
                        corr_set.insert(c.clone());
                    }
                    if let (Some(m), Some(u)) = (&sb.method_or_status, &sb.path_or_uri) {
                        let line = format!("{}: {m} {u}", sb.pod_name.as_deref().unwrap_or("-"));
                        if !pay_msgs.contains(&line) {
                            pay_msgs.push(line);
                        }
                    } else if let Some(ref p) = sb.preview {
                        let line = format!(
                            "{}: {}",
                            sb.pod_name.as_deref().unwrap_or("-"),
                            clean_preview(p, 100)
                        );
                        if !pay_msgs.contains(&line) && pay_msgs.len() < 3 {
                            pay_msgs.push(line);
                        }
                    }
                }
            }

            let is_dead = s_pod.map(|p| is_pod_dead_state(&p.state)).unwrap_or(false)
                || d_pod.map(|p| is_pod_dead_state(&p.state)).unwrap_or(false);
            let chain_kind = if is_dead {
                "dead_pod_peer_reconstruction"
            } else if vip.is_some() {
                "conntrack_dnat_chain"
            } else {
                "direct_peer_chain"
            };

            chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:cluster:{chain_seq}"),
                "cluster",
                chain_kind,
                src_node,
                src_uid,
                src_name.or_else(|| s_pod.and_then(|p| p.pod_name.clone())),
                s_pod.map(|p| p.state.as_str()),
                s_pid,
                s_comm,
                src_uid
                    .as_deref()
                    .and_then(|u| actors_by_pod.get(u))
                    .cloned(),
                src_fd,
                src_ep,
                vip,
                dst_node,
                dst_uid,
                dst_name.or_else(|| d_pod.and_then(|p| p.pod_name.clone())),
                d_pod.map(|p| p.state.as_str()),
                d_pid,
                d_comm,
                dst_uid
                    .as_deref()
                    .and_then(|u| actors_by_pod.get(u))
                    .cloned(),
                dst_fd,
                dst_ep,
                serde_json::to_string(&data_arts)?,
                serde_json::to_string(&corr_set.into_iter().collect::<Vec<_>>())?,
                if pay_msgs.is_empty() {
                    None
                } else {
                    Some(pay_msgs.join(" | "))
                },
                conf,
                json!({ "relation_id": r.get::<_, String>(0)?, "relation_kind": rel_kind })
                    .to_string(),
            ])?;
        }
    }

    // 2. Shared correlation ID multi-hop service chains across nodes/pods
    let mut by_corr: BTreeMap<String, Vec<&CSess>> = BTreeMap::new();
    for sb in &csessions {
        for cid in &sb.correlation_ids {
            if cid.len() >= 6 {
                by_corr.entry(cid.clone()).or_default().push(sb);
            }
        }
    }
    for (cid, hits) in by_corr {
        let hit_uids: HashSet<String> = hits.iter().filter_map(|h| h.pod_uid.clone()).collect();
        let connected_hits: Vec<&CSess> = hits
            .iter()
            .copied()
            .filter(|h| {
                h.pod_uid.as_deref().is_some_and(|u| {
                    workload_adj
                        .get(u)
                        .is_some_and(|nbrs| nbrs.iter().any(|n| n != u && hit_uids.contains(n)))
                })
            })
            .collect();
        let mut hops: Vec<Value> = Vec::new();
        let mut seen_pods: HashSet<String> = HashSet::new();
        let mut node_order: Vec<String> = Vec::new();
        let mut data_arts: Vec<String> = Vec::new();
        for h in &connected_hits {
            let pkey = h
                .pod_uid
                .clone()
                .unwrap_or_else(|| format!("{}:{}", h.node_name, h.host_pid.unwrap_or(0)));
            if !seen_pods.insert(pkey) {
                continue;
            }
            if !node_order.contains(&h.node_name) {
                node_order.push(h.node_name.clone());
            }
            if let Some(ref u) = h.pod_uid {
                if let Some(files) = fds_by_pod.get(u) {
                    let pname = h.pod_name.as_deref().unwrap_or(u);
                    for f in files {
                        let tagged = format!("{pname}:{f}");
                        if !data_arts.contains(&tagged) {
                            data_arts.push(tagged);
                        }
                    }
                }
            }
            hops.push(json!({
                "node": h.node_name,
                "pod_uid": h.pod_uid,
                "pod_name": h.pod_name,
                "pid": h.host_pid,
                "comm": h.comm,
                "fd": h.fd,
                "local_endpoint": h.local_ep,
                "remote_endpoint": h.remote_ep,
                "method_or_status": h.method_or_status,
                "path_or_uri": h.path_or_uri,
            }));
        }
        if hops.len() < 2 {
            continue;
        }
        let first = connected_hits[0];
        let last = connected_hits
            .iter()
            .copied()
            .rfind(|h| h.pod_uid != first.pod_uid)
            .unwrap_or(*connected_hits.last().unwrap());
        let first_state = first
            .pod_uid
            .as_deref()
            .and_then(|u| pods_by_uid.get(u))
            .map(|p| p.state.as_str());
        let last_state = last
            .pod_uid
            .as_deref()
            .and_then(|u| pods_by_uid.get(u))
            .map(|p| p.state.as_str());

        chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:cluster:{chain_seq}"),
            "cluster",
            "multi_hop_correlation",
            first.node_name,
            first.pod_uid,
            first.pod_name,
            first_state,
            first.host_pid,
            first.comm,
            first
                .pod_uid
                .as_deref()
                .and_then(|u| actors_by_pod.get(u))
                .cloned(),
            first.fd,
            first.local_ep,
            Option::<String>::None,
            last.node_name,
            last.pod_uid,
            last.pod_name,
            last_state,
            last.host_pid,
            last.comm,
            last.pod_uid
                .as_deref()
                .and_then(|u| actors_by_pod.get(u))
                .cloned(),
            last.fd,
            last.local_ep,
            serde_json::to_string(&data_arts)?,
            serde_json::to_string(&vec![&cid])?,
            Some(format!(
                "{} pods across nodes [{}]: {}",
                hops.len(),
                node_order.join(" -> "),
                cid
            )),
            "MEDIUM",
            json!({
                "direction_confirmed": false,
                "correlation_id": cid,
                "hops": hops,
            })
            .to_string(),
        ])?;
    }

    populate_typed_request_chains(tx)?;
    Ok(())
}

fn populate_typed_request_chains(tx: &Transaction) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO cross_layer_chains(
            chain_id,scope,chain_kind,src_node,src_pod_uid,src_pod_name,src_pid,src_comm,
            src_runtime_actor,src_fd,src_endpoint,dst_node,dst_pod_uid,dst_pod_name,dst_endpoint,
            data_artifacts_json,correlation_ids_json,payload_summary,confidence,basis_json)
         SELECT 'request:' || session_id,'intra_node','go_http_request_association',node_name,pod_uid,pod_name,host_pid,comm,
            'goroutine ' || json_extract(basis_json,'$.goid') || ' request=' || address_or_offset,
            fd,local_endpoint,peer_node,peer_pod_uid,peer_pod_name,remote_endpoint,'[]','[]',
            method_or_status || ' ' || path_or_uri,'MEDIUM',json_set(basis_json,'$.direction_confirmed',json('false'))
         FROM session_buffers WHERE source_kind='go_http_request' AND sock_address IS NOT NULL
            AND peer_pod_uid IS NOT NULL AND json_extract(basis_json,'$.goid') IS NOT NULL",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};

    #[test]
    fn typed_requests_require_current_response_process_identity_and_both_endpoints() {
        for (start, ambiguous_peer) in [(100, false), (0, false), (100, true)] {
            let mut db = Connection::open_in_memory().unwrap();
            for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
                db.execute_batch(schema).unwrap();
            }
            db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES ('run','0','complete','boot','node');
                INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES ('core','run','core','core','',1,'complete');
                INSERT INTO processes(process_key,target_id,host_pid,comm,starttime_ticks,pod_uid,pod_name,match_status,detail_file,json_pointer)
                VALUES ('p1','10:100',10,'server',100,'11111111-1111-1111-1111-111111111111','server','matched','',''),
                       ('p2',NULL,20,'client',200,'22222222-2222-2222-2222-222222222222','client','kernel_only','',''),
                       ('p3',NULL,30,'decoy',300,'33333333-3333-3333-3333-333333333333','decoy','kernel_only','','');
                INSERT INTO pod_inventory(node_name,pod_uid,pod_name,state,confidence,basis_json) VALUES
                ('node','11111111-1111-1111-1111-111111111111','server','active','HIGH','{}'),
                ('node','22222222-2222-2222-2222-222222222222','client','active','HIGH','{}'),
                ('node','33333333-3333-3333-3333-333333333333','decoy','active','HIGH','{}');
                INSERT INTO kernel_fds(process_key,host_pid,fd,file_address,kind,path,sk_address,detail_file,json_pointer,binding_pointer)
                VALUES ('p1',10,5,'file','socket','socket:[1]','sock1','','','');
                INSERT INTO kernel_sockets(sock_address,protocol,state,src_ip,src_port,dst_ip,dst_port,owner_pids_json,detail_file,json_pointer) VALUES
                ('sock1','TCP','ESTABLISHED','10.0.0.1',8080,'10.0.0.2',4567,'[10]','',''),
                ('sock2','TCP','ESTABLISHED','10.0.0.2',4567,'10.0.0.1',8080,'[20]','','');").unwrap();
            db.execute(
                "UPDATE processes SET starttime_ticks=?1 WHERE process_key='p1'",
                [start],
            )
            .unwrap();
            if ambiguous_peer {
                db.execute("UPDATE kernel_sockets SET owner_pids_json='[20,30]' WHERE sock_address='sock2'",[]).unwrap();
            }
            let base = json!({"goid":7,"request_state":"current","fd":5,"local_endpoint":"10.0.0.1:8080","remote_endpoint":"10.0.0.2:4567","request_remote":"10.0.0.2:4567","method":"GET","uri":"/shared-text","host":"same-token","request_address":"0x10000"});
            let mut payloads = vec![base.clone(); 5];
            payloads[1]["request_state"] = json!("not_current");
            payloads[2]["remote_endpoint"] = json!("10.0.0.2:9999");
            payloads[3]["local_endpoint"] = json!("10.0.0.1:8081");
            payloads[4]["fd"] = json!(6);
            let records: Vec<_> = payloads
                .into_iter()
                .enumerate()
                .map(|(i, payload)| rrudrok_runtime::EvidenceRecordItem {
                    record_id: format!("req{i}"),
                    target_id: "10:100".into(),
                    input_id: "core".into(),
                    kind: "go_http_request".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload,
                })
                .collect();
            let rt = TargetAnalysisResult {
                target_id: "10:100".into(),
                engine: "runtime".into(),
                runtime: "go".into(),
                version: Some("go1.26.8".into()),
                status: "complete".into(),
                records,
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
            let temp = tempfile::tempdir().unwrap();
            let mut pack = JsonlPackWriter::create(temp.path(), "records/details.jsonl").unwrap();
            let tx = db.transaction().unwrap();
            let mut count = 0;
            let mut inserted = HashSet::new();
            populate_handles_and_sessions(
                &tx,
                "node",
                &[rt],
                &HashMap::from([("10:100".into(), "core".into())]),
                &mut pack,
                &mut count,
                &mut inserted,
            )
            .unwrap();
            populate_typed_request_chains(&tx).unwrap();
            let linked:i64=tx.query_row("SELECT count(*) FROM session_buffers WHERE source_kind='go_http_request' AND sock_address IS NOT NULL",[],|r|r.get(0)).unwrap();
            assert_eq!(linked, if start == 100 { 1 } else { 0 });
            let peer_count:i64=tx.query_row("SELECT count(*) FROM session_buffers WHERE source_kind='go_http_request' AND peer_pod_uid IS NOT NULL",[],|r|r.get(0)).unwrap();
            let chains:i64=tx.query_row("SELECT count(*) FROM cross_layer_chains WHERE chain_kind='go_http_request_association'",[],|r|r.get(0)).unwrap();
            assert_eq!(chains, peer_count);
            assert_eq!(
                peer_count,
                if start == 100 && !ambiguous_peer {
                    1
                } else {
                    0
                }
            );
        }
    }
}
