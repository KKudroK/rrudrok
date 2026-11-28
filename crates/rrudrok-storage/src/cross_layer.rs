//! Cross-layer semantic linking, plaintext HTTP/wire session recovery, and dead-pod peer reconstruction.

use anyhow::Result;
use rayon::prelude::*;
use rrudrok_core::control_socket::{ControlConnection, ControlTrace};
use rrudrok_core::elf_core::{ElfCore, PodTarget};
use rrudrok_core::tls_crypto::{
    carve_tls_ciphertext_records, chacha20_poly1305_open, decode_base64_flex,
    decrypt_tls_records_any_seq, decrypt_tls_stream, invert_aes_dec_schedule_to_master_key,
    invert_aes_round_words_to_master_key, tls_version_label, try_decrypt_aead_blob_with_key,
    try_decrypt_aes_gcm_with_carved_key, try_decrypt_chacha_with_candidate,
    try_decrypt_openssl_salted_blob, try_decrypt_ransomware_blob, AesGcmPreparedKey,
    CarvedChaChaCandidate, DecryptedTlsRecord, SymmetricCipherKind, TlsHalfConnState,
    VerifiedSymmetricPlaintext,
};
use rrudrok_kernel::cri_wire::{decode_http2_plain_streams, is_cri_socket_path};
use rrudrok_kernel::network::{KernelSocketRecord, NetworkScanResult};
use rrudrok_kernel::processes::{KernelFdRecord, ProcessRecord};
use rrudrok_kernel::slab::ResidualTlsSkbRecord;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::core_scan::extract_correlation_ids;
use rrudrok_runtime::tls_carve::RuntimeTlsMaterial;
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection, Statement, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::net::{
    is_loopback_or_unspecified, is_pseudo_fs_path, norm_hex, normalize_container_id, normalize_ip,
    normalize_pod_uid, normalize_tcp_state,
};
use crate::writer::{BinPackWriter, JsonlPackWriter};

const INSERT_CHAIN: &str = "INSERT OR REPLACE INTO cross_layer_chains(
            chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
            src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
            dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
            dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
            payload_summary, confidence, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)";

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
    let is_enc_artifact = [".enc", ".locked", ".crypt", ".encrypted", ".ransom"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    if lower.starts_with("/var/log/") && is_enc_artifact {
        return true;
    }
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

fn format_decrypted_tls_payload(
    plaintext: &[u8],
    alpn: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>, String) {
    let lossy = String::from_utf8_lossy(plaintext);
    let (_proto, _dir, method, uri, host) = classify_text_session(&lossy);
    if method.is_some() {
        return (method, uri, host, clean_preview(&lossy, 800));
    }

    if alpn == Some("h2") || plaintext.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        let streams = decode_http2_plain_streams(plaintext);
        if !streams.is_empty() {
            let first = &streams[0];
            let m = first.method.clone().or_else(|| first.status.clone());
            let p = first.path.clone();
            let h = first.authority.clone();
            let mut parts = Vec::new();
            for st in streams.iter().take(4) {
                let head = st
                    .method
                    .as_deref()
                    .or(st.status.as_deref())
                    .unwrap_or("H2");
                let path = st.path.as_deref().unwrap_or("-");
                let body = if st.data.is_empty() {
                    String::new()
                } else {
                    format!(" body={}", String::from_utf8_lossy(&st.data))
                };
                parts.push(format!("stream={} {} {}{}", st.stream_id, head, path, body));
            }
            return (m, p, h, clean_preview(&parts.join(" | "), 800));
        }
    }

    let printable = plaintext
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    if !plaintext.is_empty() && printable * 4 >= plaintext.len() * 3 {
        return (None, None, None, clean_preview(&lossy, 800));
    }
    (
        None,
        None,
        None,
        format!(
            "binary({}B): {}",
            plaintext.len(),
            hex::encode(&plaintext[..plaintext.len().min(96)])
        ),
    )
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

struct DecryptedEmitSpec<'a> {
    direction: &'a str,
    source_kind: &'a str,
    plaintext: Vec<u8>,
    tag_verified: bool,
    aead_algorithm: Option<String>,
    tls_version_label: Option<String>,
    seqs: Vec<u64>,
    skipped_non_app: usize,
    skb_addrs: Vec<String>,
    queue_sock: Option<String>,
}

fn aggregate_decrypted_app_records(
    records: Vec<DecryptedTlsRecord>,
    direction: &'static str,
    source_kind: &'static str,
    skb_addrs: Vec<String>,
    queue_sock: Option<String>,
    emits: &mut Vec<DecryptedEmitSpec<'_>>,
) {
    let mut app_bytes = Vec::new();
    let mut seqs = Vec::new();
    let mut skipped = 0usize;
    let mut alg = None;
    let mut ver_lbl = None;
    for r in records {
        if r.inner_type == 23 {
            if alg.is_none() {
                alg = Some(r.aead_algorithm.clone());
            }
            if ver_lbl.is_none() {
                ver_lbl = Some(tls_version_label(r.tls_version).to_string());
            }
            seqs.push(r.matched_seq);
            app_bytes.extend_from_slice(&r.plaintext);
        } else {
            skipped += 1;
        }
    }
    if !app_bytes.is_empty() {
        emits.push(DecryptedEmitSpec {
            direction,
            source_kind,
            plaintext: app_bytes,
            tag_verified: true,
            aead_algorithm: alg,
            tls_version_label: ver_lbl,
            seqs,
            skipped_non_app: skipped,
            skb_addrs,
            queue_sock,
        });
    }
}

fn decrypt_with_any_seq_fallback(
    state: &TlsHalfConnState,
    bytes: &[u8],
    seq_lo: u64,
    seq_hi: u64,
) -> Vec<DecryptedTlsRecord> {
    let mut recs = decrypt_tls_stream(state, bytes, seq_lo, seq_hi);
    if recs.is_empty() || seq_lo < state.seq {
        let extra = decrypt_tls_records_any_seq(state, bytes, seq_lo, seq_hi);
        for er in extra {
            let overlaps = recs.iter().any(|r| {
                er.record_offset < r.record_offset + r.record_wire_len
                    && r.record_offset < er.record_offset + er.record_wire_len
            });
            if !overlaps {
                recs.push(er);
            }
        }
        recs.sort_by_key(|r| r.record_offset);
    }
    recs
}

fn decrypt_stream_with_material(
    aes_keys: &[(Vec<u8>, Vec<Vec<u8>>)],
    chacha_cands: &[CarvedChaChaCandidate],
    stream_bytes: &[u8],
) -> Vec<DecryptedTlsRecord> {
    let mut out = Vec::new();
    if aes_keys.is_empty() && chacha_cands.is_empty() {
        return out;
    }
    let slice = &stream_bytes[..stream_bytes.len().min(256 * 1024)];
    let framed = carve_tls_ciphertext_records(slice, 64);
    let mut covered_until = 0usize;
    for (off, wire_len) in framed {
        if off < covered_until {
            continue;
        }
        let rec = &slice[off..off + wire_len];
        let mut matched = None;
        for (key, nbs) in aes_keys {
            if let Some(mut dec) = try_decrypt_aes_gcm_with_carved_key(key, nbs, rec, 512) {
                dec.record_offset = off;
                matched = Some(dec);
                break;
            }
        }
        if matched.is_none() {
            for cand in chacha_cands {
                if let Some(mut dec) = try_decrypt_chacha_with_candidate(cand, rec, 64) {
                    dec.record_offset = off;
                    matched = Some(dec);
                    break;
                }
            }
        }
        if let Some(dec) = matched {
            covered_until = off + wire_len;
            out.push(dec);
        }
    }
    out
}

fn gather_peer_socks_for<'a>(
    sk: &SockInfo,
    socks: &'a [SockInfo],
    peer_sk_by_addr: &HashMap<String, Vec<String>>,
) -> Vec<&'a SockInfo> {
    socks
        .iter()
        .filter(|r| {
            r.sock_address != sk.sock_address
                && ((r.protocol.eq_ignore_ascii_case("tcp")
                    && r.src_ip == sk.dst_ip
                    && r.src_port == sk.dst_port
                    && r.dst_ip == sk.src_ip
                    && r.dst_port == sk.src_port)
                    || peer_sk_by_addr
                        .get(&sk.sock_address)
                        .is_some_and(|pv| pv.contains(&r.sock_address)))
        })
        .collect()
}

fn match_residual_skbs_for_sock<'a>(
    net: &'a NetworkScanResult,
    sk: &SockInfo,
) -> Vec<(&'a ResidualTlsSkbRecord, bool)> {
    let mut matched = Vec::new();
    for r in &net.residual_tls_skbs {
        let r_sip = normalize_ip(r.src_ip.as_deref());
        let r_dip = normalize_ip(r.dst_ip.as_deref());
        let is_out = r_sip == sk.src_ip
            && r.src_port == sk.src_port
            && r_dip == sk.dst_ip
            && r.dst_port == sk.dst_port;
        let is_in = r_sip == sk.dst_ip
            && r.src_port == sk.dst_port
            && r_dip == sk.src_ip
            && r.dst_port == sk.src_port;
        if is_out {
            matched.push((r, true));
        } else if is_in {
            matched.push((r, false));
        }
    }
    matched
}

fn find_peer_pod_for_sock<'a>(
    sk: Option<&SockInfo>,
    remote_ep: Option<&str>,
    socks: &[SockInfo],
    proc_by_pid: &HashMap<i64, ProcInfo>,
    pod_by_uid: &'a HashMap<String, PodInfo>,
    ip_to_pod: &'a HashMap<String, PodInfo>,
) -> Option<&'a PodInfo> {
    sk.and_then(|s| {
        socks
            .iter()
            .filter(|r| {
                r.protocol.eq_ignore_ascii_case("tcp")
                    && r.src_ip == s.dst_ip
                    && r.src_port == s.dst_port
                    && r.dst_ip == s.src_ip
                    && r.dst_port == s.src_port
            })
            .flat_map(|r| r.owner_pids.iter())
            .find_map(|pid| proc_by_pid.get(pid).and_then(|p| p.pod_uid.as_ref()))
            .and_then(|uid| pod_by_uid.get(uid))
    })
    .or_else(|| {
        remote_ep
            .and_then(|ep| split_host_port(ep).0)
            .and_then(|ip| ip_to_pod.get(&ip))
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_handles_and_sessions(
    tx: &Transaction,
    node_name: &str,
    runtime_results: &[TargetAnalysisResult],
    target_input_ids: &HashMap<String, String>,
    kernel_network: Option<&NetworkScanResult>,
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

    // Aggregate raw kernel socket queue bytes by (sock_address, direction) for AEAD TLS decryption.
    let mut skb_streams: HashMap<(String, String), (Vec<u8>, Vec<String>)> = HashMap::new();
    let mut raw_socket_bytes_by_addr: HashMap<String, Vec<u8>> = HashMap::new();
    let mut peer_sk_by_addr: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(net) = kernel_network {
        for sp in &net.socket_payloads {
            if sp.raw_bytes.is_empty() {
                continue;
            }
            let raw_entry = raw_socket_bytes_by_addr
                .entry(sp.sock_address.clone())
                .or_default();
            if raw_entry.len() < 4096 {
                let take = (4096usize).saturating_sub(raw_entry.len());
                raw_entry.extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(take)]);
            }
            let entry = skb_streams
                .entry((sp.sock_address.clone(), sp.direction.clone()))
                .or_default();
            if entry.0.len() < 256 * 1024 {
                let avail = (256usize * 1024).saturating_sub(entry.0.len());
                entry
                    .0
                    .extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(avail)]);
                entry.1.push(sp.skb_address.clone());
            }
        }
        for sr in &net.sockets {
            if let Some(ref peer_va) = sr.peer_sk_address {
                peer_sk_by_addr
                    .entry(sr.sock_address.clone())
                    .or_default()
                    .push(peer_va.clone());
            }
        }
    }
    let mut decrypted_queue_keys: HashSet<(String, String, u64)> = HashSet::new();
    let mut emitted_tls_hashes: HashSet<(String, String)> = HashSet::new();
    let mut emitted_target_plaintexts: HashSet<(String, String)> = HashSet::new();

    for rt in runtime_results {
        let tid = &rt.target_id;
        let fallback_input = valid_inputs
            .contains("lime:primary")
            .then_some("lime:primary");
        let Some(input_id) = target_input_ids
            .get(tid)
            .map(String::as_str)
            .filter(|id| valid_inputs.contains(*id))
            .or_else(|| {
                rt.runtime_objects
                    .first()
                    .map(|o| o.input_id.as_str())
                    .filter(|id| valid_inputs.contains(*id))
            })
            .or(fallback_input)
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
            let val = payload_by_id
                .get(obj.object_id.as_str())
                .copied()
                .or_else(|| {
                    let s = format!("objrec:{}", obj.object_id);
                    payload_by_id.get(s.as_str()).copied()
                });
            let fields = val.and_then(|v| v.get("fields").or(Some(v)));
            let fd_num = [val, fields].into_iter().flatten().find_map(|v| {
                [
                    "/Sysfd",
                    "/fd",
                    "/pfd/Sysfd",
                    "/pfd/fields/Sysfd",
                    "/file/pfd/Sysfd",
                    "/file/fields/pfd/fields/Sysfd",
                    "/conn/fd/pfd/Sysfd",
                    "/conn/fields/fd/fields/pfd/fields/Sysfd",
                    "/conn/conn/fd/pfd/Sysfd",
                    "/conn/fields/conn/fields/fd/fields/pfd/fields/Sysfd",
                ]
                .into_iter()
                .find_map(|ptr| v.pointer(ptr).and_then(Value::as_i64))
            });
            let fpath = [val, fields]
                .into_iter()
                .flatten()
                .find_map(|v| {
                    [
                        "/name",
                        "/Name",
                        "/path",
                        "/file/name",
                        "/file/fields/name",
                        "/file/Name",
                    ]
                    .into_iter()
                    .find_map(|ptr| v.pointer(ptr).and_then(Value::as_str))
                })
                .map(str::to_string);
            let laddr = [val, fields]
                .into_iter()
                .flatten()
                .find_map(|v| {
                    [
                        "/laddr",
                        "/fd/laddr",
                        "/conn/fd/laddr",
                        "/conn/fields/fd/fields/laddr",
                    ]
                    .into_iter()
                    .find_map(|ptr| v.pointer(ptr).and_then(Value::as_str))
                })
                .map(str::to_string);
            let raddr = [val, fields]
                .into_iter()
                .flatten()
                .find_map(|v| {
                    [
                        "/raddr",
                        "/fd/raddr",
                        "/conn/fd/raddr",
                        "/conn/fields/fd/fields/raddr",
                    ]
                    .into_iter()
                    .find_map(|ptr| v.pointer(ptr).and_then(Value::as_str))
                })
                .map(str::to_string);

            let kind_ok = matches!(
                obj.object_kind.as_str(),
                "go_value"
                    | "rust_tokio_task"
                    | "cpp_vtable_instance"
                    | "rust_global"
                    | "native_global"
                    | "native_stdio_file"
                    | "rust_vec"
                    | "rust_string"
                    | "rust_arc_dyn"
                    | "rust_box_dyn"
            );
            let name_ok = tname.contains("poll.FD")
                || tname.contains("os.File")
                || tname.contains("os.file")
                || tname.contains("TCPConn")
                || tname.contains("UnixConn")
                || tname.contains("UDPConn")
                || tname.contains("tls.Conn")
                || tname.contains("http.Request")
                || tname.contains("Listener")
                || tname.contains("TokenHandler")
                || tname.contains("File")
                || tname.contains("TcpStream")
                || tname.contains("UnixStream")
                || tname.contains("Socket")
                || tname.contains("FILE");
            let interesting =
                kind_ok && (name_ok || fd_num.is_some() || laddr.is_some() || raddr.is_some());
            if !interesting {
                continue;
            }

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

        for rec in rt
            .records
            .iter()
            .filter(|r| r.kind == "native_process_vector")
        {
            let argc = rec.payload.get("argc").and_then(Value::as_i64).unwrap_or(0);
            let argv_vec: Vec<&str> = rec
                .payload
                .get("argv")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let summary = format!("argc={} argv=[{}]", argc, argv_vec.join(", "));
            art_seq += 1;
            let aid = format!("rart:{art_seq}");
            let rid = format!("rref:{aid}");
            append_rec(
                &rid,
                "runtime_artifact",
                &rt.engine,
                Some(tid),
                Some(input_id),
                "/process_vector",
                &rec.payload,
            )?;
            stmt_art.execute(params![
                aid,
                &rt.engine,
                tid,
                input_id,
                "process_argv",
                Option::<String>::None,
                "observed",
                summary,
                1i64,
                Option::<i64>::None,
                rec.payload.get("stack_vaddr").and_then(Value::as_str),
                Option::<String>::None,
                Option::<String>::None,
                Option::<String>::None,
                Option::<String>::None,
                rid,
            ])?;
        }

        for rec in rt.records.iter().filter(|r| r.kind == "elf_buildinfo") {
            art_seq += 1;
            let aid = format!("rart:{art_seq}");
            let rid = format!("rref:{aid}");
            append_rec(
                &rid,
                "runtime_artifact",
                &rt.engine,
                Some(tid),
                Some(input_id),
                "/elf_buildinfo",
                &rec.payload,
            )?;
            let mod_summary = rec
                .payload
                .get("go_main_module")
                .or_else(|| rec.payload.get("go_module_path"))
                .and_then(Value::as_str);
            stmt_art.execute(params![
                aid,
                &rt.engine,
                tid,
                input_id,
                "elf_buildinfo",
                Option::<String>::None,
                "observed",
                mod_summary,
                1i64,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                rec.payload.get("path").and_then(Value::as_str),
                Option::<String>::None,
                Option::<String>::None,
                rid,
            ])?;
        }

        for rec in rt.records.iter().filter(|r| r.kind == "go_http_client") {
            let v = &rec.payload;
            let fd = v.get("fd").and_then(Value::as_i64);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_address.as_ref())
                .and_then(|a| sock_by_addr.get(a))
                .map(|&i| &socks[i]);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let matched = sk.filter(|s| {
                pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && v_local.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                    })
                    && v_remote.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                    })
            });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = matched
                .and_then(|s| {
                    socks
                        .iter()
                        .filter(|r| {
                            r.protocol.eq_ignore_ascii_case("tcp")
                                && r.src_ip == s.dst_ip
                                && r.src_port == s.dst_port
                                && r.dst_ip == s.src_ip
                                && r.dst_port == s.src_port
                        })
                        .flat_map(|r| r.owner_pids.iter())
                        .find_map(|pid| proc_by_pid.get(pid).and_then(|p| p.pod_uid.as_ref()))
                        .and_then(|uid| pod_by_uid.get(uid))
                })
                .or_else(|| {
                    remote_ep
                        .as_deref()
                        .and_then(|ep| split_host_port(ep).0)
                        .and_then(|ip| ip_to_pod.get(&ip))
                });
            let tls_val = v.get("tls").filter(|t| !t.is_null());
            let sni = tls_val
                .and_then(|t| t.get("server_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let cipher = tls_val
                .and_then(|t| t.get("cipher_suite_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let url_s = v.get("url").and_then(Value::as_str);
            let host_s = v.get("host").and_then(Value::as_str).or(sni);
            let method_s = v.get("method").and_then(Value::as_str);
            let is_tls = tls_val.is_some()
                || url_s.is_some_and(|u| u.starts_with("https://"))
                || sni.is_some();
            let proto = if is_tls { "https" } else { "http" };
            let mut hdr_parts = Vec::new();
            if let Some(obj) = v.get("headers").and_then(Value::as_object) {
                for (hk, hv) in obj {
                    let hv_str = hv
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| hv.to_string());
                    hdr_parts.push(format!("{hk}: {hv_str}"));
                }
            }
            let preview_raw = format!(
                "{} {} host={} sni={} cipher={} {}",
                method_s.unwrap_or(v["record_kind"].as_str().unwrap_or("CLIENT")),
                url_s.or(remote_ep.as_deref()).unwrap_or("-"),
                host_s.unwrap_or("-"),
                sni.unwrap_or("-"),
                cipher.unwrap_or("-"),
                hdr_parts.join(" | "),
            );
            let corr = extract_correlation_ids(&preview_raw);
            let mut basis = v.clone();
            basis["source_kind"] = json!("go_http_client");
            basis["socket_status"] = json!(if matched.is_some() {
                "linked"
            } else if sk.is_some() {
                "fd_endpoint_mismatch"
            } else {
                "unresolved"
            });
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{sess_seq}:go_http_client"),
                node_name,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                proto,
                "outbound",
                "go_http_client",
                fd,
                matched.map(|s| s.sock_address.as_str()),
                local_ep,
                remote_ep,
                peer_pod.map(|_| node_name),
                peer_pod.map(|p| p.pod_uid.as_str()),
                peer_pod.and_then(|p| p.pod_name.as_deref()),
                method_s.or_else(|| v.get("record_kind").and_then(Value::as_str)),
                url_s,
                host_s,
                serde_json::to_string(&corr)?,
                preview_raw.len() as i64,
                v.get("connection_address")
                    .or_else(|| v.get("request_address"))
                    .and_then(Value::as_str),
                clean_preview(&preview_raw, 800),
                Option::<String>::None,
                basis.to_string(),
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
                    "/go_http_client",
                    &basis,
                )?;
                stmt_bind.execute(params![
                    format!("rbin:{bind_seq}:{}", p.host_pid),
                    rt.engine,
                    tid,
                    p.process_key,
                    fi.and_then(|finfo| finfo.resource_id.as_deref())
                        .filter(|id| valid_resources.contains(*id)),
                    f,
                    "go_http_client_socket",
                    "linked",
                    "HIGH",
                    format!(
                        "Outbound Go HTTP/TLS client handle on fd={} -> {}",
                        f, s.sock_address
                    ),
                    Option::<String>::None,
                    Option::<String>::None,
                    rid,
                ])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        // Ingest known-library runtime structures (HTTP/2, gRPC, HPACK residuals, bufio/glibc buffers,
        // subprocess pipes, DB clients, SSH, and WebSocket/curl) with strict kernel FD/PID cross-checks.
        for rec in &rt.records {
            let v = &rec.payload;
            let k = rec.kind.as_str();
            let fd_primary = v.get("fd").and_then(Value::as_i64);
            let fi_primary = pmeta
                .zip(fd_primary)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk_primary = fi_primary
                .and_then(|f| f.sk_address.as_ref())
                .and_then(|a| sock_by_addr.get(a))
                .map(|&i| &socks[i]);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let matched_sock = sk_primary.filter(|s| {
                pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                    && v_local.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                    })
                    && v_remote.is_none_or(|ep| {
                        endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                    })
            });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched_sock.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched_sock.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = find_peer_pod_for_sock(
                matched_sock,
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );

            let mut pending_binds: Vec<(Option<i64>, &str, String)> = Vec::new();

            match k {
                "go_http2_stream" | "go_grpc_stream" | "rust_h2_stream" => {
                    let proto = if k == "go_grpc_stream" {
                        "grpc"
                    } else {
                        "http2"
                    };
                    let preview_raw = v
                        .get("unread_preview")
                        .or_else(|| v.get("header_preview"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let mut basis = v.clone();
                    basis["socket_status"] = json!(if matched_sock.is_some() {
                        "linked"
                    } else if sk_primary.is_some() {
                        "fd_endpoint_mismatch"
                    } else {
                        "unresolved"
                    });
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{sess_seq}:{k}"),
                        node_name,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        proto,
                        "stream",
                        k,
                        fd_primary,
                        matched_sock.map(|s| s.sock_address.as_str()),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        peer_pod.map(|_| node_name),
                        peer_pod.map(|p| p.pod_uid.as_str()),
                        peer_pod.and_then(|p| p.pod_name.as_deref()),
                        v.get("method").and_then(Value::as_str),
                        v.get("path")
                            .or_else(|| v.get("method"))
                            .and_then(Value::as_str),
                        v.get("host").and_then(Value::as_str),
                        "[]",
                        preview_raw.len() as i64,
                        v.get("stream_address")
                            .or_else(|| v.get("address"))
                            .and_then(Value::as_str),
                        (!preview_raw.is_empty()).then(|| clean_preview(preview_raw, 800)),
                        v.get("unread_hex").and_then(Value::as_str),
                        basis.to_string(),
                    ])?;
                    if let Some(sk) = matched_sock {
                        let bk = if k == "go_grpc_stream" {
                            "go_grpc_stream_socket"
                        } else {
                            "go_http2_stream_socket"
                        };
                        pending_binds.push((
                            fd_primary,
                            bk,
                            format!(
                                "{proto} stream linked via fd={:?} -> {}",
                                fd_primary, sk.sock_address
                            ),
                        ));
                    }
                }
                "go_http2_hpack_table" => {
                    let hdr_lines: Vec<String> = v
                        .get("headers")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|h| {
                                    Some(format!(
                                        "{}: {}",
                                        h.get("name")?.as_str()?,
                                        h.get("value").and_then(Value::as_str).unwrap_or("")
                                    ))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let preview_raw = hdr_lines.join("\n");
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{sess_seq}:hpack_residual"),
                        node_name,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        "http2",
                        "residual",
                        "go_http2_hpack_table",
                        fd_primary,
                        matched_sock.map(|s| s.sock_address.as_str()),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        peer_pod.map(|_| node_name),
                        peer_pod.map(|p| p.pod_uid.as_str()),
                        peer_pod.and_then(|p| p.pod_name.as_deref()),
                        Some("HPACK_DYNAMIC_TABLE"),
                        Option::<String>::None,
                        Option::<String>::None,
                        "[]",
                        preview_raw.len() as i64,
                        v.get("address").and_then(Value::as_str),
                        (!preview_raw.is_empty()).then(|| clean_preview(&preview_raw, 800)),
                        Option::<String>::None,
                        v.to_string(),
                    ])?;
                }
                "go_bufio_buffer" | "glibc_stdio_stream" => {
                    let proto = if k == "glibc_stdio_stream" {
                        "stdio_buffer"
                    } else {
                        "bufio"
                    };
                    if let Some((dir, active_txt, active_hex, active_len)) = v
                        .get("unflushed_write_text")
                        .or_else(|| v.get("unflushed_text"))
                        .and_then(Value::as_str)
                        .map(|t| {
                            (
                                "write_buffer",
                                t,
                                v.get("unflushed_write_hex")
                                    .or_else(|| v.get("unflushed_hex"))
                                    .and_then(Value::as_str),
                                v.get("unflushed_write_bytes")
                                    .or_else(|| v.get("unflushed_bytes"))
                                    .and_then(Value::as_i64)
                                    .unwrap_or(t.len() as i64),
                            )
                        })
                        .or_else(|| {
                            v.get("unread_text").and_then(Value::as_str).map(|t| {
                                (
                                    "read_buffer",
                                    t,
                                    v.get("unread_hex").and_then(Value::as_str),
                                    v.get("unread_bytes")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(t.len() as i64),
                                )
                            })
                        })
                    {
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{sess_seq}:{k}_active"),
                            node_name,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            proto,
                            dir,
                            k,
                            fd_primary,
                            sk_primary.map(|s| s.sock_address.as_str()),
                            local_ep.as_deref(),
                            remote_ep.as_deref(),
                            peer_pod.map(|_| node_name),
                            peer_pod.map(|p| p.pod_uid.as_str()),
                            peer_pod.and_then(|p| p.pod_name.as_deref()),
                            v.get("role").and_then(Value::as_str).or(Some("FILE*")),
                            fi_primary.map(|f| f.path.as_str()),
                            Option::<String>::None,
                            "[]",
                            active_len,
                            v.get("address").and_then(Value::as_str),
                            Some(clean_preview(active_txt, 800)),
                            active_hex,
                            v.to_string(),
                        ])?;
                    }
                    if let Some(res_txt) = v.get("consumed_residual_text").and_then(Value::as_str) {
                        let res_sk = if k == "glibc_stdio_stream" {
                            "glibc_stdio_residual"
                        } else {
                            "bufio_consumed_residual"
                        };
                        let mut rbasis = v.clone();
                        rbasis["active"] = json!(false);
                        rbasis["residual_kind"] = json!("consumed_buffer_residual");
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{sess_seq}:{res_sk}"),
                            node_name,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            proto,
                            "residual",
                            res_sk,
                            fd_primary,
                            sk_primary.map(|s| s.sock_address.as_str()),
                            local_ep.as_deref(),
                            remote_ep.as_deref(),
                            peer_pod.map(|_| node_name),
                            peer_pod.map(|p| p.pod_uid.as_str()),
                            peer_pod.and_then(|p| p.pod_name.as_deref()),
                            Some("CONSUMED_RESIDUAL"),
                            fi_primary.map(|f| f.path.as_str()),
                            Option::<String>::None,
                            "[]",
                            v.get("consumed_residual_bytes")
                                .and_then(Value::as_i64)
                                .unwrap_or(res_txt.len() as i64),
                            v.get("address").and_then(Value::as_str),
                            Some(clean_preview(res_txt, 800)),
                            v.get("consumed_residual_hex").and_then(Value::as_str),
                            rbasis.to_string(),
                        ])?;
                    }
                    pending_binds.push((
                        fd_primary,
                        "stdio_fd",
                        format!("Buffered I/O ({k}) bound to kernel fd={:?}", fd_primary),
                    ));
                }
                "go_db_client" | "native_sqlite_db" | "native_pg_conn" => {
                    let drv = v.get("driver").and_then(Value::as_str).unwrap_or("db");
                    let preview_raw = v
                        .get("active_sql")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(" ; ")
                        })
                        .filter(|s| !s.is_empty())
                        .or_else(|| v.get("dsn").and_then(Value::as_str).map(str::to_string))
                        .or_else(|| {
                            v.get("database")
                                .or_else(|| v.get("addr"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .unwrap_or_else(|| drv.to_string());
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{sess_seq}:{k}"),
                        node_name,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        drv,
                        "client",
                        k,
                        fd_primary,
                        matched_sock.map(|s| s.sock_address.as_str()),
                        local_ep.as_deref(),
                        remote_ep
                            .as_deref()
                            .or_else(|| v.get("addr").and_then(Value::as_str)),
                        peer_pod.map(|_| node_name),
                        peer_pod.map(|p| p.pod_uid.as_str()),
                        peer_pod.and_then(|p| p.pod_name.as_deref()),
                        v.get("user").and_then(Value::as_str).or(Some(drv)),
                        v.get("database")
                            .and_then(Value::as_str)
                            .or_else(|| fi_primary.map(|f| f.path.as_str())),
                        v.get("host")
                            .or_else(|| v.get("addr"))
                            .and_then(Value::as_str),
                        "[]",
                        preview_raw.len() as i64,
                        v.get("address").and_then(Value::as_str),
                        Some(clean_preview(&preview_raw, 800)),
                        Option::<String>::None,
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "db_client_resource",
                        format!("Database handle ({drv}) linked on fd={:?}", fd_primary),
                    ));
                }
                "go_ssh_session" => {
                    let preview_raw = format!(
                        "user={} sid={} {} -> {} ciphers={}",
                        v.get("user").and_then(Value::as_str).unwrap_or("-"),
                        v.get("session_id").and_then(Value::as_str).unwrap_or("-"),
                        v.get("client_version")
                            .and_then(Value::as_str)
                            .unwrap_or("-"),
                        v.get("server_version")
                            .and_then(Value::as_str)
                            .unwrap_or("-"),
                        v.get("ciphers")
                            .and_then(Value::as_array)
                            .map(|a| a.len())
                            .unwrap_or(0)
                    );
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{sess_seq}:go_ssh_session"),
                        node_name,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        "ssh",
                        "session",
                        k,
                        fd_primary,
                        matched_sock.map(|s| s.sock_address.as_str()),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        peer_pod.map(|_| node_name),
                        peer_pod.map(|p| p.pod_uid.as_str()),
                        peer_pod.and_then(|p| p.pod_name.as_deref()),
                        v.get("user").and_then(Value::as_str),
                        v.get("session_id").and_then(Value::as_str),
                        v.get("server_version").and_then(Value::as_str),
                        "[]",
                        preview_raw.len() as i64,
                        v.get("address").and_then(Value::as_str),
                        Some(clean_preview(&preview_raw, 800)),
                        Option::<String>::None,
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "go_ssh_socket",
                        format!("SSH session linked to fd={:?}", fd_primary),
                    ));
                }
                "go_websocket_conn" | "native_curl_easy" => {
                    let proto = if k == "go_websocket_conn" {
                        "websocket"
                    } else {
                        "http"
                    };
                    let url_str = v
                        .get("urls")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                        .or_else(|| v.get("subprotocol").and_then(Value::as_str));
                    let preview_raw = v
                        .get("write_buf_text")
                        .and_then(Value::as_str)
                        .or(url_str)
                        .unwrap_or("");
                    sess_seq += 1;
                    stmt_sess.execute(params![
                        format!("sess:{sess_seq}:{k}"),
                        node_name,
                        pmeta.and_then(|p| p.pod_uid.as_deref()),
                        pmeta.and_then(|p| p.pod_name.as_deref()),
                        pmeta.and_then(|p| p.pod_namespace.as_deref()),
                        pmeta.map(|p| p.process_key.as_str()),
                        tid,
                        pmeta.map(|p| p.host_pid),
                        pmeta.map(|p| p.comm.as_str()),
                        proto,
                        "outbound",
                        k,
                        fd_primary,
                        matched_sock.map(|s| s.sock_address.as_str()),
                        local_ep.as_deref(),
                        remote_ep.as_deref(),
                        peer_pod.map(|_| node_name),
                        peer_pod.map(|p| p.pod_uid.as_str()),
                        peer_pod.and_then(|p| p.pod_name.as_deref()),
                        Some(proto),
                        url_str,
                        Option::<String>::None,
                        "[]",
                        preview_raw.len() as i64,
                        v.get("address").and_then(Value::as_str),
                        (!preview_raw.is_empty()).then(|| clean_preview(preview_raw, 800)),
                        v.get("write_buf_hex").and_then(Value::as_str),
                        v.to_string(),
                    ])?;
                    pending_binds.push((
                        fd_primary,
                        "websocket_or_curl_socket",
                        format!("{k} handle linked via fd={:?}", fd_primary),
                    ));
                }
                "go_exec_cmd" | "rust_process_child" => {
                    art_seq += 1;
                    let aid = format!("rart:{art_seq}");
                    let rid = format!("rref:{aid}");
                    append_rec(
                        &rid,
                        "runtime_artifact",
                        &rt.engine,
                        Some(tid),
                        Some(input_id),
                        &format!("/{k}"),
                        v,
                    )?;
                    let cpath = v.get("path").and_then(Value::as_str);
                    let args_s = v
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    let cpid = v.get("child_pid").and_then(Value::as_i64);
                    let summary = format!(
                        "{} {} child_pid={}",
                        cpath.unwrap_or(k),
                        args_s,
                        cpid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
                    );
                    stmt_art.execute(params![
                        aid,
                        &rt.engine,
                        tid,
                        input_id,
                        "exec_cmd",
                        Option::<String>::None,
                        "observed",
                        summary.trim(),
                        1i64,
                        Option::<i64>::None,
                        v.get("address").and_then(Value::as_str),
                        Option::<String>::None,
                        cpath,
                        cpid.map(|p| p.to_string()),
                        Option::<String>::None,
                        rid,
                    ])?;
                    if let Some(pipes) = v.get("pipes").and_then(Value::as_array) {
                        for pf in pipes {
                            pending_binds.push((
                                pf.get("fd").and_then(Value::as_i64),
                                "exec_pipe_fd",
                                format!("Subprocess pipe FD ({k})"),
                            ));
                        }
                    } else if fd_primary.is_some() {
                        pending_binds.push((
                            fd_primary,
                            "exec_pipe_fd",
                            format!("Subprocess stdio pipe FD ({k})"),
                        ));
                    }
                }
                _ => {}
            }

            for (f_val, bkind, summary) in pending_binds {
                let (Some(p), Some(f)) = (pmeta, f_val) else {
                    continue;
                };
                let Some(fi) = fd_by_pkey_fd.get(&(p.process_key.clone(), f)) else {
                    continue;
                };
                bind_seq += 1;
                let rid = format!("rref:rbin:{bind_seq}");
                append_rec(
                    &rid,
                    "runtime_resource_binding",
                    &rt.engine,
                    Some(tid),
                    Some(input_id),
                    &format!("/{k}"),
                    v,
                )?;
                stmt_bind.execute(params![
                    format!("rbin:{bind_seq}:{}", p.host_pid),
                    rt.engine,
                    tid,
                    p.process_key,
                    fi.resource_id
                        .as_deref()
                        .filter(|id| valid_resources.contains(*id)),
                    f,
                    bkind,
                    "linked",
                    "HIGH",
                    summary,
                    Option::<String>::None,
                    Option::<String>::None,
                    rid,
                ])?;
                bound_keys.insert((p.process_key.clone(), f));
            }
        }

        let parsed_tls_material: Option<RuntimeTlsMaterial> = rt
            .records
            .iter()
            .find(|r| r.kind == "runtime_tls_material")
            .and_then(|r| serde_json::from_value(r.payload.clone()).ok());
        let decoded_residual_core_recs: Vec<Vec<u8>> = parsed_tls_material
            .as_ref()
            .map(|m| {
                m.residual_records_hex
                    .iter()
                    .filter_map(|h| hex::decode(h).ok())
                    .collect()
            })
            .unwrap_or_default();

        // Attempt tag-verified AEAD decryption for Go crypto/tls connections across rawInput and kernel queues.
        for rec in rt.records.iter().filter(|r| r.kind == "go_tls_session") {
            let v = &rec.payload;
            let tls_conn_addr = v
                .get("tls_conn_address")
                .and_then(Value::as_str)
                .map(str::to_string);
            let fd = v.get("fd").and_then(Value::as_i64);
            let v_local = v.get("local_endpoint").and_then(Value::as_str);
            let v_remote = v.get("remote_endpoint").and_then(Value::as_str);
            let fi = pmeta
                .zip(fd)
                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
            let sk = fi
                .and_then(|f| f.sk_address.as_ref())
                .and_then(|a| sock_by_addr.get(a))
                .map(|&i| &socks[i]);
            let matched = sk
                .filter(|s| {
                    pmeta.is_some_and(|p| s.owner_pids.contains(&p.host_pid))
                        && v_local.is_none_or(|ep| {
                            endpoint_matches(Some(ep), s.src_ip.as_deref(), s.src_port)
                        })
                        && v_remote.is_none_or(|ep| {
                            endpoint_matches(Some(ep), s.dst_ip.as_deref(), s.dst_port)
                        })
                })
                .or_else(|| {
                    let hpid = pmeta.map(|p| p.host_pid)?;
                    let idxs = socks_by_pid.get(&hpid)?;
                    let (le, re) = (v_local?, v_remote?);
                    let mut cands = idxs.iter().map(|&i| &socks[i]).filter(|s| {
                        s.state != "LISTEN"
                            && endpoint_matches(Some(le), s.src_ip.as_deref(), s.src_port)
                            && endpoint_matches(Some(re), s.dst_ip.as_deref(), s.dst_port)
                    });
                    let first = cands.next()?;
                    cands.next().is_none().then_some(first)
                });
            let local_ep = v_local
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.src_ip.as_deref(), s.src_port)));
            let remote_ep = v_remote
                .map(str::to_string)
                .or_else(|| matched.and_then(|s| format_ep(s.dst_ip.as_deref(), s.dst_port)));
            let peer_pod = find_peer_pod_for_sock(
                matched,
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let sni = v.get("server_name").and_then(Value::as_str);
            let alpn = v.get("alpn").and_then(Value::as_str);
            let tls_ver_label = v
                .get("tls_version_label")
                .and_then(Value::as_str)
                .map(str::to_string);
            let cipher_name = v
                .get("cipher_suite_name")
                .and_then(Value::as_str)
                .map(str::to_string);
            let in_state: Option<TlsHalfConnState> = v
                .get("in_cipher")
                .and_then(|c| serde_json::from_value(c.clone()).ok());
            let out_state: Option<TlsHalfConnState> = v
                .get("out_cipher")
                .and_then(|c| serde_json::from_value(c.clone()).ok());

            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();

            let mut raw_dec_bytes: Vec<u8> = Vec::new();
            let mut raw_dec_seqs: Vec<u64> = Vec::new();
            let mut raw_dec_alg: Option<String> = None;
            let mut raw_dec_ver: Option<String> = None;
            let mut raw_dec_skip = 0usize;
            if let (Some(ist), Some(raw_hex)) = (
                in_state.as_ref(),
                v.get("raw_input_hex").and_then(Value::as_str),
            ) {
                if let Ok(raw_bytes) = hex::decode(raw_hex) {
                    let recs = decrypt_with_any_seq_fallback(
                        ist,
                        &raw_bytes,
                        0,
                        ist.seq.saturating_add(16),
                    );
                    for r in &recs {
                        if r.inner_type == 23 && !r.plaintext.is_empty() {
                            raw_dec_bytes.extend_from_slice(&r.plaintext);
                            raw_dec_seqs.push(r.matched_seq);
                            if raw_dec_alg.is_none() {
                                raw_dec_alg = Some(r.aead_algorithm.clone());
                            }
                            if raw_dec_ver.is_none() {
                                raw_dec_ver = Some(tls_version_label(r.tls_version).to_string());
                            }
                        } else if r.inner_type != 23 {
                            raw_dec_skip += 1;
                        }
                    }
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "go_tls_decrypted_raw_input",
                        Vec::new(),
                        None,
                        &mut emits,
                    );
                }
            }

            let consumed_bytes = v
                .get("consumed_input_hex")
                .and_then(Value::as_str)
                .and_then(|h| hex::decode(h).ok())
                .unwrap_or_default();
            let unread_bytes = v
                .get("unread_input_hex")
                .and_then(Value::as_str)
                .and_then(|h| hex::decode(h).ok())
                .unwrap_or_default();
            if !consumed_bytes.is_empty() {
                let mut combined = consumed_bytes.clone();
                if !unread_bytes.is_empty() {
                    combined.extend_from_slice(&unread_bytes);
                }
                if !raw_dec_bytes.is_empty() {
                    let cl_need =
                        String::from_utf8_lossy(&consumed_bytes)
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            });
                    let have_body = combined
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| combined.len().saturating_sub(p + 4))
                        .unwrap_or(0);
                    if cl_need.is_none_or(|need| have_body < need)
                        && !combined
                            .windows(raw_dec_bytes.len().min(24))
                            .any(|w| w == &raw_dec_bytes[..raw_dec_bytes.len().min(24)])
                    {
                        combined.extend_from_slice(&raw_dec_bytes);
                    }
                }
                if !combined.is_empty() {
                    emits.push(DecryptedEmitSpec {
                        direction: "inbound",
                        source_kind: if unread_bytes.is_empty() && raw_dec_bytes.is_empty() {
                            "go_tls_consumed_input"
                        } else {
                            "go_tls_http_reassembled"
                        },
                        plaintext: combined,
                        tag_verified: !raw_dec_seqs.is_empty(),
                        aead_algorithm: raw_dec_alg.or_else(|| cipher_name.clone()),
                        tls_version_label: raw_dec_ver.or_else(|| tls_ver_label.clone()),
                        seqs: raw_dec_seqs,
                        skipped_non_app: raw_dec_skip,
                        skb_addrs: Vec::new(),
                        queue_sock: None,
                    });
                }
            } else if !unread_bytes.is_empty() {
                emits.push(DecryptedEmitSpec {
                    direction: "inbound",
                    source_kind: "go_tls_unread_input",
                    plaintext: unread_bytes,
                    tag_verified: false,
                    aead_algorithm: cipher_name.clone(),
                    tls_version_label: tls_ver_label.clone(),
                    seqs: Vec::new(),
                    skipped_non_app: 0,
                    skb_addrs: Vec::new(),
                    queue_sock: None,
                });
            }

            if let (Some(ist), Some(sk)) = (in_state.as_ref(), matched) {
                for q_dir in ["receive", "ofo_receive", "backlog_receive"] {
                    if let Some((rx_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_address.clone(), q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            ist,
                            rx_bytes,
                            0,
                            ist.seq.saturating_add(24),
                        );
                        let filt: Vec<DecryptedTlsRecord> = recs
                            .into_iter()
                            .filter(|r| {
                                r.inner_type != 23
                                    || decrypted_queue_keys.insert((
                                        sk.sock_address.clone(),
                                        q_dir.to_string(),
                                        r.matched_seq,
                                    ))
                            })
                            .collect();
                        aggregate_decrypted_app_records(
                            filt,
                            "inbound",
                            "go_tls_decrypted_skb",
                            skb_addrs.clone(),
                            Some(sk.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
                if let Some(net) = kernel_network {
                    for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                        if is_out {
                            continue;
                        }
                        let recs = decrypt_with_any_seq_fallback(
                            ist,
                            &rskb.raw_bytes,
                            0,
                            ist.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "inbound",
                            "go_tls_decrypted_freed_skb",
                            vec![rskb.skb_address.clone()],
                            Some(sk.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
            }

            if let Some(ist) = in_state.as_ref() {
                for rec_bytes in &decoded_residual_core_recs {
                    let recs =
                        decrypt_with_any_seq_fallback(ist, rec_bytes, 0, ist.seq.saturating_add(8));
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "go_tls_decrypted_core_buf",
                        Vec::new(),
                        matched.map(|s| s.sock_address.clone()),
                        &mut emits,
                    );
                }
            }

            if let (Some(ost), Some(sk)) = (out_state.as_ref(), matched) {
                let mut probe = ost.clone();
                probe.seq = ost.seq.saturating_sub(1);
                let mut q_targets: Vec<(String, &str, &'static str)> = vec![
                    (sk.sock_address.clone(), "write", "go_tls_decrypted_skb"),
                    (
                        sk.sock_address.clone(),
                        "retransmit",
                        "go_tls_decrypted_rtx_skb",
                    ),
                ];
                for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                    q_targets.push((
                        r.sock_address.clone(),
                        "receive",
                        "go_tls_decrypted_peer_skb",
                    ));
                    q_targets.push((
                        r.sock_address.clone(),
                        "ofo_receive",
                        "go_tls_decrypted_peer_skb",
                    ));
                }
                for (q_sock, q_dir, src_kind) in q_targets {
                    if let Some((tx_bytes, skb_addrs)) =
                        skb_streams.get(&(q_sock.clone(), q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            tx_bytes,
                            0,
                            ost.seq.saturating_add(8),
                        );
                        let filt: Vec<DecryptedTlsRecord> = recs
                            .into_iter()
                            .filter(|r| {
                                r.inner_type != 23
                                    || decrypted_queue_keys.insert((
                                        q_sock.clone(),
                                        q_dir.to_string(),
                                        r.matched_seq,
                                    ))
                            })
                            .collect();
                        aggregate_decrypted_app_records(
                            filt,
                            "outbound",
                            src_kind,
                            skb_addrs.clone(),
                            Some(q_sock),
                            &mut emits,
                        );
                    }
                }
                if let Some(net) = kernel_network {
                    for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                        if !is_out {
                            continue;
                        }
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            &rskb.raw_bytes,
                            0,
                            ost.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            "go_tls_decrypted_freed_skb",
                            vec![rskb.skb_address.clone()],
                            Some(sk.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
            }

            for spec in emits {
                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                if spec.source_kind == "go_tls_decrypted_core_buf"
                    && emitted_target_plaintexts.contains(&(tid.clone(), pt_sha.clone()))
                {
                    continue;
                }
                let scope_key = spec
                    .queue_sock
                    .clone()
                    .or_else(|| matched.map(|s| s.sock_address.clone()))
                    .unwrap_or_else(|| format!("target:{tid}"));
                if spec.tag_verified && !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                    continue;
                }
                if spec.tag_verified {
                    emitted_target_plaintexts.insert((tid.clone(), pt_sha));
                }

                let (method_s, uri_s, host_h, preview_utf8) =
                    format_decrypted_tls_payload(&spec.plaintext, alpn);
                let host_eff = host_h.as_deref().or(sni);
                let corr = extract_correlation_ids(&preview_utf8);
                let eff_ver_label = spec
                    .tls_version_label
                    .as_deref()
                    .or(tls_ver_label.as_deref());
                let basis = json!({
                    "tag_verified": spec.tag_verified,
                    "aead_algorithm": spec.aead_algorithm,
                    "tls_version_label": eff_ver_label,
                    "cipher_suite_name": cipher_name,
                    "server_name": sni,
                    "alpn": alpn,
                    "tls_conn_address": tls_conn_addr,
                    "matched_seqs": spec.seqs,
                    "skipped_non_appdata_records": spec.skipped_non_app,
                    "skb_addresses": spec.skb_addrs,
                    "queue_sock_address": spec.queue_sock,
                    "source_kind": spec.source_kind,
                    "runtime": rt.runtime,
                });
                sess_seq += 1;
                let sid = format!("sess:{sess_seq}:{}", spec.source_kind);
                stmt_sess.execute(params![
                    sid,
                    node_name,
                    pmeta.and_then(|p| p.pod_uid.as_deref()),
                    pmeta.and_then(|p| p.pod_name.as_deref()),
                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                    pmeta.map(|p| p.process_key.as_str()),
                    tid,
                    pmeta.map(|p| p.host_pid),
                    pmeta.map(|p| p.comm.as_str()),
                    "tls",
                    spec.direction,
                    spec.source_kind,
                    fd,
                    matched.map(|s| s.sock_address.as_str()),
                    local_ep,
                    remote_ep,
                    peer_pod.map(|_| node_name),
                    peer_pod.map(|p| p.pod_uid.as_str()),
                    peer_pod.and_then(|p| p.pod_name.as_deref()),
                    method_s,
                    uri_s,
                    host_eff,
                    serde_json::to_string(&corr)?,
                    spec.plaintext.len() as i64,
                    tls_conn_addr.as_deref(),
                    preview_utf8,
                    hex::encode(&spec.plaintext[..spec.plaintext.len().min(96)]),
                    basis.to_string(),
                ])?;

                art_seq += 1;
                let aid = format!("rart:{art_seq}:{tid}");
                let arid = format!("rref:rart:{art_seq}");
                append_rec(
                    &arid,
                    "runtime_artifact",
                    &rt.engine,
                    Some(tid),
                    Some(input_id),
                    &format!("/runtime_artifacts/{art_seq}"),
                    &basis,
                )?;
                stmt_art.execute(params![
                    aid,
                    &rt.engine,
                    tid,
                    input_id,
                    if spec.tag_verified {
                        "tls_decrypted_payload"
                    } else {
                        "tls_unread_input"
                    },
                    Option::<String>::None,
                    if spec.tag_verified {
                        "verified"
                    } else {
                        "observed"
                    },
                    clean_preview(&preview_utf8, 240),
                    1i64,
                    fd,
                    local_ep,
                    remote_ep,
                    tls_conn_addr.as_deref(),
                    uri_s.as_deref(),
                    method_s.as_deref(),
                    arid,
                ])?;

                if let (Some(p), Some(s), Some(f)) = (pmeta, matched, fd) {
                    if !bound_keys.contains(&(p.process_key.clone(), f)) {
                        bind_seq += 1;
                        let brid = format!("rref:rbin:{bind_seq}");
                        append_rec(
                            &brid,
                            "runtime_resource_binding",
                            &rt.engine,
                            Some(tid),
                            Some(input_id),
                            "/go_tls_decrypted",
                            &basis,
                        )?;
                        stmt_bind.execute(params![
                            format!("rbin:{bind_seq}:{}", p.host_pid),
                            &rt.engine,
                            tid,
                            p.process_key,
                            fi.and_then(|finfo| finfo.resource_id.as_deref())
                                .filter(|id| valid_resources.contains(*id)),
                            f,
                            "go_tls_decrypted_socket",
                            "linked",
                            "HIGH",
                            format!(
                                "Decrypted TLS {} payload on fd={} -> {} ({})",
                                spec.direction, f, s.sock_address, spec.source_kind
                            ),
                            Some(&aid),
                            Option::<String>::None,
                            brid,
                        ])?;
                        bound_keys.insert((p.process_key.clone(), f));
                    }
                }
            }
        }

        // Attempt multi-runtime key-schedule / ChaCha20 decryption (OpenSSL 3 C/C++, rustls, Go fallback)
        if let Some(ref mat) = parsed_tls_material {
            let aes_decoded: Vec<(Vec<u8>, Vec<Vec<u8>>)> = mat
                .aes_schedules
                .iter()
                .filter_map(|entry| {
                    let key = hex::decode(&entry.key_hex).ok()?;
                    let nbs: Vec<Vec<u8>> = entry
                        .neighborhoods_hex
                        .iter()
                        .filter_map(|h| hex::decode(h).ok())
                        .collect();
                    (!nbs.is_empty()).then_some((key, nbs))
                })
                .collect();

            if !aes_decoded.is_empty() || !mat.chacha_candidates.is_empty() {
                if let Some(hpid) = pmeta.map(|p| p.host_pid) {
                    if let Some(sock_idxs) = socks_by_pid.get(&hpid) {
                        for &sidx in sock_idxs {
                            let sk = &socks[sidx];
                            if sk.state == "LISTEN" || !sk.protocol.eq_ignore_ascii_case("tcp") {
                                continue;
                            }
                            let fd = pmeta.and_then(|p| {
                                fd_by_pkey_sock
                                    .get(&(p.process_key.clone(), sk.sock_address.clone()))
                                    .copied()
                            });
                            let fi = pmeta
                                .zip(fd)
                                .and_then(|(p, f)| fd_by_pkey_fd.get(&(p.process_key.clone(), f)));
                            let local_ep = format_ep(sk.src_ip.as_deref(), sk.src_port);
                            let remote_ep = format_ep(sk.dst_ip.as_deref(), sk.dst_port);
                            let peer_pod = find_peer_pod_for_sock(
                                Some(sk),
                                remote_ep.as_deref(),
                                &socks,
                                &proc_by_pid,
                                &pod_by_uid,
                                &ip_to_pod,
                            );

                            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();
                            let q_checks: [(&str, &str, &str); 5] = [
                                ("receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("ofo_receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("backlog_receive", "inbound", "runtime_tls_decrypted_skb"),
                                ("write", "outbound", "runtime_tls_decrypted_skb"),
                                ("retransmit", "outbound", "runtime_tls_decrypted_rtx_skb"),
                            ];
                            for &(q_dir, flow_dir, src_kind) in &q_checks {
                                if let Some((q_bytes, skb_addrs)) =
                                    skb_streams.get(&(sk.sock_address.clone(), q_dir.to_string()))
                                {
                                    let recs = decrypt_stream_with_material(
                                        &aes_decoded,
                                        &mat.chacha_candidates,
                                        q_bytes,
                                    );
                                    aggregate_decrypted_app_records(
                                        recs,
                                        flow_dir,
                                        src_kind,
                                        skb_addrs.clone(),
                                        Some(sk.sock_address.clone()),
                                        &mut emits,
                                    );
                                }
                            }
                            for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                                for q_dir in ["receive", "ofo_receive"] {
                                    if let Some((q_bytes, skb_addrs)) = skb_streams
                                        .get(&(r.sock_address.clone(), q_dir.to_string()))
                                    {
                                        let recs = decrypt_stream_with_material(
                                            &aes_decoded,
                                            &mat.chacha_candidates,
                                            q_bytes,
                                        );
                                        aggregate_decrypted_app_records(
                                            recs,
                                            "outbound",
                                            "runtime_tls_decrypted_peer_skb",
                                            skb_addrs.clone(),
                                            Some(r.sock_address.clone()),
                                            &mut emits,
                                        );
                                    }
                                }
                            }
                            if let Some(net) = kernel_network {
                                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                                    let recs = decrypt_stream_with_material(
                                        &aes_decoded,
                                        &mat.chacha_candidates,
                                        &rskb.raw_bytes,
                                    );
                                    aggregate_decrypted_app_records(
                                        recs,
                                        if is_out { "outbound" } else { "inbound" },
                                        "runtime_tls_decrypted_freed_skb",
                                        vec![rskb.skb_address.clone()],
                                        Some(sk.sock_address.clone()),
                                        &mut emits,
                                    );
                                }
                            }

                            for spec in emits {
                                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                                let scope_key = spec
                                    .queue_sock
                                    .clone()
                                    .unwrap_or_else(|| sk.sock_address.clone());
                                if !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                                    continue;
                                }
                                emitted_target_plaintexts.insert((tid.clone(), pt_sha));

                                let (method_s, uri_s, host_h, preview_utf8) =
                                    format_decrypted_tls_payload(&spec.plaintext, None);
                                let corr = extract_correlation_ids(&preview_utf8);
                                let basis = json!({
                                    "tag_verified": true,
                                    "aead_algorithm": spec.aead_algorithm,
                                    "tls_version_label": spec.tls_version_label,
                                    "cipher_suite_name": Value::Null,
                                    "server_name": Value::Null,
                                    "matched_seqs": spec.seqs,
                                    "skipped_non_appdata_records": spec.skipped_non_app,
                                    "skb_addresses": spec.skb_addrs,
                                    "queue_sock_address": spec.queue_sock,
                                    "source_kind": spec.source_kind,
                                    "runtime": rt.runtime,
                                });
                                sess_seq += 1;
                                let sid = format!("sess:{sess_seq}:{}", spec.source_kind);
                                stmt_sess.execute(params![
                                    sid,
                                    node_name,
                                    pmeta.and_then(|p| p.pod_uid.as_deref()),
                                    pmeta.and_then(|p| p.pod_name.as_deref()),
                                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                                    pmeta.map(|p| p.process_key.as_str()),
                                    tid,
                                    pmeta.map(|p| p.host_pid),
                                    pmeta.map(|p| p.comm.as_str()),
                                    "tls",
                                    spec.direction,
                                    spec.source_kind,
                                    fd,
                                    Some(sk.sock_address.as_str()),
                                    local_ep,
                                    remote_ep,
                                    peer_pod.map(|_| node_name),
                                    peer_pod.map(|p| p.pod_uid.as_str()),
                                    peer_pod.and_then(|p| p.pod_name.as_deref()),
                                    method_s,
                                    uri_s,
                                    host_h,
                                    serde_json::to_string(&corr)?,
                                    spec.plaintext.len() as i64,
                                    Option::<String>::None,
                                    preview_utf8,
                                    hex::encode(&spec.plaintext[..spec.plaintext.len().min(96)]),
                                    basis.to_string(),
                                ])?;

                                art_seq += 1;
                                let aid = format!("rart:{art_seq}:{tid}");
                                let arid = format!("rref:rart:{art_seq}");
                                append_rec(
                                    &arid,
                                    "runtime_artifact",
                                    &rt.engine,
                                    Some(tid),
                                    Some(input_id),
                                    &format!("/runtime_artifacts/{art_seq}"),
                                    &basis,
                                )?;
                                stmt_art.execute(params![
                                    aid,
                                    &rt.engine,
                                    tid,
                                    input_id,
                                    "tls_decrypted_payload",
                                    Option::<String>::None,
                                    "verified",
                                    clean_preview(&preview_utf8, 240),
                                    1i64,
                                    fd,
                                    local_ep,
                                    remote_ep,
                                    Option::<String>::None,
                                    uri_s.as_deref(),
                                    method_s.as_deref(),
                                    arid,
                                ])?;

                                if let (Some(p), Some(f)) = (pmeta, fd) {
                                    if !bound_keys.contains(&(p.process_key.clone(), f)) {
                                        bind_seq += 1;
                                        let brid = format!("rref:rbin:{bind_seq}");
                                        append_rec(
                                            &brid,
                                            "runtime_resource_binding",
                                            &rt.engine,
                                            Some(tid),
                                            Some(input_id),
                                            "/runtime_tls_decrypted",
                                            &basis,
                                        )?;
                                        stmt_bind.execute(params![
                                            format!("rbin:{bind_seq}:{}", p.host_pid),
                                            &rt.engine,
                                            tid,
                                            p.process_key,
                                            fi.and_then(|finfo| finfo.resource_id.as_deref())
                                                .filter(|id| valid_resources.contains(*id)),
                                            f,
                                            "runtime_tls_decrypted_socket",
                                            "linked",
                                            "HIGH",
                                            format!(
                                                "Decrypted {} TLS {} payload on fd={} -> {} ({})",
                                                rt.runtime,
                                                spec.direction,
                                                f,
                                                sk.sock_address,
                                                spec.source_kind
                                            ),
                                            Some(&aid),
                                            Option::<String>::None,
                                            brid,
                                        ])?;
                                        bound_keys.insert((p.process_key.clone(), f));
                                    }
                                }
                            }
                        }
                    }
                }

                // Carved userspace residual TLS records not already emitted on an owned socket
                for rec_bytes in &decoded_residual_core_recs {
                    let mut core_emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();
                    let recs = decrypt_stream_with_material(
                        &aes_decoded,
                        &mat.chacha_candidates,
                        rec_bytes,
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "buffer",
                        "runtime_tls_decrypted_core_buf",
                        Vec::new(),
                        None,
                        &mut core_emits,
                    );
                    for spec in core_emits {
                        let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                        if emitted_target_plaintexts.contains(&(tid.clone(), pt_sha.clone())) {
                            continue;
                        }
                        if !emitted_tls_hashes.insert((format!("target:{tid}"), pt_sha.clone())) {
                            continue;
                        }
                        emitted_target_plaintexts.insert((tid.clone(), pt_sha));
                        let (method_s, uri_s, host_h, preview_utf8) =
                            format_decrypted_tls_payload(&spec.plaintext, None);
                        let corr = extract_correlation_ids(&preview_utf8);
                        let basis = json!({
                            "tag_verified": true,
                            "aead_algorithm": spec.aead_algorithm,
                            "tls_version_label": spec.tls_version_label,
                            "matched_seqs": spec.seqs,
                            "skipped_non_appdata_records": spec.skipped_non_app,
                            "source_kind": spec.source_kind,
                            "runtime": rt.runtime,
                        });
                        sess_seq += 1;
                        stmt_sess.execute(params![
                            format!("sess:{sess_seq}:{}", spec.source_kind),
                            node_name,
                            pmeta.and_then(|p| p.pod_uid.as_deref()),
                            pmeta.and_then(|p| p.pod_name.as_deref()),
                            pmeta.and_then(|p| p.pod_namespace.as_deref()),
                            pmeta.map(|p| p.process_key.as_str()),
                            tid,
                            pmeta.map(|p| p.host_pid),
                            pmeta.map(|p| p.comm.as_str()),
                            "tls",
                            spec.direction,
                            spec.source_kind,
                            Option::<i64>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            Option::<String>::None,
                            method_s,
                            uri_s,
                            host_h,
                            serde_json::to_string(&corr)?,
                            spec.plaintext.len() as i64,
                            Option::<String>::None,
                            preview_utf8,
                            hex::encode(&spec.plaintext[..spec.plaintext.len().min(96)]),
                            basis.to_string(),
                        ])?;
                    }
                }
            }
        }

        for rec in rt.records.iter().filter(|r| r.kind == "go_cri_object") {
            let v = &rec.payload;
            let cmd_joined = v
                .get("cmd")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let method_s = v
                .get("cri_method_kind")
                .and_then(Value::as_str)
                .or_else(|| v.get("type_name").and_then(Value::as_str));
            let uri_s = v
                .get("container_id")
                .and_then(Value::as_str)
                .or_else(|| v.get("pod_name").and_then(Value::as_str));
            let exit_s = v
                .get("exit_code")
                .and_then(Value::as_i64)
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unobserved".to_string());
            let preview_raw =
                format!(
                "method={} holder={} pod={}/{} container={} cmd=[{}] exit={} stdout={} stderr={}",
                method_s.unwrap_or("-"),
                v.get("holder").and_then(Value::as_str).unwrap_or("-"),
                v.get("pod_namespace").and_then(Value::as_str).unwrap_or("-"),
                v.get("pod_name").and_then(Value::as_str).unwrap_or("-"),
                v.get("container_id").and_then(Value::as_str).unwrap_or("-"),
                cmd_joined,
                exit_s,
                v.get("stdout_preview").and_then(Value::as_str).unwrap_or(""),
                v.get("stderr_preview").and_then(Value::as_str).unwrap_or(""),
            );
            let fd_val =
                if v.get("record_role").and_then(Value::as_str) == Some("active_server_execsync") {
                    v.get("server_fd").and_then(Value::as_i64)
                } else {
                    None
                };
            let local_ep = v.get("local_endpoint").and_then(Value::as_str);
            let remote_ep = v.get("remote_endpoint").and_then(Value::as_str);
            sess_seq += 1;
            stmt_sess.execute(params![
                format!("sess:{sess_seq}:go_cri_object"),
                node_name,
                pmeta.and_then(|p| p.pod_uid.as_deref()),
                pmeta.and_then(|p| p.pod_name.as_deref()),
                pmeta.and_then(|p| p.pod_namespace.as_deref()),
                pmeta.map(|p| p.process_key.as_str()),
                tid,
                pmeta.map(|p| p.host_pid),
                pmeta.map(|p| p.comm.as_str()),
                "cri_grpc",
                "heap_object",
                "go_cri_object",
                fd_val,
                Option::<String>::None,
                Option::<String>::None,
                local_ep,
                remote_ep,
                normalize_pod_uid(v.get("pod_uid").and_then(Value::as_str)),
                v.get("pod_name").and_then(Value::as_str),
                method_s,
                uri_s,
                Option::<String>::None,
                "[]",
                preview_raw.len() as i64,
                v.get("address").and_then(Value::as_str),
                clean_preview(&preview_raw, 800),
                Option::<String>::None,
                v.to_string(),
            ])?;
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
                        let is_pipe =
                            fdi.path.starts_with("pipe:") || fdi.kind.eq_ignore_ascii_case("pipe");
                        if fdi.sk_address.is_none()
                            && !is_pipe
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
                            } else if is_pipe {
                                "process_pipe_fd"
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

    // Kernel TLS (kTLS: inet_connection_sock.icsk_ulp_data -> tls_context) decryption
    if let Some(net) = kernel_network {
        let lime_input = valid_inputs
            .iter()
            .find(|i| *i == "lime:primary")
            .or_else(|| valid_inputs.iter().find(|i| i.starts_with("lime:")))
            .cloned();
        for ktls in &net.ktls_sessions {
            let Some(&sidx) = sock_by_addr.get(&ktls.sock_address) else {
                continue;
            };
            let sk = &socks[sidx];
            let pmeta = sk.owner_pids.iter().find_map(|pid| proc_by_pid.get(pid));
            let pod = pmeta
                .and_then(|p| p.pod_uid.as_deref())
                .and_then(|u| pod_by_uid.get(u))
                .or_else(|| sk.netns_inum.and_then(|ni| netns_to_pod.get(&ni)))
                .or_else(|| sk.src_ip.as_deref().and_then(|ip| ip_to_pod.get(ip)));
            let fd = pmeta.and_then(|pm| {
                fd_by_pkey_sock
                    .get(&(pm.process_key.clone(), sk.sock_address.clone()))
                    .copied()
            });
            let local_ep = format_ep(sk.src_ip.as_deref(), sk.src_port);
            let remote_ep = format_ep(sk.dst_ip.as_deref(), sk.dst_port);
            let peer_pod = find_peer_pod_for_sock(
                Some(sk),
                remote_ep.as_deref(),
                &socks,
                &proc_by_pid,
                &pod_by_uid,
                &ip_to_pod,
            );
            let ktls_ver_label = tls_version_label(ktls.tls_version).to_string();
            let mut emits: Vec<DecryptedEmitSpec<'_>> = Vec::new();

            if let Some(ref rx_st) = ktls.rx_state {
                for q_dir in ["receive", "ofo_receive", "backlog_receive"] {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_address.clone(), q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            rx_st,
                            q_bytes,
                            0,
                            rx_st.seq.saturating_add(24),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "inbound",
                            "ktls_decrypted_skb",
                            skb_addrs.clone(),
                            Some(sk.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                    if is_out {
                        continue;
                    }
                    let recs = decrypt_with_any_seq_fallback(
                        rx_st,
                        &rskb.raw_bytes,
                        0,
                        rx_st.seq.saturating_add(8),
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "inbound",
                        "ktls_decrypted_freed_skb",
                        vec![rskb.skb_address.clone()],
                        Some(sk.sock_address.clone()),
                        &mut emits,
                    );
                }
            }

            if let Some(ref tx_st) = ktls.tx_state {
                let mut probe = tx_st.clone();
                probe.seq = tx_st.seq.saturating_sub(1);
                for (q_dir, src_kind) in [
                    ("write", "ktls_decrypted_skb"),
                    ("retransmit", "ktls_decrypted_rtx_skb"),
                ] {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(sk.sock_address.clone(), q_dir.to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            q_bytes,
                            0,
                            tx_st.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            src_kind,
                            skb_addrs.clone(),
                            Some(sk.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
                for r in gather_peer_socks_for(sk, &socks, &peer_sk_by_addr) {
                    if let Some((q_bytes, skb_addrs)) =
                        skb_streams.get(&(r.sock_address.clone(), "receive".to_string()))
                    {
                        let recs = decrypt_with_any_seq_fallback(
                            &probe,
                            q_bytes,
                            0,
                            tx_st.seq.saturating_add(8),
                        );
                        aggregate_decrypted_app_records(
                            recs,
                            "outbound",
                            "ktls_decrypted_peer_skb",
                            skb_addrs.clone(),
                            Some(r.sock_address.clone()),
                            &mut emits,
                        );
                    }
                }
                for (rskb, is_out) in match_residual_skbs_for_sock(net, sk) {
                    if !is_out {
                        continue;
                    }
                    let recs = decrypt_with_any_seq_fallback(
                        &probe,
                        &rskb.raw_bytes,
                        0,
                        tx_st.seq.saturating_add(8),
                    );
                    aggregate_decrypted_app_records(
                        recs,
                        "outbound",
                        "ktls_decrypted_freed_skb",
                        vec![rskb.skb_address.clone()],
                        Some(sk.sock_address.clone()),
                        &mut emits,
                    );
                }
            }

            for spec in emits {
                let pt_sha = hex::encode(Sha256::digest(&spec.plaintext));
                let scope_key = spec
                    .queue_sock
                    .clone()
                    .unwrap_or_else(|| sk.sock_address.clone());
                if !emitted_tls_hashes.insert((scope_key, pt_sha.clone())) {
                    continue;
                }
                if let Some(t) = pmeta.and_then(|p| p.target_id.as_ref()) {
                    emitted_target_plaintexts.insert((t.clone(), pt_sha));
                }
                let (method_s, uri_s, host_h, preview_utf8) =
                    format_decrypted_tls_payload(&spec.plaintext, None);
                let corr = extract_correlation_ids(&preview_utf8);
                let basis = json!({
                    "tag_verified": true,
                    "aead_algorithm": spec.aead_algorithm,
                    "tls_version_label": spec.tls_version_label.as_deref().unwrap_or(&ktls_ver_label),
                    "matched_seqs": spec.seqs,
                    "skipped_non_appdata_records": spec.skipped_non_app,
                    "skb_addresses": spec.skb_addrs,
                    "queue_sock_address": spec.queue_sock,
                    "source_kind": spec.source_kind,
                    "runtime": "kernel_ktls",
                });
                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{sess_seq}:{}", spec.source_kind),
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
                    "tls",
                    spec.direction,
                    spec.source_kind,
                    fd,
                    Some(sk.sock_address.as_str()),
                    local_ep,
                    remote_ep,
                    peer_pod.map(|_| node_name),
                    peer_pod.map(|p| p.pod_uid.as_str()),
                    peer_pod.and_then(|p| p.pod_name.as_deref()),
                    method_s,
                    uri_s,
                    host_h,
                    serde_json::to_string(&corr)?,
                    spec.plaintext.len() as i64,
                    Some(sk.sock_address.as_str()),
                    preview_utf8,
                    hex::encode(&spec.plaintext[..spec.plaintext.len().min(96)]),
                    basis.to_string(),
                ])?;
                if let Some(ref liid) = lime_input {
                    art_seq += 1;
                    let aid = format!("rart:{art_seq}");
                    let arid = format!("rref:{aid}");
                    let tid_or_k = pmeta
                        .and_then(|p| p.target_id.as_deref())
                        .or_else(|| pmeta.map(|p| p.process_key.as_str()))
                        .unwrap_or("kernel");
                    append_rec(
                        &arid,
                        "runtime_artifact",
                        "kernel",
                        Some(tid_or_k),
                        Some(liid.as_str()),
                        "/ktls_decrypted",
                        &basis,
                    )?;
                    stmt_art.execute(params![
                        aid,
                        "kernel",
                        tid_or_k,
                        liid.as_str(),
                        "tls_decrypted_payload",
                        Option::<String>::None,
                        "verified",
                        clean_preview(&preview_utf8, 240),
                        1i64,
                        fd,
                        local_ep,
                        remote_ep,
                        Some(sk.sock_address.as_str()),
                        uri_s.as_deref(),
                        method_s.as_deref(),
                        arid,
                    ])?;
                }
            }
        }
    }

    // Kernel CRI gRPC/HTTP2 wire messages -> session_buffers + runtime_artifacts
    if let Some(net) = kernel_network {
        let sock_rec_by_addr: HashMap<&str, &KernelSocketRecord> = net
            .sockets
            .iter()
            .map(|r| (r.sock_address.as_str(), r))
            .collect();
        let lime_input = valid_inputs
            .iter()
            .find(|i| *i == "lime:primary")
            .or_else(|| valid_inputs.iter().find(|i| i.starts_with("lime:")))
            .cloned();
        for sp in &net.socket_payloads {
            if sp.cri_messages.is_empty() {
                continue;
            }
            let sock_rec = sock_rec_by_addr.get(sp.sock_address.as_str()).copied();
            let sk = sock_by_addr.get(&sp.sock_address).map(|&i| &socks[i]);
            let owner_pid = sk
                .and_then(|s| s.owner_pids.first().copied())
                .or_else(|| sock_rec.and_then(|r| r.owner_pids.first().copied()));
            let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
            let fd_num = pmeta.and_then(|pm| {
                fd_by_pkey_sock
                    .get(&(pm.process_key.clone(), sp.sock_address.clone()))
                    .copied()
            });
            let unix_path = sock_rec.and_then(|r| r.unix_path.as_deref());
            let pod = pmeta
                .and_then(|p| p.pod_uid.as_deref())
                .and_then(|u| pod_by_uid.get(u));
            for (idx, msg) in sp.cri_messages.iter().enumerate() {
                let target_pod_uid = normalize_pod_uid(msg.pod_uid.as_deref());
                let exit_text = if msg.exit_code_wire_present {
                    format!("exit_code={}", msg.exit_code.unwrap_or(0))
                } else {
                    "exit_code=absent_on_wire(proto3_default_or_unset)".to_string()
                };
                let preview = format!(
                    "dir={} method={} path={} container={} pod={}/{} cmd=[{}] {} stdout={} stderr={}",
                    msg.direction_hint,
                    msg.method.as_deref().unwrap_or("-"),
                    msg.http2_path.as_deref().unwrap_or("-"),
                    msg.container_id.as_deref().unwrap_or("-"),
                    msg.pod_namespace.as_deref().unwrap_or("-"),
                    msg.pod_name.as_deref().unwrap_or("-"),
                    msg.cmd.join(" "),
                    exit_text,
                    msg.stdout_preview.as_deref().unwrap_or(""),
                    msg.stderr_preview.as_deref().unwrap_or(""),
                );
                let basis = json!({
                    "cri_wire": msg,
                    "sock_address": sp.sock_address,
                    "unix_path": unix_path,
                    "peer_sk_address": sock_rec.and_then(|r| r.peer_sk_address.as_deref()),
                    "skb_address": sp.skb_address,
                    "skb_direction": sp.direction,
                });
                sess_seq += 1;
                stmt_sess.execute(params![
                    format!("sess:{sess_seq}:kernel_cri_skb"),
                    node_name,
                    pod.map(|p| p.pod_uid.as_str())
                        .or_else(|| pmeta.and_then(|p| p.pod_uid.as_deref())),
                    pod.and_then(|p| p.pod_name.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_name.as_deref())),
                    pod.and_then(|p| p.pod_namespace.as_deref())
                        .or_else(|| pmeta.and_then(|p| p.pod_namespace.as_deref())),
                    pmeta.map(|p| p.process_key.as_str()),
                    pmeta.and_then(|p| p.target_id.as_deref()),
                    owner_pid,
                    pmeta.map(|p| p.comm.as_str()),
                    "cri_grpc",
                    Some(msg.direction_hint.as_str()),
                    "kernel_cri_skb",
                    fd_num,
                    Some(sp.sock_address.as_str()),
                    unix_path,
                    Option::<String>::None,
                    Option::<String>::None,
                    target_pod_uid,
                    msg.pod_name.as_deref(),
                    msg.method.as_deref().or(msg.grpc_status.as_deref()),
                    msg.http2_path.as_deref(),
                    Option::<String>::None,
                    "[]",
                    sp.bytes_len,
                    Some(format!(
                        "skb={}:stream={}:idx={idx}",
                        sp.skb_address, msg.stream_id
                    )),
                    clean_preview(&preview, 800),
                    Option::<String>::None,
                    basis.to_string(),
                ])?;
                if let Some(ref liid) = lime_input {
                    art_seq += 1;
                    let aid = format!("rart:{art_seq}");
                    let rid = format!("rref:{aid}");
                    let rec_tid_owned = pmeta
                        .and_then(|p| p.target_id.clone())
                        .or_else(|| pmeta.map(|p| p.process_key.clone()))
                        .unwrap_or_else(|| "kernel".to_string());
                    append_rec(
                        &rid,
                        "runtime_artifact",
                        "kernel",
                        Some(rec_tid_owned.as_str()),
                        Some(liid.as_str()),
                        "/cri_wire_message",
                        &basis,
                    )?;
                    stmt_art.execute(params![
                        aid,
                        "kernel",
                        rec_tid_owned.as_str(),
                        liid.as_str(),
                        "cri_wire_message",
                        Option::<String>::None,
                        msg.decode_status.as_str(),
                        clean_preview(&preview, 240),
                        1i64,
                        fd_num,
                        unix_path,
                        Option::<String>::None,
                        unix_path,
                        msg.http2_path.as_deref(),
                        msg.method.as_deref(),
                        rid,
                    ])?;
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
            raw_socket_bytes_by_addr
                .get(&sk.sock_address)
                .filter(|b| !b.is_empty())
                .map(|b| hex::encode(&b[..b.len().min(4096)]))
                .unwrap_or_else(|| hex::encode(&prev.as_bytes()[..prev.len().min(96)])),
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

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn populate_cross_layer_chains(
    tx: &Transaction,
    node_name: &str,
    kernel_processes: &[ProcessRecord],
    kernel_network: Option<&NetworkScanResult>,
    kernel_fds: &[KernelFdRecord],
) -> Result<()> {
    populate_cross_layer_chains_with_control(
        tx,
        node_name,
        kernel_processes,
        kernel_network,
        kernel_fds,
        None,
    )
}

pub(crate) fn populate_cross_layer_chains_with_control(
    tx: &Transaction,
    node_name: &str,
    kernel_processes: &[ProcessRecord],
    kernel_network: Option<&NetworkScanResult>,
    kernel_fds: &[KernelFdRecord],
    control_trace: Option<&ControlTrace>,
) -> Result<()> {
    populate_cross_layer_chains_with_runtime(
        tx,
        node_name,
        kernel_processes,
        kernel_network,
        kernel_fds,
        control_trace,
        &[],
        crate::observations::Inputs::Capture,
        &[],
    )
}

fn decode_exact_hex_sym_key(raw: &str, key_ctx: bool) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let hex_body = if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        rest
    } else if key_ctx {
        trimmed
    } else {
        return None;
    };
    if !matches!(hex_body.len(), 32 | 48 | 64) || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(hex_body).ok()?;
    if bytes.iter().all(|&b| b == 0) || bytes.windows(2).all(|w| w[0] == w[1]) {
        return None;
    }
    Some(bytes)
}

fn is_sym_key_field(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "key", "aes", "cipher", "gcm", "chacha", "secret", "seed", "dek", "kek",
    ]
    .iter()
    .any(|t| l.contains(t))
        && !l.contains("public")
        && !l.contains("pubkey")
        && !l.contains("keyid")
        && !l.contains("key_id")
}

fn is_aes_sched_field(name: &str, type_hint: &str) -> bool {
    let ln = name.to_ascii_lowercase();
    let lt = type_hint.to_ascii_lowercase();
    (ln == "enc" || ln == "dec" || ln == "ek" || ln == "dk" || ln.contains("schedule"))
        && (lt.contains("aes") || lt.contains("cipher") || lt.contains("block"))
}

fn extract_aes_sched_words_u32(v: &Value) -> Option<Vec<u32>> {
    match v {
        Value::String(s) => {
            let trimmed = s.trim();
            let body = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if !matches!(body.len(), 352 | 416 | 480)
                || !body.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let bytes = hex::decode(body).ok()?;
            Some(
                bytes
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        Value::Array(arr) if matches!(arr.len(), 44 | 52 | 60) => arr
            .iter()
            .map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect(),
        Value::Array(arr) if matches!(arr.len(), 176 | 208 | 240) => {
            let bytes: Vec<u8> = arr
                .iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<Vec<u8>>>()?;
            Some(
                bytes
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        _ => None,
    }
}

fn extract_sym_keys_and_frames_from_json(
    val: &Value,
    type_hint: &str,
    label_hint: &str,
    key_ctx: bool,
    keys_out: &mut Vec<(Vec<u8>, String)>,
    frames_out: &mut Vec<(Vec<u8>, String)>,
) {
    match val {
        Value::String(s) => {
            if let Some(k) = decode_exact_hex_sym_key(s, key_ctx) {
                keys_out.push((k, label_hint.to_string()));
            }
            if let Some(hex_body) = s
                .trim()
                .strip_prefix("0x")
                .or_else(|| s.trim().strip_prefix("0X"))
            {
                if hex_body.len() >= 56
                    && hex_body.len() <= 8 * 1024 * 1024
                    && hex_body.len() % 2 == 0
                    && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    if let Ok(raw) = hex::decode(hex_body) {
                        if raw.len() >= 28 {
                            frames_out.push((raw, label_hint.to_string()));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            if key_ctx && matches!(arr.len(), 16 | 24 | 32) {
                if let Some(bytes) = arr
                    .iter()
                    .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>()
                {
                    if !bytes.iter().all(|&b| b == 0) {
                        keys_out.push((bytes, label_hint.to_string()));
                        return;
                    }
                }
            }
            if arr.len() >= 28 && arr.len() <= 262_144 && arr.first().is_some_and(Value::is_u64) {
                if let Some(bytes) = arr
                    .iter()
                    .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>()
                {
                    frames_out.push((bytes, label_hint.to_string()));
                    return;
                }
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx >= 128 {
                    break;
                }
                extract_sym_keys_and_frames_from_json(
                    item,
                    type_hint,
                    &format!("{label_hint}[{idx}]"),
                    key_ctx,
                    keys_out,
                    frames_out,
                );
            }
        }
        Value::Object(map) => {
            let nested_type = map
                .get("type_name")
                .or_else(|| map.get("type"))
                .and_then(Value::as_str)
                .unwrap_or(type_hint);
            if let Some(Value::Array(scheds)) = map.get("aes_schedules") {
                for (si, entry) in scheds.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                        if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                            keys_out.push((k, format!("{label_hint}.aes_schedule[{si}]")));
                        }
                    }
                }
            }
            if let Some(Value::Array(cands)) = map.get("chacha_candidates") {
                for (ci, entry) in cands.iter().enumerate() {
                    if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                        if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                            keys_out.push((k, format!("{label_hint}.chacha[{ci}]")));
                        }
                    } else if let Some(Value::Array(bytes)) = entry.get("key") {
                        if bytes.len() == 32 {
                            if let Some(raw) = bytes
                                .iter()
                                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                                .collect::<Option<Vec<u8>>>()
                            {
                                keys_out.push((raw, format!("{label_hint}.chacha[{ci}]")));
                            }
                        }
                    }
                }
            }
            for (k, v) in map {
                if k == "aes_schedules" || k == "chacha_candidates" || k == "residual_records_hex" {
                    continue;
                }
                let child_label = if label_hint.is_empty() {
                    k.clone()
                } else {
                    format!("{label_hint}.{k}")
                };
                if is_aes_sched_field(k, nested_type) {
                    if let Some(words) = extract_aes_sched_words_u32(v) {
                        let nk = match words.len() {
                            44 => 4,
                            52 => 6,
                            60 => 8,
                            _ => 0,
                        };
                        if nk > 0 {
                            let mk =
                                if k.eq_ignore_ascii_case("dec") || k.eq_ignore_ascii_case("dk") {
                                    invert_aes_dec_schedule_to_master_key(&words, nk)
                                } else {
                                    invert_aes_round_words_to_master_key(&words, 0, nk)
                                };
                            if let Some(bytes) = mk {
                                if !bytes.iter().all(|&b| b == 0) {
                                    keys_out.push((
                                        bytes,
                                        format!("{child_label}.inverted_master_key"),
                                    ));
                                }
                            }
                        }
                    }
                    continue;
                }
                let next_ctx = key_ctx || is_sym_key_field(k) || is_sym_key_field(nested_type);
                extract_sym_keys_and_frames_from_json(
                    v,
                    nested_type,
                    &child_label,
                    next_ctx,
                    keys_out,
                    frames_out,
                );
            }
        }
        _ => {}
    }
}

fn try_aead_decrypt_blob_any_cipher(key: &[u8], raw: &[u8]) -> Vec<VerifiedSymmetricPlaintext> {
    if raw.len() < 28 {
        return Vec::new();
    }
    let ciphers: &[SymmetricCipherKind] = match key.len() {
        16 => &[SymmetricCipherKind::Aes128Gcm],
        24 => &[SymmetricCipherKind::Aes192Gcm],
        32 => &[
            SymmetricCipherKind::Aes256Gcm,
            SymmetricCipherKind::ChaCha20Poly1305,
            SymmetricCipherKind::XChaCha20Poly1305,
            SymmetricCipherKind::XSalsa20Poly1305,
            SymmetricCipherKind::Fernet,
        ],
        _ => return Vec::new(),
    };
    let mut hits = Vec::new();
    for &cipher in ciphers {
        if let Some(res) = try_decrypt_aead_blob_with_key(key, cipher, raw) {
            if res.tag_verified {
                hits.push(res);
                return hits;
            }
        }
    }
    // Check length-prefixed record stream: [u32be/le len][nonce12 + ct + tag16]...
    for big_endian in [true, false] {
        let mut off = 0usize;
        let mut seq_hits = Vec::new();
        while off + 4 + 28 <= raw.len() {
            let flen = if big_endian {
                u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize
            } else {
                u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize
            };
            if flen < 28 || off + 4 + flen > raw.len() {
                break;
            }
            let slice = &raw[off + 4..off + 4 + flen];
            let mut matched = false;
            for &cipher in ciphers {
                if let Some(mut res) = try_decrypt_aead_blob_with_key(key, cipher, slice) {
                    if res.tag_verified {
                        res.layout = if big_endian {
                            format!("u32be_stream:{}", res.layout)
                        } else {
                            format!("u32le_stream:{}", res.layout)
                        };
                        seq_hits.push(res);
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
            off += 4 + flen;
        }
        if !seq_hits.is_empty() {
            return seq_hits;
        }
    }
    hits
}

#[derive(Clone)]
struct AeadKeyCandidate {
    key: Vec<u8>,
    label: String,
    pod_uid: Option<String>,
    host_pid: Option<i64>,
    paired_ivs_16: Vec<[u8; 16]>,
    paired_nonces_12: Vec<(u32, [u8; 12])>,
}

fn order_aead_keys_for_scope<'a>(
    keys: &'a [AeadKeyCandidate],
    pod_uid: Option<&str>,
    host_pid: Option<i64>,
    peer_pods: &HashMap<String, HashSet<String>>,
) -> Vec<&'a AeadKeyCandidate> {
    let mut ranked: Vec<(u8, &'a AeadKeyCandidate)> = keys
        .iter()
        .map(|k| {
            let tier = if host_pid.is_some() && k.host_pid == host_pid {
                0
            } else if pod_uid.is_some() && k.pod_uid.as_deref() == pod_uid {
                1
            } else if pod_uid.is_some_and(|u| {
                peer_pods
                    .get(u)
                    .zip(k.pod_uid.as_deref())
                    .is_some_and(|(set, ku)| set.contains(ku))
            }) {
                2
            } else {
                3
            };
            (tier, k)
        })
        .collect();
    ranked.sort_by_key(|(tier, _)| *tier);
    ranked.into_iter().map(|(_, k)| k).collect()
}

pub(crate) fn populate_symmetric_aead_decryption_with_targets(
    inputs: crate::observations::Inputs<'_>,
    tx: &Transaction,
    node_name: &str,
    p: &crate::writer::WriteParams<'_>,
    mut blob_pack: Option<&mut BinPackWriter>,
    skip_aead_core_scan: bool,
) -> Result<()> {
    let (kernel_report, pod_targets, runtime_results) =
        (p.kernel_report, p.pod_targets, p.runtime_results);
    let mut pod_by_uid: HashMap<String, PodInfo> = HashMap::new();
    let mut ip_to_pod: HashMap<String, String> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum FROM pod_inventory",
        )?;
        let mut rows = s.query([])?;
        let mut ip_counts: HashMap<String, usize> = HashMap::new();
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
            pod_by_uid.insert(uid, info);
        }
        for info in pod_by_uid.values() {
            if is_infra_pod(info.pod_namespace.as_deref(), info.pod_name.as_deref()) {
                continue;
            }
            if let Some(ref ip) = info.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) && ip_counts.get(ip) == Some(&1) {
                    ip_to_pod.insert(ip.clone(), info.pod_uid.clone());
                }
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcInfo> = HashMap::new();
    let mut proc_by_pkey: HashMap<String, ProcInfo> = HashMap::new();
    let mut proc_by_target: HashMap<String, ProcInfo> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace FROM processes",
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
                proc_by_target.insert(t, info);
            }
        }
    }

    let mut fd_by_pid_sock: HashMap<(i64, String), i64> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT host_pid, fd, sk_address FROM kernel_fds WHERE sk_address IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            fd_by_pid_sock.insert((r.get(0)?, r.get(2)?), r.get(1)?);
        }
    }

    let mut peer_pods: HashMap<String, HashSet<String>> = HashMap::new();
    for sr in &kernel_report.network.sockets {
        let src_u = normalize_ip(sr.src_ip.as_deref()).and_then(|ip| ip_to_pod.get(&ip));
        let dst_u = normalize_ip(sr.dst_ip.as_deref()).and_then(|ip| ip_to_pod.get(&ip));
        if let (Some(su), Some(du)) = (src_u, dst_u) {
            if su != du {
                peer_pods.entry(su.clone()).or_default().insert(du.clone());
                peer_pods.entry(du.clone()).or_default().insert(su.clone());
            }
        }
    }

    let mut keys: Vec<AeadKeyCandidate> = Vec::new();
    let mut key_idx_by_bytes: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut push_key_with_ctx = |raw_key: Vec<u8>,
                                 label: String,
                                 pod_uid: Option<String>,
                                 host_pid: Option<i64>,
                                 ivs_16: &[[u8; 16]],
                                 nonces_12: &[(u32, [u8; 12])]| {
        if !matches!(raw_key.len(), 16 | 24 | 32) {
            return;
        }
        let idx = if let Some(&existing) = key_idx_by_bytes.get(&raw_key) {
            existing
        } else {
            let new_idx = keys.len();
            key_idx_by_bytes.insert(raw_key.clone(), new_idx);
            keys.push(AeadKeyCandidate {
                key: raw_key,
                label,
                pod_uid,
                host_pid,
                paired_ivs_16: Vec::new(),
                paired_nonces_12: Vec::new(),
            });
            new_idx
        };
        let entry = &mut keys[idx];
        for iv in ivs_16 {
            if entry.paired_ivs_16.len() < 16 && !entry.paired_ivs_16.contains(iv) {
                entry.paired_ivs_16.push(*iv);
            }
        }
        for n in nonces_12 {
            if entry.paired_nonces_12.len() < 16 && !entry.paired_nonces_12.contains(n) {
                entry.paired_nonces_12.push(*n);
            }
        }
    };

    #[derive(Clone)]
    struct RuntimeFrameCand {
        raw: Vec<u8>,
        label: String,
        target_id: String,
        pod_uid: Option<String>,
        host_pid: Option<i64>,
        process_key: Option<String>,
        comm: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        fd: Option<i64>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
    }
    let mut runtime_frames: Vec<RuntimeFrameCand> = Vec::new();

    for rt in runtime_results {
        let pmeta = proc_by_target.get(&rt.target_id);
        let puid = pmeta.and_then(|p| p.pod_uid.clone());
        let hpid = pmeta.map(|p| p.host_pid);
        let pkey = pmeta.map(|p| p.process_key.clone());
        let comm = pmeta.map(|p| p.comm.clone());
        let pname = pmeta.and_then(|p| p.pod_name.clone());
        let pns = pmeta.and_then(|p| p.pod_namespace.clone());

        let mut rt_conn_hint: Option<(Option<i64>, Option<String>, Option<String>)> = None;
        for rec in &rt.records {
            if let Some(fd) = rec
                .payload
                .pointer("/fields/conn/fields/fd/fields/pfd/fields/Sysfd")
                .or_else(|| {
                    rec.payload
                        .pointer("/fields/conn/fields/fd/fields/pfd/Sysfd")
                })
                .or_else(|| rec.payload.pointer("/conn/fd/pfd/Sysfd"))
                .and_then(Value::as_i64)
            {
                let laddr = rec
                    .payload
                    .get("laddr")
                    .or_else(|| rec.payload.pointer("/fields/conn/fields/fd/laddr"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let raddr = rec
                    .payload
                    .get("raddr")
                    .or_else(|| rec.payload.pointer("/fields/conn/fields/fd/raddr"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                rt_conn_hint = Some((Some(fd), laddr, raddr));
                break;
            }
        }

        let mut root_by_obj: HashMap<&str, String> = HashMap::new();
        for root in &rt.runtime_roots {
            if let Some(ref oid) = root.target_object_id {
                let rname = root.root_name.as_deref().unwrap_or(root.kind.as_str());
                root_by_obj
                    .entry(oid.as_str())
                    .or_insert_with(|| format!("{}:{rname}", root.kind));
            }
        }
        let rec_by_id: HashMap<&str, &rrudrok_runtime::EvidenceRecordItem> = rt
            .records
            .iter()
            .map(|r| (r.record_id.as_str(), r))
            .collect();

        for obj in &rt.runtime_objects {
            if let Some(rec) = rec_by_id.get(obj.object_id.as_str()) {
                let base = root_by_obj
                    .get(obj.object_id.as_str())
                    .map(|r| format!("{} ({r})", obj.type_name))
                    .unwrap_or_else(|| obj.type_name.clone());
                let mut found_k = Vec::new();
                let mut found_f = Vec::new();
                extract_sym_keys_and_frames_from_json(
                    &rec.payload,
                    &obj.type_name,
                    &base,
                    is_sym_key_field(&obj.type_name),
                    &mut found_k,
                    &mut found_f,
                );
                for (k, lbl) in found_k {
                    push_key_with_ctx(k, lbl, puid.clone(), hpid, &[], &[]);
                }
                for (fr, lbl) in found_f {
                    runtime_frames.push(RuntimeFrameCand {
                        raw: fr,
                        label: lbl,
                        target_id: rt.target_id.clone(),
                        pod_uid: puid.clone(),
                        host_pid: hpid,
                        process_key: pkey.clone(),
                        comm: comm.clone(),
                        pod_name: pname.clone(),
                        pod_ns: pns.clone(),
                        fd: rt_conn_hint.as_ref().and_then(|c| c.0),
                        local_ep: rt_conn_hint.as_ref().and_then(|c| c.1.clone()),
                        remote_ep: rt_conn_hint.as_ref().and_then(|c| c.2.clone()),
                    });
                }
            }
        }
        for rec in &rt.records {
            if rec.kind != "runtime_tls_material"
                && rec.kind != "go_object"
                && rec.kind != "go_cipher_context"
                && !rec.kind.starts_with("rust_")
                && !rec.kind.starts_with("native_")
            {
                continue;
            }
            if rec.kind == "runtime_tls_material" {
                if let Some(scheds) = rec.payload.get("aes_schedules").and_then(Value::as_array) {
                    for (si, entry) in scheds.iter().enumerate() {
                        if let Some(khex) = entry.get("key_hex").and_then(Value::as_str) {
                            if let Some(k) = decode_exact_hex_sym_key(khex, true) {
                                let ivs: Vec<[u8; 16]> = entry
                                    .get("iv_candidates_hex")
                                    .and_then(Value::as_array)
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|x| x.as_str())
                                            .filter_map(|h| hex::decode(h).ok())
                                            .filter_map(|b| <[u8; 16]>::try_from(b).ok())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                push_key_with_ctx(
                                    k,
                                    format!("{}.aes_schedule[{si}]", rec.kind),
                                    puid.clone(),
                                    hpid,
                                    &ivs,
                                    &[],
                                );
                            }
                        }
                    }
                }
                if let Some(cands) = rec
                    .payload
                    .get("chacha_candidates")
                    .and_then(Value::as_array)
                {
                    for (ci, entry) in cands.iter().enumerate() {
                        let k_opt = entry
                            .get("key_hex")
                            .and_then(Value::as_str)
                            .and_then(|h| decode_exact_hex_sym_key(h, true))
                            .or_else(|| {
                                entry.get("key").and_then(Value::as_array).and_then(|arr| {
                                    (arr.len() == 32)
                                        .then(|| {
                                            arr.iter()
                                                .map(|x| {
                                                    x.as_u64().and_then(|n| u8::try_from(n).ok())
                                                })
                                                .collect::<Option<Vec<u8>>>()
                                        })
                                        .flatten()
                                })
                            });
                        let n_opt = entry
                            .get("nonce_sample")
                            .and_then(Value::as_array)
                            .and_then(|arr| {
                                (arr.len() == 12)
                                    .then(|| {
                                        arr.iter()
                                            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                                            .collect::<Option<Vec<u8>>>()
                                    })
                                    .flatten()
                            })
                            .and_then(|b| <[u8; 12]>::try_from(b).ok());
                        if let Some(k) = k_opt {
                            let ns = n_opt.map(|n| vec![(0u32, n)]).unwrap_or_default();
                            push_key_with_ctx(
                                k,
                                format!("{}.chacha[{ci}]", rec.kind),
                                puid.clone(),
                                hpid,
                                &[],
                                &ns,
                            );
                        }
                    }
                }
            } else if rec.kind == "go_cipher_context" {
                let ivs: Vec<[u8; 16]> = rec
                    .payload
                    .get("iv_hex")
                    .and_then(Value::as_str)
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .into_iter()
                    .collect();
                if let Some(karr) = rec.payload.get("keys_hex").and_then(Value::as_array) {
                    for (ki, kv) in karr.iter().enumerate() {
                        if let Some(kh) = kv.as_str() {
                            if let Some(kb) = decode_exact_hex_sym_key(kh, true) {
                                push_key_with_ctx(
                                    kb,
                                    format!("go_cipher_context.key[{ki}]"),
                                    puid.clone(),
                                    hpid,
                                    &ivs,
                                    &[],
                                );
                            }
                        }
                    }
                }
            }
            let mut found_k = Vec::new();
            let mut found_f = Vec::new();
            extract_sym_keys_and_frames_from_json(
                &rec.payload,
                &rec.kind,
                &rec.kind,
                false,
                &mut found_k,
                &mut found_f,
            );
            for (k, lbl) in found_k {
                push_key_with_ctx(k, lbl, puid.clone(), hpid, &[], &[]);
            }
            for (fr, lbl) in found_f {
                runtime_frames.push(RuntimeFrameCand {
                    raw: fr,
                    label: lbl,
                    target_id: rt.target_id.clone(),
                    pod_uid: puid.clone(),
                    host_pid: hpid,
                    process_key: pkey.clone(),
                    comm: comm.clone(),
                    pod_name: pname.clone(),
                    pod_ns: pns.clone(),
                    fd: rt_conn_hint.as_ref().and_then(|c| c.0),
                    local_ep: rt_conn_hint.as_ref().and_then(|c| c.1.clone()),
                    remote_ep: rt_conn_hint.as_ref().and_then(|c| c.2.clone()),
                });
            }
        }
    }

    // Also pull symmetric keys (hex + 44-char URL-safe Base64 Fernet keys) and passphrase candidates persisted in `secret_lineage`
    let mut passphrases: Vec<String> = Vec::new();
    let mut seen_passphrases: HashSet<String> = HashSet::new();
    {
        let mut s = tx.prepare(
            "SELECT secret_kind, key_or_label, raw_value, origin_pod_uid FROM secret_lineage
             WHERE raw_value IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let skind: String = r.get(0)?;
            let lbl: String = r.get(1)?;
            let raw: String = r.get(2)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref());
            if skind == "symmetric_key" || raw.starts_with("0x") {
                if let Some(bytes) = decode_exact_hex_sym_key(&raw, true) {
                    push_key_with_ctx(bytes, lbl, puid, None, &[], &[]);
                    continue;
                }
            }
            let trimmed = raw.trim();
            if trimmed.len() == 44 {
                if let Some(bytes) = decode_base64_flex(trimmed) {
                    if bytes.len() == 32 {
                        push_key_with_ctx(
                            bytes,
                            format!("{lbl} (fernet)"),
                            puid.clone(),
                            None,
                            &[],
                            &[],
                        );
                    }
                }
            }
            if !trimmed.is_empty()
                && trimmed.len() <= 128
                && !trimmed.starts_with("eyJ")
                && matches!(
                    skind.as_str(),
                    "env_secret"
                        | "runtime_credential"
                        | "bearer_token"
                        | "db_credential"
                        | "cloud_credential"
                )
                && passphrases.len() < 32
                && seen_passphrases.insert(trimmed.to_string())
            {
                passphrases.push(trimmed.to_string());
            }
        }
    }

    if keys.is_empty() && passphrases.is_empty() {
        return Ok(());
    }

    let mut has_dec_col = false;
    if let Ok(mut s) = tx.prepare("PRAGMA table_info(container_drift_files)") {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if r.get::<_, String>(1).ok().as_deref() == Some("decrypted_status") {
                    has_dec_col = true;
                    break;
                }
            }
        }
    }
    if has_dec_col {
        // 1. Trial-decrypt recoverable non-ELF / encrypted files in `container_drift_files`
        let prefer_dc = |cur: &&rrudrok_kernel::dcache::DcacheFileRecord,
                         cand: &&rrudrok_kernel::dcache::DcacheFileRecord| {
            (
                !cand.extents.is_empty(),
                cand.cached_bytes,
                cand.extents.len(),
            ) > (!cur.extents.is_empty(), cur.cached_bytes, cur.extents.len())
        };
        let dcache_by_fid: HashMap<&str, &rrudrok_kernel::dcache::DcacheFileRecord> = kernel_report
            .dcache_files
            .iter()
            .map(|d| (d.file_id.as_str(), d))
            .collect();
        let mut dcache_by_path: HashMap<&str, &rrudrok_kernel::dcache::DcacheFileRecord> =
            HashMap::new();
        let mut dcache_extents_by_ino_size: HashMap<
            (&str, i64),
            &rrudrok_kernel::dcache::DcacheFileRecord,
        > = HashMap::new();
        for d in &kernel_report.dcache_files {
            dcache_by_path
                .entry(d.path.as_str())
                .and_modify(|cur| {
                    if prefer_dc(cur, &d) {
                        *cur = d;
                    }
                })
                .or_insert(d);
            if !d.extents.is_empty() && !d.inode_number.is_empty() && d.size_bytes > 0 {
                dcache_extents_by_ino_size
                    .entry((d.inode_number.as_str(), d.size_bytes))
                    .and_modify(|cur| {
                        if prefer_dc(cur, &d) {
                            *cur = d;
                        }
                    })
                    .or_insert(d);
            }
        }

        type DriftDecryptRow = (
            String,
            Option<String>,
            Option<i64>,
            String,
            Option<String>,
            Option<i64>,
            String,
            Option<String>,
        );
        let mut drift_rows: Vec<DriftDecryptRow> = Vec::new();
        {
            let mut s = tx.prepare(
                "SELECT drift_id, pod_uid, host_pid, path, file_id, size_bytes, backing_source, basis_json
                 FROM container_drift_files
                 WHERE is_executable = 0 AND decrypted_status IS NULL
                 ORDER BY CASE
                     WHEN backing_source LIKE '%open_fd%' THEN 0
                     WHEN backing_source LIKE '%dcache%' THEN 1
                     ELSE 2
                 END,
                 COALESCE(size_bytes, 999999999) ASC,
                 drift_id ASC",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                drift_rows.push((
                    r.get(0)?,
                    normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ));
            }
        }
        let mut stmt_upd_drift = tx.prepare(
            "UPDATE container_drift_files
             SET decrypted_status = ?2,
                 decrypted_preview_utf8 = ?3,
                 decrypted_preview_hex = ?4,
                 decrypted_basis_json = ?5
             WHERE drift_id = ?1",
        )?;
        let mut stmt_upd_drift_with_bytes = tx.prepare(
            "UPDATE container_drift_files
             SET recovered_bytes = ?2,
                 sha256 = ?3,
                 backing_source = ?4,
                 decrypted_status = ?5,
                 decrypted_preview_utf8 = ?6,
                 decrypted_preview_hex = ?7,
                 decrypted_basis_json = ?8,
                 basis_json = ?9
             WHERE drift_id = ?1",
        )?;
        let mut stmt_blob_drift = tx.prepare(
            "INSERT OR REPLACE INTO blob_refs(
                blob_id, engine, input_id, address_space, address, source_file_offset, path,
                byte_offset, byte_length, sha256
             ) VALUES (?1, 'storage', ?2, 'virtual', ?3, 0, 'blobs/captured.bin', ?4, ?5, ?6)",
        )?;
        type CachedCoreChunks = (std::sync::Arc<ElfCore>, Vec<(u64, Vec<u8>)>);
        let mut core_cache: HashMap<usize, Option<CachedCoreChunks>> = HashMap::new();
        let mut prepared_gcm_by_key: HashMap<Vec<u8>, Option<AesGcmPreparedKey>> = HashMap::new();
        #[derive(Clone)]
        struct CoreCipherOwnedHit {
            ct_sha: String,
            raw_ct: Vec<u8>,
            hits: Vec<VerifiedSymmetricPlaintext>,
            key_bytes: Vec<u8>,
            key_label: String,
            key_pod_uid: Option<String>,
            src_target_id: String,
            src_vaddr: u64,
        }
        const MAX_PASS2_SINGLE_EVAL_BYTES: u64 = 128 * 1024 * 1024;
        const MAX_PASS2_TOTAL_EVAL_BYTES: u64 = 512 * 1024 * 1024;
        #[derive(Clone)]
        enum Pass2MemoEntry {
            Hit(Option<CoreCipherOwnedHit>),
            BudgetExceeded(u64),
        }
        let mut pass2_memo: HashMap<(Option<i64>, Option<String>, usize), Pass2MemoEntry> =
            HashMap::new();
        let mut pass2_eval_bytes_used: u64 = 0;

        let extract_nonzero_writable_chunks = |core: &ElfCore| -> Vec<(u64, Vec<u8>)> {
            let mut chunks = Vec::new();
            for seg in &core.segments {
                if (seg.p_flags & 2) == 0 || seg.p_filesz < 16 || seg.p_filesz > 128 * 1024 * 1024 {
                    continue;
                }
                let seg_cow: std::borrow::Cow<'_, [u8]> =
                    if let Some(s) = core.slice_virt(seg.p_vaddr, seg.p_filesz as usize) {
                        std::borrow::Cow::Borrowed(s)
                    } else if let Some(v) = core.read_virt(seg.p_vaddr, seg.p_filesz as usize) {
                        std::borrow::Cow::Owned(v)
                    } else {
                        continue;
                    };
                let seg_bytes = seg_cow.as_ref();
                let mut pg = 0usize;
                let mut run_start: Option<usize> = None;
                while pg < seg_bytes.len() {
                    let page_end = (pg + 4096).min(seg_bytes.len());
                    let has_nz = seg_bytes[pg..page_end].iter().any(|&b| b != 0);
                    if has_nz {
                        if run_start.is_none() {
                            run_start = Some(pg);
                        }
                    } else if let Some(st) = run_start.take() {
                        chunks.push((
                            seg.p_vaddr.saturating_add(st as u64),
                            seg_bytes[st..pg].to_vec(),
                        ));
                    }
                    pg = page_end;
                }
                if let Some(st) = run_start.take() {
                    chunks.push((
                        seg.p_vaddr.saturating_add(st as u64),
                        seg_bytes[st..].to_vec(),
                    ));
                }
            }
            chunks
        };

        for (drift_id, puid, hpid, path, fid, drift_size_bytes, prev_backing, prev_basis_json) in
            drift_rows
        {
            let dc_raw = fid
                .as_deref()
                .and_then(|f| dcache_by_fid.get(f).copied())
                .or_else(|| dcache_by_path.get(path.as_str()).copied());
            let dc = dc_raw.map(|d| {
                if !d.extents.is_empty() {
                    d
                } else if !d.inode_number.is_empty() && d.size_bytes > 0 {
                    dcache_extents_by_ino_size
                        .get(&(d.inode_number.as_str(), d.size_bytes))
                        .copied()
                        .unwrap_or(d)
                } else {
                    d
                }
            });

            let mut buf: Vec<u8> = Vec::new();
            let mut contiguous_end = 0usize;
            if let Some(dc) = dc {
                if !dc.extents.is_empty() && dc.size_bytes >= 16 && dc.size_bytes <= 4 * 1024 * 1024
                {
                    let expected = dc.size_bytes as usize;
                    buf = vec![0u8; expected];
                    let mut filled_ranges: Vec<(usize, usize)> = Vec::new();
                    for ext in &dc.extents {
                        if ext.file_offset as usize >= expected || ext.length == 0 {
                            continue;
                        }
                        let rlen = (ext.length as usize).min(expected - ext.file_offset as usize);
                        if let Ok(chunk) =
                            kernel_report.kernel.case.read_physical(ext.phys_addr, rlen)
                        {
                            let start = ext.file_offset as usize;
                            let end = start.saturating_add(chunk.len()).min(expected);
                            let clen = end.saturating_sub(start);
                            if clen > 0 {
                                buf[start..end].copy_from_slice(&chunk[..clen]);
                                filled_ranges.push((start, end));
                            }
                        }
                    }
                    filled_ranges.sort_by_key(|r| r.0);
                    for (s, e) in filled_ranges {
                        if s <= contiguous_end {
                            contiguous_end = contiguous_end.max(e);
                        }
                    }
                }
            }

            let ordered = order_aead_keys_for_scope(&keys, puid.as_deref(), hpid, &peer_pods);
            if contiguous_end < 16 {
                // KernelDump excluded page-cache bytes (e.g. `cache_unavailable` in kernel-focused capture);
                // attribute ciphertext from the owning Pod's PodDump `.core` when 128-bit AEAD tag proves exact match.
                let expected_size = dc
                    .map(|d| d.size_bytes)
                    .or(drift_size_bytes)
                    .and_then(|s| usize::try_from(s).ok())
                    .filter(|&s| (28..=4 * 1024 * 1024).contains(&s));
                let Some(exp_sz) = expected_size else {
                    continue;
                };
                if pod_targets.is_empty() {
                    continue;
                }
                // Strict same-process / same-Pod key scoping (never scan foreign Pods' keys across PodDump cores)
                let scoped_keys: Vec<&AeadKeyCandidate> = ordered
                    .iter()
                    .copied()
                    .filter(|kc| {
                        (hpid.is_some() && kc.host_pid == hpid)
                            || (puid.is_some() && kc.pod_uid == puid)
                    })
                    .take(16)
                    .collect();
                if scoped_keys.is_empty() {
                    continue;
                }
                let mut target_indices: Vec<(u8, usize)> = Vec::new();
                for (idx, t) in pod_targets.iter().enumerate() {
                    if hpid.is_some() && t.host_pid == hpid.unwrap() {
                        target_indices.push((0, idx));
                    } else if puid.is_some() && normalize_pod_uid(t.pod_uid.as_deref()) == puid {
                        target_indices.push((1, idx));
                    }
                }
                target_indices.sort_by_key(|&(tier, idx)| (tier, idx));
                if target_indices.is_empty() {
                    continue;
                }
                for kc in &scoped_keys {
                    prepared_gcm_by_key
                        .entry(kc.key.clone())
                        .or_insert_with(|| AesGcmPreparedKey::new(&kc.key));
                }

                let is_chacha_key = |kc: &AeadKeyCandidate| {
                    kc.key.len() == 32 && kc.label.to_ascii_lowercase().contains("chacha")
                };
                let fast_slice_decrypt =
                    |slice: &[u8],
                     allow_hdr: bool|
                     -> Option<(Vec<VerifiedSymmetricPlaintext>, usize)> {
                        if slice.len() != exp_sz {
                            return None;
                        }
                        let tail0 =
                            u64::from_le_bytes(slice[exp_sz - 16..exp_sz - 8].try_into().ok()?);
                        let tail1 = u64::from_le_bytes(slice[exp_sz - 8..].try_into().ok()?);
                        if tail0 == 0 && tail1 == 0 {
                            return None;
                        }
                        let head0 = u64::from_le_bytes(slice[..8].try_into().ok()?);
                        let head1 = u64::from_le_bytes(slice[8..16].try_into().ok()?);
                        if head0 == 0 && head1 == 0 {
                            return None;
                        }
                        let u32_be =
                            u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
                        let u32_le =
                            u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
                        let len_prefix_match = u32_be + 4 == exp_sz || u32_le + 4 == exp_sz;
                        for (ki, &kc) in scoped_keys.iter().enumerate() {
                            let gcm_hit = prepared_gcm_by_key
                                .get(&kc.key)
                                .and_then(|o| o.as_ref())
                                .is_some_and(|g| g.verify_tag_nonce12(slice));
                            if gcm_hit || (allow_hdr && len_prefix_match) {
                                let hits = try_aead_decrypt_blob_any_cipher(&kc.key, slice);
                                if !hits.is_empty()
                                    && (allow_hdr
                                        || hits.iter().all(|h| !h.layout.starts_with("hdr")))
                                {
                                    return Some((hits, ki));
                                }
                            } else if len_prefix_match {
                                let hits = try_aead_decrypt_blob_any_cipher(&kc.key, slice);
                                if !hits.is_empty()
                                    && hits.iter().all(|h| !h.layout.starts_with("hdr"))
                                {
                                    return Some((hits, ki));
                                }
                            } else if is_chacha_key(kc) {
                                let k32: &[u8; 32] = kc.key.as_slice().try_into().unwrap();
                                let n12: [u8; 12] = slice[..12].try_into().unwrap();
                                if let Some(pt) =
                                    chacha20_poly1305_open(k32, &n12, &[], &slice[12..])
                                {
                                    return Some((
                                        vec![VerifiedSymmetricPlaintext {
                                            cipher: "ChaCha20-Poly1305".to_string(),
                                            layout: "nonce12_ct_tag16".to_string(),
                                            nonce: n12,
                                            plaintext: pt,
                                            tag_verified: true,
                                        }],
                                        ki,
                                    ));
                                }
                            }
                        }
                        None
                    };

                let mut verified_by_sha: HashMap<String, CoreCipherOwnedHit> = HashMap::new();

                // Ensure core + compacted non-zero writable chunks are loaded once per target
                for &(_, idx) in &target_indices {
                    core_cache.entry(idx).or_insert_with(|| {
                        let t = &pod_targets[idx];
                        inputs.core(t).ok().map(|core| {
                            let chunks = extract_nonzero_writable_chunks(&core);
                            (core, chunks)
                        })
                    });
                }

                // Pass 1: exact slice/string header `(ptr, len == exp_sz)` references over non-zero writable pages
                for &(_, idx) in &target_indices {
                    let t = &pod_targets[idx];
                    let Some((core, chunks)) = core_cache.get(&idx).and_then(|o| o.as_ref()) else {
                        continue;
                    };
                    let mut ptr_checks = 0usize;
                    for (_base_vaddr, seg_bytes) in chunks {
                        let mut off = 0usize;
                        while off + 16 <= seg_bytes.len() && ptr_checks < 4096 {
                            let ptr =
                                u64::from_le_bytes(seg_bytes[off..off + 8].try_into().unwrap());
                            let slen = u64::from_le_bytes(
                                seg_bytes[off + 8..off + 16].try_into().unwrap(),
                            );
                            if slen == exp_sz as u64 && ptr >= 0x10000 {
                                ptr_checks += 1;
                                if let Some(cand) = core.read_virt(ptr, exp_sz) {
                                    if let Some((hits, ki)) = fast_slice_decrypt(&cand, true) {
                                        let kc = scoped_keys[ki];
                                        let sha = hex::encode(Sha256::digest(&cand));
                                        verified_by_sha.entry(sha.clone()).or_insert_with(|| {
                                            CoreCipherOwnedHit {
                                                ct_sha: sha,
                                                raw_ct: cand,
                                                hits,
                                                key_bytes: kc.key.clone(),
                                                key_label: kc.label.clone(),
                                                key_pod_uid: kc.pod_uid.clone(),
                                                src_target_id: t.target_id.clone(),
                                                src_vaddr: ptr,
                                            }
                                        });
                                        if verified_by_sha.len() > 1 {
                                            break;
                                        }
                                    }
                                }
                            }
                            off += 8;
                        }
                        if verified_by_sha.len() > 1 {
                            break;
                        }
                    }
                    if verified_by_sha.len() > 1 {
                        break;
                    }
                }

                let skip_residual_cache = prev_backing == "vfs_residual"
                    && (path.contains("/gocache/")
                        || path.contains("/go-build")
                        || path.contains("/__pycache__/")
                        || path.ends_with(".pyc")
                        || path.starts_with("/usr/lib/")
                        || path.starts_with("/usr/local/lib/")
                        || path.starts_with("/lib/")
                        || path.contains("/secrets/kubernetes.io/serviceaccount/"));
                let skipped_by_option = skip_aead_core_scan
                    && verified_by_sha.is_empty()
                    && exp_sz <= 65_536
                    && !skip_residual_cache;
                let mut budget_exceeded_est: Option<u64> = None;
                let chosen_hit: Option<CoreCipherOwnedHit> = if verified_by_sha.len() == 1 {
                    verified_by_sha.into_values().next()
                } else if verified_by_sha.is_empty() && exp_sz <= 65_536 && !skip_aead_core_scan {
                    // Pass 2: fast parallel 8-byte aligned heap scan (only for <= 64 KiB, skip benign build/runtime caches)
                    if skip_residual_cache {
                        None
                    } else {
                        let memo_key = (hpid, puid.clone(), exp_sz);
                        match pass2_memo.get(&memo_key) {
                            Some(Pass2MemoEntry::Hit(cached)) => cached.clone(),
                            Some(Pass2MemoEntry::BudgetExceeded(est)) => {
                                budget_exceeded_est = Some(*est);
                                None
                            }
                            None => {
                                let stride = if exp_sz <= 4096 { 8usize } else { 64usize };
                                let total_chunk_bytes: u64 = target_indices
                                    .iter()
                                    .filter_map(|&(_, idx)| {
                                        core_cache.get(&idx).and_then(|o| o.as_ref())
                                    })
                                    .flat_map(|(_, chunks)| {
                                        chunks.iter().map(|(_, b)| b.len() as u64)
                                    })
                                    .sum();
                                let windows = total_chunk_bytes / (stride as u64);
                                let est_eval_bytes = windows
                                    .saturating_mul(exp_sz as u64)
                                    .saturating_mul(scoped_keys.len() as u64);
                                if est_eval_bytes > MAX_PASS2_SINGLE_EVAL_BYTES
                                    || pass2_eval_bytes_used.saturating_add(est_eval_bytes)
                                        > MAX_PASS2_TOTAL_EVAL_BYTES
                                {
                                    budget_exceeded_est = Some(est_eval_bytes);
                                    pass2_memo.insert(
                                        memo_key,
                                        Pass2MemoEntry::BudgetExceeded(est_eval_bytes),
                                    );
                                    None
                                } else {
                                    pass2_eval_bytes_used =
                                        pass2_eval_bytes_used.saturating_add(est_eval_bytes);
                                    let prepared_list: Vec<Option<&AesGcmPreparedKey>> =
                                        scoped_keys
                                            .iter()
                                            .map(|kc| {
                                                prepared_gcm_by_key
                                                    .get(&kc.key)
                                                    .and_then(|o| o.as_ref())
                                            })
                                            .collect();
                                    let chacha_flags: Vec<bool> =
                                        scoped_keys.iter().map(|kc| is_chacha_key(kc)).collect();
                                    let has_tier0 =
                                        target_indices.iter().any(|&(tier, _)| tier == 0);
                                    let mut scan_map: HashMap<String, CoreCipherOwnedHit> =
                                        HashMap::new();
                                    for &(tier, idx) in &target_indices {
                                        if has_tier0 && tier > 0 && !scan_map.is_empty() {
                                            break;
                                        }
                                        let t = &pod_targets[idx];
                                        let Some((_core, chunks)) =
                                            core_cache.get(&idx).and_then(|o| o.as_ref())
                                        else {
                                            continue;
                                        };
                                        let chunk_hits: Vec<Vec<CoreCipherOwnedHit>> = chunks
                                            .par_iter()
                                            .map(|(base_vaddr, seg_bytes)| {
                                                let mut local = Vec::new();
                                                let mut local_shas: HashSet<String> =
                                                    HashSet::new();
                                                let mut off = 0usize;
                                                while off + exp_sz <= seg_bytes.len() {
                                                    let window = &seg_bytes[off..off + exp_sz];
                                                    let tail0 = u64::from_le_bytes(
                                                        window[exp_sz - 16..exp_sz - 8]
                                                            .try_into()
                                                            .unwrap(),
                                                    );
                                                    let tail1 = u64::from_le_bytes(
                                                        window[exp_sz - 8..].try_into().unwrap(),
                                                    );
                                                    if tail0 != 0 || tail1 != 0 {
                                                        let head0 = u64::from_le_bytes(
                                                            window[..8].try_into().unwrap(),
                                                        );
                                                        let head1 = u64::from_le_bytes(
                                                            window[8..16].try_into().unwrap(),
                                                        );
                                                        if head0 != 0 || head1 != 0 {
                                                            let u32_be = u32::from_be_bytes([
                                                                window[0], window[1], window[2],
                                                                window[3],
                                                            ])
                                                                as usize;
                                                            let u32_le = u32::from_le_bytes([
                                                                window[0], window[1], window[2],
                                                                window[3],
                                                            ])
                                                                as usize;
                                                            let len_prefix = u32_be + 4 == exp_sz
                                                                || u32_le + 4 == exp_sz;
                                                            let mut matched = None;
                                                            for (ki, &kc) in
                                                                scoped_keys.iter().enumerate()
                                                            {
                                                                let gcm_hit = prepared_list[ki]
                                                                    .is_some_and(|g| {
                                                                        g.verify_tag_nonce12(window)
                                                                    });
                                                                if gcm_hit || len_prefix {
                                                                    let hits =
                                                                        try_aead_decrypt_blob_any_cipher(
                                                                            &kc.key, window,
                                                                        );
                                                                    if !hits.is_empty()
                                                                        && hits.iter().all(|h| {
                                                                            !h.layout
                                                                                .starts_with("hdr")
                                                                        })
                                                                    {
                                                                        matched = Some((hits, ki));
                                                                        break;
                                                                    }
                                                                } else if chacha_flags[ki] {
                                                                    let k32: &[u8; 32] =
                                                                        kc.key.as_slice().try_into().unwrap();
                                                                    let n12: [u8; 12] =
                                                                        window[..12].try_into().unwrap();
                                                                    if let Some(pt) =
                                                                        chacha20_poly1305_open(
                                                                            k32,
                                                                            &n12,
                                                                            &[],
                                                                            &window[12..],
                                                                        )
                                                                    {
                                                                        matched = Some((
                                                                            vec![VerifiedSymmetricPlaintext {
                                                                                cipher: "ChaCha20-Poly1305"
                                                                                    .to_string(),
                                                                                layout: "nonce12_ct_tag16"
                                                                                    .to_string(),
                                                                                nonce: n12,
                                                                                plaintext: pt,
                                                                                tag_verified: true,
                                                                            }],
                                                                            ki,
                                                                        ));
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                            if let Some((hits, ki)) = matched {
                                                                let sha = hex::encode(
                                                                    Sha256::digest(window),
                                                                );
                                                                if local_shas.insert(sha.clone()) {
                                                                    let kc = scoped_keys[ki];
                                                                    local.push(CoreCipherOwnedHit {
                                                                        ct_sha: sha,
                                                                        raw_ct: window.to_vec(),
                                                                        hits,
                                                                        key_bytes: kc.key.clone(),
                                                                        key_label: kc.label.clone(),
                                                                        key_pod_uid: kc
                                                                            .pod_uid
                                                                            .clone(),
                                                                        src_target_id: t
                                                                            .target_id
                                                                            .clone(),
                                                                        src_vaddr: base_vaddr
                                                                            .saturating_add(
                                                                                off as u64,
                                                                            ),
                                                                    });
                                                                    if local_shas.len() > 1 {
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    off += stride;
                                                }
                                                local
                                            })
                                            .collect();
                                        for vec in chunk_hits {
                                            for hit in vec {
                                                scan_map.entry(hit.ct_sha.clone()).or_insert(hit);
                                            }
                                            if scan_map.len() > 1 {
                                                break;
                                            }
                                        }
                                        if scan_map.len() > 1 {
                                            break;
                                        }
                                    }
                                    let res = if scan_map.len() == 1 {
                                        scan_map.into_values().next()
                                    } else {
                                        None
                                    };
                                    pass2_memo.insert(memo_key, Pass2MemoEntry::Hit(res.clone()));
                                    res
                                }
                            }
                        }
                    }
                } else {
                    None
                };

                if let Some(CoreCipherOwnedHit {
                    ct_sha,
                    raw_ct,
                    hits,
                    key_bytes,
                    key_label,
                    key_pod_uid,
                    src_target_id,
                    src_vaddr,
                }) = chosen_hit
                {
                    let mut joined_plain = Vec::new();
                    for h in &hits {
                        joined_plain.extend_from_slice(&h.plaintext);
                    }
                    let mut supp_entry: Option<Value> = None;
                    if let Some(ref mut bp) = blob_pack {
                        if let Ok((boff, blen, bsha)) = bp.append_bytes(&raw_ct) {
                            let blob_id = format!("blob:drift:{drift_id}:core_verified");
                            let input_id = format!("core:{src_target_id}");
                            let _ = stmt_blob_drift.execute(params![
                                blob_id,
                                input_id,
                                src_vaddr.to_be_bytes().as_slice(),
                                boff as i64,
                                blen as i64,
                                bsha,
                            ]);
                            supp_entry = Some(json!({
                                "file_offset": 0,
                                "length": exp_sz,
                                "blob_id": blob_id,
                                "pack_offset": boff,
                                "pack_length": blen,
                                "sha256": bsha,
                                "source_target_id": src_target_id,
                            }));
                        }
                    }
                    let new_backing = if prev_backing.contains("pod_core_verified_buffer") {
                        prev_backing
                    } else {
                        format!("{prev_backing}+pod_core_verified_buffer")
                    };
                    let mut basis_obj = prev_basis_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        .unwrap_or_else(|| json!({}));
                    if let Some(m) = basis_obj.as_object_mut() {
                        m.insert("backing_source".to_string(), json!(new_backing));
                        m.insert("contiguous_bytes_available".to_string(), json!(true));
                        if let Some(cov) = m
                            .get_mut("byte_and_code_coverage")
                            .and_then(Value::as_object_mut)
                        {
                            cov.insert("recovered_bytes".to_string(), json!(exp_sz));
                            cov.insert("missing_bytes".to_string(), json!(0));
                            cov.insert("whole_file_sha256_verified".to_string(), json!(true));
                            cov.insert(
                                "reconstruction_mode".to_string(),
                                json!("pod_core_verified_buffer"),
                            );
                        }
                        if let Some(se) = supp_entry {
                            let arr = m
                                .entry("core_vma_supplement_blobs")
                                .or_insert_with(|| Value::Array(Vec::new()));
                            if let Some(a) = arr.as_array_mut() {
                                a.push(se);
                            }
                        }
                    }
                    let prev_utf8 = clean_preview(&String::from_utf8_lossy(&joined_plain), 1200);
                    let prev_hex = hex::encode(&joined_plain[..joined_plain.len().min(512)]);
                    let basis = json!({
                        "tag_verified": true,
                        "cipher": hits[0].cipher,
                        "layout": hits[0].layout,
                        "nonce_hex": hex::encode(hits[0].nonce),
                        "record_count": hits.len(),
                        "key_label": key_label,
                        "key_sha256_prefix": &hex::encode(Sha256::digest(&key_bytes))[..12],
                        "key_owner_pod_uid": key_pod_uid,
                        "cross_pod_key": key_pod_uid.is_some() && puid.is_some() && key_pod_uid != puid,
                        "ciphertext_source": "pod_core_verified_buffer",
                        "core_target_id": src_target_id,
                        "core_vaddr": format!("{src_vaddr:#x}"),
                        "ciphertext_sha256": ct_sha,
                        "encrypted_bytes": exp_sz,
                        "plaintext_bytes": joined_plain.len(),
                    });
                    stmt_upd_drift_with_bytes.execute(params![
                        drift_id,
                        exp_sz as i64,
                        ct_sha,
                        new_backing,
                        "tag_verified",
                        prev_utf8,
                        prev_hex,
                        basis.to_string(),
                        basis_obj.to_string(),
                    ])?;
                } else if skipped_by_option {
                    stmt_upd_drift.execute(params![
                        drift_id,
                        "not_attempted_policy",
                        Option::<String>::None,
                        Option::<String>::None,
                        json!({
                            "reason": "aead_core_scan_disabled",
                            "source": "pod_core",
                            "expected_size": exp_sz,
                        })
                        .to_string(),
                    ])?;
                } else if let Some(est_bytes) = budget_exceeded_est {
                    stmt_upd_drift.execute(params![
                        drift_id,
                        "not_attempted_policy",
                        Option::<String>::None,
                        Option::<String>::None,
                        json!({
                            "reason": "aead_core_scan_budget_exceeded",
                            "source": "pod_core",
                            "expected_size": exp_sz,
                            "estimated_eval_bytes": est_bytes,
                            "max_single_eval_bytes": MAX_PASS2_SINGLE_EVAL_BYTES,
                            "max_total_eval_bytes": MAX_PASS2_TOTAL_EVAL_BYTES,
                        })
                        .to_string(),
                    ])?;
                }
                continue;
            }

            let candidate_slice = &buf[..contiguous_end];
            let mut decrypted_hit = false;
            for kc in &ordered {
                let hits = try_aead_decrypt_blob_any_cipher(&kc.key, candidate_slice);
                if !hits.is_empty() {
                    let mut joined_plain = Vec::new();
                    for h in &hits {
                        joined_plain.extend_from_slice(&h.plaintext);
                    }
                    let prev_utf8 = clean_preview(&String::from_utf8_lossy(&joined_plain), 1200);
                    let prev_hex = hex::encode(&joined_plain[..joined_plain.len().min(512)]);
                    let basis = json!({
                        "tag_verified": true,
                        "cipher": hits[0].cipher,
                        "layout": hits[0].layout,
                        "nonce_hex": hex::encode(hits[0].nonce),
                        "record_count": hits.len(),
                        "key_label": kc.label,
                        "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
                        "key_owner_pod_uid": kc.pod_uid,
                        "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid != puid,
                        "encrypted_bytes": contiguous_end,
                        "plaintext_bytes": joined_plain.len(),
                    });
                    stmt_upd_drift.execute(params![
                        drift_id,
                        "tag_verified",
                        prev_utf8,
                        prev_hex,
                        basis.to_string(),
                    ])?;
                    decrypted_hit = true;
                    break;
                }
            }
            if !decrypted_hit {
                for kc in &ordered {
                    if let Some(fpt) = try_decrypt_ransomware_blob(
                        &kc.key,
                        &kc.paired_ivs_16,
                        &kc.paired_nonces_12,
                        candidate_slice,
                    ) {
                        let prev_utf8 =
                            clean_preview(&String::from_utf8_lossy(&fpt.plaintext), 1200);
                        let prev_hex = hex::encode(&fpt.plaintext[..fpt.plaintext.len().min(512)]);
                        let basis = json!({
                            "tag_verified": false,
                            "verification": fpt.verification,
                            "cipher": fpt.cipher,
                            "layout": fpt.layout,
                            "nonce_hex": fpt.iv_or_nonce_hex,
                            "key_label": kc.label,
                            "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
                            "key_owner_pod_uid": kc.pod_uid,
                            "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid != puid,
                            "encrypted_bytes": contiguous_end,
                            "plaintext_bytes": fpt.plaintext.len(),
                        });
                        stmt_upd_drift.execute(params![
                            drift_id,
                            "format_verified",
                            prev_utf8,
                            prev_hex,
                            basis.to_string(),
                        ])?;
                        decrypted_hit = true;
                        break;
                    }
                }
            }
            if !decrypted_hit && candidate_slice.starts_with(b"Salted__") {
                if let Some((fpt, derived_key)) =
                    try_decrypt_openssl_salted_blob(&passphrases, candidate_slice)
                {
                    let prev_utf8 = clean_preview(&String::from_utf8_lossy(&fpt.plaintext), 1200);
                    let prev_hex = hex::encode(&fpt.plaintext[..fpt.plaintext.len().min(512)]);
                    let basis = json!({
                        "tag_verified": false,
                        "verification": fpt.verification,
                        "cipher": fpt.cipher,
                        "layout": fpt.layout,
                        "nonce_hex": fpt.iv_or_nonce_hex,
                        "key_label": "openssl_salted_passphrase",
                        "key_sha256_prefix": &hex::encode(Sha256::digest(&derived_key))[..12],
                        "key_owner_pod_uid": puid,
                        "cross_pod_key": false,
                        "encrypted_bytes": contiguous_end,
                        "plaintext_bytes": fpt.plaintext.len(),
                    });
                    stmt_upd_drift.execute(params![
                        drift_id,
                        "format_verified",
                        prev_utf8,
                        prev_hex,
                        basis.to_string(),
                    ])?;
                }
            }
        }
    }

    // 2. Trial-decrypt socket queues, syscall/pipe buffers, and runtime frames into `session_buffers`
    let mut existing_sess_count: usize = tx
        .query_row("SELECT COUNT(*) FROM session_buffers", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize;
    let mut stmt_sess = tx.prepare(
        "INSERT OR REPLACE INTO session_buffers(
            session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm,
            protocol, direction, source_kind, fd, sock_address, local_endpoint, remote_endpoint,
            peer_node, peer_pod_uid, peer_pod_name, method_or_status, path_or_uri, host_header,
            correlation_ids_json, byte_length, address_or_offset, preview_utf8, preview_hex, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
    )?;
    let mut seen_aead: HashSet<(Option<String>, String, String)> = HashSet::new();
    let sock_by_addr: HashMap<&str, &KernelSocketRecord> = kernel_report
        .network
        .sockets
        .iter()
        .map(|s| (s.sock_address.as_str(), s))
        .collect();

    #[allow(clippy::too_many_arguments)]
    let mut emit_aead_session = |puid: Option<&str>,
                                 pname: Option<&str>,
                                 pns: Option<&str>,
                                 pkey: Option<&str>,
                                 tid: Option<&str>,
                                 hpid: Option<i64>,
                                 comm: Option<&str>,
                                 direction: Option<&str>,
                                 source_kind: &str,
                                 fd: Option<i64>,
                                 sock_addr: Option<&str>,
                                 local_ep: Option<&str>,
                                 remote_ep: Option<&str>,
                                 addr_or_off: Option<&str>,
                                 kc: &AeadKeyCandidate,
                                 hits: &[VerifiedSymmetricPlaintext],
                                 frame_label: Option<&str>|
     -> Result<()> {
        let mut combined = Vec::new();
        for h in hits {
            combined.extend_from_slice(&h.plaintext);
        }
        let psha = hex::encode(Sha256::digest(&combined));
        let dedup_k = (
            tid.map(str::to_string),
            source_kind.to_string(),
            psha.clone(),
        );
        if !seen_aead.insert(dedup_k) {
            return Ok(());
        }
        let (method_s, uri_s, host_h, prev_utf8) = format_decrypted_tls_payload(&combined, None);
        let corr = extract_correlation_ids(&prev_utf8);
        let resolved_pod = puid.and_then(|u| pod_by_uid.get(u));
        let peer_pod = remote_ep
            .and_then(|ep| split_host_port(ep).0)
            .and_then(|ip| ip_to_pod.get(&ip))
            .and_then(|u| pod_by_uid.get(u));
        let eff_pname = pname.or_else(|| resolved_pod.and_then(|p| p.pod_name.as_deref()));
        let eff_pns = pns.or_else(|| resolved_pod.and_then(|p| p.pod_namespace.as_deref()));
        let basis = json!({
            "tag_verified": true,
            "cipher": hits[0].cipher,
            "layout": hits[0].layout,
            "nonce_hex": hex::encode(hits[0].nonce),
            "record_count": hits.len(),
            "key_label": kc.label,
            "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
            "key_owner_pod_uid": kc.pod_uid,
            "cross_pod_key": kc.pod_uid.is_some() && puid.is_some() && kc.pod_uid.as_deref() != puid,
            "frame_source": frame_label,
        });
        existing_sess_count += 1;
        stmt_sess.execute(params![
            format!("sess:{existing_sess_count}:{source_kind}"),
            node_name,
            puid,
            eff_pname,
            eff_pns,
            pkey,
            tid,
            hpid,
            comm,
            "aead",
            direction,
            source_kind,
            fd,
            sock_addr,
            local_ep,
            remote_ep,
            peer_pod.map(|_| node_name),
            peer_pod.map(|p| p.pod_uid.as_str()),
            peer_pod.and_then(|p| p.pod_name.as_deref()),
            method_s,
            uri_s,
            host_h,
            serde_json::to_string(&corr)?,
            combined.len() as i64,
            addr_or_off,
            prev_utf8,
            hex::encode(&combined[..combined.len().min(512)]),
            basis.to_string(),
        ])?;
        Ok(())
    };

    // 2a. Socket payloads
    let mut sock_concat: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
    for sp in &kernel_report.network.socket_payloads {
        if sp.raw_bytes.is_empty() {
            continue;
        }
        let e = sock_concat
            .entry((sp.sock_address.clone(), sp.direction.clone()))
            .or_default();
        if e.len() < 256 * 1024 {
            let take = (256usize * 1024).saturating_sub(e.len());
            e.extend_from_slice(&sp.raw_bytes[..sp.raw_bytes.len().min(take)]);
        }
    }
    for ((sa, dir), bytes) in &sock_concat {
        if bytes.len() < 28 {
            continue;
        }
        let sk = sock_by_addr.get(sa.as_str()).copied();
        let owner_pid = sk.and_then(|s| s.owner_pids.first().copied());
        let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
        let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
        let fd = owner_pid.and_then(|pid| fd_by_pid_sock.get(&(pid, sa.clone())).copied());
        let local_ep =
            sk.and_then(|s| format_ep(normalize_ip(s.src_ip.as_deref()).as_deref(), s.src_port));
        let remote_ep =
            sk.and_then(|s| format_ep(normalize_ip(s.dst_ip.as_deref()).as_deref(), s.dst_port));
        let ordered = order_aead_keys_for_scope(&keys, puid, owner_pid, &peer_pods);
        for kc in ordered {
            let hits = try_aead_decrypt_blob_any_cipher(&kc.key, bytes);
            if !hits.is_empty() {
                let flow_dir = match dir.as_str() {
                    "write" | "retransmit" => Some("outbound"),
                    _ => Some("inbound"),
                };
                emit_aead_session(
                    puid,
                    pmeta.and_then(|p| p.pod_name.as_deref()),
                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                    pmeta.map(|p| p.process_key.as_str()),
                    pmeta.and_then(|p| p.target_id.as_deref()),
                    owner_pid,
                    pmeta.map(|p| p.comm.as_str()),
                    flow_dir,
                    "aead_socket_queue",
                    fd,
                    Some(sa.as_str()),
                    local_ep.as_deref(),
                    remote_ep.as_deref(),
                    Some(sa.as_str()),
                    kc,
                    &hits,
                    Some("socket_queue"),
                )?;
                break;
            }
        }
    }

    // 2b. Syscall / Pipe buffers (`raw_hex`)
    for sb in &kernel_report.syscall_buffers {
        let Some(ref rhex) = sb.raw_hex else {
            continue;
        };
        let Ok(raw) = hex::decode(rhex.trim()) else {
            continue;
        };
        if raw.len() < 28 {
            continue;
        }
        let pmeta = proc_by_pkey
            .get(&sb.process_key)
            .or_else(|| proc_by_pid.get(&sb.tid));
        let puid = pmeta.and_then(|p| p.pod_uid.as_deref());
        let hpid = pmeta.map(|p| p.host_pid);
        let ordered = order_aead_keys_for_scope(&keys, puid, hpid, &peer_pods);
        for kc in ordered {
            let hits = try_aead_decrypt_blob_any_cipher(&kc.key, &raw);
            if !hits.is_empty() {
                emit_aead_session(
                    puid,
                    pmeta.and_then(|p| p.pod_name.as_deref()),
                    pmeta.and_then(|p| p.pod_namespace.as_deref()),
                    Some(sb.process_key.as_str()),
                    pmeta.and_then(|p| p.target_id.as_deref()),
                    hpid,
                    pmeta.map(|p| p.comm.as_str()),
                    Some(sb.direction.as_str()),
                    "aead_pipe_buffer",
                    sb.fd,
                    None,
                    None,
                    None,
                    sb.fd.map(|f| format!("fd:{f}")).as_deref(),
                    kc,
                    &hits,
                    Some("pipe_or_syscall_buffer"),
                )?;
                break;
            }
        }
    }

    // 2c. Runtime object / frame byte buffers (`"0x<hex>"` >= 28B)
    for fr in runtime_frames {
        if fr.raw.len() < 28 {
            continue;
        }
        let ordered =
            order_aead_keys_for_scope(&keys, fr.pod_uid.as_deref(), fr.host_pid, &peer_pods);
        for kc in ordered {
            let hits = try_aead_decrypt_blob_any_cipher(&kc.key, &fr.raw);
            if !hits.is_empty() {
                emit_aead_session(
                    fr.pod_uid.as_deref(),
                    fr.pod_name.as_deref(),
                    fr.pod_ns.as_deref(),
                    fr.process_key.as_deref(),
                    Some(fr.target_id.as_str()),
                    fr.host_pid,
                    fr.comm.as_deref(),
                    Some("buffer"),
                    "aead_runtime_frame",
                    fr.fd,
                    None,
                    fr.local_ep.as_deref(),
                    fr.remote_ep.as_deref(),
                    Some(fr.label.as_str()),
                    kc,
                    &hits,
                    Some(fr.label.as_str()),
                )?;
                break;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_cross_layer_chains_with_runtime(
    tx: &Transaction,
    node_name: &str,
    kernel_processes: &[ProcessRecord],
    kernel_network: Option<&NetworkScanResult>,
    kernel_fds: &[KernelFdRecord],
    control_trace: Option<&ControlTrace>,
    runtime_results: &[TargetAnalysisResult],
    inputs: crate::observations::Inputs<'_>,
    pod_targets: &[PodTarget],
) -> Result<()> {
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
    let mut pid_by_target: HashMap<String, i64> = HashMap::new();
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
            if let Some(ref t) = tid {
                pid_by_target.insert(t.clone(), pid);
            }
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
    let mut stack_argv_by_pid: HashMap<i64, Vec<String>> = HashMap::new();
    for rt in runtime_results {
        let Some(&pid) = pid_by_target.get(&rt.target_id) else {
            continue;
        };
        if let Some(argv) = rt.records.iter().find_map(|rec| {
            (rec.kind == "native_process_vector")
                .then(|| rec.payload.get("argv").and_then(Value::as_array))
                .flatten()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
        }) {
            stack_argv_by_pid.entry(pid).or_insert(argv);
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

    let mut stmt_chain = tx.prepare(INSERT_CHAIN)?;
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

    emit_cri_chains(
        tx,
        node_name,
        &pod_by_uid,
        &proc_by_pid,
        &actor_by_pod,
        &fd_by_pid_sock,
        &stack_argv_by_pid,
        kernel_processes,
        kernel_network,
        kernel_fds,
        control_trace,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    emit_workload_file_impact_chains(
        tx,
        node_name,
        &pod_by_uid,
        &proc_by_pid,
        &actor_by_pod,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    emit_conntrack_chains(
        tx,
        node_name,
        &ip_to_pod,
        &proc_by_pid,
        &actor_by_pod,
        &fd_by_pid_sock,
        kernel_network,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    emit_intra_pod_chains(
        tx,
        node_name,
        &pod_by_uid,
        &proc_by_pid,
        &actor_by_pod,
        &fd_by_pid_sock,
        kernel_network,
        kernel_fds,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    emit_tls_egress_chains(
        tx,
        node_name,
        &pod_by_uid,
        &actor_by_pod,
        kernel_network,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    emit_library_resource_chains(
        tx,
        node_name,
        &pod_by_uid,
        &proc_by_pid,
        &actor_by_pod,
        &mut stmt_chain,
        &mut chain_seq,
    )?;
    drop(stmt_chain);

    populate_credential_mismatch_chains_from_db(tx, "single_node", Some(node_name))?;
    populate_shell_token_use_chains_from_db(tx, "single_node", inputs, pod_targets)?;
    populate_typed_request_chains(tx)?;
    Ok(())
}

/// Populate scenario-agnostic common forensic correlation chains (F01-F03) during `analyze`.
pub(crate) fn populate_common_forensic_chains_with_inputs(
    root: &std::path::Path,
    inputs: crate::observations::Inputs<'_>,
    tx: &Transaction,
    node_name: &str,
    pod_targets: &[PodTarget],
    kernel_report: &KernelAnalysisReport,
) -> Result<()> {
    let mut pod_by_uid: HashMap<String, PodInfo> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum FROM pod_inventory",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                pod_by_uid.insert(
                    uid.clone(),
                    PodInfo {
                        pod_uid: uid,
                        pod_name: r.get(1)?,
                        pod_namespace: r.get(2)?,
                        pod_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                        state: r.get(4)?,
                        netns_inum: r.get(5)?,
                    },
                );
            }
        }
    }

    let proc_by_pid: HashMap<i64, &ProcessRecord> = kernel_report
        .processes
        .iter()
        .map(|p| (p.host_pid, p))
        .collect();

    let mut stmt_chain = tx.prepare(INSERT_CHAIN)?;
    let mut seq = 0usize;

    // F01: Privilege / UID=0 escalation transitions (`uid != euid` SUID/caps or non-root parent -> root child)
    let mut iso_by_tgid: BTreeMap<i64, &rrudrok_core::isolation::TaskIsolationRecord> =
        BTreeMap::new();
    for task in &kernel_report.isolation.tasks {
        iso_by_tgid
            .entry(task.host_tgid)
            .and_modify(|cur| {
                if task.host_tid == task.host_tgid && cur.host_tid != cur.host_tgid {
                    *cur = task;
                }
            })
            .or_insert(task);
    }

    for (&tgid, &task) in &iso_by_tgid {
        let uid = task.credentials.uid.value;
        let euid = task.credentials.euid.value;
        let suid = task.credentials.suid.value;
        if euid != Some(0) {
            continue;
        }
        let proc_rec = proc_by_pid
            .get(&tgid)
            .copied()
            .filter(|p| p.process_key == task.process_key);
        let ppid = proc_rec.map(|p| p.ppid).filter(|&pp| pp > 0);
        let parent_proc = ppid.and_then(|pp| proc_by_pid.get(&pp).copied());
        let parent_iso = parent_proc.and_then(|p| {
            iso_by_tgid
                .get(&p.host_pid)
                .copied()
                .filter(|t| t.process_key == p.process_key)
        });
        let puid = normalize_pod_uid(
            task.pod_uid
                .as_deref()
                .or_else(|| proc_rec.and_then(|p| p.pod_uid.as_deref())),
        );
        let pod_info = puid.as_deref().and_then(|u| pod_by_uid.get(u));
        let pod_name = task
            .pod_name
            .clone()
            .or_else(|| pod_info.and_then(|p| p.pod_name.clone()));
        let pod_state = pod_info.map(|p| p.state.clone());
        let exe = proc_rec
            .and_then(|p| p.exe_path.clone())
            .or_else(|| proc_rec.and_then(|p| p.argv.first().cloned()));
        let eff_caps = task
            .credentials
            .capabilities
            .effective
            .value
            .map(|v| format!("{v:#x}"))
            .unwrap_or_else(|| "unknown".into());
        if puid.is_none()
            && is_standard_host_suid_tool(proc_rec.and_then(|p| p.exe_path.as_deref()))
        {
            continue;
        }

        let code_regions = || {
            kernel_report
                .code_anomalies
                .iter()
                .filter(|region| region.host_pid == tgid && region.process_key == task.process_key)
                .map(|region| {
                    json!({
                        "kind": region.anomaly_kind,
                        "start": format!("{:#x}", region.vm_start),
                        "end": format!("{:#x}", region.vm_end),
                        "path": region.path,
                        "page_sha256": region.page_sha256,
                    })
                })
                .collect::<Vec<_>>()
        };
        if let Some(u) = uid.filter(|&u| u > 0) {
            seq += 1;
            let mut arts = Vec::new();
            if let Some(ref e) = exe {
                arts.push(e.clone());
            }
            let summary = format!(
                "Credential state uid={u}, euid=0 (suid={}) in pid={tgid} comm={}{} eff_caps={eff_caps}",
                suid.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
                task.comm,
                exe.as_deref().map(|e| format!(" exe={e}")).unwrap_or_default(),
            );
            stmt_chain.execute(params![
                format!("chain:common:{seq}"),
                "intra_node",
                "privilege_escalation_chain",
                node_name,
                puid,
                pod_name,
                pod_state,
                Some(tgid),
                Some(task.comm.as_str()),
                Some(task.process_key.clone()),
                Option::<i64>::None,
                exe.as_deref(),
                Option::<String>::None,
                Some(node_name),
                puid,
                pod_name,
                pod_state,
                Some(tgid),
                Some(task.comm.clone()),
                Some(format!("pid={tgid} euid=0")),
                Option::<i64>::None,
                exe.as_deref(),
                serde_json::to_string(&arts)?,
                "[]",
                Some(summary),
                "HIGH",
                json!({
                    "transition_kind": "suid_or_cap_uid_mismatch",
                    "code_regions": code_regions(),
                    "process_key": task.process_key,
                    "container_id": task.container_id,
                    "kernel_uid": u,
                    "kernel_euid": 0,
                    "kernel_suid": suid,
                    "effective_caps": eff_caps,
                    "exe_path": exe,
                    "parent_pid": ppid,
                })
                .to_string(),
            ])?;
        } else if let Some(parent) = parent_iso {
            if let Some(pu) = parent.credentials.euid.value.filter(|&pu| pu > 0) {
                seq += 1;
                let mut arts = Vec::new();
                if let Some(ref e) = exe {
                    arts.push(e.clone());
                }
                let parent_uid = normalize_pod_uid(
                    parent
                        .pod_uid
                        .as_deref()
                        .or_else(|| parent_proc.and_then(|p| p.pod_uid.as_deref())),
                );
                let parent_pod = parent_uid.as_ref().and_then(|uid| pod_by_uid.get(uid));
                let summary = format!(
                    "Parent pid={} ({} euid={pu}) and child pid={tgid} ({} euid=0) at capture{} eff_caps={eff_caps}",
                    parent.host_tgid,
                    parent.comm,
                    task.comm,
                    exe.as_deref().map(|e| format!(" exe={e}")).unwrap_or_default(),
                );
                stmt_chain.execute(params![
                    format!("chain:common:{seq}"),
                    "intra_node",
                    "parent_child_credential_snapshot",
                    node_name,
                    parent_uid,
                    parent
                        .pod_name
                        .as_ref()
                        .or_else(|| parent_pod.and_then(|p| p.pod_name.as_ref())),
                    parent_pod.map(|p| &p.state),
                    Some(parent.host_tgid),
                    Some(parent.comm.clone()),
                    Some(parent.process_key.clone()),
                    Option::<i64>::None,
                    parent_proc.and_then(|p| p.exe_path.as_deref()),
                    Option::<String>::None,
                    Some(node_name),
                    puid,
                    pod_name,
                    pod_state,
                    Some(tgid),
                    Some(task.comm.clone()),
                    Some(format!("pid={tgid} euid=0")),
                    Option::<i64>::None,
                    exe.as_deref(),
                    serde_json::to_string(&arts)?,
                    "[]",
                    Some(summary),
                    "MEDIUM",
                    json!({
                        "transition_kind": "parent_child_credential_snapshot",
                        "code_regions": code_regions(),
                        "process_key": task.process_key,
                        "container_id": task.container_id,
                        "parent_pid": parent.host_tgid,
                        "parent_euid": pu,
                        "child_pid": tgid,
                        "child_euid": 0,
                        "effective_caps": eff_caps,
                        "exe_path": exe,
                    })
                    .to_string(),
                ])?;
            }
        }
    }

    emit_host_service_chains(tx, node_name, kernel_report, &mut stmt_chain, &mut seq)?;
    emit_k8s_controller_chains(
        tx,
        node_name,
        &pod_by_uid,
        &proc_by_pid,
        &mut stmt_chain,
        &mut seq,
    )?;
    let mut events = crate::host_journal::local_events(kernel_report);
    crate::attribution::local_accounts::collect(
        inputs,
        pod_targets,
        kernel_report,
        &mut events.actions,
    )?;
    crate::attribution::emit(
        root,
        tx,
        kernel_report,
        node_name,
        events.actions,
        &mut stmt_chain,
        &mut seq,
    )?;
    emit_host_image_build_chains(
        tx,
        node_name,
        &pod_by_uid,
        &events.builds,
        &mut stmt_chain,
        &mut seq,
    )?;
    emit_rbac_binding_chains(tx, node_name, &pod_by_uid, &mut stmt_chain, &mut seq)?;

    Ok(())
}

fn is_standard_host_suid_tool(exe: Option<&str>) -> bool {
    exe.is_some_and(|p| {
        matches!(
            p.trim(),
            "/usr/bin/sudo"
                | "/bin/su"
                | "/usr/bin/su"
                | "/usr/bin/passwd"
                | "/usr/bin/chsh"
                | "/usr/bin/chfn"
                | "/usr/bin/newgrp"
                | "/bin/mount"
                | "/usr/bin/mount"
                | "/bin/umount"
                | "/usr/bin/umount"
                | "/usr/bin/pkexec"
                | "/usr/bin/gpasswd"
        )
    })
}

#[derive(Clone)]
struct DriftPersistenceRow {
    drift_id: String,
    path: String,
}

pub(super) fn host_unit(cgroup: &str) -> Option<&str> {
    cgroup
        .strip_prefix("/system.slice/")?
        .split('/')
        .find(|part| part.ends_with(".service"))
}

fn host_service_units(
    tx: &rusqlite::Transaction<'_>,
    node_name: &str,
) -> Result<HashMap<String, Option<DriftPersistenceRow>>> {
    let mut stmt = tx.prepare(
        "SELECT drift_id,path FROM container_drift_files WHERE node_name=?1
        AND drift_kind='host_persistence_config' AND pod_uid IS NULL AND container_id IS NULL",
    )?;
    let records = stmt.query_map([node_name], |r| {
        Ok(DriftPersistenceRow {
            drift_id: r.get(0)?,
            path: r.get(1)?,
        })
    })?;
    // Multiple files with the same unit name leave the effective configuration unresolved.
    let mut units = HashMap::new();
    for record in records {
        let row = record?;
        if let Some(name) = crate::drift::service_file_name(&row.path) {
            units
                .entry(name.to_owned())
                .and_modify(|v| *v = None)
                .or_insert(Some(row));
        }
    }
    Ok(units)
}

fn emit_host_service_chains(
    tx: &rusqlite::Transaction<'_>,
    node_name: &str,
    kernel_report: &KernelAnalysisReport,
    stmt_chain: &mut rusqlite::Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    let units = host_service_units(tx, node_name)?;
    let mut seen_service_pids: HashSet<i64> = HashSet::new();

    for proc_rec in &kernel_report.processes {
        if proc_rec.mm_address == 0 || proc_rec.pod_uid.is_some() {
            continue;
        }
        let cmd = proc_rec
            .exe_path
            .as_deref()
            .or_else(|| proc_rec.argv.first().map(String::as_str));
        let Some(unit_name) = proc_rec.cgroup_path.as_deref().and_then(host_unit) else {
            continue;
        };
        if proc_rec.container_id.is_some() || !seen_service_pids.insert(proc_rec.host_pid) {
            continue;
        }
        let matching_unit = units.get(unit_name).and_then(Option::as_ref);
        let mut arts: Vec<String> = Vec::new();
        if let Some(c) = cmd {
            arts.push(c.to_string());
        }
        if let Some(u) = matching_unit {
            arts.push(u.path.clone());
        }
        let open_files: Vec<String> = kernel_report
            .fds
            .iter()
            .filter(|fd| {
                fd.host_pid == proc_rec.host_pid && fd.kind == "file" && !fd.path.is_empty()
            })
            .map(|fd| fd.path.clone())
            .take(4)
            .collect();
        arts.extend(open_files.iter().cloned());

        let summary = format!(
            "Host systemd service {} pid={} comm={} exe={}{}",
            unit_name,
            proc_rec.host_pid,
            proc_rec.comm,
            cmd.unwrap_or("-"),
            matching_unit
                .map(|u| format!(" unit={}", u.path))
                .unwrap_or_default(),
        );
        *seq += 1;
        stmt_chain.execute(params![
            format!("chain:common:{seq}"),
            "intra_node",
            "host_service_chain",
            node_name,
            Option::<String>::None,
            Some("host"),
            Option::<String>::None,
            Some(proc_rec.host_pid),
            Some(proc_rec.comm.clone()),
            Some(format!("systemd {unit_name}")),
            Option::<i64>::None,
            cmd,
            Option::<String>::None,
            Some(node_name),
            Option::<String>::None,
            Some("host"),
            Option::<String>::None,
            Some(proc_rec.host_pid),
            Some(proc_rec.comm.clone()),
            matching_unit.map(|u| u.path.as_str()),
            Option::<i64>::None,
            matching_unit.map(|u| u.path.as_str()),
            serde_json::to_string(&arts)?,
            "[]",
            Some(summary),
            if matching_unit.is_some() {
                "HIGH"
            } else {
                "MEDIUM"
            },
            json!({
                "cgroup_path": proc_rec.cgroup_path,
                "exe_path": cmd,
                "argv": proc_rec.argv,
                "matched_unit_id": matching_unit.map(|u| u.drift_id.as_str()),
                "open_files": open_files,
            })
            .to_string(),
        ])?;
    }

    // Unmatched host service unit configs remain in `container_drift_files` (`show drift`).

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_k8s_controller_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, &ProcessRecord>,
    stmt_chain: &mut Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
    struct ObjectId {
        kind: String,
        namespace: String,
        name: String,
        uid: String,
    }
    fn object_id(kind: &str, ns: &str, meta: &Value) -> Option<ObjectId> {
        let name = meta["name"].as_str()?.trim();
        let uid = meta["uid"].as_str()?.trim();
        if [kind, ns, name, uid].contains(&"") {
            return None;
        }
        Some(ObjectId {
            kind: kind.into(),
            namespace: ns.into(),
            name: name.into(),
            uid: uid.into(),
        })
    }
    let mut parents: BTreeMap<ObjectId, BTreeSet<ObjectId>> = BTreeMap::new();
    let mut records = tx.prepare(
        "SELECT detail_json FROM carved_artifacts WHERE node_name=?1 AND kind IN ('k8s_pod_json','k8s_controller_json') ORDER BY id",
    )?;
    let mut rows = records.query([node_name])?;
    while let Some(row) = rows.next()? {
        let Some(raw) = carved_object(row.get(0)?) else {
            continue;
        };
        let meta = &raw["metadata"];
        let (Some(kind), Some(ns)) = (raw["kind"].as_str(), meta["namespace"].as_str()) else {
            continue;
        };
        let Some(child) = object_id(kind, ns, meta) else {
            continue;
        };
        let owners = parents.entry(child).or_default();
        for reference in meta["ownerReferences"].as_array().into_iter().flatten() {
            if reference["controller"].as_bool() == Some(true) {
                if let Some(parent) = reference["kind"]
                    .as_str()
                    .and_then(|k| object_id(k, ns, reference))
                {
                    owners.insert(parent);
                }
            }
        }
    }
    for child in parents.keys().filter(|c| c.kind == "Pod") {
        let uid = &child.uid;
        let Some(pod) = pod_by_uid.get(uid) else {
            continue;
        };
        if pod
            .pod_namespace
            .as_ref()
            .is_some_and(|ns| ns != &child.namespace)
            || pod
                .pod_name
                .as_ref()
                .is_some_and(|name| name != &child.name)
        {
            continue;
        }
        let mut path = vec![child];
        let mut visited = HashSet::from([&child.uid]);
        let mut current = child;
        while let Some(owners) = parents.get(current) {
            if owners.len() != 1 {
                break;
            }
            let parent = owners.first().unwrap();
            if !visited.insert(&parent.uid) {
                path.clear();
                break;
            }
            path.push(parent);
            current = parent;
        }
        if path.len() < 2 {
            continue;
        }
        let ObjectId {
            kind,
            namespace: ns,
            name,
            uid: owner_uid,
        } = current;
        let summary = path
            .iter()
            .rev()
            .map(|id| format!("{} {}/{} uid={}", id.kind, id.namespace, id.name, id.uid))
            .collect::<Vec<_>>()
            .join(" -> ");
        let pod_proc = proc_by_pid
            .values()
            .filter(|p| p.pod_uid.as_deref() == Some(uid.as_str()) && p.comm != "pause")
            .min_by_key(|p| p.host_pid);
        *seq += 1;
        stmt_chain.execute(params![
                format!("chain:common:{seq}"),
                "intra_node",
                "k8s_controller_chain",
                node_name,
                Option::<String>::None,
                Some(format!("{ns}/{name}")),
                Option::<String>::None,
                Option::<i64>::None,
                Option::<String>::None,
                Some(format!("{kind} {ns}/{name}")),
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                Some(node_name),
                Some(&pod.pod_uid),
                pod.pod_name.as_deref(),
                Some(pod.state.as_str()),
                pod_proc.map(|p| p.host_pid),
                pod_proc.map(|p| p.comm.as_str()),
                pod.pod_name.as_deref(),
                Option::<i64>::None,
                Option::<String>::None,
                serde_json::to_string(&[&summary])?,
                "[]",
                Some(&summary),
                "HIGH",
                json!({"controller_kind":kind,"controller_name":name,"controller_uid":owner_uid,
                    "controller_namespace":ns,"pod_uid":uid,"source":"metadata.ownerReferences","pod_to_controller":path})
                .to_string(),
            ])?;
    }
    Ok(())
}

// A pullable runtime image ID names the manifest. Bare runtime IDs may name a configuration.
#[derive(PartialOrd, Ord, PartialEq, Eq)]
struct RuntimeImage {
    uid: String,
    digest: String,
    manifest_ref: bool,
}

fn pod_image_references(
    tx: &Transaction,
    node: &str,
    pods: &HashMap<String, PodInfo>,
) -> Result<BTreeMap<RuntimeImage, i64>> {
    let mut refs = BTreeMap::new();
    let mut observed = tx.prepare("SELECT EXISTS(SELECT 1 FROM processes WHERE node_name=?1 AND pod_uid=?2 AND container_id=?3)")?;
    let mut stmt = tx.prepare(
        "SELECT detail_json,id,kind FROM carved_artifacts WHERE node_name=?1 AND kind IN ('k8s_pod_json','cached_pod_status') ORDER BY id",
    )?;
    let mut rows = stmt.query([node])?;
    while let Some(row) = rows.next()? {
        let Some(obj) = carved_object(row.get(0)?) else {
            continue;
        };
        if obj["kind"] != "Pod" {
            continue;
        }
        let Some(uid) = obj.pointer("/metadata/uid").and_then(Value::as_str) else {
            continue;
        };
        let Some(pod) = pods.get(uid) else { continue };
        if pod.pod_namespace.as_deref().is_some_and(|ns| {
            Some(ns) != obj.pointer("/metadata/namespace").and_then(Value::as_str)
        }) {
            continue;
        }
        let cached = row.get::<_, String>(2)? == "cached_pod_status";
        for field in [
            "containerStatuses",
            "initContainerStatuses",
            "ephemeralContainerStatuses",
        ] {
            for status in obj["status"][field].as_array().into_iter().flatten() {
                if cached {
                    let Some((_, cid)) = status["containerID"]
                        .as_str()
                        .and_then(|s| s.split_once("://"))
                    else {
                        continue;
                    };
                    if !observed.query_row(params![node, uid, cid], |r| r.get::<_, bool>(0))? {
                        continue;
                    }
                }
                let Some(id) = status["imageID"].as_str() else {
                    continue;
                };
                let (reference, manifest_ref) = match id.rsplit_once('@') {
                    Some(("", _)) => continue,
                    Some((_, digest)) => (digest, true),
                    None => (id, false),
                };
                if let Some(digest) = crate::image_identity::manifest_digest(reference) {
                    refs.entry(RuntimeImage {
                        uid: uid.to_owned(),
                        digest: digest.to_owned(),
                        manifest_ref,
                    })
                    .or_insert(row.get(1)?);
                }
            }
        }
    }
    Ok(refs)
}

fn emit_host_image_build_chains(
    tx: &Transaction,
    node: &str,
    pods: &HashMap<String, PodInfo>,
    events: &[crate::host_journal::BuildEvent],
    insert: &mut Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    let images = pod_image_references(tx, node, pods)?;
    let mut emit = |kind: &str,
                    pod: Option<&PodInfo>,
                    path: &str,
                    summary: String,
                    basis: Value|
     -> Result<()> {
        *seq += 1;
        insert.execute(params![
            format!("chain:common:{seq}"),
            "intra_node",
            kind,
            node,
            None::<String>,
            "host",
            None::<String>,
            None::<i64>,
            None::<String>,
            None::<String>,
            None::<i64>,
            path,
            None::<String>,
            node,
            pod.map(|p| &p.pod_uid),
            pod.and_then(|p| p.pod_name.as_deref()),
            pod.map(|p| &p.state),
            None::<i64>,
            None::<String>,
            pod.and_then(|p| p.pod_name.as_deref()),
            None::<i64>,
            None::<String>,
            json!([path]).to_string(),
            "[]",
            summary,
            "HIGH",
            basis.to_string()
        ])?;
        Ok(())
    };
    let mut config_pods = BTreeMap::<String, BTreeMap<&str, Value>>::new();
    let mut stmt = tx.prepare("SELECT drift_id,path,json_extract(basis_json,'$.extra.image_document')
        FROM container_drift_files WHERE node_name=?1 AND drift_kind='oci_image_document' ORDER BY path,drift_id")?;
    let mut rows = stmt.query([node])?;
    let mut matched = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let document: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let config = document["config"].as_str();
        for (image, record) in &images {
            let digest = image.digest.as_str();
            let role = if image.manifest_ref
                && document["manifests"]
                    .as_array()
                    .is_some_and(|ds| ds.iter().any(|d| d.as_str() == Some(digest)))
            {
                "manifest"
            } else if !image.manifest_ref && config == Some(digest) {
                "config"
            } else {
                continue;
            };
            let drift: String = row.get(0)?;
            let proof = json!({"digest":digest,"digest_kind":role,"drift_id":drift,"pod_status_record":record});
            if let Some(config) = config {
                config_pods
                    .entry(config.to_owned())
                    .or_default()
                    .entry(&image.uid)
                    .or_insert_with(|| proof.clone());
            }
            if matched.insert((&image.uid, digest, role)) {
                let path: String = row.get(1)?;
                emit(
                    "runtime_image_match",
                    pods.get(&image.uid),
                    &path,
                    format!("Runtime image {role} matches the OCI document"),
                    proof,
                )?;
            }
        }
    }
    for event in events {
        let mut users = config_pods
            .get(&event.config_digest)
            .cloned()
            .unwrap_or_default();
        for (image, record) in &images {
            if !image.manifest_ref && image.digest == event.config_digest {
                users
                    .entry(&image.uid)
                    .or_insert_with(|| json!({"digest":image.digest,"pod_status_record":record}));
            }
        }
        let summary = "Podman recorded a completed image build on this node";
        let basis = json!({"local_build_event":event, "source":"podman_journal"});
        if users.is_empty() {
            emit(
                "host_image_build_chain",
                None,
                &event.journal_path,
                summary.into(),
                basis,
            )?;
        } else {
            for (uid, proof) in users {
                let mut basis = basis.clone();
                basis["runtime_image"] = proof;
                emit(
                    "host_image_build_chain",
                    pods.get(uid),
                    &event.journal_path,
                    format!("{summary}; image matches the Pod"),
                    basis,
                )?;
            }
        }
    }
    Ok(())
}

fn carved_object(detail: Option<String>) -> Option<Value> {
    let wrapper: Value = serde_json::from_str(&detail?).ok()?;
    serde_json::from_str(wrapper.get("raw_json")?.as_str()?).ok()
}

#[allow(clippy::too_many_arguments)]
fn emit_rbac_binding_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    stmt_chain: &mut Statement<'_>,
    seq: &mut usize,
) -> Result<()> {
    let mut accounts: HashMap<String, HashSet<(String, String)>> = HashMap::new();
    let mut pods =
        tx.prepare("SELECT detail_json FROM carved_artifacts WHERE kind='k8s_pod_json'")?;
    let mut rows = pods.query([])?;
    while let Some(row) = rows.next()? {
        let Some(obj) = carved_object(row.get(0)?) else {
            continue;
        };
        if let (Some(uid), Some(ns), Some(sa)) = (
            normalize_pod_uid(obj.pointer("/metadata/uid").and_then(Value::as_str)),
            obj.pointer("/metadata/namespace").and_then(Value::as_str),
            obj.pointer("/spec/serviceAccountName")
                .and_then(Value::as_str),
        ) {
            accounts
                .entry(uid)
                .or_default()
                .insert((ns.to_owned(), sa.to_owned()));
        }
    }
    let mut claims = tx.prepare("SELECT DISTINCT jwt_pod_uid,jwt_namespace,jwt_service_account FROM secret_lineage
        WHERE jwt_pod_uid IS NOT NULL AND jwt_namespace IS NOT NULL AND jwt_service_account IS NOT NULL")?;
    let mut rows = claims.query([])?;
    while let Some(row) = rows.next()? {
        if let Some(uid) = normalize_pod_uid(Some(&row.get::<_, String>(0)?)) {
            accounts
                .entry(uid)
                .or_default()
                .insert((row.get(1)?, row.get(2)?));
        }
    }
    let mut seen = HashSet::new();
    let mut bindings = tx.prepare(
        "SELECT detail_json FROM carved_artifacts WHERE kind='k8s_rbac_json' ORDER BY id",
    )?;
    let mut rows = bindings.query([])?;
    while let Some(row) = rows.next()? {
        let Some(obj) = carved_object(row.get(0)?) else {
            continue;
        };
        let (
            Some(binding_kind @ ("RoleBinding" | "ClusterRoleBinding")),
            Some(binding_name),
            Some(subjects),
        ) = (
            obj["kind"].as_str(),
            obj.pointer("/metadata/name").and_then(Value::as_str),
            obj["subjects"].as_array(),
        )
        else {
            continue;
        };
        let ns = obj.pointer("/metadata/namespace").and_then(Value::as_str);
        let src_label = format!(
            "{binding_kind}/{}{binding_name}",
            ns.map(|n| format!("{n}/")).unwrap_or_default()
        );
        let role_ref_label = obj
            .pointer("/roleRef/kind")
            .and_then(Value::as_str)
            .zip(obj.pointer("/roleRef/name").and_then(Value::as_str))
            .map(|(kind, name)| format!("{kind}/{name}"));
        for subject in subjects {
            let (Some(kind), Some(name)) = (subject["kind"].as_str(), subject["name"].as_str())
            else {
                continue;
            };
            let sub_ns = subject["namespace"].as_str().or_else(|| {
                (kind == "ServiceAccount" && binding_kind == "RoleBinding")
                    .then_some(ns)
                    .flatten()
            });
            let subject_label = match sub_ns {
                Some(n) => format!("{kind}:{n}/{name}"),
                None => format!("{kind}:{name}"),
            };
            if !seen.insert((
                src_label.clone(),
                obj.pointer("/metadata/uid")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                role_ref_label.clone(),
                subject_label.clone(),
            )) {
                continue;
            }
            let mut targets: Vec<Option<&PodInfo>> = Vec::new();
            if let (true, Some(n)) = (kind == "ServiceAccount", sub_ns) {
                let account = (n.to_owned(), name.to_owned());
                targets.extend(
                    pod_by_uid
                        .values()
                        .filter(|p| {
                            p.pod_namespace.as_deref() == Some(n)
                                && accounts
                                    .get(&p.pod_uid)
                                    .is_some_and(|ids| ids.len() == 1 && ids.contains(&account))
                        })
                        .map(Some),
                );
            }
            targets.sort_by_key(|p| p.map(|p| &p.pod_uid));
            if targets.is_empty() {
                targets.push(None);
            }
            let preview = format!(
                "{src_label} binds {subject_label} to {}",
                role_ref_label.as_deref().unwrap_or("unknown role")
            );
            for linked_pod in targets {
                *seq += 1;
                stmt_chain.execute(params![
                format!("chain:common:{seq}"),
                "intra_node",
                "rbac_binding_chain",
                node_name,
                Option::<String>::None,
                Some(src_label.as_str()),
                Option::<String>::None,
                Option::<i64>::None,
                Option::<String>::None,
                role_ref_label.as_deref().or(Some(src_label.as_str())),
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                Some(node_name),
                linked_pod.map(|p| p.pod_uid.as_str()),
                linked_pod
                    .and_then(|p| p.pod_name.as_deref())
                    .or(Some(subject_label.as_str())),
                linked_pod.map(|p| p.state.as_str()),
                Option::<i64>::None,
                Option::<String>::None,
                Some(subject_label.as_str()),
                Option::<i64>::None,
                Some(subject_label.as_str()),
                serde_json::to_string(&vec![&preview])?,
                "[]",
                Some(format!("RBAC binding: {preview}")),
                if linked_pod.is_some() { "HIGH" } else { "MEDIUM" },
                json!({
                    "source": "k8s_rbac_json",
                    "binding_kind": binding_kind,
                    "binding_name": binding_name,
                    "role_ref": role_ref_label,
                    "subject_kind":kind,"subject_name":name,"subject_namespace":sub_ns,"subject":subject_label,
                    "summary": preview,
                })
                .to_string(),
            ])?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_workload_file_impact_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, ProcInfo>,
    actor_by_pod: &HashMap<String, String>,
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    let mut covered_pods: HashSet<String> = HashSet::new();
    {
        let mut s = tx.prepare(
            "SELECT DISTINCT dst_pod_uid FROM cross_layer_chains
             WHERE chain_kind = 'cri_exec_chain' AND dst_pod_uid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                covered_pods.insert(uid);
            }
        }
    }

    #[derive(Clone)]
    struct DriftHit {
        drift_id: String,
        pod_uid: String,
        pod_name: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        drift_kind: String,
        path: String,
        is_executable: bool,
        unlinked: bool,
        decrypted_status: Option<String>,
    }
    let mut has_dec_col = false;
    if let Ok(mut s) = tx.prepare("PRAGMA table_info(container_drift_files)") {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if r.get::<_, String>(1).ok().as_deref() == Some("decrypted_status") {
                    has_dec_col = true;
                    break;
                }
            }
        }
    }
    let drift_q = if has_dec_col {
        "SELECT drift_id, pod_uid, pod_name, host_pid, comm, drift_kind, path, is_executable, unlinked, decrypted_status
         FROM container_drift_files
         WHERE pod_uid IS NOT NULL"
    } else {
        "SELECT drift_id, pod_uid, pod_name, host_pid, comm, drift_kind, path, is_executable, unlinked, NULL
         FROM container_drift_files
         WHERE pod_uid IS NOT NULL"
    };
    let mut by_pod: BTreeMap<String, Vec<DriftHit>> = BTreeMap::new();
    {
        let mut s = tx.prepare(drift_q)?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let Some(puid) = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()) else {
                continue;
            };
            if covered_pods.contains(&puid) {
                continue;
            }
            let path: String = r.get(6)?;
            let is_exec = r.get::<_, i64>(7)? != 0;
            let unlinked = r.get::<_, i64>(8)? != 0;
            let dec_stat: Option<String> = r.get(9)?;
            let pl = path.to_ascii_lowercase();
            let is_enc = [".enc", ".locked", ".crypt", ".encrypted", ".ransom"]
                .iter()
                .any(|ext| pl.ends_with(ext));
            let dkind: String = r.get(5)?;
            // Anonymous executable mappings have no file identity to attribute here.
            if dkind == "modified_exec_vma" && path.starts_with("anon_exec:") {
                continue;
            }
            if !is_exec && !unlinked && !is_enc && dec_stat.is_none() && dkind != "memfd_fileless" {
                continue;
            }
            by_pod.entry(puid.clone()).or_default().push(DriftHit {
                drift_id: r.get(0)?,
                pod_uid: puid,
                pod_name: r.get(2)?,
                host_pid: r.get(3)?,
                comm: r.get(4)?,
                drift_kind: dkind,
                path,
                is_executable: is_exec,
                unlinked,
                decrypted_status: dec_stat,
            });
        }
    }

    for (puid, mut hits) in by_pod {
        hits.sort_by_key(|hit| {
            (
                hit.host_pid.is_none(),
                hit.comm.as_deref() == Some("pause"),
                hit.host_pid,
            )
        });
        let pod = pod_by_uid.get(&puid);
        let pod_name = hits
            .iter()
            .find_map(|h| h.pod_name.clone())
            .or_else(|| pod.and_then(|p| p.pod_name.clone()));
        let pod_state = pod.map(|p| p.state.as_str()).unwrap_or("ACTIVE");
        let rep_pid = hits.iter().find_map(|h| h.host_pid);
        let pmeta = rep_pid.and_then(|p| proc_by_pid.get(&p));
        let comm = hits
            .first()
            .and_then(|h| h.comm.clone())
            .or_else(|| pmeta.map(|p| p.comm.clone()));
        let actor = actor_by_pod.get(&puid).cloned();
        let mut arts: Vec<String> = Vec::new();
        let mut hit_json: Vec<Value> = Vec::new();
        for h in &hits {
            if !arts.contains(&h.path) {
                arts.push(h.path.clone());
            }
            hit_json.push(json!({
                "drift_id": h.drift_id,
                "drift_kind": h.drift_kind,
                "path": h.path,
                "host_pid": h.host_pid,
                "is_executable": h.is_executable,
                "unlinked": h.unlinked,
                "decrypted_status": h.decrypted_status,
            }));
        }
        let sample_paths = arts.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        let summary = format!(
            "Workload file impact attribution for {}: {} writable/in-memory container file artifact(s) ({})",
            pod_name.as_deref().unwrap_or(&puid),
            hits.len(),
            sample_paths
        );
        let conf = if rep_pid.is_some() { "HIGH" } else { "MEDIUM" };
        *chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "workload_file_impact",
            node_name,
            puid,
            pod_name,
            pod_state,
            rep_pid,
            comm,
            actor,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            Some(node_name),
            Some(&hits[0].pod_uid),
            pod_name,
            pod_state,
            rep_pid,
            comm,
            actor,
            Option::<i64>::None,
            Option::<String>::None,
            serde_json::to_string(&arts)?,
            "[]",
            Some(summary),
            conf,
            json!({
                "file_impact_attribution": {
                    "pod_uid": hits[0].pod_uid,
                    "pod_name": pod_name,
                    "artifact_count": hits.len(),
                    "artifacts": hit_json,
                }
            })
            .to_string(),
        ])?;
    }
    Ok(())
}

fn is_cri_daemon_comm(comm: &str) -> bool {
    let base = comm.rsplit('/').next().unwrap_or(comm).to_ascii_lowercase();
    matches!(
        base.as_str(),
        "containerd" | "crio" | "cri-o" | "k3s" | "k3s-server" | "k3s-agent" | "dockerd"
    )
}

fn format_fd_path_hint(path: &str) -> &str {
    if path.is_empty() {
        "-"
    } else {
        path
    }
}

#[derive(Clone, Debug)]
struct CtRow {
    ct_address: String,
    protocol: Option<String>,
    orig_src_ip: String,
    orig_src_port: i64,
    orig_dst_ip: String,
    orig_dst_port: i64,
    reply_src_ip: String,
    reply_src_port: i64,
    reply_dst_ip: String,
    reply_dst_port: i64,
    status_bits: i64,
    netns_inum: Option<i64>,
}

fn load_conntrack_rows(tx: &Transaction, kernel_network: Option<&NetworkScanResult>) -> Vec<CtRow> {
    if let Some(net) = kernel_network {
        if !net.conntrack.is_empty() {
            return net
                .conntrack
                .iter()
                .filter_map(|c| {
                    Some(CtRow {
                        ct_address: c.ct_address.clone(),
                        protocol: Some(c.protocol.clone()),
                        orig_src_ip: normalize_ip(Some(&c.orig_src_ip))?,
                        orig_src_port: c.orig_src_port,
                        orig_dst_ip: normalize_ip(Some(&c.orig_dst_ip))?,
                        orig_dst_port: c.orig_dst_port,
                        reply_src_ip: normalize_ip(Some(&c.reply_src_ip))?,
                        reply_src_port: c.reply_src_port,
                        reply_dst_ip: normalize_ip(Some(&c.reply_dst_ip))?,
                        reply_dst_port: c.reply_dst_port,
                        status_bits: c.status_bits as i64,
                        netns_inum: c.netns_inum,
                    })
                })
                .collect();
        }
    }
    let mut out = Vec::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT ct_address, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port,
                reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits, netns_inum
         FROM kernel_conntrack
         WHERE orig_src_ip IS NOT NULL AND orig_dst_ip IS NOT NULL
           AND reply_src_ip IS NOT NULL AND reply_dst_ip IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let (Some(osi), Some(odi), Some(rsi), Some(rdi)) = (
                    normalize_ip(r.get::<_, Option<String>>(2).unwrap_or(None).as_deref()),
                    normalize_ip(r.get::<_, Option<String>>(4).unwrap_or(None).as_deref()),
                    normalize_ip(r.get::<_, Option<String>>(6).unwrap_or(None).as_deref()),
                    normalize_ip(r.get::<_, Option<String>>(8).unwrap_or(None).as_deref()),
                ) {
                    out.push(CtRow {
                        ct_address: r.get(0).unwrap_or_default(),
                        protocol: r.get(1).unwrap_or(None),
                        orig_src_ip: osi,
                        orig_src_port: r.get::<_, Option<i64>>(3).unwrap_or(None).unwrap_or(0),
                        orig_dst_ip: odi,
                        orig_dst_port: r.get::<_, Option<i64>>(5).unwrap_or(None).unwrap_or(0),
                        reply_src_ip: rsi,
                        reply_src_port: r.get::<_, Option<i64>>(7).unwrap_or(None).unwrap_or(0),
                        reply_dst_ip: rdi,
                        reply_dst_port: r.get::<_, Option<i64>>(9).unwrap_or(None).unwrap_or(0),
                        status_bits: r.get::<_, Option<i64>>(10).unwrap_or(None).unwrap_or(0),
                        netns_inum: r.get(11).unwrap_or(None),
                    });
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_cri_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, ProcInfo>,
    actor_by_pod: &HashMap<String, String>,
    fd_by_pid_sock: &HashMap<(i64, String), i64>,
    stack_argv_by_pid: &HashMap<i64, Vec<String>>,
    kernel_processes: &[ProcessRecord],
    kernel_network: Option<&NetworkScanResult>,
    kernel_fds: &[KernelFdRecord],
    control_trace: Option<&ControlTrace>,
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    fn container_ids_compatible(a: &str, b: &str) -> bool {
        let Some(na) = normalize_container_id(Some(a)) else {
            return false;
        };
        let Some(nb) = normalize_container_id(Some(b)) else {
            return false;
        };
        if na == nb {
            return true;
        }
        na.len() >= 12
            && nb.len() >= 12
            && na.bytes().all(|c| c.is_ascii_hexdigit())
            && nb.bytes().all(|c| c.is_ascii_hexdigit())
            && (na.starts_with(&nb) || nb.starts_with(&na))
    }

    fn norm_exec_path(p: &str) -> &str {
        let trimmed = p.trim();
        trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed)
    }

    fn norm_sock_str(raw: Option<&str>) -> Option<String> {
        let s = raw?.trim();
        if s.is_empty() {
            return None;
        }
        let no_0x = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if (s.starts_with("0x") || s.starts_with("0X"))
            && !no_0x.is_empty()
            && no_0x.bytes().all(|c| c.is_ascii_hexdigit())
        {
            if let Ok(v) = u64::from_str_radix(no_0x, 16) {
                return Some(norm_hex(v));
            }
        }
        Some(s.to_ascii_lowercase())
    }

    fn cmd_matches_exec_basis(
        cmd: &[String],
        argv: &[String],
        exe_path: Option<&str>,
    ) -> Option<&'static str> {
        if cmd.is_empty() {
            return None;
        }
        if argv == cmd {
            return Some("exact_argv");
        }
        if cmd.len() == 1 && argv.len() == 1 && norm_exec_path(&argv[0]) == norm_exec_path(&cmd[0])
        {
            return Some("exact_argv");
        }
        if argv.is_empty()
            && cmd.len() == 1
            && exe_path.is_some_and(|ep| norm_exec_path(ep) == norm_exec_path(&cmd[0]))
        {
            return Some("exe_path_single_arg");
        }
        // POSIX/BusyBox `sh -c "<simple cmd>"` execve-replaces the shell directly with the child argv.
        if cmd.len() == 3
            && cmd[1] == "-c"
            && matches!(
                norm_exec_path(&cmd[0]).rsplit('/').next(),
                Some("sh" | "ash" | "dash" | "bash")
            )
            && !argv.is_empty()
            && !cmd[2].chars().any(|ch| {
                matches!(
                    ch,
                    ';' | '|'
                        | '&'
                        | '>'
                        | '<'
                        | '$'
                        | '`'
                        | '('
                        | ')'
                        | '\''
                        | '"'
                        | '\\'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '~'
                        | '#'
                        | '\n'
                        | '\r'
                )
            })
        {
            let toks: Vec<&str> = cmd[2].split_whitespace().collect();
            if !toks.is_empty()
                && toks.len() == argv.len()
                && toks[1..] == argv[1..]
                && norm_exec_path(&argv[0]).rsplit('/').next()
                    == norm_exec_path(toks[0]).rsplit('/').next()
            {
                return Some("shell_c_execve_optimization");
            }
        }
        None
    }

    fn effective_argv<'a>(
        kp: &'a ProcessRecord,
        stack_argv_by_pid: &'a HashMap<i64, Vec<String>>,
    ) -> (&'a [String], &'static str) {
        if !kp.argv.is_empty() {
            (&kp.argv, "kernel_mm_arg")
        } else if let Some(sa) = stack_argv_by_pid
            .get(&kp.host_pid)
            .filter(|v| !v.is_empty())
        {
            (sa.as_slice(), "poddump_elf_stack_vector")
        } else {
            (&[], "unavailable")
        }
    }

    fn resolve_target_pod_ref(
        raw: Option<&str>,
        pod_by_uid: &HashMap<String, PodInfo>,
    ) -> (Option<String>, Option<String>) {
        let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return (None, None);
        };
        if let Some(uid) = normalize_pod_uid(Some(r)) {
            if let Some(p) = pod_by_uid.get(&uid) {
                return (Some(uid), p.pod_name.clone());
            }
            if r.len() >= 32
                && r.chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '_')
            {
                return (Some(uid), None);
            }
        }
        let (ns_hint, name_hint) = match r.split_once('/') {
            Some((ns, nm)) => (Some(ns), nm),
            None => (None, r),
        };
        let matches: Vec<&PodInfo> = pod_by_uid
            .values()
            .filter(|p| {
                p.pod_name.as_deref() == Some(name_hint)
                    && (ns_hint.is_none() || p.pod_namespace.as_deref() == ns_hint)
            })
            .collect();
        if matches.len() == 1 {
            return (
                Some(matches[0].pod_uid.clone()),
                matches[0].pod_name.clone(),
            );
        }
        (None, Some(name_hint.to_string()))
    }

    #[derive(Clone, Debug)]
    struct CriSessRow {
        session_id: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        fd: Option<i64>,
        sock_address: Option<String>,
        local_endpoint: Option<String>,
        source_kind: String,
        stream_id: Option<u32>,
        direction_hint: Option<String>,
        decode_status: Option<String>,
        method: Option<String>,
        container_id: Option<String>,
        pod_sandbox_id: Option<String>,
        target_pod_uid: Option<String>,
        target_pod_name: Option<String>,
        cmd: Vec<String>,
        exit_code: Option<i64>,
        exit_code_wire_present: bool,
        basis: Value,
    }

    #[allow(dead_code)]
    #[derive(Clone, Debug)]
    struct UnifiedCriWire {
        session_ids: Vec<String>,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        fd: Option<i64>,
        sock_address: Option<String>,
        local_endpoint: Option<String>,
        stream_id: Option<u32>,
        control_conn_id: Option<String>,
        request_present: bool,
        method: Option<String>,
        container_id: Option<String>,
        pod_sandbox_id: Option<String>,
        target_pod_uid: Option<String>,
        target_pod_name: Option<String>,
        cmd: Vec<String>,
        exit_code: Option<i64>,
        exit_code_wire_present: bool,
        basis: Value,
    }

    #[derive(Clone, Debug)]
    struct CriFdHolder {
        host_pid: i64,
        comm: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        fd: i64,
        path: String,
        sock_norm: Option<String>,
    }

    #[derive(Clone, Debug)]
    struct DriftRowBrief {
        drift_id: String,
        pod_uid: Option<String>,
        host_pid: Option<i64>,
        drift_kind: String,
        path: String,
        file_id: Option<String>,
        inode_address: Option<String>,
        size_bytes: Option<i64>,
        recovered_bytes: Option<i64>,
        sha256: Option<String>,
        reconstructed_unit_count: i64,
        elf_classification: Option<String>,
        basis: Value,
    }

    // Build container_id -> (pod_uid, pod_name) resolver across live, drift, and slab dead tasks
    let mut container_meta: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT container_id, pod_uid, pod_name FROM processes WHERE container_id IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let Some(cid) = normalize_container_id(r.get::<_, Option<String>>(0)?.as_deref())
                {
                    let puid = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref());
                    let pname: Option<String> = r.get(2)?;
                    container_meta.push((cid, puid, pname));
                }
            }
        }
    }
    for kp in kernel_processes {
        if let Some(cid) = normalize_container_id(kp.container_id.as_deref()) {
            let puid = normalize_pod_uid(kp.pod_uid.as_deref());
            let pname = puid
                .as_deref()
                .and_then(|u| pod_by_uid.get(u))
                .and_then(|p| p.pod_name.clone());
            container_meta.push((cid, puid, pname));
        }
    }

    // Preload container_drift_files, runtime metadata, open FDs, inflight syscalls, and SLAB tasks
    let mut drift_rows: Vec<DriftRowBrief> = Vec::new();
    let mut dead_tasks_by_pod: HashMap<String, Vec<Value>> = HashMap::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT drift_id, pod_uid, pod_name, container_id, host_pid, drift_kind, path, file_id,
                inode_address, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
                elf_classification, basis_json
         FROM container_drift_files",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref());
                let pname: Option<String> = r.get(2)?;
                if let Some(cid) = normalize_container_id(r.get::<_, Option<String>>(3)?.as_deref())
                {
                    container_meta.push((cid, puid.clone(), pname));
                }
                let basis = r
                    .get::<_, Option<String>>(14)?
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .unwrap_or_else(|| json!({}));
                drift_rows.push(DriftRowBrief {
                    drift_id: r.get(0)?,
                    pod_uid: puid,
                    host_pid: r.get(4)?,
                    drift_kind: r.get(5)?,
                    path: r.get(6)?,
                    file_id: r.get(7)?,
                    inode_address: r.get(8)?,
                    size_bytes: r.get(9)?,
                    recovered_bytes: r.get(10)?,
                    sha256: r.get(11)?,
                    reconstructed_unit_count: r.get::<_, Option<i64>>(12)?.unwrap_or(0),
                    elf_classification: r.get(13)?,
                    basis,
                });
            }
        }
    }
    if let Ok(mut s) = tx.prepare(
        "SELECT pod_uid, pod_name, container_id, host_pid, comm, parent_comm, state, exit_code
         FROM slab_dead_tasks",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref());
                let pname: Option<String> = r.get(1)?;
                let cid_raw: Option<String> = r.get(2)?;
                if let Some(cid) = normalize_container_id(cid_raw.as_deref()) {
                    container_meta.push((cid, puid.clone(), pname));
                }
                if let Some(u) = puid {
                    dead_tasks_by_pod.entry(u).or_default().push(json!({
                        "host_pid": r.get::<_, Option<i64>>(3)?,
                        "comm": r.get::<_, Option<String>>(4)?,
                        "parent_comm": r.get::<_, Option<String>>(5)?,
                        "state": r.get::<_, Option<String>>(6)?,
                        "exit_code": r.get::<_, Option<i64>>(7)?,
                        "container_id": cid_raw,
                    }));
                }
            }
        }
    }

    let resolve_pod_from_cid = |cid: Option<&str>| -> Option<(Option<String>, Option<String>)> {
        let c = cid?;
        let mut matched: Vec<(&Option<String>, &Option<String>)> = Vec::new();
        for (known_cid, puid, pname) in &container_meta {
            if container_ids_compatible(known_cid, c) && puid.is_some() {
                matched.push((puid, pname));
            }
        }
        let uniq_puids: BTreeSet<&str> = matched.iter().filter_map(|(u, _)| u.as_deref()).collect();
        if uniq_puids.len() == 1 {
            let u = uniq_puids.into_iter().next().unwrap().to_string();
            let pname = matched
                .iter()
                .find_map(|(_, n)| (*n).clone())
                .or_else(|| pod_by_uid.get(&u).and_then(|p| p.pod_name.clone()));
            Some((Some(u), pname))
        } else {
            None
        }
    };

    let mut goroutine_count_by_tid: HashMap<String, i64> = HashMap::new();
    if let Ok(mut s) = tx.prepare("SELECT target_id, COUNT(*) FROM goroutines GROUP BY target_id") {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                goroutine_count_by_tid.insert(r.get(0)?, r.get(1)?);
            }
        }
    }
    let mut code_unit_count_by_tid: HashMap<String, i64> = HashMap::new();
    if let Ok(mut s) = tx.prepare("SELECT target_id, COUNT(*) FROM code_units GROUP BY target_id") {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                code_unit_count_by_tid.insert(r.get(0)?, r.get(1)?);
            }
        }
    }
    let mut runtime_kind_by_tid: HashMap<String, String> = HashMap::new();
    if let Ok(mut s) =
        tx.prepare("SELECT target_id, runtime_kind FROM processes WHERE target_id IS NOT NULL")
    {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let Some(rk) = r.get::<_, Option<String>>(1)? {
                    runtime_kind_by_tid.insert(r.get(0)?, rk);
                }
            }
        }
    }

    let mut open_fd_paths_by_pid: HashMap<i64, Vec<(i64, String, Option<String>)>> = HashMap::new();
    for kf in kernel_fds {
        if !kf.path.is_empty() {
            open_fd_paths_by_pid.entry(kf.host_pid).or_default().push((
                kf.fd,
                kf.path.clone(),
                kf.inode_address.clone(),
            ));
        }
    }
    if let Ok(mut s) = tx
        .prepare("SELECT host_pid, fd, path, inode_address FROM kernel_fds WHERE path IS NOT NULL")
    {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let pid: i64 = r.get(0)?;
                let fd: i64 = r.get(1)?;
                let path: String = r.get(2)?;
                let ino: Option<String> = r.get(3)?;
                let entry = open_fd_paths_by_pid.entry(pid).or_default();
                if !entry.iter().any(|(efd, ep, _)| *efd == fd && ep == &path) {
                    entry.push((fd, path, ino));
                }
            }
        }
    }

    let mut inflight_paths_by_pid: HashMap<i64, Vec<(Option<i64>, String, String)>> =
        HashMap::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT p.host_pid, a.target_fd, COALESCE(f.path, ''), COALESCE(a.syscall_name, 'syscall')
         FROM kernel_thread_activities a
         JOIN processes p ON p.process_key = a.process_key
         LEFT JOIN kernel_fds f ON f.process_key = a.process_key AND f.fd = a.target_fd
         WHERE a.target_fd IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let pid: i64 = r.get(0)?;
                let fd: Option<i64> = r.get(1)?;
                let path: String = r.get(2)?;
                let sc: String = r.get(3)?;
                if !path.is_empty() {
                    inflight_paths_by_pid
                        .entry(pid)
                        .or_default()
                        .push((fd, path, sc));
                }
            }
        }
    }
    if let Ok(mut s) = tx.prepare(
        "SELECT p.host_pid, b.fd, COALESCE(f.path, ''), COALESCE(b.role, 'syscall_buffer')
         FROM kernel_syscall_buffers b
         JOIN processes p ON p.process_key = b.process_key
         LEFT JOIN kernel_fds f ON f.process_key = b.process_key AND f.fd = b.fd
         WHERE b.fd IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let pid: i64 = r.get(0)?;
                let fd: Option<i64> = r.get(1)?;
                let path: String = r.get(2)?;
                let role: String = r.get(3)?;
                if !path.is_empty() {
                    inflight_paths_by_pid
                        .entry(pid)
                        .or_default()
                        .push((fd, path, role));
                }
            }
        }
    }

    let mut runtime_paths_by_tid: HashMap<String, Vec<(String, String)>> = HashMap::new();
    if let Ok(mut s) = tx
        .prepare("SELECT target_id, path, handle_kind FROM runtime_handles WHERE path IS NOT NULL")
    {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let tid: String = r.get(0)?;
                let path: String = r.get(1)?;
                let kind: String = r.get(2)?;
                if !path.is_empty() {
                    runtime_paths_by_tid
                        .entry(tid)
                        .or_default()
                        .push((path, format!("runtime_handle:{kind}")));
                }
            }
        }
    }
    if let Ok(mut s) = tx.prepare(
        "SELECT target_id, path, artifact_kind FROM runtime_artifacts WHERE path IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let tid: String = r.get(0)?;
                let path: String = r.get(1)?;
                let kind: String = r.get(2)?;
                if !path.is_empty() {
                    runtime_paths_by_tid
                        .entry(tid)
                        .or_default()
                        .push((path, format!("runtime_artifact:{kind}")));
                }
            }
        }
    }

    let mut cri_rows: Vec<CriSessRow> = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT session_id, pod_uid, pod_name, host_pid, comm, fd, sock_address, local_endpoint,
                    source_kind, method_or_status, peer_pod_uid, peer_pod_name, basis_json
             FROM session_buffers WHERE protocol = 'cri_grpc'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let source_kind: String = r.get(8)?;
            let basis_str: Option<String> = r.get(12)?;
            let basis: Value = basis_str
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}));
            let wire = basis.get("cri_wire");
            let cmd: Vec<String> = wire
                .and_then(|w| w.get("cmd"))
                .or_else(|| basis.get("cmd"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let stream_id = wire
                .and_then(|w| w.get("stream_id"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let direction_hint = wire
                .and_then(|w| w.get("direction_hint"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let decode_status = wire
                .and_then(|w| w.get("decode_status"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let method = r
                .get::<_, Option<String>>(9)?
                .or_else(|| {
                    wire.and_then(|w| w.get("method"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .or_else(|| {
                    basis
                        .get("cri_method_kind")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let cid = wire
                .and_then(|w| w.get("container_id"))
                .or_else(|| basis.get("container_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let sandbox_id = wire
                .and_then(|w| w.get("pod_sandbox_id"))
                .or_else(|| basis.get("pod_sandbox_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let mut target_puid = normalize_pod_uid(
                r.get::<_, Option<String>>(10)?
                    .as_deref()
                    .or_else(|| wire.and_then(|w| w.get("pod_uid")).and_then(Value::as_str))
                    .or_else(|| basis.get("pod_uid").and_then(Value::as_str)),
            );
            let mut target_pname = r.get::<_, Option<String>>(11)?.or_else(|| {
                wire.and_then(|w| w.get("pod_name"))
                    .or_else(|| basis.get("pod_name"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
            if target_puid.is_none() {
                if let Some((u, nm)) = resolve_pod_from_cid(cid.as_deref()) {
                    target_puid = u;
                    if target_pname.is_none() {
                        target_pname = nm;
                    }
                }
            }
            let exit_wire_present = wire
                .and_then(|w| w.get("exit_code_wire_present"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exit_code = wire
                .and_then(|w| w.get("exit_code"))
                .or_else(|| basis.get("exit_code"))
                .and_then(Value::as_i64);
            cri_rows.push(CriSessRow {
                session_id: r.get(0)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                pod_name: r.get(2)?,
                host_pid: r.get(3)?,
                comm: r.get(4)?,
                fd: r.get(5)?,
                sock_address: r.get(6)?,
                local_endpoint: r.get(7)?,
                source_kind,
                stream_id,
                direction_hint,
                decode_status,
                method,
                container_id: cid,
                pod_sandbox_id: sandbox_id,
                target_pod_uid: target_puid,
                target_pod_name: target_pname,
                cmd,
                exit_code,
                exit_code_wire_present: exit_wire_present,
                basis,
            });
        }
    }

    // Build unified CRI wire calls from session_buffers + ControlTrace (deduplicated by socket + stream)
    let mut unified_wires: Vec<UnifiedCriWire> = Vec::new();
    for r in cri_rows
        .iter()
        .filter(|r| r.source_kind == "kernel_cri_skb")
    {
        let req_missing = r
            .decode_status
            .as_deref()
            .is_some_and(|s| s.contains("request_missing"))
            || (r.direction_hint.as_deref() == Some("response")
                && r.cmd.is_empty()
                && r.container_id.is_none()
                && r.pod_sandbox_id.is_none());
        unified_wires.push(UnifiedCriWire {
            session_ids: vec![r.session_id.clone()],
            pod_uid: r.pod_uid.clone(),
            pod_name: r.pod_name.clone(),
            host_pid: r.host_pid,
            comm: r.comm.clone(),
            fd: r.fd,
            sock_address: r.sock_address.clone(),
            local_endpoint: r.local_endpoint.clone(),
            stream_id: r.stream_id,
            control_conn_id: None,
            request_present: !req_missing,
            method: r.method.clone(),
            container_id: r.container_id.clone(),
            pod_sandbox_id: r.pod_sandbox_id.clone(),
            target_pod_uid: r.target_pod_uid.clone(),
            target_pod_name: r.target_pod_name.clone(),
            cmd: r.cmd.clone(),
            exit_code: r.exit_code,
            exit_code_wire_present: r.exit_code_wire_present,
            basis: r.basis.get("cri_wire").unwrap_or(&r.basis).clone(),
        });
    }

    let conn_by_id: HashMap<&str, &ControlConnection> = control_trace
        .map(|ct| ct.connections.iter().map(|c| (c.id.as_str(), c)).collect())
        .unwrap_or_default();

    if let Some(ct) = control_trace {
        for call in &ct.calls {
            let looks_like_cri = call.method.as_deref().is_some_and(|m| {
                m.contains("RuntimeService")
                    || m.contains("Exec")
                    || m.contains("Container")
                    || m.contains("PodSandbox")
            }) || call.target_container_id.is_some()
                || call
                    .request
                    .as_ref()
                    .and_then(|r| r.get("cmd").or_else(|| r.get("container_id")))
                    .is_some();
            if !looks_like_cri {
                continue;
            }
            let conn = conn_by_id.get(call.connection_id.as_str()).copied();
            let srv_sock_hex = conn.and_then(|c| c.server_socket).map(norm_hex);
            let local_ep = conn.and_then(|c| c.candidate_paths.first().cloned());
            let req_present =
                call.request.is_some() && !call.reasons.iter().any(|r| r == "request_missing");
            let cmd: Vec<String> = call
                .request
                .as_ref()
                .and_then(|r| r.get("cmd"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let cid = call.target_container_id.clone().or_else(|| {
                call.request
                    .as_ref()
                    .and_then(|r| r.get("container_id"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
            let sandbox_id = call
                .request
                .as_ref()
                .and_then(|r| r.get("pod_sandbox_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let (mut target_puid, mut target_pname) =
                resolve_target_pod_ref(call.target_pod.as_deref(), pod_by_uid);
            if target_puid.is_none() {
                if let Some((u, nm)) = resolve_pod_from_cid(cid.as_deref()) {
                    target_puid = u;
                    if target_pname.is_none() {
                        target_pname = nm;
                    }
                }
            }
            let exit_code = call.exit_code.map(|v| v as i64);
            let exit_wire_present = call
                .response
                .as_ref()
                .and_then(|r| r.get("exit_code"))
                .is_some();
            let call_basis = serde_json::to_value(call).unwrap_or_else(|_| json!({}));

            let srv_norm = norm_sock_str(srv_sock_hex.as_deref());
            let dup = unified_wires.iter_mut().find(|w| {
                srv_norm.is_some()
                    && norm_sock_str(w.sock_address.as_deref()) == srv_norm
                    && call.stream_id > 0
                    && w.stream_id == Some(call.stream_id)
            });
            if let Some(existing) = dup {
                if !existing.session_ids.contains(&call.id) {
                    existing.session_ids.push(call.id.clone());
                }
                existing.control_conn_id = Some(call.connection_id.clone());
                if !req_present {
                    existing.request_present = false;
                }
                if existing.cmd.is_empty() && !cmd.is_empty() {
                    existing.cmd = cmd;
                }
                if existing.container_id.is_none() {
                    existing.container_id = cid;
                }
                if existing.target_pod_uid.is_none() {
                    existing.target_pod_uid = target_puid;
                }
                if existing.target_pod_name.is_none() {
                    existing.target_pod_name = target_pname;
                }
                if !existing.exit_code_wire_present && exit_wire_present {
                    existing.exit_code_wire_present = true;
                    existing.exit_code = exit_code;
                }
                if existing.local_endpoint.is_none() {
                    existing.local_endpoint = local_ep;
                }
                existing.basis = call_basis;
            } else {
                unified_wires.push(UnifiedCriWire {
                    session_ids: vec![call.id.clone()],
                    pod_uid: None,
                    pod_name: None,
                    host_pid: None,
                    comm: None,
                    fd: None,
                    sock_address: srv_sock_hex,
                    local_endpoint: local_ep,
                    stream_id: Some(call.stream_id),
                    control_conn_id: Some(call.connection_id.clone()),
                    request_present: req_present,
                    method: call.method.clone(),
                    container_id: cid,
                    pod_sandbox_id: sandbox_id,
                    target_pod_uid: target_puid,
                    target_pod_name: target_pname,
                    cmd,
                    exit_code,
                    exit_code_wire_present: exit_wire_present,
                    basis: call_basis,
                });
            }
        }
    }

    let sock_by_norm_addr: HashMap<String, &KernelSocketRecord> = kernel_network
        .map(|net| {
            net.sockets
                .iter()
                .filter_map(|s| norm_sock_str(Some(&s.sock_address)).map(|k| (k, s)))
                .collect()
        })
        .unwrap_or_default();

    // Find all non-daemon processes holding an open CRI runtime socket FD,
    // plus lookup from `(host_pid, fd)` -> `sock_address` for server transport sockets.
    let mut fd_holders: Vec<CriFdHolder> = Vec::new();
    let mut fd_holders_by_norm_sock: HashMap<String, Vec<CriFdHolder>> = HashMap::new();
    let mut sock_by_pid_fd: HashMap<(i64, i64), String> = HashMap::new();
    let mut seen_fd_holders: HashSet<(i64, i64)> = HashSet::new();
    let mut consider_fd = |pid: i64, fd: i64, path: &str, sk_addr: Option<&str>| {
        if let Some(sk) = sk_addr.filter(|s| !s.is_empty()) {
            sock_by_pid_fd
                .entry((pid, fd))
                .or_insert_with(|| sk.to_string());
        }
        if !seen_fd_holders.insert((pid, fd)) {
            return;
        }
        let Some(pr) = proc_by_pid.get(&pid) else {
            return;
        };
        if is_cri_daemon_comm(&pr.comm) {
            return;
        }
        let sk_norm = norm_sock_str(sk_addr);
        let peer_path = sk_norm
            .as_deref()
            .and_then(|sa| sock_by_norm_addr.get(sa).copied())
            .and_then(|s| norm_sock_str(s.peer_sk_address.as_deref()))
            .and_then(|pa| sock_by_norm_addr.get(&pa).copied())
            .and_then(|ps| ps.unix_path.as_deref());
        let matched_path = if is_cri_socket_path(Some(path)) {
            Some(path.to_string())
        } else {
            peer_path
                .filter(|pp| is_cri_socket_path(Some(pp)))
                .map(|pp| pp.to_string())
        };
        let holder = CriFdHolder {
            host_pid: pid,
            comm: pr.comm.clone(),
            pod_uid: pr.pod_uid.clone(),
            pod_name: pr.pod_name.clone(),
            fd,
            path: matched_path.clone().unwrap_or_else(|| path.to_string()),
            sock_norm: sk_norm.clone(),
        };
        if let Some(sn) = sk_norm {
            fd_holders_by_norm_sock
                .entry(sn)
                .or_default()
                .push(holder.clone());
        }
        if matched_path.is_some() {
            fd_holders.push(holder);
        }
    };
    for kf in kernel_fds {
        consider_fd(kf.host_pid, kf.fd, &kf.path, kf.sk_address.as_deref());
    }
    if let Ok(mut s) =
        tx.prepare("SELECT host_pid, fd, COALESCE(path, ''), sk_address FROM kernel_fds")
    {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                consider_fd(
                    r.get::<_, i64>(0).unwrap_or(0),
                    r.get::<_, i64>(1).unwrap_or(0),
                    &r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, Option<String>>(3).unwrap_or(None).as_deref(),
                );
            }
        }
    }

    let mut mount_exposed_pods: Vec<(String, Option<String>, i64, String, String)> = Vec::new();
    for kp in kernel_processes {
        let Some(uid) = normalize_pod_uid(kp.pod_uid.as_deref()) else {
            continue;
        };
        if let Some(hm) = kp
            .host_mounts
            .iter()
            .find(|m| m.exposure_kind == "runtime_socket")
        {
            mount_exposed_pods.push((
                uid.clone(),
                pod_by_uid.get(&uid).and_then(|p| p.pod_name.clone()),
                kp.host_pid,
                kp.comm.clone(),
                format!("{} <- {}", hm.mountpoint, hm.source_path),
            ));
        }
    }
    if mount_exposed_pods.is_empty() {
        if let Ok(mut s) = tx.prepare(
            "SELECT pod_uid, pod_name, host_pid, comm, path FROM container_drift_files
             WHERE drift_kind = 'host_socket_mount' AND pod_uid IS NOT NULL",
        ) {
            if let Ok(mut rows) = s.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    if let Some(uid) = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref())
                    {
                        mount_exposed_pods.push((
                            uid,
                            r.get(1)?,
                            r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                            r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                        ));
                    }
                }
            }
        }
    }

    let shim_children: Vec<&ProcessRecord> = kernel_processes
        .iter()
        .filter(|kp| kp.is_shim_exec_child)
        .collect();

    let inspect_tty_or_pipe = |shim_pid: Option<i64>, tgt_uid: Option<&str>| -> Value {
        let mut pipe_fds: Vec<String> = Vec::new();
        if let Some(spid) = shim_pid {
            for kf in kernel_fds.iter().filter(|f| f.host_pid == spid) {
                if kf.path.starts_with("pipe:")
                    || kf.path.contains("/dev/pts/")
                    || kf.path.contains("tty")
                {
                    pipe_fds.push(format!("fd={} {}", kf.fd, format_fd_path_hint(&kf.path)));
                }
            }
        }
        let mut tty_bufs: Vec<String> = Vec::new();
        if let Ok(mut s) = tx.prepare(
            "SELECT tty_name, pgrp_pid, pod_uid, COALESCE(read_buf_utf8, '') || COALESCE(flip_active_utf8, '')
             FROM kernel_tty_buffers",
        ) {
            if let Ok(mut rows) = s.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tname: String = r.get(0).unwrap_or_default();
                    let pgrp: Option<i64> = r.get(1).unwrap_or(None);
                    let puid = normalize_pod_uid(
                        r.get::<_, Option<String>>(2).unwrap_or(None).as_deref(),
                    );
                    let prev: String = r.get(3).unwrap_or_default();
                    if (shim_pid.is_some() && pgrp == shim_pid)
                        || (tgt_uid.is_some() && puid.as_deref() == tgt_uid)
                    {
                        tty_bufs.push(format!("{} {}", tname, clean_preview(&prev, 80)));
                    }
                }
            }
        }
        if pipe_fds.is_empty() && tty_bufs.is_empty() {
            json!("unobserved")
        } else {
            json!({
                "pipe_or_tty_fds": pipe_fds,
                "tty_buffers": tty_bufs,
            })
        }
    };

    let build_execution_lineage = |root_shim: &ProcessRecord,
                                   tgt_puid: Option<&str>|
     -> (Vec<Value>, HashSet<i64>, Option<&DriftRowBrief>) {
        let mut lineage_procs: Vec<&ProcessRecord> = vec![root_shim];
        let mut visited: HashSet<i64> = HashSet::from([root_shim.host_pid]);
        let mut queue: VecDeque<&ProcessRecord> = VecDeque::from([root_shim]);
        while let Some(parent) = queue.pop_front() {
            for kp in kernel_processes {
                if kp.ppid != parent.host_pid || visited.contains(&kp.host_pid) {
                    continue;
                }
                let container_ok =
                    match (parent.container_id.as_deref(), kp.container_id.as_deref()) {
                        (Some(a), Some(b)) => container_ids_compatible(a, b),
                        _ => {
                            let par_u = normalize_pod_uid(parent.pod_uid.as_deref());
                            let ch_u = normalize_pod_uid(kp.pod_uid.as_deref());
                            ch_u.is_some() && (ch_u == par_u || ch_u.as_deref() == tgt_puid)
                        }
                    };
                if !container_ok {
                    continue;
                }
                if parent.starttime_ticks > 0
                    && kp.starttime_ticks > 0
                    && kp.starttime_ticks < parent.starttime_ticks
                {
                    continue;
                }
                visited.insert(kp.host_pid);
                lineage_procs.push(kp);
                queue.push_back(kp);
            }
        }

        let mut steps = Vec::new();
        let mut primary_memfd_drift: Option<&DriftRowBrief> = None;
        for kp in &lineage_procs {
            let tid = proc_by_pid
                .get(&kp.host_pid)
                .and_then(|p| p.target_id.as_deref());
            let norm_kp_exe = kp.exe_path.as_deref().map(norm_exec_path);
            let memfd_drift = drift_rows.iter().find(|d| {
                (d.drift_kind == "memfd_fileless" || d.path.contains("memfd:"))
                    && (d.host_pid == Some(kp.host_pid)
                        || (d.pod_uid.as_deref() == tgt_puid
                            && norm_kp_exe.is_some_and(|e| norm_exec_path(&d.path) == e)))
            });
            if memfd_drift.is_some() && primary_memfd_drift.is_none() {
                primary_memfd_drift = memfd_drift;
            }
            let is_memfd = kp.exe_path.as_deref().is_some_and(|e| e.contains("memfd:"))
                || memfd_drift.is_some();
            let role = if kp.host_pid == root_shim.host_pid {
                "shim_exec_child"
            } else if is_memfd {
                "memfd_descendant"
            } else {
                "descendant_process"
            };
            let (eff_argv, argv_src) = effective_argv(kp, stack_argv_by_pid);
            steps.push(json!({
                "role": role,
                "host_pid": kp.host_pid,
                "ppid": kp.ppid,
                "comm": kp.comm,
                "exe_path": kp.exe_path,
                "argv": eff_argv,
                "argv_source": argv_src,
                "container_id": kp.container_id,
                "target_id": tid,
                "runtime_kind": tid.and_then(|t| runtime_kind_by_tid.get(t)).cloned(),
                "goroutine_count": tid.and_then(|t| goroutine_count_by_tid.get(t)).copied().unwrap_or(0),
                "code_unit_count": tid.and_then(|t| code_unit_count_by_tid.get(t)).copied().unwrap_or(0),
                "memfd_drift": memfd_drift.map(|d| json!({
                    "drift_id": d.drift_id,
                    "path": d.path,
                    "file_id": d.file_id,
                    "inode_address": d.inode_address,
                    "size_bytes": d.size_bytes,
                    "recovered_bytes": d.recovered_bytes,
                    "sha256": d.sha256,
                    "reconstructed_unit_count": d.reconstructed_unit_count,
                    "elf_classification": d.elf_classification,
                    "byte_and_code_coverage": d.basis.get("byte_and_code_coverage"),
                })),
            }));
        }
        (steps, visited, primary_memfd_drift)
    };

    let build_file_impact_attribution = |tgt_puid: Option<&str>,
                                         lineage_pids: &HashSet<i64>|
     -> (Vec<Value>, Vec<String>) {
        let Some(uid) = tgt_puid else {
            return (Vec::new(), Vec::new());
        };
        #[derive(Clone)]
        struct ImpactedFileCandidate {
            path: String,
            norm_path: String,
            inode_address: Option<String>,
            size_bytes: Option<i64>,
            recovered_bytes: Option<i64>,
            sha256: Option<String>,
            drift_id: Option<String>,
            file_id: Option<String>,
        }
        let mut by_norm_path: BTreeMap<String, ImpactedFileCandidate> = BTreeMap::new();
        for d in &drift_rows {
            if d.pod_uid.as_deref() != Some(uid)
                || d.drift_kind == "memfd_fileless"
                || d.drift_kind == "host_socket_mount"
                || d.path.contains("memfd:")
                || is_cri_socket_path(Some(&d.path))
            {
                continue;
            }
            let np = norm_exec_path(&d.path).to_string();
            by_norm_path
                .entry(np.clone())
                .or_insert_with(|| ImpactedFileCandidate {
                    path: d.path.clone(),
                    norm_path: np,
                    inode_address: d.inode_address.clone(),
                    size_bytes: d.size_bytes,
                    recovered_bytes: d.recovered_bytes,
                    sha256: d.sha256.clone(),
                    drift_id: Some(d.drift_id.clone()),
                    file_id: d.file_id.clone(),
                });
        }
        for &pid in lineage_pids {
            if let Some(fds) = open_fd_paths_by_pid.get(&pid) {
                for (_, p, ino) in fds {
                    if is_pseudo_fs_path(p)
                        || p.starts_with("pipe:")
                        || p.starts_with("socket:")
                        || p.starts_with("anon_inode:")
                        || p.contains("memfd:")
                        || is_cri_socket_path(Some(p))
                    {
                        continue;
                    }
                    let np = norm_exec_path(p).to_string();
                    by_norm_path
                        .entry(np.clone())
                        .or_insert_with(|| ImpactedFileCandidate {
                            path: p.clone(),
                            norm_path: np,
                            inode_address: ino.clone(),
                            size_bytes: None,
                            recovered_bytes: None,
                            sha256: None,
                            drift_id: None,
                            file_id: None,
                        });
                }
            }
        }

        let lineage_tids: Vec<(i64, &str)> = lineage_pids
            .iter()
            .filter_map(|pid| {
                proc_by_pid
                    .get(pid)
                    .and_then(|p| p.target_id.as_deref())
                    .map(|tid| (*pid, tid))
            })
            .collect();

        let mut out = Vec::new();
        let mut summary_artifacts = Vec::new();
        for cand in by_norm_path.into_values() {
            let mut open_ev: Vec<Value> = Vec::new();
            for &pid in lineage_pids {
                if let Some(fds) = open_fd_paths_by_pid.get(&pid) {
                    for (fd, fp, _) in fds {
                        if norm_exec_path(fp) == cand.norm_path {
                            open_ev.push(json!({"kind": "open_fd", "host_pid": pid, "fd": fd}));
                        }
                    }
                }
                if let Some(inf) = inflight_paths_by_pid.get(&pid) {
                    for (fd, fp, sc) in inf {
                        if norm_exec_path(fp) == cand.norm_path {
                            open_ev.push(json!({"kind": "inflight_syscall", "host_pid": pid, "fd": fd, "syscall": sc}));
                        }
                    }
                }
            }
            let mut rt_ev: Vec<Value> = Vec::new();
            if open_ev.is_empty() {
                for &(pid, tid) in &lineage_tids {
                    if let Some(rps) = runtime_paths_by_tid.get(tid) {
                        for (rp, rkind) in rps {
                            if norm_exec_path(rp) == cand.norm_path {
                                rt_ev.push(
                                    json!({"kind": rkind, "host_pid": pid, "target_id": tid}),
                                );
                            }
                        }
                    }
                }
            }
            let (tier, actor_proven, basis_ev) = if !open_ev.is_empty() {
                ("open_fd_or_inflight_syscall", true, open_ev)
            } else if !rt_ev.is_empty() {
                ("closed_fd_runtime_object_ref", true, rt_ev)
            } else {
                ("co_located_in_pod_actor_unproven", false, Vec::new())
            };
            summary_artifacts.push(format!(
                "[{}] {} (actor_proven={})",
                tier, cand.path, actor_proven
            ));
            out.push(json!({
                "path": cand.path,
                "tier": tier,
                "actor_proven": actor_proven,
                "drift_id": cand.drift_id,
                "file_id": cand.file_id,
                "inode_address": cand.inode_address,
                "size_bytes": cand.size_bytes,
                "recovered_bytes": cand.recovered_bytes,
                "sha256": cand.sha256,
                "evidence": basis_ev,
            }));
        }
        (out, summary_artifacts)
    };

    let build_post_exit_residuals = |tgt_puid: Option<&str>| -> Value {
        let Some(uid) = tgt_puid else {
            return json!("unobserved");
        };
        let dead_tasks = dead_tasks_by_pod.get(uid).cloned().unwrap_or_default();
        let memfd_res: Vec<Value> = drift_rows
            .iter()
            .filter(|d| {
                d.pod_uid.as_deref() == Some(uid)
                    && (d.drift_kind == "memfd_fileless" || d.path.contains("memfd:"))
            })
            .map(|d| {
                json!({
                    "drift_id": d.drift_id,
                    "path": d.path,
                    "inode_address": d.inode_address,
                    "size_bytes": d.size_bytes,
                    "recovered_bytes": d.recovered_bytes,
                    "sha256": d.sha256,
                    "reconstructed_unit_count": d.reconstructed_unit_count,
                })
            })
            .collect();
        if dead_tasks.is_empty() && memfd_res.is_empty() {
            json!("unobserved")
        } else {
            json!({
                "live_lineage_proven": false,
                "slab_dead_tasks": dead_tasks,
                "memfd_dcache_residuals": memfd_res,
            })
        }
    };

    let mut used_heap_idxs: HashSet<usize> = HashSet::new();
    let mut used_shim_pids: HashSet<i64> = HashSet::new();

    for wire in &unified_wires {
        // Strict Go heap corroboration: container_id compatible AND cmd identical AND unambiguous
        let mut heap_corroboration_status = "unobserved";
        let heap_row: Option<&CriSessRow> = if wire.request_present && !wire.cmd.is_empty() {
            if let Some(ref wcid) = wire.container_id {
                let heap_matches: Vec<(usize, &CriSessRow)> = cri_rows
                    .iter()
                    .enumerate()
                    .filter(|(idx, r)| {
                        !used_heap_idxs.contains(idx)
                            && r.source_kind == "go_cri_object"
                            && r.container_id
                                .as_deref()
                                .is_some_and(|hcid| container_ids_compatible(wcid, hcid))
                            && r.cmd == wire.cmd
                    })
                    .collect();
                if heap_matches.len() == 1 {
                    let (idx, h) = heap_matches[0];
                    used_heap_idxs.insert(idx);
                    heap_corroboration_status = "exact_container_and_cmd";
                    Some(h)
                } else if heap_matches.len() > 1 {
                    heap_corroboration_status = "ambiguous_multiple_heap_objects";
                    None
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let target_puid = wire
            .target_pod_uid
            .as_deref()
            .or_else(|| heap_row.and_then(|h| h.target_pod_uid.as_deref()));
        let target_pod = target_puid.and_then(|u| pod_by_uid.get(u));

        // Strict sender resolution via bidirectional peer ownership; zero FD fallback promotion
        let wire_norm = norm_sock_str(wire.sock_address.as_deref());
        let mut peer_candidates: BTreeMap<i64, CriFdHolder> = BTreeMap::new();
        if wire.request_present {
            // 1) Bidirectional holders recorded directly in ControlConnection
            if let Some(conn) = wire
                .control_conn_id
                .as_deref()
                .and_then(|id| conn_by_id.get(id).copied())
                .or_else(|| {
                    wire_norm.as_deref().and_then(|wn| {
                        conn_by_id
                            .values()
                            .copied()
                            .find(|c| c.server_socket.map(norm_hex).as_deref() == Some(wn))
                    })
                })
            {
                if let Some(srv_sock) = conn.server_socket {
                    for h in &conn.holders {
                        if h.socket == srv_sock || is_cri_daemon_comm(&h.comm) {
                            continue;
                        }
                        let bidir_ok = if conn.endpoints.is_empty() {
                            h.caller_role != "daemon"
                        } else {
                            let e_cli_ok = conn
                                .endpoints
                                .iter()
                                .any(|e| e.socket == h.socket && e.peer == Some(srv_sock));
                            let e_srv_ok = conn
                                .endpoints
                                .iter()
                                .any(|e| e.socket == srv_sock && e.peer == Some(h.socket));
                            e_cli_ok && e_srv_ok
                        };
                        if bidir_ok {
                            let pr = proc_by_pid.get(&h.host_pid);
                            let puid = normalize_pod_uid(h.pod_uid.as_deref())
                                .or_else(|| pr.and_then(|p| p.pod_uid.clone()));
                            let pname = h
                                .pod_name
                                .clone()
                                .or_else(|| pr.and_then(|p| p.pod_name.clone()));
                            peer_candidates.entry(h.host_pid).or_insert(CriFdHolder {
                                host_pid: h.host_pid,
                                comm: h.comm.clone(),
                                pod_uid: puid,
                                pod_name: pname,
                                fd: h.fds.first().copied().unwrap_or(-1),
                                path: conn
                                    .candidate_paths
                                    .first()
                                    .cloned()
                                    .or_else(|| wire.local_endpoint.clone())
                                    .unwrap_or_default(),
                                sock_norm: Some(norm_hex(h.socket)),
                            });
                        }
                    }
                }
            }
            // 2) Kernel AF_UNIX bidirectional socket pair + shared-FD owners
            if let Some(wn) = wire_norm.as_deref() {
                if let Some(&srv) = sock_by_norm_addr.get(wn) {
                    if let Some(cli_norm) = norm_sock_str(srv.peer_sk_address.as_deref()) {
                        if let Some(&cli) = sock_by_norm_addr.get(&cli_norm) {
                            let peer_back_ok = norm_sock_str(cli.peer_sk_address.as_deref())
                                .as_deref()
                                == Some(wn);
                            if peer_back_ok {
                                let ep_path = cli
                                    .unix_path
                                    .clone()
                                    .or_else(|| srv.unix_path.clone())
                                    .or_else(|| wire.local_endpoint.clone())
                                    .unwrap_or_default();
                                for &pid in &cli.owner_pids {
                                    let Some(pr) = proc_by_pid.get(&pid) else {
                                        continue;
                                    };
                                    if is_cri_daemon_comm(&pr.comm) {
                                        continue;
                                    }
                                    let fd = fd_by_pid_sock
                                        .get(&(pid, cli.sock_address.clone()))
                                        .copied()
                                        .unwrap_or(-1);
                                    peer_candidates.entry(pid).or_insert_with(|| CriFdHolder {
                                        host_pid: pid,
                                        comm: pr.comm.clone(),
                                        pod_uid: pr.pod_uid.clone(),
                                        pod_name: pr.pod_name.clone(),
                                        fd,
                                        path: ep_path.clone(),
                                        sock_norm: Some(cli_norm.clone()),
                                    });
                                }
                                if let Some(fds) = fd_holders_by_norm_sock.get(&cli_norm) {
                                    for h in fds {
                                        peer_candidates
                                            .entry(h.host_pid)
                                            .or_insert_with(|| h.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // 3) Direct client-side wire capture where kernel recorded non-daemon sender directly
            if peer_candidates.is_empty() {
                if let Some(pid) = wire.host_pid {
                    if let Some(pr) = proc_by_pid.get(&pid) {
                        if !is_cri_daemon_comm(&pr.comm) {
                            peer_candidates.insert(
                                pid,
                                CriFdHolder {
                                    host_pid: pid,
                                    comm: pr.comm.clone(),
                                    pod_uid: pr.pod_uid.clone(),
                                    pod_name: pr.pod_name.clone(),
                                    fd: wire.fd.unwrap_or(-1),
                                    path: wire.local_endpoint.clone().unwrap_or_default(),
                                    sock_norm: wire_norm.clone(),
                                },
                            );
                        }
                    }
                }
            }
        }

        let (
            caller_scope,
            src_pod_uid,
            src_pod_name,
            src_pod_state,
            src_pid,
            src_comm,
            src_fd,
            src_ep,
            src_basis_extra,
        ) = if !wire.request_present {
            (
                "request_consumed_or_unavailable",
                None,
                None,
                Some("REQUEST_CONSUMED_OR_UNAVAILABLE".to_string()),
                None,
                None,
                None,
                wire.local_endpoint.clone(),
                json!({
                    "attribution": "request_consumed_or_unavailable",
                    "reason": "cri_request_bytes_already_consumed_or_missing",
                }),
            )
        } else if peer_candidates.len() == 1 {
            let c = peer_candidates.into_values().next().unwrap();
            let scope = if c.pod_uid.is_some() {
                "pod_mount_verified"
            } else {
                "host_cli"
            };
            let sp_state = c
                .pod_uid
                .as_deref()
                .and_then(|u| pod_by_uid.get(u))
                .map(|p| p.state.clone())
                .or_else(|| Some("HOST_PROCESS".to_string()));
            (
                scope,
                c.pod_uid,
                c.pod_name,
                sp_state,
                Some(c.host_pid),
                Some(c.comm),
                (c.fd >= 0).then_some(c.fd),
                Some(c.path),
                json!({ "attribution": "wire_socket_peer_owner" }),
            )
        } else if peer_candidates.len() > 1 {
            let cand_json: Vec<Value> = peer_candidates
                .values()
                .map(|c| {
                    json!({
                        "host_pid": c.host_pid,
                        "comm": c.comm,
                        "pod_uid": c.pod_uid,
                        "pod_name": c.pod_name,
                        "fd": (c.fd >= 0).then_some(c.fd),
                        "sock": c.sock_norm,
                    })
                })
                .collect();
            (
                "sender_ambiguous",
                None,
                None,
                Some("SENDER_AMBIGUOUS".to_string()),
                None,
                None,
                None,
                wire.local_endpoint.clone(),
                json!({
                    "attribution": "sender_ambiguous",
                    "reason": "shared_fd_multiple_peer_holders",
                    "candidate_holders": cand_json,
                }),
            )
        } else if !fd_holders.is_empty() || !mount_exposed_pods.is_empty() {
            let fd_cand_json: Vec<Value> = fd_holders
                .iter()
                .map(|c| {
                    json!({
                        "host_pid": c.host_pid,
                        "comm": c.comm,
                        "pod_uid": c.pod_uid,
                        "pod_name": c.pod_name,
                        "fd": c.fd,
                        "path": c.path,
                    })
                })
                .collect();
            let mount_json: Vec<Value> = mount_exposed_pods
                .iter()
                .map(|(u, n, pid, cm, p)| {
                    json!({
                        "pod_uid": u,
                        "pod_name": n,
                        "host_pid": pid,
                        "comm": cm,
                        "mount": p,
                    })
                })
                .collect();
            (
                "sender_ambiguous",
                None,
                None,
                Some("SENDER_AMBIGUOUS".to_string()),
                None,
                None,
                None,
                wire.local_endpoint.clone(),
                json!({
                    "attribution": "sender_ambiguous",
                    "reason": "peer_closed_unlinked_fd_candidates",
                    "fd_holder_candidates": fd_cand_json,
                    "mount_exposed_pod_candidates": mount_json,
                }),
            )
        } else {
            (
                "daemon_side_only",
                None,
                None,
                Some("DAEMON_OR_UNRESOLVED_CALLER".to_string()),
                wire.host_pid,
                wire.comm.clone(),
                wire.fd,
                wire.local_endpoint.clone(),
                json!({
                    "attribution": "daemon_side_only",
                    "reason": "no_client_peer_or_fd_holder_observed",
                }),
            )
        };

        // Strict shim child match: compatible container/pod + exact argv/exe + unique match
        let mut shim_match_status = "unobserved";
        let matched_shim: Option<&ProcessRecord> = if wire.request_present && !wire.cmd.is_empty() {
            let shim_cands: Vec<&ProcessRecord> = shim_children
                .iter()
                .copied()
                .filter(|s| {
                    if used_shim_pids.contains(&s.host_pid) {
                        return false;
                    }
                    let cid_or_pod_ok =
                        match (wire.container_id.as_deref(), s.container_id.as_deref()) {
                            (Some(wc), Some(sc)) => container_ids_compatible(wc, sc),
                            _ => {
                                target_puid.is_some()
                                    && normalize_pod_uid(s.pod_uid.as_deref()).as_deref()
                                        == target_puid
                            }
                        };
                    let (eff_argv, _) = effective_argv(s, stack_argv_by_pid);
                    cid_or_pod_ok
                        && cmd_matches_exec_basis(&wire.cmd, eff_argv, s.exe_path.as_deref())
                            .is_some()
                })
                .collect();
            if shim_cands.len() == 1 {
                let s = shim_cands[0];
                used_shim_pids.insert(s.host_pid);
                shim_match_status = "unique_exact_match";
                Some(s)
            } else if shim_cands.len() > 1 {
                shim_match_status = "ambiguous_concurrent_exec";
                None
            } else {
                None
            }
        } else {
            None
        };

        let (execution_lineage, lineage_pids, memfd_drift) = if let Some(s) = matched_shim {
            build_execution_lineage(s, target_puid)
        } else {
            (Vec::new(), HashSet::new(), None)
        };
        let post_exit_residuals = if matched_shim.is_none() && wire.request_present {
            build_post_exit_residuals(target_puid)
        } else {
            json!("unobserved")
        };
        let (file_impact_attribution, mut data_artifacts_vec) =
            build_file_impact_attribution(target_puid, &lineage_pids);
        if data_artifacts_vec.is_empty() {
            data_artifacts_vec = wire.session_ids.clone();
        }

        let method_name = wire
            .method
            .as_deref()
            .or_else(|| heap_row.and_then(|h| h.method.as_deref()))
            .unwrap_or("CRI_RPC");
        let is_exec = method_name.to_ascii_lowercase().contains("exec")
            || !wire.cmd.is_empty()
            || matched_shim.is_some();
        let chain_kind = if is_exec {
            "cri_exec_chain"
        } else {
            "cri_control_chain"
        };

        let v_heap = if let Some(h) = heap_row {
            json!({
                "corroboration": heap_corroboration_status,
                "session_id": h.session_id,
                "method": h.method,
                "cmd": h.cmd,
                "container_id": h.container_id,
                "exit_code": h.exit_code,
            })
        } else if heap_corroboration_status == "ambiguous_multiple_heap_objects" {
            json!({ "corroboration": heap_corroboration_status })
        } else {
            json!("unobserved")
        };
        let v_shim = if let Some(s) = matched_shim {
            let (eff_argv, argv_src) = effective_argv(s, stack_argv_by_pid);
            let match_basis = cmd_matches_exec_basis(&wire.cmd, eff_argv, s.exe_path.as_deref());
            json!({
                "match_status": shim_match_status,
                "match_basis": match_basis,
                "host_pid": s.host_pid,
                "comm": s.comm,
                "parent_comm": s.parent_comm,
                "exe_path": s.exe_path,
                "argv": eff_argv,
                "argv_source": argv_src,
                "delta_ticks_after_sandbox": s.delta_ticks_after_sandbox,
            })
        } else if shim_match_status == "ambiguous_concurrent_exec" {
            json!({ "match_status": shim_match_status })
        } else {
            json!("unobserved")
        };
        let v_tty = inspect_tty_or_pipe(matched_shim.map(|s| s.host_pid), target_puid);

        *chain_seq += 1;
        let cmd_str = if wire.cmd.is_empty() {
            "-".to_string()
        } else {
            wire.cmd.join(" ")
        };
        let lineage_note = if let Some(md) = memfd_drift {
            format!(" memfd_child={}({})", md.path, md.host_pid.unwrap_or(0))
        } else {
            String::new()
        };
        let summary = format!(
            "CRI {} caller_scope={} pod={} container={} cmd=[{}] exit_wire_present={}{}",
            method_name,
            caller_scope,
            wire.target_pod_name
                .as_deref()
                .or_else(|| target_pod.and_then(|p| p.pod_name.as_deref()))
                .unwrap_or("-"),
            wire.container_id.as_deref().unwrap_or("-"),
            cmd_str,
            wire.exit_code_wire_present,
            lineage_note,
        );
        let dst_pid = matched_shim.map(|s| s.host_pid).or(wire.host_pid);
        let dst_comm = matched_shim
            .map(|s| s.comm.clone())
            .or_else(|| wire.comm.clone());
        let src_actor = src_pod_uid
            .as_deref()
            .and_then(|u| actor_by_pod.get(u))
            .cloned();
        let dst_actor = target_puid.and_then(|u| actor_by_pod.get(u)).cloned();
        let confidence = if !wire.request_present
            || caller_scope == "sender_ambiguous"
            || caller_scope == "daemon_side_only"
        {
            "LOW"
        } else if (caller_scope == "pod_mount_verified" || caller_scope == "host_cli")
            && matched_shim.is_some()
        {
            "HIGH"
        } else {
            "MEDIUM"
        };

        let basis = json!({
            "evidence_kind": "cri_wire_confirmed",
            "verdict_tier": "wire_confirmed",
            "caller_scope": caller_scope,
            "attribution_detail": src_basis_extra,
            "request_present": wire.request_present,
            "cri_method": method_name,
            "stream_id": wire.stream_id,
            "container_id": wire.container_id,
            "pod_sandbox_id": wire.pod_sandbox_id,
            "exit_code_wire_present": wire.exit_code_wire_present,
            "exit_code": if wire.exit_code_wire_present { wire.exit_code } else { None },
            "command_verification": {
                "cri_wire_skb": wire.basis,
                "daemon_go_heap": v_heap,
                "shim_child_argv": v_shim,
                "tty_or_pipe": v_tty,
            },
            "execution_lineage": execution_lineage,
            "post_exit_residuals": post_exit_residuals,
            "file_impact_attribution": file_impact_attribution,
        });
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            chain_kind,
            node_name,
            src_pod_uid,
            src_pod_name,
            src_pod_state,
            src_pid,
            src_comm,
            src_actor,
            src_fd,
            src_ep,
            Option::<String>::None,
            Some(node_name),
            target_puid,
            wire.target_pod_name
                .as_deref()
                .or_else(|| target_pod.and_then(|p| p.pod_name.as_deref())),
            target_pod
                .map(|p| p.state.as_str())
                .unwrap_or("CONTAINER_OR_DAEMON"),
            dst_pid,
            dst_comm,
            dst_actor,
            Option::<i64>::None,
            wire.container_id
                .as_deref()
                .or(wire.pod_sandbox_id.as_deref()),
            serde_json::to_string(&data_artifacts_vec)?,
            serde_json::to_string(&wire.session_ids)?,
            Some(summary),
            confidence,
            basis.to_string(),
        ])?;
    }

    // Remaining unmatched Go heap / server-runtime CRI objects:
    // Enforce 3-tier separation and distinguish `server_runtime_inferred` from wire-confirmed `HIGH`.
    for (idx, h) in cri_rows.iter().enumerate() {
        if h.source_kind != "go_cri_object" || used_heap_idxs.contains(&idx) {
            continue;
        }
        let target_puid = h.target_pod_uid.as_deref();
        let target_pod = target_puid.and_then(|u| pod_by_uid.get(u));
        let method_name = h.method.as_deref().unwrap_or("CRI_HEAP_OBJ");
        let is_exec = method_name.to_ascii_lowercase().contains("exec") || !h.cmd.is_empty();
        let record_role = h
            .basis
            .get("record_role")
            .and_then(Value::as_str)
            .unwrap_or("heap_cri_object");
        let request_liveness = h
            .basis
            .get("request_liveness")
            .and_then(Value::as_str)
            .unwrap_or("heap_allocated_no_active_handler");
        let active_streams_verified = h
            .basis
            .get("active_streams_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let is_active_server = record_role == "active_server_execsync"
            && matches!(
                request_liveness,
                "gc_stackmap_and_mspan_verified" | "request_reclaimed_exec_options_only"
            );
        let is_client_kubelet = record_role == "active_client_execsync"
            && h.pod_uid.is_none()
            && h.comm.as_deref().is_some_and(|c| {
                let base = c.rsplit('/').next().unwrap_or(c).to_ascii_lowercase();
                matches!(
                    base.as_str(),
                    "kubelet" | "k3s" | "k3s-server" | "k3s-agent"
                )
            });

        if is_client_kubelet {
            let (file_impact_attribution, mut data_artifacts_vec) =
                build_file_impact_attribution(target_puid, &HashSet::new());
            if data_artifacts_vec.is_empty() {
                data_artifacts_vec.push(h.session_id.clone());
            }
            *chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                "cri_exec_chain",
                node_name,
                Option::<String>::None,
                Some("host:kubelet"),
                Some("HOST_KUBELET"),
                h.host_pid,
                h.comm.as_deref(),
                Option::<String>::None,
                h.fd,
                h.local_endpoint.as_deref(),
                Option::<String>::None,
                Some(node_name),
                target_puid,
                h.target_pod_name
                    .as_deref()
                    .or_else(|| target_pod.and_then(|p| p.pod_name.as_deref())),
                target_pod
                    .map(|p| p.state.as_str())
                    .unwrap_or("CONTAINER_OR_DAEMON"),
                Option::<i64>::None,
                Option::<String>::None,
                target_puid.and_then(|u| actor_by_pod.get(u)),
                Option::<i64>::None,
                h.container_id.as_deref().or(h.pod_sandbox_id.as_deref()),
                serde_json::to_string(&data_artifacts_vec)?,
                serde_json::to_string(&vec![&h.session_id])?,
                Some(format!(
                    "CRI ExecSync [tier2:host_kubelet_control; server_runtime_inferred] caller=kubelet pod={} container={} cmd=[{}]",
                    h.target_pod_name
                        .as_deref()
                        .or_else(|| target_pod.and_then(|p| p.pod_name.as_deref()))
                        .unwrap_or("-"),
                    h.container_id.as_deref().unwrap_or("-"),
                    h.cmd.join(" ")
                )),
                "LOW",
                json!({
                    "evidence_kind": "host_kubelet_runtime_inferred",
                    "verdict_tier": "tier2_host_kubelet_control",
                    "caller_scope": "host_kubelet",
                    "benign_control_plane_caller": true,
                    "request_present": false,
                    "cri_method": method_name,
                    "container_id": h.container_id,
                    "exit_code_wire_present": false,
                    "runtime_call_verification": h.basis,
                    "file_impact_attribution": file_impact_attribution,
                })
                .to_string(),
            ])?;
            continue;
        }

        if !is_active_server {
            // Tier 1: residual heap object or unverified raw stack reference only.
            // Never promote FD holders to sender and never bind shim children.
            let (file_impact_attribution, mut data_artifacts_vec) =
                build_file_impact_attribution(target_puid, &HashSet::new());
            if data_artifacts_vec.is_empty() {
                data_artifacts_vec.push(h.session_id.clone());
            }
            let post_exit_residuals = build_post_exit_residuals(target_puid);
            *chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                if is_exec {
                    "cri_exec_chain"
                } else {
                    "cri_control_chain"
                },
                node_name,
                Option::<String>::None,
                Option::<String>::None,
                Some("DAEMON_HEAP_ONLY"),
                h.host_pid,
                h.comm.as_deref(),
                Option::<String>::None,
                Option::<i64>::None,
                h.local_endpoint.as_deref(),
                Option::<String>::None,
                Some(node_name),
                target_puid,
                h.target_pod_name
                    .as_deref()
                    .or_else(|| target_pod.and_then(|p| p.pod_name.as_deref())),
                target_pod
                    .map(|p| p.state.as_str())
                    .unwrap_or("CONTAINER_OR_DAEMON"),
                Option::<i64>::None,
                Option::<String>::None,
                target_puid.and_then(|u| actor_by_pod.get(u)),
                Option::<i64>::None,
                h.container_id.as_deref().or(h.pod_sandbox_id.as_deref()),
                serde_json::to_string(&data_artifacts_vec)?,
                serde_json::to_string(&vec![&h.session_id])?,
                Some(format!(
                    "CRI {} [tier1:residual_only; liveness={} send/in-flight unproven] cmd=[{}]",
                    method_name,
                    request_liveness,
                    h.cmd.join(" ")
                )),
                "LOW",
                json!({
                    "evidence_kind": "daemon_heap_residual_only",
                    "verdict_tier": "tier1_residual_object_only",
                    "caller_scope": "heap_object_only_send_unproven",
                    "attribution_detail": {
                        "attribution": "heap_object_only_send_unproven",
                        "reason": "no_corroborating_cri_wire_or_gc_live_handler",
                        "request_liveness": request_liveness,
                        "daemon_pod_uid_hint": h.pod_uid,
                    },
                    "request_present": false,
                    "cri_method": method_name,
                    "container_id": h.container_id,
                    "pod_sandbox_id": h.pod_sandbox_id,
                    "exit_code_wire_present": false,
                    "command_verification": {
                        "cri_wire_skb": "unobserved",
                        "daemon_go_heap": h.basis,
                        "shim_child_argv": "unobserved",
                        "tty_or_pipe": "unobserved",
                    },
                    "execution_lineage": [],
                    "post_exit_residuals": post_exit_residuals,
                    "file_impact_attribution": file_impact_attribution,
                })
                .to_string(),
            ])?;
            continue;
        }

        // Active server ExecSync goroutine (Tier 2 base; upgrades to Tier 3 only when BOTH
        // unique sender via activeStreams -> server_fd -> AF_UNIX peer AND unique shim child hold).
        let server_fd =
            h.fd.or_else(|| h.basis.get("server_fd").and_then(Value::as_i64));
        let mut srv_sock_raw = h
            .host_pid
            .zip(server_fd)
            .and_then(|(dpid, sfd)| sock_by_pid_fd.get(&(dpid, sfd)).cloned());
        if srv_sock_raw.is_none() {
            if let (Some(dpid), Some(sfd)) = (h.host_pid, server_fd) {
                if let Some(found_sock) = conn_by_id.values().find_map(|c| {
                    c.holders
                        .iter()
                        .find(|ch| ch.host_pid == dpid && ch.fds.contains(&sfd))
                        .map(|ch| norm_hex(ch.socket))
                }) {
                    srv_sock_raw = Some(found_sock);
                }
            }
        }
        let srv_norm = norm_sock_str(srv_sock_raw.as_deref());

        let mut peer_candidates: BTreeMap<i64, CriFdHolder> = BTreeMap::new();
        let mut peer_cli_sock_norm: Option<String> = None;
        if active_streams_verified {
            if let Some(ref sn) = srv_norm {
                if let Some(&srv) = sock_by_norm_addr.get(sn) {
                    if let Some(cli_norm) = norm_sock_str(srv.peer_sk_address.as_deref()) {
                        if let Some(&cli) = sock_by_norm_addr.get(&cli_norm) {
                            let peer_back_ok = norm_sock_str(cli.peer_sk_address.as_deref())
                                .as_deref()
                                == Some(sn.as_str());
                            if peer_back_ok {
                                peer_cli_sock_norm = Some(cli_norm.clone());
                                let ep_path = cli
                                    .unix_path
                                    .clone()
                                    .or_else(|| srv.unix_path.clone())
                                    .or_else(|| h.local_endpoint.clone())
                                    .unwrap_or_default();
                                for &pid in &cli.owner_pids {
                                    if Some(pid) == h.host_pid {
                                        continue;
                                    }
                                    let Some(pr) = proc_by_pid.get(&pid) else {
                                        continue;
                                    };
                                    let cfd = fd_by_pid_sock
                                        .get(&(pid, cli.sock_address.clone()))
                                        .copied()
                                        .unwrap_or(-1);
                                    peer_candidates.entry(pid).or_insert_with(|| CriFdHolder {
                                        host_pid: pid,
                                        comm: pr.comm.clone(),
                                        pod_uid: pr.pod_uid.clone(),
                                        pod_name: pr.pod_name.clone(),
                                        fd: cfd,
                                        path: ep_path.clone(),
                                        sock_norm: Some(cli_norm.clone()),
                                    });
                                }
                                if let Some(fds) = fd_holders_by_norm_sock.get(&cli_norm) {
                                    for fh in fds {
                                        if Some(fh.host_pid) != h.host_pid {
                                            peer_candidates
                                                .entry(fh.host_pid)
                                                .or_insert_with(|| fh.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for conn in conn_by_id.values() {
                    let matches_srv = conn.server_socket.is_some_and(|s| norm_hex(s) == *sn)
                        || h.host_pid.zip(server_fd).is_some_and(|(dpid, sfd)| {
                            conn.holders
                                .iter()
                                .any(|ch| ch.host_pid == dpid && ch.fds.contains(&sfd))
                        });
                    if !matches_srv {
                        continue;
                    }
                    let Some(srv_sock) = conn.server_socket else {
                        continue;
                    };
                    for ch in &conn.holders {
                        if Some(ch.host_pid) == h.host_pid || ch.socket == srv_sock {
                            continue;
                        }
                        let bidir_ok = if conn.endpoints.is_empty() {
                            false
                        } else {
                            let e_cli_ok = conn
                                .endpoints
                                .iter()
                                .any(|e| e.socket == ch.socket && e.peer == Some(srv_sock));
                            let e_srv_ok = conn
                                .endpoints
                                .iter()
                                .any(|e| e.socket == srv_sock && e.peer == Some(ch.socket));
                            e_cli_ok && e_srv_ok
                        };
                        if bidir_ok {
                            if peer_cli_sock_norm.is_none() {
                                peer_cli_sock_norm = Some(norm_hex(ch.socket));
                            }
                            let pr = proc_by_pid.get(&ch.host_pid);
                            let puid = normalize_pod_uid(ch.pod_uid.as_deref())
                                .or_else(|| pr.and_then(|p| p.pod_uid.clone()));
                            let pname = ch
                                .pod_name
                                .clone()
                                .or_else(|| pr.and_then(|p| p.pod_name.clone()));
                            let comm = if ch.comm.is_empty() {
                                pr.map(|p| p.comm.clone()).unwrap_or_default()
                            } else {
                                ch.comm.clone()
                            };
                            peer_candidates
                                .entry(ch.host_pid)
                                .or_insert_with(|| CriFdHolder {
                                    host_pid: ch.host_pid,
                                    comm,
                                    pod_uid: puid,
                                    pod_name: pname,
                                    fd: ch.fds.first().copied().unwrap_or(-1),
                                    path: conn
                                        .candidate_paths
                                        .first()
                                        .cloned()
                                        .or_else(|| h.local_endpoint.clone())
                                        .unwrap_or_default(),
                                    sock_norm: Some(norm_hex(ch.socket)),
                                });
                        }
                    }
                }
            }
        }

        let (
            caller_scope,
            src_pod_uid,
            src_pod_name,
            src_pod_state,
            src_pid,
            src_comm,
            src_fd,
            src_ep,
            src_basis_extra,
        ) = if !active_streams_verified || server_fd.is_none() || srv_norm.is_none() {
            (
                "sender_unknown",
                None,
                None,
                Some("SENDER_UNKNOWN".to_string()),
                None,
                None,
                None,
                h.local_endpoint.clone(),
                json!({
                    "attribution": "sender_unknown",
                    "reason": "grpc_stream_or_server_fd_unverified",
                    "active_streams_verified": active_streams_verified,
                    "server_fd": server_fd,
                    "server_sock": srv_sock_raw,
                }),
            )
        } else if peer_candidates.is_empty() {
            (
                "sender_unknown",
                None,
                None,
                Some("SENDER_UNKNOWN".to_string()),
                None,
                None,
                None,
                h.local_endpoint.clone(),
                json!({
                    "attribution": "sender_unknown",
                    "reason": "af_unix_peer_unavailable_or_closed",
                    "server_fd": server_fd,
                    "server_sock": srv_sock_raw,
                }),
            )
        } else if peer_candidates.len() > 1 {
            let cand_json: Vec<Value> = peer_candidates
                .values()
                .map(|c| {
                    json!({
                        "host_pid": c.host_pid,
                        "comm": c.comm,
                        "pod_uid": c.pod_uid,
                        "pod_name": c.pod_name,
                        "fd": (c.fd >= 0).then_some(c.fd),
                        "sock": c.sock_norm,
                    })
                })
                .collect();
            (
                "sender_ambiguous",
                None,
                None,
                Some("SENDER_AMBIGUOUS".to_string()),
                None,
                None,
                None,
                h.local_endpoint.clone(),
                json!({
                    "attribution": "sender_ambiguous",
                    "reason": "shared_fd_multiple_peer_holders",
                    "server_fd": server_fd,
                    "server_sock": srv_sock_raw,
                    "peer_sock": peer_cli_sock_norm,
                    "candidate_holders": cand_json,
                }),
            )
        } else {
            let c = peer_candidates.into_values().next().unwrap();
            let scope = if c.pod_uid.is_none() && {
                let base = c
                    .comm
                    .rsplit('/')
                    .next()
                    .unwrap_or(&c.comm)
                    .to_ascii_lowercase();
                matches!(
                    base.as_str(),
                    "kubelet" | "k3s" | "k3s-server" | "k3s-agent"
                )
            } {
                "host_kubelet"
            } else if c.pod_uid.is_some() {
                "pod_mount_verified"
            } else {
                "host_cli"
            };
            let sp_state = if scope == "host_kubelet" {
                Some("HOST_KUBELET".to_string())
            } else {
                c.pod_uid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .map(|p| p.state.clone())
                    .or_else(|| Some("HOST_PROCESS".to_string()))
            };
            (
                scope,
                c.pod_uid,
                c.pod_name,
                sp_state,
                Some(c.host_pid),
                Some(c.comm),
                (c.fd >= 0).then_some(c.fd),
                Some(c.path),
                json!({
                    "attribution": "server_runtime_af_unix_peer_owner",
                    "server_fd": server_fd,
                    "server_sock": srv_sock_raw,
                    "peer_sock": peer_cli_sock_norm,
                }),
            )
        };

        let mut shim_match_status = "unobserved";
        let matched_shim: Option<&ProcessRecord> = if !h.cmd.is_empty() {
            let shim_cands: Vec<&ProcessRecord> = shim_children
                .iter()
                .copied()
                .filter(|s| {
                    if used_shim_pids.contains(&s.host_pid) {
                        return false;
                    }
                    let cid_or_pod_ok = match (h.container_id.as_deref(), s.container_id.as_deref())
                    {
                        (Some(hc), Some(sc)) => container_ids_compatible(hc, sc),
                        _ => {
                            target_puid.is_some()
                                && normalize_pod_uid(s.pod_uid.as_deref()).as_deref() == target_puid
                        }
                    };
                    let (eff_argv, _) = effective_argv(s, stack_argv_by_pid);
                    cid_or_pod_ok
                        && cmd_matches_exec_basis(&h.cmd, eff_argv, s.exe_path.as_deref()).is_some()
                })
                .collect();
            if shim_cands.len() == 1 {
                let s = shim_cands[0];
                used_shim_pids.insert(s.host_pid);
                shim_match_status = "unique_exact_match";
                Some(s)
            } else if shim_cands.len() > 1 {
                shim_match_status = "ambiguous_concurrent_exec";
                None
            } else {
                None
            }
        } else {
            None
        };

        let effective_target_puid_owned = target_puid
            .map(str::to_string)
            .or_else(|| matched_shim.and_then(|s| normalize_pod_uid(s.pod_uid.as_deref())));
        let effective_target_puid = effective_target_puid_owned.as_deref();
        let effective_target_pod = effective_target_puid.and_then(|u| pod_by_uid.get(u));

        let (execution_lineage, lineage_pids, memfd_drift) = if let Some(s) = matched_shim {
            build_execution_lineage(s, effective_target_puid)
        } else {
            (Vec::new(), HashSet::new(), None)
        };
        let post_exit_residuals = if matched_shim.is_none() {
            build_post_exit_residuals(effective_target_puid)
        } else {
            json!("unobserved")
        };
        let (file_impact_attribution, mut data_artifacts_vec) =
            build_file_impact_attribution(effective_target_puid, &lineage_pids);
        if data_artifacts_vec.is_empty() {
            data_artifacts_vec.push(h.session_id.clone());
        }
        let v_tty = inspect_tty_or_pipe(matched_shim.map(|s| s.host_pid), effective_target_puid);

        let full_req_live = request_liveness == "gc_stackmap_and_mspan_verified";
        let (verdict_tier, evidence_kind, confidence) =
            if full_req_live && caller_scope == "pod_mount_verified" && matched_shim.is_some() {
                (
                    "tier3_inferred_exec_chain",
                    "server_runtime_inferred",
                    "MEDIUM",
                )
            } else if full_req_live
                && matches!(caller_scope, "host_cli" | "host_kubelet")
                && matched_shim.is_some()
            {
                (
                    if caller_scope == "host_kubelet" {
                        "tier3_host_kubelet_exec_chain"
                    } else {
                        "tier3_inferred_exec_chain"
                    },
                    "server_runtime_inferred",
                    "MEDIUM",
                )
            } else if caller_scope == "sender_ambiguous" {
                ("tier2_active_server_call", "server_runtime_inferred", "LOW")
            } else {
                (
                    "tier2_active_server_call",
                    "server_runtime_inferred",
                    "MEDIUM",
                )
            };

        let lineage_note = if let Some(md) = memfd_drift {
            format!(" memfd_child={}({})", md.path, md.host_pid.unwrap_or(0))
        } else {
            String::new()
        };
        let summary = format!(
            "CRI ExecSync [{}:{}] caller_scope={} pod={} container={} cmd=[{}] liveness={}{}",
            verdict_tier,
            evidence_kind,
            caller_scope,
            h.target_pod_name
                .as_deref()
                .or_else(|| effective_target_pod.and_then(|p| p.pod_name.as_deref()))
                .unwrap_or("-"),
            h.container_id.as_deref().unwrap_or("-"),
            h.cmd.join(" "),
            request_liveness,
            lineage_note,
        );
        let dst_pid = matched_shim.map(|s| s.host_pid);
        let dst_comm = matched_shim.map(|s| s.comm.as_str());
        let src_actor = src_pod_uid
            .as_deref()
            .and_then(|u| actor_by_pod.get(u))
            .cloned();
        let dst_actor = effective_target_puid
            .and_then(|u| actor_by_pod.get(u))
            .cloned();
        let v_shim = if let Some(s) = matched_shim {
            let (eff_argv, argv_src) = effective_argv(s, stack_argv_by_pid);
            let match_basis = cmd_matches_exec_basis(&h.cmd, eff_argv, s.exe_path.as_deref());
            json!({
                "match_status": shim_match_status,
                "match_basis": match_basis,
                "host_pid": s.host_pid,
                "comm": s.comm,
                "parent_comm": s.parent_comm,
                "exe_path": s.exe_path,
                "argv": eff_argv,
                "argv_source": argv_src,
                "delta_ticks_after_sandbox": s.delta_ticks_after_sandbox,
            })
        } else if shim_match_status == "ambiguous_concurrent_exec" {
            json!({ "match_status": shim_match_status })
        } else {
            json!("unobserved")
        };

        *chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "cri_exec_chain",
            node_name,
            src_pod_uid,
            src_pod_name.or_else(|| {
                (caller_scope == "host_kubelet").then(|| "host:kubelet".to_string())
            }),
            src_pod_state,
            src_pid.or(h.host_pid),
            src_comm.as_deref().or(h.comm.as_deref()),
            src_actor,
            src_fd.or(server_fd),
            src_ep.as_deref().or(h.local_endpoint.as_deref()),
            Option::<String>::None,
            Some(node_name),
            effective_target_puid,
            h.target_pod_name
                .as_deref()
                .or_else(|| effective_target_pod.and_then(|p| p.pod_name.as_deref())),
            effective_target_pod
                .map(|p| p.state.as_str())
                .unwrap_or("CONTAINER_OR_DAEMON"),
            dst_pid,
            dst_comm,
            dst_actor,
            Option::<i64>::None,
            h.container_id.as_deref().or(h.pod_sandbox_id.as_deref()),
            serde_json::to_string(&data_artifacts_vec)?,
            serde_json::to_string(&vec![&h.session_id])?,
            Some(summary),
            confidence,
            json!({
                "evidence_kind": evidence_kind,
                "verdict_tier": verdict_tier,
                "caller_scope": caller_scope,
                "benign_control_plane_caller": caller_scope == "host_kubelet",
                "attribution_detail": src_basis_extra,
                "request_present": true,
                "cri_method": method_name,
                "container_id": h.container_id,
                "pod_sandbox_id": h.pod_sandbox_id,
                "exit_code_wire_present": false,
                "command_verification": {
                    "cri_wire_skb": "unobserved",
                    "daemon_go_runtime": h.basis,
                    "shim_child_argv": v_shim,
                    "tty_or_pipe": v_tty,
                },
                "execution_lineage": execution_lineage,
                "post_exit_residuals": post_exit_residuals,
                "file_impact_attribution": file_impact_attribution,
            })
            .to_string(),
        ])?;
    }

    for s in shim_children {
        if used_shim_pids.contains(&s.host_pid) {
            continue;
        }
        let target_puid = normalize_pod_uid(s.pod_uid.as_deref());
        let target_pod = target_puid.as_deref().and_then(|u| pod_by_uid.get(u));
        let v_tty = inspect_tty_or_pipe(Some(s.host_pid), target_puid.as_deref());
        let (execution_lineage, lineage_pids, _) =
            build_execution_lineage(s, target_puid.as_deref());
        let (file_impact_attribution, data_artifacts_vec) =
            build_file_impact_attribution(target_puid.as_deref(), &lineage_pids);
        *chain_seq += 1;
        let (eff_argv, argv_src) = effective_argv(s, stack_argv_by_pid);
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "cri_exec_chain",
            node_name,
            Option::<String>::None,
            Option::<String>::None,
            Some("SHIM_PARENT"),
            s.ppid,
            s.parent_comm.as_deref(),
            Option::<String>::None,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            Some(node_name),
            target_puid.as_deref(),
            target_pod.and_then(|p| p.pod_name.as_deref()),
            target_pod.map(|p| p.state.as_str()).unwrap_or("active"),
            Some(s.host_pid),
            Some(s.comm.as_str()),
            target_puid.as_deref().and_then(|u| actor_by_pod.get(u)),
            Option::<i64>::None,
            s.exe_path.as_deref(),
            serde_json::to_string(&data_artifacts_vec)?,
            "[]",
            Some(format!(
                "Shim exec child pid={} comm={} parent={} delta_ticks={:?}",
                s.host_pid,
                s.comm,
                s.parent_comm.as_deref().unwrap_or("-"),
                s.delta_ticks_after_sandbox
            )),
            "MEDIUM",
            json!({
                "caller_scope": "daemon_side_only",
                "attribution_detail": {
                    "attribution": "shim_child_without_cri_wire",
                    "reason": "shim_parent_observed_without_cri_request",
                },
                "request_present": false,
                "exit_code_wire_present": false,
                "command_verification": {
                    "cri_wire_skb": "unobserved",
                    "daemon_go_heap": "unobserved",
                    "shim_child_argv": {
                        "host_pid": s.host_pid,
                        "comm": s.comm,
                        "parent_comm": s.parent_comm,
                        "exe_path": s.exe_path,
                        "argv": eff_argv,
                        "argv_source": argv_src,
                        "delta_ticks_after_sandbox": s.delta_ticks_after_sandbox,
                    },
                    "tty_or_pipe": v_tty,
                },
                "execution_lineage": execution_lineage,
                "file_impact_attribution": file_impact_attribution,
            })
            .to_string(),
        ])?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_conntrack_chains(
    tx: &Transaction,
    node_name: &str,
    ip_to_pod: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, ProcInfo>,
    actor_by_pod: &HashMap<String, String>,
    fd_by_pid_sock: &HashMap<(i64, String), i64>,
    kernel_network: Option<&NetworkScanResult>,
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    let ct_rows = load_conntrack_rows(tx, kernel_network);
    if ct_rows.is_empty() {
        return Ok(());
    }
    #[derive(Clone)]
    struct SockMini {
        sock_address: String,
        src_ip: Option<String>,
        src_port: Option<i64>,
        dst_ip: Option<String>,
        dst_port: Option<i64>,
        owner_pid: Option<i64>,
    }
    let mut mini_socks: Vec<SockMini> = Vec::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT sock_address, src_ip, src_port, dst_ip, dst_port, owner_pids_json
         FROM kernel_sockets WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let oj: Option<String> = r.get(5)?;
                let opid = oj
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Vec<i64>>(j).ok())
                    .and_then(|v| v.into_iter().next());
                mini_socks.push(SockMini {
                    sock_address: r.get(0)?,
                    src_ip: normalize_ip(r.get::<_, Option<String>>(1)?.as_deref()),
                    src_port: r.get(2)?,
                    dst_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                    dst_port: r.get(4)?,
                    owner_pid: opid,
                });
            }
        }
    }

    let mut seen_ct: HashSet<(&'static str, String, i64, String, i64)> = HashSet::new();
    for ct in ct_rows {
        if is_loopback_or_unspecified(Some(&ct.orig_src_ip))
            || is_loopback_or_unspecified(Some(&ct.orig_dst_ip))
        {
            continue;
        }
        let matching_sock = mini_socks.iter().find(|sk| {
            sk.src_ip.as_deref() == Some(ct.orig_src_ip.as_str())
                && sk.src_port == Some(ct.orig_src_port)
                && sk.dst_ip.as_deref() == Some(ct.orig_dst_ip.as_str())
                && sk.dst_port == Some(ct.orig_dst_port)
        });
        let owner_pid = matching_sock.and_then(|s| s.owner_pid);
        let pmeta = owner_pid.and_then(|pid| proc_by_pid.get(&pid));
        let src_fd = owner_pid
            .zip(matching_sock.map(|s| s.sock_address.as_str()))
            .and_then(|(pid, sa)| fd_by_pid_sock.get(&(pid, sa.to_string())).copied());

        // SNAT / MASQUERADE egress: Pod -> external/non-pod destination rewritten to reply_dst
        if let Some(spod) = ip_to_pod.get(&ct.orig_src_ip) {
            if ct.reply_dst_ip != ct.orig_src_ip && !ip_to_pod.contains_key(&ct.orig_dst_ip) {
                let key = (
                    "conntrack_snat_egress",
                    ct.orig_src_ip.clone(),
                    ct.orig_src_port,
                    ct.orig_dst_ip.clone(),
                    ct.orig_dst_port,
                );
                if seen_ct.insert(key) {
                    *chain_seq += 1;
                    let src_ep = format_ep(Some(&ct.orig_src_ip), Some(ct.orig_src_port));
                    let dst_ep = format_ep(Some(&ct.orig_dst_ip), Some(ct.orig_dst_port));
                    let snat_ep = format_ep(Some(&ct.reply_dst_ip), Some(ct.reply_dst_port));
                    stmt_chain.execute(params![
                        format!("chain:node:{chain_seq}"),
                        "single_node",
                        "conntrack_snat_egress",
                        node_name,
                        spod.pod_uid,
                        spod.pod_name,
                        spod.state,
                        owner_pid,
                        pmeta.map(|p| p.comm.as_str()),
                        actor_by_pod.get(&spod.pod_uid),
                        src_fd,
                        src_ep,
                        Option::<String>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        "EXTERNAL_OR_NON_POD",
                        Option::<i64>::None,
                        Option::<String>::None,
                        Option::<String>::None,
                        Option::<i64>::None,
                        dst_ep,
                        "[]",
                        "[]",
                        Some(format!(
                            "SNAT egress {} -> {} via host {}",
                            src_ep.as_deref().unwrap_or("-"),
                            dst_ep.as_deref().unwrap_or("-"),
                            snat_ep.as_deref().unwrap_or("-"),
                        )),
                        if matching_sock.is_some() {
                            "HIGH"
                        } else {
                            "MEDIUM"
                        },
                        json!({
                            "ct_address": ct.ct_address,
                            "protocol": ct.protocol,
                            "orig_src": src_ep,
                            "orig_dst": dst_ep,
                            "reply_src": format_ep(Some(&ct.reply_src_ip), Some(ct.reply_src_port)),
                            "snat_reply_dst": snat_ep,
                            "status_bits": ct.status_bits,
                            "netns_inum": ct.netns_inum,
                            "sock_address": matching_sock.map(|s| s.sock_address.as_str()),
                        })
                        .to_string(),
                    ])?;
                }
            }
        }

        // Single-node DNAT: ClusterIP VIP -> backend Pod on this node
        if ct.orig_dst_ip != ct.reply_src_ip {
            if let Some(dpod) = ip_to_pod.get(&ct.reply_src_ip) {
                let spod = ip_to_pod.get(&ct.orig_src_ip);
                if spod.is_some_and(|s| s.pod_uid == dpod.pod_uid) {
                    continue;
                }
                let key = (
                    "conntrack_dnat_chain",
                    ct.orig_src_ip.clone(),
                    ct.orig_src_port,
                    ct.orig_dst_ip.clone(),
                    ct.orig_dst_port,
                );
                if seen_ct.insert(key) {
                    *chain_seq += 1;
                    let src_ep = format_ep(Some(&ct.orig_src_ip), Some(ct.orig_src_port));
                    let vip_ep = format_ep(Some(&ct.orig_dst_ip), Some(ct.orig_dst_port));
                    let dst_ep = format_ep(Some(&ct.reply_src_ip), Some(ct.reply_src_port));
                    stmt_chain.execute(params![
                        format!("chain:node:{chain_seq}"),
                        "single_node",
                        "conntrack_dnat_chain",
                        node_name,
                        spod.map(|s| s.pod_uid.as_str()),
                        spod.and_then(|s| s.pod_name.as_deref()),
                        spod.map(|s| s.state.as_str()).unwrap_or("EXTERNAL_OR_HOST"),
                        owner_pid,
                        pmeta.map(|p| p.comm.as_str()),
                        spod.and_then(|s| actor_by_pod.get(&s.pod_uid)),
                        src_fd,
                        src_ep,
                        vip_ep,
                        Some(node_name),
                        Some(dpod.pod_uid.as_str()),
                        dpod.pod_name.as_deref(),
                        dpod.state,
                        Option::<i64>::None,
                        Option::<String>::None,
                        actor_by_pod.get(&dpod.pod_uid),
                        Option::<i64>::None,
                        dst_ep,
                        "[]",
                        "[]",
                        Some(format!(
                            "DNAT VIP {} -> backend {}",
                            vip_ep.as_deref().unwrap_or("-"),
                            dst_ep.as_deref().unwrap_or("-"),
                        )),
                        "HIGH",
                        json!({
                            "ct_address": ct.ct_address,
                            "protocol": ct.protocol,
                            "service_vip": vip_ep,
                            "backend_endpoint": dst_ep,
                            "status_bits": ct.status_bits,
                        })
                        .to_string(),
                    ])?;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_intra_pod_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, ProcInfo>,
    actor_by_pod: &HashMap<String, String>,
    fd_by_pid_sock: &HashMap<(i64, String), i64>,
    kernel_network: Option<&NetworkScanResult>,
    kernel_fds: &[KernelFdRecord],
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    #[derive(Clone)]
    struct SockEntry {
        sock_address: String,
        protocol: String,
        state: String,
        src_ip: Option<String>,
        src_port: Option<i64>,
        dst_ip: Option<String>,
        dst_port: Option<i64>,
        unix_path: Option<String>,
        peer_sk_address: Option<String>,
        netns_inum: Option<i64>,
        owner_pids: Vec<i64>,
    }

    let net_extra: HashMap<&str, &KernelSocketRecord> = kernel_network
        .map(|net| {
            net.sockets
                .iter()
                .map(|s| (s.sock_address.as_str(), s))
                .collect()
        })
        .unwrap_or_default();

    let mut all_socks: Vec<SockEntry> = Vec::new();
    let mut sock_idx_by_addr: HashMap<String, usize> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT sock_address, protocol, COALESCE(state, ''), src_ip, src_port, dst_ip, dst_port,
                    unix_path, netns_inum, owner_pids_json
             FROM kernel_sockets",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let addr: String = r.get(0)?;
            let extra = net_extra.get(addr.as_str()).copied();
            let pids: Vec<i64> = r
                .get::<_, Option<String>>(9)?
                .as_deref()
                .and_then(|j| serde_json::from_str(j).ok())
                .unwrap_or_default();
            let idx = all_socks.len();
            sock_idx_by_addr.insert(addr.clone(), idx);
            all_socks.push(SockEntry {
                sock_address: addr,
                protocol: r.get(1)?,
                state: normalize_tcp_state(Some(&r.get::<_, String>(2)?)).unwrap_or_default(),
                src_ip: normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()),
                src_port: r.get(4)?,
                dst_ip: normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()),
                dst_port: r.get(6)?,
                unix_path: r
                    .get::<_, Option<String>>(7)?
                    .or_else(|| extra.and_then(|e| e.unix_path.clone())),
                peer_sk_address: extra.and_then(|e| e.peer_sk_address.clone()),
                netns_inum: r.get(8)?,
                owner_pids: pids,
            });
        }
    }

    // Include LISTEN ports per (netns, pid) to orient client -> server direction cleanly
    let mut listeners_by_netns_port: HashSet<(Option<i64>, i64, i64)> = HashSet::new();
    for sk in &all_socks {
        if sk.state == "LISTEN" {
            if let Some(sp) = sk.src_port {
                for &pid in &sk.owner_pids {
                    listeners_by_netns_port.insert((sk.netns_inum, pid, sp));
                }
            }
        }
    }

    let first_workload_proc = |pids: &[i64]| -> Option<&ProcInfo> {
        pids.iter()
            .filter_map(|pid| proc_by_pid.get(pid))
            .find(|p| p.pod_uid.is_some() && !p.comm.eq_ignore_ascii_case("pause"))
    };

    // 1. Intra-Pod 127.0.0.1 / ::1 loopback TCP socket pairs across distinct containers/processes
    let mut seen_loop: HashSet<(String, i64, i64, i64, i64)> = HashSet::new();
    for i in 0..all_socks.len() {
        let a = &all_socks[i];
        if !a.protocol.eq_ignore_ascii_case("tcp") || a.state == "LISTEN" {
            continue;
        }
        let (Some(a_sip), Some(a_sp), Some(a_dip), Some(a_dp)) = (
            a.src_ip.as_deref(),
            a.src_port,
            a.dst_ip.as_deref(),
            a.dst_port,
        ) else {
            continue;
        };
        if a_sp <= 0
            || a_dp <= 0
            || !(a_sip.starts_with("127.") || a_sip == "::1")
            || !(a_dip.starts_with("127.") || a_dip == "::1")
        {
            continue;
        }
        let Some(pa) = first_workload_proc(&a.owner_pids) else {
            continue;
        };
        let Some(ref pod_uid) = pa.pod_uid else {
            continue;
        };
        for b in all_socks.iter().skip(i + 1) {
            if !b.protocol.eq_ignore_ascii_case("tcp")
                || b.state == "LISTEN"
                || a.netns_inum != b.netns_inum
                || b.src_port != Some(a_dp)
                || b.dst_port != Some(a_sp)
            {
                continue;
            }
            let Some(pb) = first_workload_proc(&b.owner_pids) else {
                continue;
            };
            if pb.pod_uid.as_deref() != Some(pod_uid.as_str()) || pa.host_pid == pb.host_pid {
                continue;
            }
            // Orient client -> server if one side listens on the shared port
            let (cli_p, cli_sk, cli_ep, srv_p, srv_sk, srv_ep, lo_p, hi_p) =
                if listeners_by_netns_port.contains(&(b.netns_inum, pb.host_pid, a_dp)) {
                    (
                        pa,
                        a,
                        format_ep(Some(a_sip), Some(a_sp)),
                        pb,
                        b,
                        format_ep(Some(a_dip), Some(a_dp)),
                        pa.host_pid.min(pb.host_pid),
                        pa.host_pid.max(pb.host_pid),
                    )
                } else {
                    (
                        pb,
                        b,
                        format_ep(b.src_ip.as_deref(), b.src_port),
                        pa,
                        a,
                        format_ep(Some(a_sip), Some(a_sp)),
                        pa.host_pid.min(pb.host_pid),
                        pa.host_pid.max(pb.host_pid),
                    )
                };
            let min_port = a_sp.min(a_dp);
            let max_port = a_sp.max(a_dp);
            if !seen_loop.insert((pod_uid.clone(), lo_p, hi_p, min_port, max_port)) {
                continue;
            }
            let pod = pod_by_uid.get(pod_uid);
            *chain_seq += 1;
            let src_fd = fd_by_pid_sock
                .get(&(cli_p.host_pid, cli_sk.sock_address.clone()))
                .copied();
            let dst_fd = fd_by_pid_sock
                .get(&(srv_p.host_pid, srv_sk.sock_address.clone()))
                .copied();
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                "intra_pod_loopback",
                node_name,
                pod_uid,
                pod.and_then(|p| p.pod_name.as_deref()),
                pod.map(|p| p.state.as_str()).unwrap_or("active"),
                cli_p.host_pid,
                cli_p.comm,
                actor_by_pod.get(pod_uid),
                src_fd,
                cli_ep,
                Option::<String>::None,
                Some(node_name),
                pod_uid,
                pod.and_then(|p| p.pod_name.as_deref()),
                pod.map(|p| p.state.as_str()).unwrap_or("active"),
                srv_p.host_pid,
                srv_p.comm,
                actor_by_pod.get(pod_uid),
                dst_fd,
                srv_ep,
                "[]",
                "[]",
                Some(format!(
                    "Intra-pod loopback {} (pid={}) -> {} (pid={}) on {}",
                    cli_p.comm,
                    cli_p.host_pid,
                    srv_p.comm,
                    srv_p.host_pid,
                    srv_ep.as_deref().unwrap_or("-"),
                )),
                "HIGH",
                json!({
                    "netns_inum": cli_sk.netns_inum,
                    "src_sock": cli_sk.sock_address,
                    "dst_sock": srv_sk.sock_address,
                })
                .to_string(),
            ])?;
        }
    }

    // 2. Intra-Pod Unix socket connections across distinct containers/processes inside the same Pod
    let mut seen_unix: HashSet<(String, i64, i64, String)> = HashSet::new();
    for sk in &all_socks {
        let Some(ref peer_addr) = sk.peer_sk_address else {
            continue;
        };
        let Some(&pidx) = sock_idx_by_addr.get(peer_addr) else {
            continue;
        };
        let peer_sk = &all_socks[pidx];
        let Some(pa) = first_workload_proc(&sk.owner_pids) else {
            continue;
        };
        let Some(pb) = first_workload_proc(&peer_sk.owner_pids) else {
            continue;
        };
        let Some(ref pod_uid) = pa.pod_uid else {
            continue;
        };
        if pb.pod_uid.as_deref() != Some(pod_uid.as_str()) || pa.host_pid == pb.host_pid {
            continue;
        }
        let upath = sk
            .unix_path
            .clone()
            .or_else(|| peer_sk.unix_path.clone())
            .unwrap_or_else(|| sk.sock_address.clone());
        if is_cri_socket_path(Some(&upath)) {
            continue;
        }
        let lo_p = pa.host_pid.min(pb.host_pid);
        let hi_p = pa.host_pid.max(pb.host_pid);
        if !seen_unix.insert((pod_uid.clone(), lo_p, hi_p, upath.clone())) {
            continue;
        }
        let pod = pod_by_uid.get(pod_uid);
        *chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "intra_pod_unix",
            node_name,
            pod_uid,
            pod.and_then(|p| p.pod_name.as_deref()),
            pod.map(|p| p.state.as_str()).unwrap_or("active"),
            pa.host_pid,
            pa.comm,
            actor_by_pod.get(pod_uid),
            fd_by_pid_sock
                .get(&(pa.host_pid, sk.sock_address.clone()))
                .copied(),
            Some(upath.as_str()),
            Option::<String>::None,
            Some(node_name),
            pod_uid,
            pod.and_then(|p| p.pod_name.as_deref()),
            pod.map(|p| p.state.as_str()).unwrap_or("active"),
            pb.host_pid,
            pb.comm,
            actor_by_pod.get(pod_uid),
            fd_by_pid_sock
                .get(&(pb.host_pid, peer_sk.sock_address.clone()))
                .copied(),
            Some(upath.as_str()),
            "[]",
            "[]",
            Some(format!(
                "Intra-pod Unix socket {} (pid={}) <-> {} (pid={}) via {}",
                pa.comm, pa.host_pid, pb.comm, pb.host_pid, upath
            )),
            "HIGH",
            json!({
                "unix_path": upath,
                "src_sock": sk.sock_address,
                "peer_sock": peer_sk.sock_address,
            })
            .to_string(),
        ])?;
    }

    // Fallback: shared non-CRI UNIX path open in FDs of two distinct processes in the same Pod
    type PodUnixFdEntries = Vec<(i64, i64, String)>;
    let mut fds_by_pod_path: HashMap<(String, String), PodUnixFdEntries> = HashMap::new();
    for kf in kernel_fds {
        if kf.path.starts_with('/') && kf.kind.eq_ignore_ascii_case("unix") {
            if let Some(p) = proc_by_pid.get(&kf.host_pid) {
                if let Some(ref uid) = p.pod_uid {
                    if !p.comm.eq_ignore_ascii_case("pause") && !is_cri_socket_path(Some(&kf.path))
                    {
                        fds_by_pod_path
                            .entry((uid.clone(), kf.path.clone()))
                            .or_default()
                            .push((p.host_pid, kf.fd, p.comm.clone()));
                    }
                }
            }
        }
    }
    for ((pod_uid, upath), entries) in fds_by_pod_path {
        if entries.len() < 2 {
            continue;
        }
        let first = &entries[0];
        let Some(second) = entries.iter().find(|e| e.0 != first.0) else {
            continue;
        };
        let lo_p = first.0.min(second.0);
        let hi_p = first.0.max(second.0);
        if !seen_unix.insert((pod_uid.clone(), lo_p, hi_p, upath.clone())) {
            continue;
        }
        let pod = pod_by_uid.get(&pod_uid);
        *chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "intra_pod_unix",
            node_name,
            pod_uid,
            pod.and_then(|p| p.pod_name.as_deref()),
            pod.map(|p| p.state.as_str()).unwrap_or("active"),
            first.0,
            first.2,
            actor_by_pod.get(&pod_uid),
            Some(first.1),
            Some(upath.as_str()),
            Option::<String>::None,
            Some(node_name),
            pod_uid,
            pod.and_then(|p| p.pod_name.as_deref()),
            pod.map(|p| p.state.as_str()).unwrap_or("active"),
            second.0,
            second.2,
            actor_by_pod.get(&pod_uid),
            Some(second.1),
            Some(upath.as_str()),
            "[]",
            "[]",
            Some(format!(
                "Intra-pod Unix path {} (pid={}) <-> {} (pid={}) via {}",
                first.2, first.0, second.2, second.0, upath
            )),
            "MEDIUM",
            json!({
                "unix_path": upath,
                "attribution": "shared_unix_fd_path",
            })
            .to_string(),
        ])?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_tls_egress_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    actor_by_pod: &HashMap<String, String>,
    kernel_network: Option<&NetworkScanResult>,
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    let ct_rows = load_conntrack_rows(tx, kernel_network);
    let mut s = tx.prepare(
        "SELECT session_id, pod_uid, pod_name, host_pid, comm, fd, sock_address,
                local_endpoint, remote_endpoint, peer_pod_uid, peer_pod_name,
                method_or_status, path_or_uri, host_header, protocol, basis_json
         FROM session_buffers WHERE source_kind = 'go_http_client'",
    )?;
    let mut rows = s.query([])?;
    while let Some(r) = rows.next()? {
        let proto: String = r.get(14)?;
        let basis_str: Option<String> = r.get(15)?;
        let basis: Value = basis_str
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| json!({}));
        let tls_val = basis.get("tls").filter(|t| !t.is_null());
        if proto != "https" && tls_val.is_none() {
            continue;
        }
        let sid: String = r.get(0)?;
        let pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref());
        let pod_name: Option<String> = r.get(2)?;
        let host_pid: Option<i64> = r.get(3)?;
        let comm: Option<String> = r.get(4)?;
        let fd: Option<i64> = r.get(5)?;
        let sock_addr: Option<String> = r.get(6)?;
        let local_ep: Option<String> = r.get(7)?;
        let remote_ep: Option<String> = r.get(8)?;
        let peer_puid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
        let peer_pname: Option<String> = r.get(10)?;
        let method_s: Option<String> = r.get(11)?;
        let path_uri: Option<String> = r.get(12)?;
        let host_hdr: Option<String> = r.get(13)?;

        let sni = tls_val
            .and_then(|t| t.get("server_name"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| host_hdr.clone());
        let cipher = tls_val
            .and_then(|t| t.get("cipher_suite_name"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let (lip, lport) = local_ep
            .as_deref()
            .map(split_host_port)
            .unwrap_or((None, None));
        let (rip, rport) = remote_ep
            .as_deref()
            .map(split_host_port)
            .unwrap_or((None, None));
        let ct_match = match (lip.as_deref(), lport, rip.as_deref(), rport) {
            (Some(li), Some(lp), Some(ri), Some(rp)) => ct_rows.iter().find(|c| {
                c.orig_src_ip == li
                    && c.orig_src_port == lp
                    && c.orig_dst_ip == ri
                    && c.orig_dst_port == rp
            }),
            _ => None,
        };
        let snat_ep = ct_match.and_then(|c| {
            if c.reply_dst_ip != c.orig_src_ip {
                format_ep(Some(&c.reply_dst_ip), Some(c.reply_dst_port))
            } else {
                None
            }
        });
        let spod_state = pod_uid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u))
            .map(|p| p.state.as_str())
            .unwrap_or("active");
        let dst_ep_display = remote_ep
            .clone()
            .or_else(|| path_uri.clone())
            .or_else(|| sni.clone());
        *chain_seq += 1;
        stmt_chain.execute(params![
            format!("chain:node:{chain_seq}"),
            "single_node",
            "tls_egress_chain",
            node_name,
            pod_uid.as_deref(),
            pod_name.as_deref(),
            spod_state,
            host_pid,
            comm.as_deref(),
            pod_uid.as_deref().and_then(|u| actor_by_pod.get(u)),
            fd,
            local_ep.as_deref(),
            snat_ep.as_deref(),
            peer_puid.as_deref().map(|_| node_name),
            peer_puid.as_deref(),
            peer_pname.as_deref(),
            if peer_puid.is_some() {
                "active"
            } else {
                "EXTERNAL_OR_NON_POD"
            },
            Option::<i64>::None,
            Option::<String>::None,
            peer_puid.as_deref().and_then(|u| actor_by_pod.get(u)),
            Option::<i64>::None,
            dst_ep_display,
            serde_json::to_string(&vec![&sid])?,
            "[]",
            Some(format!(
                "TLS {} {} sni={} cipher={} nat={}",
                method_s.as_deref().unwrap_or("CLIENT"),
                dst_ep_display.as_deref().unwrap_or("-"),
                sni.as_deref().unwrap_or("-"),
                cipher.as_deref().unwrap_or("-"),
                snat_ep.as_deref().unwrap_or("direct_or_unobserved"),
            )),
            if sock_addr.is_some() {
                "HIGH"
            } else {
                "MEDIUM"
            },
            json!({
                "session_id": sid,
                "sock_address": sock_addr,
                "sni": sni,
                "cipher_suite": cipher,
                "tls": tls_val,
                "conntrack_snat": snat_ep,
                "socket_status": basis.get("socket_status"),
            })
            .to_string(),
        ])?;
    }
    Ok(())
}

pub(crate) fn populate_credential_mismatch_chains_from_db(
    tx: &Transaction,
    scope: &str,
    default_node: Option<&str>,
) -> Result<()> {
    struct LinRow {
        secret_id: String,
        key_or_label: String,
        sha256_prefix: String,
        jwt_pod_name: Option<String>,
        jwt_pod_uid: String,
        origin_node: Option<String>,
        origin_pod_name: Option<String>,
    }
    let mut mismatches: Vec<LinRow> = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT secret_id, key_or_label, sha256_prefix, jwt_pod_name, jwt_pod_uid,
                    origin_node, origin_pod_name
             FROM secret_lineage
             WHERE COALESCE(json_extract(basis_json, '$.holder_mismatch'), 0) = 1
               AND jwt_pod_uid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(juid) = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()) {
                mismatches.push(LinRow {
                    secret_id: r.get(0)?,
                    key_or_label: r.get(1)?,
                    sha256_prefix: r.get(2)?,
                    jwt_pod_name: r.get(3)?,
                    jwt_pod_uid: juid,
                    origin_node: r.get(5)?,
                    origin_pod_name: r.get(6)?,
                });
            }
        }
    }
    if mismatches.is_empty() {
        return Ok(());
    }

    let mut stmt_chain = tx.prepare(INSERT_CHAIN)?;
    let mut seq = 0usize;
    let mut seen_pair: HashSet<(String, String, String)> = HashSet::new();
    for m in mismatches {
        let mut s = tx.prepare(
            "SELECT node_name, pod_uid, pod_name, host_pid, comm, location_kind, address_or_path
             FROM secret_sightings WHERE secret_id = ?1",
        )?;
        let mut rows = s.query([&m.secret_id])?;
        while let Some(r) = rows.next()? {
            let hnode: String = r.get(0)?;
            let Some(huid) = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()) else {
                continue;
            };
            if huid == m.jwt_pod_uid {
                continue;
            }
            if !seen_pair.insert((m.secret_id.clone(), hnode.clone(), huid.clone())) {
                continue;
            }
            let hname: Option<String> = r.get(2)?;
            let hpid: Option<i64> = r.get(3)?;
            let hcomm: Option<String> = r.get(4)?;
            let loc_kind: String = r.get(5)?;
            let addr_or_path: Option<String> = r.get(6)?;
            seq += 1;
            let chain_id = format!("chain:cred:{scope}:{seq}:{}", m.sha256_prefix);
            let src_node = m
                .origin_node
                .clone()
                .or_else(|| default_node.map(str::to_string));
            let claim_name = m
                .jwt_pod_name
                .as_deref()
                .or(m.origin_pod_name.as_deref())
                .unwrap_or(&m.jwt_pod_uid);
            let holder_name = hname.as_deref().unwrap_or(&huid);
            stmt_chain.execute(params![
                chain_id,
                scope,
                "credential_pod_mismatch",
                src_node,
                m.jwt_pod_uid,
                m.jwt_pod_name.as_deref().or(m.origin_pod_name.as_deref()),
                "JWT_CLAIM_POD",
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                Option::<i64>::None,
                Some(m.key_or_label.as_str()),
                Option::<String>::None,
                Some(hnode.as_str()),
                Some(huid.as_str()),
                hname.as_deref(),
                "HOLDER_POD",
                hpid,
                hcomm.as_deref(),
                Option::<String>::None,
                Option::<i64>::None,
                addr_or_path.as_deref(),
                serde_json::to_string(&vec![&m.secret_id])?,
                serde_json::to_string(&vec![&m.sha256_prefix])?,
                Some(format!(
                    "TOKEN_POD_UID_MISMATCH: {} (claim pod={}) sighted in {} (pid={:?}) via {}",
                    m.key_or_label, claim_name, holder_name, hpid, loc_kind
                )),
                "HIGH",
                json!({
                    "anomaly_code": "TOKEN_POD_UID_MISMATCH",
                    "secret_id": m.secret_id,
                    "jwt_pod_uid": m.jwt_pod_uid,
                    "jwt_pod_name": m.jwt_pod_name,
                    "holder_node": hnode,
                    "holder_pod_uid": huid,
                    "holder_pod_name": hname,
                    "location_kind": loc_kind,
                    "address_or_path": addr_or_path,
                })
                .to_string(),
            ])?;
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ShellTokenUse {
    variable: String,
    token_file_offset: usize,
    command_file_offset: usize,
    response_file_offset: Option<usize>,
    response_status: Option<u16>,
}

fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

fn shell_variable_before_equals(bytes: &[u8], equals: usize) -> Option<String> {
    if bytes.get(equals) != Some(&b'=') {
        return None;
    }
    let mut start = equals;
    while start > 0 && equals - start < 64 {
        let c = bytes[start - 1];
        if c.is_ascii_alphanumeric() || c == b'_' {
            start -= 1;
        } else {
            break;
        }
    }
    let name = bytes.get(start..equals)?;
    if name.is_empty() || !(name[0].is_ascii_alphabetic() || name[0] == b'_') {
        return None;
    }
    // An identifier embedded in a longer word is not a shell assignment.
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_string)
}

fn shell_response_status(bytes: &[u8], variable: &str) -> Option<(usize, u16)> {
    let assignment = format!("{variable}=");
    let mut start = 0;
    while let Some(offset) = find_bytes(bytes, assignment.as_bytes(), start) {
        start = offset + assignment.len();
        // The command text contains response=$(curl ...); only a retained value
        // beginning with a JSON object or array is treated as a response buffer.
        if !matches!(bytes.get(start), Some(&b'{' | &b'[')) {
            continue;
        }
        let end = bytes[start..bytes.len().min(start.saturating_add(65_536))]
            .iter()
            .position(|&b| b == 0)
            .map(|n| start + n)
            .unwrap_or(bytes.len().min(start.saturating_add(65_536)));
        if let Some(status_pos) =
            find_bytes(bytes, b"HTTP_STATUS:", start).filter(|&pos| pos + 15 <= end)
        {
            let digits = &bytes[status_pos + 12..status_pos + 15];
            if digits.iter().all(u8::is_ascii_digit) {
                let code = std::str::from_utf8(digits).ok()?.parse().ok()?;
                return Some((offset, code));
            }
        }
    }
    None
}

fn shell_token_use(bytes: &[u8], token: &str) -> Option<ShellTokenUse> {
    if token.len() < 32 {
        return None;
    }
    let mut start = 0;
    while let Some(token_at) = find_bytes(bytes, token.as_bytes(), start) {
        start = token_at + token.len();
        let Some(equals) = token_at.checked_sub(1) else {
            continue;
        };
        let Some(variable) = shell_variable_before_equals(bytes, equals) else {
            continue;
        };
        if bytes
            .get(start)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_')
        {
            continue;
        }
        let header = format!("Authorization: Bearer ${variable}");
        let mut command_start = 0;
        while let Some(command_at) = find_bytes(bytes, header.as_bytes(), command_start) {
            command_start = command_at + header.len();
            let prefix_start = command_at.saturating_sub(256);
            let prefix = &bytes[prefix_start..command_at];
            let Some(curl_rel) = prefix.windows(4).rposition(|window| window == b"curl") else {
                continue;
            };
            let curl_at = prefix_start + curl_rel;
            if find_bytes(bytes, b"-H", curl_at).is_none_or(|pos| pos >= command_at) {
                continue;
            }
            let response_var = curl_at.checked_sub(3).and_then(|equals| {
                (bytes.get(curl_at - 2..curl_at) == Some(b"$("))
                    .then(|| shell_variable_before_equals(bytes, equals))
                    .flatten()
            });
            let response = response_var
                .as_deref()
                .and_then(|name| shell_response_status(bytes, name));
            return Some(ShellTokenUse {
                variable,
                token_file_offset: token_at,
                command_file_offset: command_at,
                response_file_offset: response.map(|(offset, _)| offset),
                response_status: response.map(|(_, status)| status),
            });
        }
    }
    None
}

/// Correlate a foreign Pod's carved ServiceAccount JWT candidate with a shell
/// variable passed to curl's Authorization header in that same process Core.
/// The optional HTTP status is a retained shell variable, not a verified wire
/// response, so this chain never claims server-side authentication success.
pub(crate) fn populate_shell_token_use_chains_from_db(
    tx: &Transaction,
    scope: &str,
    inputs: crate::observations::Inputs<'_>,
    pod_targets: &[PodTarget],
) -> Result<()> {
    struct Candidate {
        secret_id: String,
        sha256_prefix: String,
        token: String,
        claim_node: String,
        claim_pod_uid: String,
        claim_pod_name: Option<String>,
        holder_node: String,
        holder_pod_uid: String,
        holder_pod_name: Option<String>,
        host_pid: i64,
        comm: Option<String>,
        core_path: String,
        core_input_id: String,
    }
    let mut target_by_input_id: HashMap<String, &PodTarget> = HashMap::new();
    for t in pod_targets {
        target_by_input_id.insert(format!("core:{}", t.target_id), t);
        target_by_input_id.insert(t.target_id.clone(), t);
    }
    let mut candidates = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT l.secret_id, l.sha256_prefix, l.raw_value,
                    claim.node_name, l.jwt_pod_uid, claim.pod_name,
                    sight.node_name, sight.pod_uid, sight.pod_name, sight.host_pid,
                    sight.comm, input.file_path, proc.core_input_id
             FROM secret_lineage l
             JOIN secret_sightings sight ON sight.secret_id=l.secret_id
             JOIN pod_inventory claim ON claim.pod_uid=l.jwt_pod_uid
             JOIN pod_inventory holder ON holder.pod_uid=sight.pod_uid
             JOIN processes proc ON proc.host_pid=sight.host_pid AND proc.pod_uid=sight.pod_uid
             JOIN inputs input ON input.input_id=proc.core_input_id
             WHERE l.secret_kind IN ('k8s_sa_jwt_candidate','k8s_sa_jwt')
               AND l.raw_value IS NOT NULL AND l.jwt_pod_uid IS NOT NULL
               AND sight.location_kind LIKE 'core_%'
               AND input.input_kind='poddump_core'",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let Some(claim_pod_uid) =
                normalize_pod_uid(row.get::<_, Option<String>>(4)?.as_deref())
            else {
                continue;
            };
            let Some(holder_pod_uid) =
                normalize_pod_uid(row.get::<_, Option<String>>(7)?.as_deref())
            else {
                continue;
            };
            if claim_pod_uid == holder_pod_uid {
                continue;
            }
            candidates.push(Candidate {
                secret_id: row.get(0)?,
                sha256_prefix: row.get(1)?,
                token: row.get(2)?,
                claim_node: row.get(3)?,
                claim_pod_uid,
                claim_pod_name: row.get(5)?,
                holder_node: row.get(6)?,
                holder_pod_uid,
                holder_pod_name: row.get(8)?,
                host_pid: row.get(9)?,
                comm: row.get(10)?,
                core_path: row.get(11)?,
                core_input_id: row.get(12)?,
            });
        }
    }
    let mut stmt_chain = tx.prepare(INSERT_CHAIN)?;
    let mut seen = HashSet::new();
    for candidate in candidates {
        let key = (
            candidate.secret_id.clone(),
            candidate.holder_node.clone(),
            candidate.holder_pod_uid.clone(),
            candidate.host_pid,
        );
        if !seen.insert(key) {
            continue;
        }
        // Shell Cores are normally small. Bound this supplemental byte scan so
        // large application Cores do not change normal analysis cost.
        let use_evidence = if let Some(target) = target_by_input_id.get(&candidate.core_input_id) {
            let Ok(core) = inputs.core(target) else {
                continue;
            };
            if core.map.len() > 64 * 1024 * 1024 {
                continue;
            }
            shell_token_use(&core.map, &candidate.token)
        } else if matches!(inputs, crate::observations::Inputs::Capture) {
            let path = std::path::PathBuf::from(&candidate.core_path);
            if !std::fs::metadata(&path).is_ok_and(|meta| meta.len() <= 64 * 1024 * 1024) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            shell_token_use(&bytes, &candidate.token)
        } else {
            None
        };
        let Some(use_evidence) = use_evidence else {
            continue;
        };
        let chain_id = format!(
            "chain:shell-token:{scope}:{}:{}:{}",
            candidate.sha256_prefix, candidate.holder_pod_uid, candidate.host_pid
        );
        let holder_name = candidate
            .holder_pod_name
            .as_deref()
            .unwrap_or(&candidate.holder_pod_uid);
        let claim_name = candidate
            .claim_pod_name
            .as_deref()
            .unwrap_or(&candidate.claim_pod_uid);
        stmt_chain.execute(params![
            chain_id,
            scope,
            "credential_shell_token_use",
            candidate.claim_node,
            candidate.claim_pod_uid,
            candidate.claim_pod_name,
            "JWT_CLAIM_POD",
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            candidate.holder_node,
            candidate.holder_pod_uid,
            candidate.holder_pod_name,
            "SHELL_CORE",
            candidate.host_pid,
            candidate.comm,
            Option::<String>::None,
            Option::<i64>::None,
            Option::<String>::None,
            serde_json::to_string(&vec![&candidate.secret_id])?,
            serde_json::to_string(&vec![&candidate.sha256_prefix])?,
            Some(format!(
                "SA token claiming {claim_name} is in {holder_name} shell Core; variable ${} is passed to curl Authorization header; retained shell response status={}",
                use_evidence.variable,
                use_evidence
                    .response_status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "unavailable".into())
            )),
            if use_evidence.response_status.is_some() {
                "MEDIUM"
            } else {
                "LOW"
            },
            json!({
                "secret_id": candidate.secret_id,
                "jwt_claim_pod_uid": candidate.claim_pod_uid,
                "holder_pod_uid": candidate.holder_pod_uid,
                "holder_pid": candidate.host_pid,
                "token_variable": use_evidence.variable,
                "token_core_file_offset": use_evidence.token_file_offset,
                "curl_header_core_file_offset": use_evidence.command_file_offset,
                "response_core_file_offset": use_evidence.response_file_offset,
                "shell_response_status": use_evidence.response_status,
                "status_source": "retained_shell_variable",
                "network_response_verified": false,
            })
            .to_string(),
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod shell_token_use_tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};

    const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJrb2tlbiI6InNvdXJjZSJ9.signature123456789";

    #[test]
    fn requires_exact_foreign_token_assignment_and_matching_curl_variable() {
        let core = format!(
            "stolen={TOKEN}\0response=$(curl -H \"Authorization: Bearer $stolen\" -w 'HTTP_STATUS:%{{http_code}}' \"$api\")\0response={{\"kind\":\"ConfigMap\"}}HTTP_STATUS:200\0"
        );
        let found = shell_token_use(core.as_bytes(), TOKEN).unwrap();
        assert_eq!(found.variable, "stolen");
        assert_eq!(found.response_status, Some(200));
        assert!(found.response_file_offset.is_some());
        assert!(
            shell_token_use(core.as_bytes(), "different-token-with-at-least-32-bytes").is_none()
        );
        assert!(shell_token_use(
            format!("stolen={TOKEN}\0curl -H \"Authorization: Bearer $own\"").as_bytes(),
            TOKEN
        )
        .is_none());
    }

    #[test]
    fn persists_only_foreign_pod_shell_use_and_labels_status_as_local() {
        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let core_path = dir.path().join("shell.core");
        std::fs::write(
            &core_path,
            format!(
                "stolen={TOKEN}\0response=$(curl -H \"Authorization: Bearer $stolen\" -w 'HTTP_STATUS:%{{http_code}}' \"$api\")\0response={{\"ok\":true}}HTTP_STATUS:200\0"
            ),
        )
        .unwrap();
        let claim = "11111111-1111-1111-1111-111111111111";
        let holder = "22222222-2222-2222-2222-222222222222";
        let tx = db.transaction().unwrap();
        tx.execute(
            "INSERT INTO pod_inventory(node_name,pod_uid,pod_name,state,confidence,basis_json)
             VALUES('node',?1,'source','active','HIGH','{}'),
                   ('node',?2,'holder','active','HIGH','{}')",
            params![claim, holder],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name)
             VALUES('run','0','complete','boot','node')",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
             VALUES('core','run','poddump_core',?1,'',1,'complete')",
            [core_path.to_string_lossy().as_ref()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO processes(process_key,host_pid,comm,pod_uid,core_input_id,match_status,detail_file,json_pointer)
             VALUES('shell',42,'sh',?1,'core','matched','','')",
            [holder],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix,raw_value,jwt_pod_uid)
             VALUES('jwt','k8s_sa_jwt_candidate','source-sa','deadbeef',?1,?2)",
            params![TOKEN, claim],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,host_pid,comm,location_kind)
             VALUES('jwt','node',?1,'holder',42,'sh','core_rw_jwt')",
            [holder],
        )
        .unwrap();
        populate_shell_token_use_chains_from_db(
            &tx,
            "single_node",
            crate::observations::Inputs::Capture,
            &[],
        )
        .unwrap();
        let (kind, confidence, basis): (String, String, String) = tx
            .query_row(
                "SELECT chain_kind,confidence,basis_json FROM cross_layer_chains",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(kind, "credential_shell_token_use");
        assert_eq!(confidence, "MEDIUM");
        let basis: Value = serde_json::from_str(&basis).unwrap();
        assert_eq!(basis["shell_response_status"], 200);
        assert_eq!(basis["network_response_verified"], false);
        assert!(!basis.to_string().contains(TOKEN));
    }

    #[test]
    fn shell_token_use_works_from_observations_db_without_raw_core() {
        let dir = tempfile::tempdir().unwrap();
        let core_path = dir.path().join("shell.core");
        let payload = format!(
            "stolen={TOKEN}\0response=$(curl -H \"Authorization: Bearer $stolen\" -w 'HTTP_STATUS:%{{http_code}}' \"$api\")\0response={{\"ok\":true}}HTTP_STATUS:200\0"
        );
        let mut elf = vec![0u8; 64 + 56 + payload.len()];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // little endian
        elf[6] = 1;
        elf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes()); // RW
        elf[ph + 8..ph + 16].copy_from_slice(&120u64.to_le_bytes()); // p_offset
        elf[ph + 16..ph + 24].copy_from_slice(&0x10000u64.to_le_bytes()); // p_vaddr
        elf[ph + 32..ph + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        elf[120..].copy_from_slice(payload.as_bytes());
        std::fs::write(&core_path, &elf).unwrap();

        let target = PodTarget {
            target_id: "42:10".into(),
            host_pid: 42,
            starttime_ticks: 10,
            pod_uid: Some("22222222-2222-2222-2222-222222222222".into()),
            pod_name: Some("holder".into()),
            pod_namespace: Some("default".into()),
            container_id: Some("cid".into()),
            container_name: Some("sh".into()),
            executable: Some("/bin/sh".into()),
            args: vec!["sh".into()],
            cgroup: None,
            core_path: core_path.clone(),
            manifest_path: dir.path().join("manifest.json"),
            manifest_mappings: vec![],
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            capture_status: "complete".into(),
        };

        let obs_db = Connection::open_in_memory().unwrap();
        obs_db
            .execute_batch(include_str!("../sql/observations.sql"))
            .unwrap();
        crate::observations::save_core_for_test(&obs_db, &target).unwrap();
        std::fs::remove_file(&core_path).unwrap();
        assert!(!core_path.exists());

        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let claim = "11111111-1111-1111-1111-111111111111";
        let holder = "22222222-2222-2222-2222-222222222222";
        let tx = db.transaction().unwrap();
        tx.execute(
            "INSERT INTO pod_inventory(node_name,pod_uid,pod_name,state,confidence,basis_json)
             VALUES('node',?1,'source','active','HIGH','{}'),
                   ('node',?2,'holder','active','HIGH','{}')",
            params![claim, holder],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name)
             VALUES('run','0','complete','boot','node')",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
             VALUES('core:42:10','run','poddump_core',?1,'',1,'complete')",
            [core_path.to_string_lossy().as_ref()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO processes(process_key,host_pid,comm,pod_uid,core_input_id,match_status,detail_file,json_pointer)
             VALUES('shell',42,'sh',?1,'core:42:10','matched','','')",
            [holder],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix,raw_value,jwt_pod_uid)
             VALUES('jwt','k8s_sa_jwt_candidate','source-sa','deadbeef',?1,?2)",
            params![TOKEN, claim],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,host_pid,comm,location_kind)
             VALUES('jwt','node',?1,'holder',42,'sh','core_rw_jwt')",
            [holder],
        )
        .unwrap();
        let cores = std::cell::RefCell::new(HashMap::new());
        let inputs = crate::observations::Inputs::observations(&obs_db, &cores);
        populate_shell_token_use_chains_from_db(&tx, "single_node", inputs, &[target]).unwrap();
        let basis: String = tx
            .query_row("SELECT basis_json FROM cross_layer_chains", [], |r| {
                r.get(0)
            })
            .unwrap();
        let basis: Value = serde_json::from_str(&basis).unwrap();
        assert_eq!(basis["shell_response_status"], 200);
        assert_eq!(basis["token_core_file_offset"], 120 + 7);
    }
}

/// Populate cluster `container_drift_files`, cross-node-enriched `session_buffers`,
/// and cluster-wide + multi-hop `cross_layer_chains`.
pub(crate) fn populate_cluster_cross_layer(
    tx: &Transaction,
    node_dirs: &[crate::cluster::NodeProjection],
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

    for crate::cluster::NodeProjection {
        slug, rows: ndb, ..
    } in node_dirs
    {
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
                if let Some(act) = summarize_runtime_actors_from_db(ndb, tids, pks) {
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
            let mut drift_cols: HashSet<String> = HashSet::new();
            if let Ok(mut s) = ndb.prepare("PRAGMA table_info(container_drift_files)") {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(cn) = r.get::<_, String>(1) {
                            drift_cols.insert(cn);
                        }
                    }
                }
            }
            let has_dec = drift_cols.contains("decrypted_status");
            let dec_select = if has_dec {
                "decrypted_status, decrypted_preview_utf8, decrypted_preview_hex, decrypted_basis_json"
            } else {
                "NULL, NULL, NULL, NULL"
            };
            let drift_q = format!(
                "SELECT drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid, comm,
                        drift_kind, backing_source, path, file_id, inode_address, unlinked, is_executable,
                        elf_classification, size_bytes, recovered_bytes, sha256, reconstructed_unit_count,
                        preview_text, basis_json, {dec_select}
                 FROM container_drift_files"
            );
            if let Ok(mut s) = ndb.prepare(&drift_q) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let did: String = r.get(0)?;
                        let fid: Option<String> = r.get(11)?;
                        let uid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
                        let path: String = r.get(10)?;
                        let elf_cls: Option<String> = r.get(15)?;
                        if let Some(ref u) = uid {
                            let label =
                                format!("{path} [{}]", elf_cls.as_deref().unwrap_or("drift"));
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
                                preview_text, basis_json, decrypted_status, decrypted_preview_utf8,
                                decrypted_preview_hex, decrypted_basis_json
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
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
                                r.get::<_, Option<String>>(22)?,
                                r.get::<_, Option<String>>(23)?,
                                r.get::<_, Option<String>>(24)?,
                                r.get::<_, Option<String>>(25)?,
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

        if has_table("cross_layer_chains") {
            let mut s = ndb.prepare(
                "SELECT chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
                        src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
                        dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
                        payload_summary, confidence, basis_json
                 FROM cross_layer_chains
                 WHERE chain_kind <> 'credential_pod_mismatch'",
            )?;
            // Credential mismatches are recomputed from the merged sightings below.
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let cid: String = r.get(0)?;
                let orig_scope: String = r.get(1)?;
                let merged_scope = if orig_scope == "single_node" {
                    "node"
                } else {
                    orig_scope.as_str()
                };
                tx.execute(
                            "INSERT OR REPLACE INTO cross_layer_chains(
                                chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
                                src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
                                dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
                                dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json, correlation_ids_json,
                                payload_summary, confidence, basis_json
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
                            params![
                                format!("{slug}:{cid}"),
                                merged_scope,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<i64>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, Option<String>>(9)?,
                                r.get::<_, Option<i64>>(10)?,
                                r.get::<_, Option<String>>(11)?,
                                r.get::<_, Option<String>>(12)?,
                                r.get::<_, Option<String>>(13)?,
                                normalize_pod_uid(r.get::<_, Option<String>>(14)?.as_deref()),
                                r.get::<_, Option<String>>(15)?,
                                r.get::<_, Option<String>>(16)?,
                                r.get::<_, Option<i64>>(17)?,
                                r.get::<_, Option<String>>(18)?,
                                r.get::<_, Option<String>>(19)?,
                                r.get::<_, Option<i64>>(20)?,
                                r.get::<_, Option<String>>(21)?,
                                r.get::<_, Option<String>>(22)?,
                                r.get::<_, Option<String>>(23)?,
                                r.get::<_, Option<String>>(24)?,
                                r.get::<_, String>(25)?,
                                r.get::<_, Option<String>>(26)?,
                            ],
                        )?;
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

    let mut stmt_chain = tx.prepare(INSERT_CHAIN)?;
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

    let pod_meta_by_uid: HashMap<String, (Option<String>, Option<String>)> = pods_by_uid
        .iter()
        .map(|(k, p)| (k.clone(), (p.pod_name.clone(), p.pod_namespace.clone())))
        .collect();
    populate_cluster_peer_aead_decryption(tx, node_dirs, &pod_meta_by_uid, &workload_adj)?;
    populate_typed_request_chains(tx)?;
    Ok(())
}

fn populate_cluster_peer_aead_decryption(
    tx: &Transaction,
    node_dirs: &[crate::cluster::NodeProjection],
    pod_meta_by_uid: &HashMap<String, (Option<String>, Option<String>)>,
    workload_adj: &HashMap<String, HashSet<String>>,
) -> Result<()> {
    let mut keys: Vec<AeadKeyCandidate> = Vec::new();
    let mut seen_keys: HashSet<Vec<u8>> = HashSet::new();
    if let Ok(mut s) = tx.prepare(
        "SELECT key_or_label, raw_value, origin_pod_uid FROM secret_lineage
         WHERE raw_value IS NOT NULL AND (secret_kind = 'symmetric_key' OR raw_value LIKE '0x%')",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let lbl: String = r.get(0)?;
                let raw: String = r.get(1)?;
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
                if let Some(bytes) = decode_exact_hex_sym_key(&raw, true) {
                    if seen_keys.insert(bytes.clone()) {
                        keys.push(AeadKeyCandidate {
                            key: bytes,
                            label: lbl,
                            pod_uid: puid,
                            host_pid: None,
                            paired_ivs_16: Vec::new(),
                            paired_nonces_12: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    #[derive(Clone)]
    struct ClusterFrameCand {
        node_name: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        process_key: Option<String>,
        target_id: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        source_kind: String,
        fd: Option<i64>,
        sock_address: Option<String>,
        local_ep: Option<String>,
        remote_ep: Option<String>,
        peer_node: Option<String>,
        peer_pod_uid: Option<String>,
        peer_pod_name: Option<String>,
        addr_or_off: Option<String>,
        raw: Vec<u8>,
    }
    let mut frame_cands: Vec<ClusterFrameCand> = Vec::new();

    for crate::cluster::NodeProjection {
        slug,
        dir: node_dir,
        rows: ndb,
    } in node_dirs
    {
        let node_name: String = ndb
            .query_row("SELECT node_name FROM capture_nodes LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap_or_else(|_| slug.clone());
        let mut proc_by_tid: HashMap<String, (String, i64, String, Option<String>)> =
            HashMap::new();
        {
            if let Ok(mut s) = ndb.prepare(
                "SELECT key_or_label, raw_value, origin_pod_uid FROM secret_lineage
                 WHERE raw_value IS NOT NULL AND (secret_kind = 'symmetric_key' OR raw_value LIKE '0x%')",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let lbl: String = r.get(0)?;
                        let raw: String = r.get(1)?;
                        let puid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
                        if let Some(bytes) = decode_exact_hex_sym_key(&raw, true) {
                            if seen_keys.insert(bytes.clone()) {
                                keys.push(AeadKeyCandidate {
                                    key: bytes,
                                    label: lbl,
                                    pod_uid: puid,
                                    host_pid: None,
                                    paired_ivs_16: Vec::new(),
                                    paired_nonces_12: Vec::new(),
                                });
                            }
                        }
                    }
                }
            }
            if let Ok(mut s) = ndb.prepare(
                "SELECT process_key, target_id, host_pid, comm, pod_uid FROM processes WHERE target_id IS NOT NULL",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(Some(tid)) = r.get::<_, Option<String>>(1) {
                            proc_by_tid.insert(
                                tid,
                                (
                                    r.get(0)?,
                                    r.get(2)?,
                                    r.get(3)?,
                                    normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
                                ),
                            );
                        }
                    }
                }
            }
            if let Ok(mut s) = ndb.prepare(
                "SELECT ro.target_id, ro.type_name, rr.path, rr.byte_offset, rr.byte_length
                 FROM runtime_objects ro
                 JOIN record_refs rr ON rr.record_id = ro.record_id",
            ) {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let tid: String = r.get(0)?;
                        let tname: Option<String> = r.get(1)?;
                        let rel_path: String = r.get(2)?;
                        let boff: i64 = r.get(3)?;
                        let blen: i64 = r.get(4)?;
                        let Some(val) = crate::reader::read_record_at(
                            ndb,
                            node_dir,
                            &rel_path,
                            Some(boff),
                            Some(blen),
                        ) else {
                            continue;
                        };
                        let pinfo = proc_by_tid.get(&tid);
                        let puid = pinfo.and_then(|p| p.3.clone());
                        let pmeta = puid.as_deref().and_then(|u| pod_meta_by_uid.get(u));
                        let mut fk = Vec::new();
                        let mut ff = Vec::new();
                        extract_sym_keys_and_frames_from_json(
                            &val,
                            tname.as_deref().unwrap_or(""),
                            tname.as_deref().unwrap_or("runtime_object"),
                            tname.as_deref().is_some_and(is_sym_key_field),
                            &mut fk,
                            &mut ff,
                        );
                        for (k, lbl) in fk {
                            if seen_keys.insert(k.clone()) {
                                keys.push(AeadKeyCandidate {
                                    key: k,
                                    label: lbl,
                                    pod_uid: puid.clone(),
                                    host_pid: pinfo.map(|p| p.1),
                                    paired_ivs_16: Vec::new(),
                                    paired_nonces_12: Vec::new(),
                                });
                            }
                        }
                        for (raw, lbl) in ff {
                            frame_cands.push(ClusterFrameCand {
                                node_name: node_name.clone(),
                                pod_uid: puid.clone(),
                                pod_name: pmeta.and_then(|p| p.0.clone()),
                                pod_ns: pmeta.and_then(|p| p.1.clone()),
                                process_key: pinfo.map(|p| format!("{slug}:{}", p.0)),
                                target_id: Some(format!("{slug}:{tid}")),
                                host_pid: pinfo.map(|p| p.1),
                                comm: pinfo.map(|p| p.2.clone()),
                                source_kind: "aead_cross_node_frame".to_string(),
                                fd: None,
                                sock_address: None,
                                local_ep: None,
                                remote_ep: None,
                                peer_node: None,
                                peer_pod_uid: None,
                                peer_pod_name: None,
                                addr_or_off: Some(lbl),
                                raw,
                            });
                        }
                    }
                }
            };
        }
    }

    if keys.is_empty() {
        return Ok(());
    }

    // Also include existing un-decrypted `session_buffers` (`preview_hex` >= 28B, non-aead/non-tls)
    if let Ok(mut s) = tx.prepare(
        "SELECT node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm,
                fd, sock_address, local_endpoint, remote_endpoint, peer_node, peer_pod_uid, peer_pod_name,
                address_or_offset, preview_hex, protocol
         FROM session_buffers
         WHERE preview_hex IS NOT NULL AND length(preview_hex) >= 56 AND protocol NOT IN ('aead', 'tls')",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let phex: String = r.get(16)?;
                if let Ok(raw) = hex::decode(phex.trim()) {
                    if raw.len() >= 28 {
                        frame_cands.push(ClusterFrameCand {
                            node_name: r.get(0)?,
                            pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref()),
                            pod_name: r.get(2)?,
                            pod_ns: r.get(3)?,
                            process_key: r.get(4)?,
                            target_id: r.get(5)?,
                            host_pid: r.get(6)?,
                            comm: r.get(7)?,
                            source_kind: "aead_cross_node_socket".to_string(),
                            fd: r.get(8)?,
                            sock_address: r.get(9)?,
                            local_ep: r.get(10)?,
                            remote_ep: r.get(11)?,
                            peer_node: r.get(12)?,
                            peer_pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(13)?.as_deref()),
                            peer_pod_name: r.get(14)?,
                            addr_or_off: r.get(15)?,
                            raw,
                        });
                    }
                }
            }
        }
    }

    let mut existing_sess: usize = tx
        .query_row("SELECT COUNT(*) FROM session_buffers", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize;
    let mut existing_aead_sha: HashSet<(Option<String>, String)> = HashSet::new();
    if let Ok(mut s) =
        tx.prepare("SELECT pod_uid, preview_hex FROM session_buffers WHERE protocol = 'aead'")
    {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref());
                if let Ok(Some(ph)) = r.get::<_, Option<String>>(1) {
                    existing_aead_sha.insert((puid, ph));
                }
            }
        }
    }

    let mut stmt_sess = tx.prepare(
        "INSERT OR REPLACE INTO session_buffers(
            session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id, host_pid, comm,
            protocol, direction, source_kind, fd, sock_address, local_endpoint, remote_endpoint,
            peer_node, peer_pod_uid, peer_pod_name, method_or_status, path_or_uri, host_header,
            correlation_ids_json, byte_length, address_or_offset, preview_utf8, preview_hex, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
    )?;
    for fc in frame_cands {
        let ordered =
            order_aead_keys_for_scope(&keys, fc.pod_uid.as_deref(), fc.host_pid, workload_adj);
        for kc in ordered {
            let hits = try_aead_decrypt_blob_any_cipher(&kc.key, &fc.raw);
            if hits.is_empty() {
                continue;
            }
            let mut combined = Vec::new();
            for h in &hits {
                combined.extend_from_slice(&h.plaintext);
            }
            let phex = hex::encode(&combined[..combined.len().min(512)]);
            if !existing_aead_sha.insert((fc.pod_uid.clone(), phex.clone())) {
                break;
            }
            let (method_s, uri_s, host_h, prev_utf8) =
                format_decrypted_tls_payload(&combined, None);
            let corr = extract_correlation_ids(&prev_utf8);
            let key_pod = kc.pod_uid.as_deref().and_then(|u| pod_meta_by_uid.get(u));
            let peer_uid = fc.peer_pod_uid.clone().or_else(|| kc.pod_uid.clone());
            let peer_name = fc
                .peer_pod_name
                .clone()
                .or_else(|| key_pod.and_then(|p| p.0.clone()));
            let cross_node =
                kc.pod_uid.is_some() && fc.pod_uid.is_some() && kc.pod_uid != fc.pod_uid;
            let basis = json!({
                "tag_verified": true,
                "cipher": hits[0].cipher,
                "layout": hits[0].layout,
                "nonce_hex": hex::encode(hits[0].nonce),
                "record_count": hits.len(),
                "key_label": kc.label,
                "key_sha256_prefix": &hex::encode(Sha256::digest(&kc.key))[..12],
                "key_owner_pod_uid": kc.pod_uid,
                "cross_node_peer_key": cross_node,
            });
            existing_sess += 1;
            stmt_sess.execute(params![
                format!("sess:cluster:{existing_sess}:{}", fc.source_kind),
                fc.node_name,
                fc.pod_uid,
                fc.pod_name,
                fc.pod_ns,
                fc.process_key,
                fc.target_id,
                fc.host_pid,
                fc.comm,
                "aead",
                Some(if cross_node { "cross_node" } else { "buffer" }),
                fc.source_kind,
                fc.fd,
                fc.sock_address,
                fc.local_ep,
                fc.remote_ep,
                fc.peer_node,
                peer_uid,
                peer_name,
                method_s,
                uri_s,
                host_h,
                serde_json::to_string(&corr)?,
                combined.len() as i64,
                fc.addr_or_off,
                prev_utf8,
                phex,
                basis.to_string(),
            ])?;
            break;
        }
    }
    Ok(())
}

fn emit_library_resource_chains(
    tx: &Transaction,
    node_name: &str,
    pod_by_uid: &HashMap<String, PodInfo>,
    proc_by_pid: &HashMap<i64, ProcInfo>,
    actor_by_pod: &HashMap<String, String>,
    stmt_chain: &mut Statement<'_>,
    chain_seq: &mut usize,
) -> Result<()> {
    // 1. Subprocess exec chains from os/exec.Cmd / std::process::Child -> kernel child PID
    {
        let mut s = tx.prepare(
            "SELECT ra.target_id, ra.value_summary, ra.laddr, ra.path, ra.url,
                    p.pod_uid, p.pod_name, p.host_pid, p.comm
             FROM runtime_artifacts ra
             LEFT JOIN processes p ON p.target_id = ra.target_id
             WHERE ra.artifact_kind = 'exec_cmd'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let summary: Option<String> = r.get(1)?;
            let addr: Option<String> = r.get(2)?;
            let path: Option<String> = r.get(3)?;
            let related_pid_str: Option<String> = r.get(4)?;
            let child_pid = related_pid_str
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok());
            let src_puid = normalize_pod_uid(r.get::<_, Option<String>>(5)?.as_deref());
            let src_pname: Option<String> = r.get(6)?;
            let src_pid: Option<i64> = r.get(7)?;
            let src_comm: Option<String> = r.get(8)?;
            // os/exec child_pid may be a PID in the caller's namespace, while
            // proc_by_pid is keyed by host PID. A numeric collision alone must
            // not turn an unrelated host task into a high-confidence child.
            let expected_comm = path.as_deref().and_then(|p| p.rsplit('/').next());
            let child_proc = child_pid
                .and_then(|pid| proc_by_pid.get(&pid))
                .filter(|proc| {
                    src_puid
                        .as_deref()
                        .is_some_and(|uid| proc.pod_uid.as_deref() == Some(uid))
                        && expected_comm.is_some_and(|name| proc.comm == name)
                });
            *chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                "exec_subprocess_chain",
                node_name,
                src_puid.as_deref(),
                src_pname.as_deref(),
                src_puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .map(|p| p.state.as_str())
                    .unwrap_or("active"),
                src_pid,
                src_comm.as_deref(),
                addr,
                Option::<i64>::None,
                path.as_deref(),
                Option::<String>::None,
                child_proc.map(|_| node_name),
                child_proc.and_then(|cp| cp.pod_uid.as_deref()),
                child_proc.and_then(|cp| cp.pod_name.as_deref()),
                child_proc.map(|_| "active").unwrap_or("child_process"),
                child_pid,
                child_proc.map(|cp| cp.comm.as_str()),
                Option::<String>::None,
                Option::<i64>::None,
                Option::<String>::None,
                "[]",
                "[]",
                summary.unwrap_or_else(|| "Subprocess spawn structure".into()),
                if child_proc.is_some() {
                    "HIGH"
                } else {
                    "MEDIUM"
                },
                json!({ "basis": "runtime_exec_cmd_to_process", "child_pid": child_pid })
                    .to_string(),
            ])?;
        }
    }

    // 2. Database & SSH session chains from session_buffers
    {
        let mut s = tx.prepare(
            "SELECT source_kind, pod_uid, pod_name, host_pid, comm, fd, sock_address,
                    local_endpoint, remote_endpoint, peer_pod_uid, peer_pod_name, path_or_uri, preview_utf8
             FROM session_buffers
             WHERE source_kind IN ('go_db_client','native_sqlite_db','native_pg_conn','go_ssh_session')
               AND (sock_address IS NOT NULL OR remote_endpoint IS NOT NULL OR path_or_uri IS NOT NULL)",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let skind: String = r.get(0)?;
            let src_puid = normalize_pod_uid(r.get::<_, Option<String>>(1)?.as_deref());
            let src_pname: Option<String> = r.get(2)?;
            let src_pid: Option<i64> = r.get(3)?;
            let src_comm: Option<String> = r.get(4)?;
            let fd: Option<i64> = r.get(5)?;
            let sock_addr: Option<String> = r.get(6)?;
            let local_ep: Option<String> = r.get(7)?;
            let remote_ep: Option<String> = r.get(8)?;
            let peer_puid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
            let peer_pname: Option<String> = r.get(10)?;
            let uri_or_db: Option<String> = r.get(11)?;
            let preview: Option<String> = r.get(12)?;
            let ckind = if skind == "go_ssh_session" {
                "ssh_tunnel_chain"
            } else {
                "db_session_chain"
            };
            *chain_seq += 1;
            stmt_chain.execute(params![
                format!("chain:node:{chain_seq}"),
                "single_node",
                ckind,
                node_name,
                src_puid.as_deref(),
                src_pname.as_deref(),
                src_puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .map(|p| p.state.as_str())
                    .unwrap_or("active"),
                src_pid,
                src_comm.as_deref(),
                src_puid.as_deref().and_then(|u| actor_by_pod.get(u)),
                fd,
                local_ep.as_deref(),
                Option::<String>::None,
                peer_puid.as_deref().map(|_| node_name),
                peer_puid.as_deref(),
                peer_pname.as_deref(),
                if peer_puid.is_some() {
                    "active"
                } else {
                    "endpoint_or_file"
                },
                Option::<i64>::None,
                Option::<String>::None,
                peer_puid.as_deref().and_then(|u| actor_by_pod.get(u)),
                Option::<i64>::None,
                remote_ep.or(uri_or_db),
                "[]",
                "[]",
                preview.unwrap_or_else(|| skind.clone()),
                if sock_addr.is_some() {
                    "HIGH"
                } else {
                    "MEDIUM"
                },
                json!({ "source_kind": skind, "sock_address": sock_addr }).to_string(),
            ])?;
        }
    }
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
    tx.execute(
        "INSERT OR REPLACE INTO cross_layer_chains(
            chain_id,scope,chain_kind,src_node,src_pod_uid,src_pod_name,src_pid,src_comm,
            src_runtime_actor,src_fd,src_endpoint,dst_node,dst_pod_uid,dst_pod_name,dst_endpoint,
            data_artifacts_json,correlation_ids_json,payload_summary,confidence,basis_json)
         SELECT 'request:' || session_id,'intra_node',
            CASE WHEN source_kind='go_grpc_stream' THEN 'go_grpc_request_association' ELSE 'go_http2_request_association' END,
            node_name,pod_uid,pod_name,host_pid,comm,
            source_kind || ' ' || COALESCE(address_or_offset,''),
            fd,local_endpoint,peer_node,peer_pod_uid,peer_pod_name,remote_endpoint,'[]','[]',
            COALESCE(method_or_status,'') || ' ' || COALESCE(path_or_uri,''),'MEDIUM',basis_json
         FROM session_buffers
         WHERE source_kind IN ('go_http2_stream','go_grpc_stream','rust_h2_stream')
           AND (sock_address IS NOT NULL OR remote_endpoint IS NOT NULL)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};

    #[test]
    fn joins_require_object_identity_and_preserve_each_subject_and_artifact() {
        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let tx = db.transaction().unwrap();
        let uid = "11111111-1111-1111-1111-111111111111";
        let decoy = "22222222-2222-2222-2222-222222222222";
        let pods: HashMap<_, _> = [(uid, "web-worker"), (decoy, "web-debug")]
            .into_iter()
            .map(|(id, name)| {
                (
                    id.to_owned(),
                    PodInfo {
                        pod_uid: id.into(),
                        pod_name: Some(name.into()),
                        pod_namespace: Some("work".into()),
                        state: "SANDBOX_ALIVE".into(),
                        netns_inum: None,
                        pod_ip: None,
                    },
                )
            })
            .collect();
        let carve = |kind: &str, obj: Value| {
            tx.execute("INSERT INTO carved_artifacts(node_name,source,kind,detail_json) VALUES('node','memory',?1,?2)",
                params![kind,json!({"raw_json":obj.to_string()}).to_string()]).unwrap();
        };
        carve(
            "k8s_pod_json",
            json!({"kind":"Pod","metadata":{"namespace":"work","name":"web-worker","uid":uid,"ownerReferences":[{"controller":true,"uid":"owner-1","kind":"Job","name":"web"}]},"spec":{"serviceAccountName":"reader"}}),
        );
        carve(
            "k8s_rbac_json",
            json!({"kind":"RoleBinding","metadata":{"name":"allow","namespace":"work"},"roleRef":{"kind":"Role","name":"read"},"subjects":[{"kind":"Group","name":"staff"},{"kind":"ServiceAccount","name":"reader"},{"kind":"ServiceAccount","name":"missing"}]}),
        );
        for (id, pod) in [("owned", Some(uid)), ("unrelated", None)] {
            tx.execute("INSERT INTO container_drift_files(drift_id,node_name,pod_uid,drift_kind,backing_source,path) VALUES(?1,'node',?2,'host_build_artifact','kernel_fd',?3)",params![id,pod,format!("/tmp/web-debug/{id}")]).unwrap();
        }
        let mut insert = tx.prepare(INSERT_CHAIN).unwrap();
        let mut seq = 0;
        emit_rbac_binding_chains(&tx, "node", &pods, &mut insert, &mut seq).unwrap();
        emit_k8s_controller_chains(&tx, "node", &pods, &HashMap::new(), &mut insert, &mut seq)
            .unwrap();
        emit_host_image_build_chains(&tx, "node", &pods, &[], &mut insert, &mut seq).unwrap();
        let dest = |actor: &str| {
            tx.query_row(
                "SELECT dst_pod_uid FROM cross_layer_chains WHERE dst_runtime_actor=?1",
                [actor],
                |r| r.get::<_, Option<String>>(0),
            )
            .unwrap()
        };
        assert_eq!(seq, 4);
        assert_eq!(dest("Group:staff"), None);
        assert_eq!(dest("ServiceAccount:work/missing"), None);
        assert_eq!(dest("ServiceAccount:work/reader").as_deref(), Some(uid));
        let controller:String=tx.query_row("SELECT dst_pod_uid FROM cross_layer_chains WHERE chain_kind='k8s_controller_chain'",[],|r|r.get(0)).unwrap();
        assert_eq!(controller, uid);
        let builds: i64 = tx
            .query_row(
                "SELECT count(*) FROM cross_layer_chains WHERE chain_kind='host_image_build_chain'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(builds, 0);
    }

    #[test]
    fn follows_observed_controller_uids_and_matches_only_runtime_manifest_digests() {
        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let tx = db.transaction().unwrap();
        let uid = "11111111-1111-1111-1111-111111111111";
        let pods = HashMap::from([(
            uid.to_string(),
            PodInfo {
                pod_uid: uid.into(),
                pod_namespace: Some("team".into()),
                pod_name: Some("worker".into()),
                state: "active".into(),
                netns_inum: None,
                pod_ip: None,
            },
        )]);
        let digest = format!("sha256:{}", "ab".repeat(32));
        let other = format!("sha256:{}", "cd".repeat(32));
        let carve = |node: &str, kind: &str, obj: Value| {
            tx.execute("INSERT INTO carved_artifacts(node_name,source,kind,detail_json) VALUES(?1,'memory',?2,?3)",
                params![node,kind,json!({"raw_json":obj.to_string()}).to_string()]).unwrap();
        };
        carve(
            "node",
            "k8s_pod_json",
            json!({"kind":"Pod","metadata":{"namespace":"team","name":"worker","uid":uid,"ownerReferences":[
            {"controller":true,"kind":"Job","name":"batch","uid":"job-1"}]},
            "status":{"containerStatuses":[{"imageID":format!("demo@{digest}")},{"imageID":other}]}}),
        );
        for (node, ns, job, controller) in [
            ("node", "team", "job-1", "schedule-1"),
            ("other", "team", "job-1", "wrong-node"),
            ("node", "other", "job-1", "wrong-ns"),
            ("node", "team", "job-2", "wrong-uid"),
        ] {
            carve(
                node,
                "k8s_controller_json",
                json!({"kind":"Job","metadata":{"name":"batch","uid":job,"namespace":ns,
                "ownerReferences":[{"controller":true,"uid":controller,"name":"schedule","kind":"CronJob"}]}}),
            );
        }
        let index = json!({"schemaVersion":2,"manifests":[
            {"size":100,"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":digest},
            {"size":100,"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":other},
            {"size":100,"mediaType":"text/plain","digest":format!("sha256:{}","00".repeat(32))}]});
        let digests = crate::image_identity::index_manifests(index.to_string().as_bytes());
        assert_eq!(digests.len(), 2);
        assert!(
            crate::image_identity::index_manifests(br#"{"schemaVersion":2,"manifests":["#)
                .is_empty()
        );
        tx.execute("INSERT INTO container_drift_files(drift_id,node_name,drift_kind,backing_source,path,basis_json) VALUES('index','node','oci_image_document','kernel_dcache','/tmp/build/index.json',?1)",
            [json!({"extra":{"image_document":{"manifests":digests}}}).to_string()]).unwrap();
        let mut insert = tx.prepare(INSERT_CHAIN).unwrap();
        let mut seq = 0;
        emit_k8s_controller_chains(&tx, "node", &pods, &HashMap::new(), &mut insert, &mut seq)
            .unwrap();
        emit_host_image_build_chains(&tx, "node", &pods, &[], &mut insert, &mut seq).unwrap();
        assert_eq!(seq, 2);
        let basis = |kind: &str| -> Value {
            let raw: String = tx
                .query_row(
                    "SELECT basis_json FROM cross_layer_chains WHERE chain_kind=?1",
                    [kind],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_str(&raw).unwrap()
        };
        let controller = basis("k8s_controller_chain");
        assert_eq!(controller["controller_uid"], "schedule-1");
        assert_eq!(controller["pod_to_controller"][1]["uid"], "job-1");
        assert_eq!(basis("runtime_image_match")["digest"], digest);

        // Conflicting ownership can support the direct Pod-to-Job link only.
        carve(
            "node",
            "k8s_controller_json",
            json!({"kind":"Job","metadata":{"name":"batch","uid":"job-1","namespace":"team",
            "ownerReferences":[{"controller":true,"uid":"conflict","name":"schedule","kind":"CronJob"}]}}),
        );
        tx.execute("DELETE FROM cross_layer_chains", []).unwrap();
        emit_k8s_controller_chains(&tx, "node", &pods, &HashMap::new(), &mut insert, &mut seq)
            .unwrap();
        assert_eq!(basis("k8s_controller_chain")["controller_uid"], "job-1");
    }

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
                ..Default::default()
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
                None,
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

    #[test]
    fn emits_cri_conntrack_intra_pod_tls_and_credential_mismatch_chains() {
        use rrudrok_kernel::cri_wire::CriWireMessage;
        use rrudrok_kernel::network::{
            ConntrackRecord, KernelSocketRecord, NetworkScanResult, SocketQueuePayloadRecord,
        };
        use rrudrok_kernel::processes::HostMountExposure;
        use rrudrok_runtime::{EvidenceRecordItem, TargetAnalysisResult};

        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        db.execute(
            "INSERT INTO analysis_runs(run_id, started_at, overall_status, boot_id, node_name)
             VALUES ('run1', '0', 'complete', 'boot1', 'n1')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
             VALUES ('core:100', 'run1', 'pod_core', '/tmp/core100', '', 0, 'complete'),
                    ('lime:primary', 'run1', 'kernel_lime', '/tmp/node.lime', '', 0, 'complete')",
            [],
        )
        .unwrap();
        let pod_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let pod_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        db.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json)
             VALUES ('n1', ?1, 'report-api', 'default', '10.42.0.10', 'active', 4026532200, 'HIGH', '{}'),
                    ('n1', ?2, 'victim-auth', 'default', '10.42.0.11', 'active', 4026532299, 'HIGH', '{}')",
            [pod_a, pod_b],
        )
        .unwrap();
        db.execute(
            "INSERT INTO processes(process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, match_status, detail_file, json_pointer)
             VALUES ('p:100', '100:1', 100, 'report-api', ?1, 'report-api', 'default', 'matched', '', ''),
                    ('p:101', '101:1', 101, 'helper-sidecar', ?1, 'report-api', 'default', 'matched', '', ''),
                    ('p:200', NULL, 200, 'containerd', NULL, NULL, NULL, 'kernel_only', '', ''),
                    ('p:250', '250:1', 250, 'kworker/u4:2', ?1, 'report-api', 'default', 'matched', '', '')",
            [pod_a],
        )
        .unwrap();
        db.execute(
            "INSERT INTO kernel_sockets(sock_address, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path, netns_inum, owner_pids_json, detail_file, json_pointer)
             VALUES ('0xsk_cli', 'unix', 'CONNECTED', NULL, NULL, NULL, NULL, NULL, 4026531992, '[100]', '', ''),
                    ('0xsk_srv', 'unix', 'CONNECTED', NULL, NULL, NULL, NULL, '/run/k3s/containerd/containerd.sock', 4026531992, '[200]', '', ''),
                    ('0xsk_lp_c', 'tcp', 'ESTABLISHED', '127.0.0.1', 51000, '127.0.0.1', 19090, NULL, 4026532200, '[100]', '', ''),
                    ('0xsk_lp_s', 'tcp', 'ESTABLISHED', '127.0.0.1', 19090, '127.0.0.1', 51000, NULL, 4026532200, '[101]', '', ''),
                    ('0xsk_lp_l', 'tcp', 'LISTEN', '127.0.0.1', 19090, '0.0.0.0', 0, NULL, 4026532200, '[101]', '', ''),
                    ('0xsk_ux_a', 'unix', 'CONNECTED', NULL, NULL, NULL, NULL, '/tmp/sidecar.sock', 4026532200, '[100]', '', ''),
                    ('0xsk_ux_b', 'unix', 'CONNECTED', NULL, NULL, NULL, NULL, '/tmp/sidecar.sock', 4026532200, '[101]', '', ''),
                    ('0xsk_tls', 'tcp', 'ESTABLISHED', '10.42.0.10', 44123, '1.1.1.1', 443, NULL, 4026532200, '[100]', '', '')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO kernel_fds(process_key, host_pid, fd, file_address, kind, path, sk_address, detail_file, json_pointer, binding_pointer)
             VALUES ('p:100', 100, 7, '0xf7', 'unix', '/var/run/containerd/containerd.sock', '0xsk_cli', '', '', ''),
                    ('p:100', 100, 8, '0xf8', 'tcp', 'socket:[8]', '0xsk_tls', '', '', ''),
                    ('p:100', 100, 9, '0xf9', 'tcp', 'socket:[9]', '0xsk_lp_c', '', '', ''),
                    ('p:101', 101, 10, '0xfa', 'tcp', 'socket:[10]', '0xsk_lp_s', '', '', ''),
                    ('p:250', 250, 1, '0xfp', 'pipe', 'pipe:[999]', NULL, '', '', '')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO secret_lineage(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
                                        jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid,
                                        origin_node, origin_pod_uid, origin_pod_name, sighting_count,
                                        cross_pod_spread, cross_node_spread, basis_json)
             VALUES ('sec:1:abcd1234', 'k8s_sa_jwt', 'sa:default/victim-sa (pod:victim-auth)', 'abcd1234', 'eyJfake',
                     'default', 'victim-sa', 'victim-auth', ?1, 'n1', ?1, 'victim-auth', 1, 1, 0,
                     '{\"holder_mismatch\":true,\"anomaly_code\":\"TOKEN_POD_UID_MISMATCH\"}')",
            [pod_b],
        )
        .unwrap();
        db.execute(
            "INSERT INTO secret_sightings(secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
                                          location_kind, address_or_path, is_origin_pod, context_preview)
             VALUES ('sec:1:abcd1234', 'n1', ?1, 'report-api', 'default', 100, 'report-api', 'go_http_header', '0xc000100000', 0, 'Authorization: Bearer eyJ...')",
            [pod_a],
        )
        .unwrap();

        let kp_pod = ProcessRecord {
            process_key: "p:100".into(),
            host_pid: 100,
            comm: "report-api".into(),
            pod_uid: Some(pod_a.into()),
            host_mounts: vec![HostMountExposure {
                mountpoint: "/var/run/containerd/containerd.sock".into(),
                source_path: "/run/k3s/containerd/containerd.sock".into(),
                devname: Some("tmpfs".into()),
                exposure_kind: "runtime_socket".into(),
            }],
            ..Default::default()
        };
        let kp_shim = ProcessRecord {
            process_key: "p:250".into(),
            host_pid: 250,
            ppid: 249,
            comm: "kworker/u4:2".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            pod_uid: Some(pod_a.into()),
            exe_path: Some("/memfd:stage2 (deleted)".into()),
            exe_unlinked: true,
            is_shim_exec_child: true,
            delta_ticks_after_sandbox: Some(25),
            argv: vec!["/memfd:stage2".into()],
            ..Default::default()
        };
        let kfds = vec![KernelFdRecord {
            process_key: "p:250".into(),
            host_pid: 250,
            fd: 1,
            file_address: "0xfp".into(),
            kind: "pipe".into(),
            path: "pipe:[999]".into(),
            inode_address: None,
            inode_number: None,
            sk_address: None,
            filesystem_magic: None,
            unlinked: None,
            superblock_address: None,
            mapping_address: None,
        }];
        let knet = NetworkScanResult {
            sockets: vec![
                KernelSocketRecord {
                    sock_address: "0xsk_cli".into(),
                    family: "AF_UNIX".into(),
                    protocol: "unix".into(),
                    state: "CONNECTED".into(),
                    peer_sk_address: Some("0xsk_srv".into()),
                    owner_pids: vec![100],
                    ..Default::default()
                },
                KernelSocketRecord {
                    sock_address: "0xsk_srv".into(),
                    family: "AF_UNIX".into(),
                    protocol: "unix".into(),
                    state: "CONNECTED".into(),
                    unix_path: Some("/run/k3s/containerd/containerd.sock".into()),
                    peer_sk_address: Some("0xsk_cli".into()),
                    owner_pids: vec![200],
                    ..Default::default()
                },
                KernelSocketRecord {
                    sock_address: "0xsk_ux_a".into(),
                    family: "AF_UNIX".into(),
                    protocol: "unix".into(),
                    state: "CONNECTED".into(),
                    unix_path: Some("/tmp/sidecar.sock".into()),
                    peer_sk_address: Some("0xsk_ux_b".into()),
                    owner_pids: vec![100],
                    ..Default::default()
                },
                KernelSocketRecord {
                    sock_address: "0xsk_ux_b".into(),
                    family: "AF_UNIX".into(),
                    protocol: "unix".into(),
                    state: "CONNECTED".into(),
                    unix_path: Some("/tmp/sidecar.sock".into()),
                    peer_sk_address: Some("0xsk_ux_a".into()),
                    owner_pids: vec![101],
                    ..Default::default()
                },
            ],
            conntrack: vec![ConntrackRecord {
                ct_address: "0xct1".into(),
                protocol: "tcp".into(),
                orig_src_ip: "10.42.0.10".into(),
                orig_src_port: 44123,
                orig_dst_ip: "1.1.1.1".into(),
                orig_dst_port: 443,
                reply_src_ip: "1.1.1.1".into(),
                reply_src_port: 443,
                reply_dst_ip: "192.168.122.10".into(),
                reply_dst_port: 51111,
                netns_address: "0xns".into(),
                netns_inum: Some(4026532200),
                zone_id: 0,
                status_bits: 0x10,
                translated: true,
            }],
            socket_payloads: vec![SocketQueuePayloadRecord {
                sock_address: "0xsk_srv".into(),
                direction: "receive".into(),
                skb_address: "0xskb1".into(),
                bytes_len: 128,
                cri_messages: vec![CriWireMessage {
                    stream_id: 1,
                    direction_hint: "request".into(),
                    method: Some("ExecSync".into()),
                    method_basis: "http2_path".into(),
                    http2_path: Some("/runtime.v1.RuntimeService/ExecSync".into()),
                    container_id: Some("ctr-abc123".into()),
                    pod_uid: Some(pod_a.into()),
                    pod_name: Some("report-api".into()),
                    pod_namespace: Some("default".into()),
                    cmd: vec!["/memfd:stage2".into()],
                    exit_code: None,
                    exit_code_wire_present: false,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let rt = TargetAnalysisResult {
            target_id: "100:1".into(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.8".into()),
            status: "complete".into(),
            records: vec![EvidenceRecordItem {
                record_id: "rec:tls:1".into(),
                target_id: "100:1".into(),
                input_id: "core:100".into(),
                kind: "go_http_client".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "record_kind": "http_persist_conn",
                    "connection_address": "0xc000900000",
                    "fd": 8,
                    "method": "POST",
                    "url": "https://1.1.1.1/collect",
                    "local_endpoint": "10.42.0.10:44123",
                    "remote_endpoint": "1.1.1.1:443",
                    "tls": {
                        "handshake_complete": true,
                        "server_name": "collector.example.com",
                        "cipher_suite_name": "TLS_AES_128_GCM_SHA256"
                    }
                }),
            }],
            ..Default::default()
        };

        let dir = std::env::temp_dir().join(format!("rrudrok_cl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pack = JsonlPackWriter::create(&dir, "details.jsonl").unwrap();
        let mut count = 0usize;
        let mut inserted = HashSet::new();
        let tx = db.transaction().unwrap();
        populate_handles_and_sessions(
            &tx,
            "n1",
            &[rt],
            &HashMap::from([("100:1".into(), "core:100".into())]),
            Some(&knet),
            &mut pack,
            &mut count,
            &mut inserted,
        )
        .unwrap();
        populate_cross_layer_chains(&tx, "n1", &[kp_pod, kp_shim], Some(&knet), &kfds).unwrap();
        tx.commit().unwrap();

        let kinds: Vec<String> = db
            .prepare("SELECT chain_kind FROM cross_layer_chains ORDER BY chain_kind")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            kinds.contains(&"cri_exec_chain".to_string()),
            "got {kinds:?}"
        );
        assert!(
            kinds.contains(&"conntrack_snat_egress".to_string()),
            "got {kinds:?}"
        );
        assert!(
            kinds.contains(&"intra_pod_loopback".to_string()),
            "got {kinds:?}"
        );
        assert!(
            kinds.contains(&"intra_pod_unix".to_string()),
            "got {kinds:?}"
        );
        assert!(
            kinds.contains(&"tls_egress_chain".to_string()),
            "got {kinds:?}"
        );
        assert!(
            kinds.contains(&"credential_pod_mismatch".to_string()),
            "got {kinds:?}"
        );

        let cri_basis_s: String = db
            .query_row(
                "SELECT basis_json FROM cross_layer_chains WHERE chain_kind = 'cri_exec_chain' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let cri_basis: Value = serde_json::from_str(&cri_basis_s).unwrap();
        assert_eq!(cri_basis["caller_scope"], "pod_mount_verified");
        assert_eq!(cri_basis["exit_code_wire_present"], false);
        assert!(cri_basis["exit_code"].is_null());
        assert_eq!(
            cri_basis["command_verification"]["daemon_go_heap"],
            "unobserved"
        );
        assert_eq!(
            cri_basis["command_verification"]["shim_child_argv"]["host_pid"],
            250
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_runtime_rtx_freed_slab_and_ktls_tls_decryption() {
        use rrudrok_core::tls_crypto::{seal_tls13_aes_gcm_record, TlsAeadMode};
        use rrudrok_kernel::network::{KernelTlsSocketState, SocketQueuePayloadRecord};
        use rrudrok_runtime::tls_carve::{CarvedAesKeyEntry, RuntimeTlsMaterial};
        use rrudrok_runtime::EvidenceRecordItem;

        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::writer::SCHEMA_V1).unwrap();
        db.execute_batch(crate::writer::SCHEMA_V2).unwrap();
        db.execute_batch(crate::writer::SCHEMA_V4).unwrap();
        db.execute(
            "INSERT INTO analysis_runs(run_id, started_at, overall_status, boot_id, node_name)
             VALUES ('run1', '0', 'complete', 'boot1', 'n1')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status) VALUES
             ('lime:primary', 'run1', 'kernel_lime', '/k', '00', 0, 'complete'),
             ('core:c', 'run1', 'pod_core', '/c.core', '11', 0, 'complete'),
             ('core:go', 'run1', 'pod_core', '/go.core', '22', 0, 'complete')",
            [],
        )
        .unwrap();

        let c_uid = "aaaaaaaa-1111-2222-3333-444444444444";
        let go_uid = "bbbbbbbb-1111-2222-3333-444444444444";
        db.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, confidence, basis_json) VALUES
             ('n1', ?1, 'c-tls-app', 'default', '10.42.0.20', 'target', 4026532300, 'HIGH', '{}'),
             ('n1', ?2, 'go-tls-app', 'default', '10.42.0.21', 'target', 4026532301, 'HIGH', '{}')",
            params![c_uid, go_uid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO processes(process_key, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, starttime_ticks, match_status, detail_file, json_pointer) VALUES
             ('p:300', '300:10', 300, 'c_tls_cli', ?1, 'c-tls-app', 'default', 10, 'matched', '', ''),
             ('p:400', '400:10', 400, 'gosrv', ?2, 'go-tls-app', 'default', 10, 'matched', '', ''),
             ('p:500', NULL, 500, 'rust_srv', NULL, NULL, NULL, 10, 'kernel_only', '', '')",
            params![c_uid, go_uid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO kernel_fds(process_key, host_pid, fd, file_address, kind, path, sk_address, detail_file, json_pointer, binding_pointer) VALUES
             ('p:300', 300, 7, '0xf7', 'socket', 'socket:[7]', '0xsk_c', '', '', ''),
             ('p:400', 400, 8, '0xf8', 'socket', 'socket:[8]', '0xsk_go', '', '', ''),
             ('p:500', 500, 9, '0xf9', 'socket', 'socket:[9]', '0xsk_ktls', '', '', '')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO kernel_sockets(sock_address, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, owner_pids_json, detail_file, json_pointer) VALUES
             ('0xsk_c', 4026532300, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.20', 443, '10.42.0.99', 50001, '[300]', '', ''),
             ('0xsk_go', 4026532301, 'AF_INET', 'tcp', 'ESTABLISHED', '10.42.0.21', 8443, '10.42.0.98', 50002, '[400]', '', ''),
             ('0xsk_ktls', 4026532000, 'AF_INET', 'tcp', 'ESTABLISHED', '10.0.2.15', 4443, '10.0.2.2', 50003, '[500]', '', '')",
            [],
        )
        .unwrap();

        let c_key = hex::decode("feffe9928665731c6d6a8f946730830811223344556677889900aabbccddeeff")
            .unwrap();
        let c_iv = [0x21u8, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0, 0, 0, 4];
        let mut c_nb = vec![0x99u8; 64];
        c_nb[16..28].copy_from_slice(&c_iv);

        let c_rx_rec = seal_tls13_aes_gcm_record(
            &c_key,
            &c_iv,
            1,
            b"POST /status HTTP/1.1\r\nHost: tls-c\r\n\r\nc-rx-token",
        )
        .unwrap();
        let c_rtx_rec =
            seal_tls13_aes_gcm_record(&c_key, &c_iv, 2, b"POST /sync HTTP/1.1\r\n\r\nc-rtx-token")
                .unwrap();

        let go_key = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let go_iv = [0x31u8, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0, 0, 0, 1];
        // Historical seq=0 in a freed SLAB sk_buff while live tls.Conn.in.seq == 3
        let go_hist_rec = seal_tls13_aes_gcm_record(
            &go_key,
            &go_iv,
            0,
            b"GET /already-read HTTP/1.1\r\n\r\ngo-hist-0",
        )
        .unwrap();

        let ktls_key = hex::decode("ffeeddccbbaa99887766554433221100").unwrap();
        let ktls_iv = [0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0, 0, 0, 2];
        let ktls_rec = seal_tls13_aes_gcm_record(
            &ktls_key,
            &ktls_iv,
            2,
            b"GET /ktls HTTP/1.1\r\n\r\nktls-token",
        )
        .unwrap();

        let c_mat = RuntimeTlsMaterial {
            target_id: "300:10".into(),
            aes_schedules: vec![CarvedAesKeyEntry {
                key_hex: hex::encode(&c_key),
                word_swapped: false,
                neighborhoods_hex: vec![hex::encode(&c_nb)],
                iv_candidates_hex: Vec::new(),
            }],
            chacha_candidates: vec![],
            residual_records_hex: vec![],
        };
        let rt_c = TargetAnalysisResult {
            target_id: "300:10".into(),
            engine: "runtime".into(),
            runtime: "native".into(),
            version: None,
            status: "complete".into(),
            records: vec![EvidenceRecordItem {
                record_id: "runtime:core:300:10:tls_material".into(),
                target_id: "300:10".into(),
                input_id: "core:c".into(),
                kind: "runtime_tls_material".into(),
                detail_file: None,
                json_pointer: None,
                payload: serde_json::to_value(c_mat).unwrap(),
            }],
            ..Default::default()
        };
        let rt_go = TargetAnalysisResult {
            target_id: "400:10".into(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.8".into()),
            status: "complete".into(),
            records: vec![EvidenceRecordItem {
                record_id: "runtime:core:400:10:tls:0".into(),
                target_id: "400:10".into(),
                input_id: "core:go".into(),
                kind: "go_tls_session".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({
                    "tls_conn_address": "0xc000100000",
                    "fd": 8,
                    "local_endpoint": "10.42.0.21:8443",
                    "remote_endpoint": "10.42.0.98:50002",
                    "tls_version_label": "TLS 1.3",
                    "in_cipher": TlsHalfConnState {
                        tls_version: 0x0304,
                        cipher_suite: Some(0x1301),
                        mode: TlsAeadMode::XorNonceAesGcm,
                        key_candidates: vec![go_key],
                        nonce_material: go_iv.to_vec(),
                        seq: 3,
                    },
                }),
            }],
            ..Default::default()
        };

        let knet = NetworkScanResult {
            socket_payloads: vec![
                SocketQueuePayloadRecord {
                    sock_address: "0xsk_c".into(),
                    direction: "receive".into(),
                    skb_address: "0xskb_c_rx".into(),
                    bytes_len: c_rx_rec.len() as i64,
                    raw_bytes: c_rx_rec,
                    ..Default::default()
                },
                SocketQueuePayloadRecord {
                    sock_address: "0xsk_c".into(),
                    direction: "retransmit".into(),
                    skb_address: "0xskb_c_rtx".into(),
                    bytes_len: c_rtx_rec.len() as i64,
                    raw_bytes: c_rtx_rec,
                    ..Default::default()
                },
                SocketQueuePayloadRecord {
                    sock_address: "0xsk_ktls".into(),
                    direction: "receive".into(),
                    skb_address: "0xskb_ktls".into(),
                    bytes_len: ktls_rec.len() as i64,
                    raw_bytes: ktls_rec,
                    ..Default::default()
                },
            ],
            residual_tls_skbs: vec![ResidualTlsSkbRecord {
                skb_address: "0xskb_freed_go".into(),
                src_ip: Some("10.42.0.98".into()),
                src_port: Some(50002),
                dst_ip: Some("10.42.0.21".into()),
                dst_port: Some(8443),
                raw_bytes: go_hist_rec,
            }],
            ktls_sessions: vec![KernelTlsSocketState {
                sock_address: "0xsk_ktls".into(),
                tls_version: 0x0304,
                cipher_type: 51,
                rx_state: Some(TlsHalfConnState {
                    tls_version: 0x0304,
                    cipher_suite: Some(0x1301),
                    mode: TlsAeadMode::XorNonceAesGcm,
                    key_candidates: vec![ktls_key],
                    nonce_material: ktls_iv.to_vec(),
                    seq: 2,
                }),
                tx_state: None,
            }],
            ..Default::default()
        };

        let dir = std::env::temp_dir().join(format!("rrudrok_mtls_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pack = JsonlPackWriter::create(&dir, "details.jsonl").unwrap();
        let mut count = 0usize;
        let mut inserted = HashSet::new();
        let tx = db.transaction().unwrap();
        populate_handles_and_sessions(
            &tx,
            "n1",
            &[rt_c, rt_go],
            &HashMap::from([
                ("300:10".into(), "core:c".into()),
                ("400:10".into(), "core:go".into()),
            ]),
            Some(&knet),
            &mut pack,
            &mut count,
            &mut inserted,
        )
        .unwrap();
        tx.commit().unwrap();

        let rows: Vec<(String, String, String)> = db
            .prepare(
                "SELECT source_kind, preview_utf8, basis_json FROM session_buffers
                 WHERE protocol = 'tls' ORDER BY session_id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();

        assert!(
            rows.iter()
                .any(|(sk, p, b)| sk == "runtime_tls_decrypted_skb"
                    && p.contains("c-rx-token")
                    && b.contains("\"tag_verified\":true")),
            "missing Native C rx decrypt: {rows:?}"
        );
        assert!(
            rows.iter().any(
                |(sk, p, _)| sk == "runtime_tls_decrypted_rtx_skb" && p.contains("c-rtx-token")
            ),
            "missing retransmit queue decrypt: {rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(sk, p, _)| sk == "go_tls_decrypted_freed_skb" && p.contains("go-hist-0")),
            "missing freed SLAB historical seq=0 decrypt: {rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(sk, p, _)| sk == "ktls_decrypted_skb" && p.contains("ktls-token")),
            "missing kTLS decrypt: {rows:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod host_unit_tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4};

    #[test]
    fn choose_only_an_unambiguous_host_unit_in_the_process_cgroup() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let tx = db.transaction().unwrap();
        for (id, path, pod) in [
            ("a", "/etc/systemd/system/metrics-a.service", None),
            ("b", "/usr/lib/systemd/system/network-metrics.service", None),
            (
                "c",
                "/etc/systemd/system/network-metrics.service",
                Some("other"),
            ),
            ("d", "/run/systemd/system/metrics-a.service", None),
        ] {
            tx.execute("INSERT INTO container_drift_files(drift_id,node_name,pod_uid,drift_kind,backing_source,path,preview_text) VALUES (?1,'n',?2,'host_persistence_config','dcache',?3,'ExecStart=/bin/shared')",params![id,pod,path]).unwrap();
        }
        let index = host_service_units(&tx, "n").unwrap();
        let unit = host_unit("/system.slice/network-metrics.service/workers").unwrap();
        assert_eq!(index[unit].as_ref().unwrap().drift_id, "b");
        assert!(index["metrics-a.service"].is_none());
        assert!(host_unit("/user.slice/task").is_none());
        assert!(crate::drift::service_file_name(
            "/etc/systemd/system/example.wants/network-metrics.service"
        )
        .is_none());
    }
}
