//! In-memory Kubernetes Secret & ServiceAccount JWT lineage tracking across processes, pods, and nodes.

use anyhow::Result;
use rrudrok_kernel::page_cache::recover_file_bytes;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::core_scan::{is_secret_key_name, sha256_prefix_8, try_decode_jwt, CoreJwtHit};
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection, OpenFlags, Transaction};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use crate::net::{normalize_pod_uid, parse_pod_path};

#[derive(Clone, Debug)]
struct SecretCandidate {
    secret_kind: String,
    key_or_label: String,
    sha256_prefix: String,
    raw_value: String,
    jwt_issuer: Option<String>,
    jwt_namespace: Option<String>,
    jwt_service_account: Option<String>,
    jwt_pod_name: Option<String>,
    jwt_pod_uid: Option<String>,
    jwt_exp: Option<i64>,
    origin_pod_uid: Option<String>,
    origin_pod_name: Option<String>,
    origin_source: Option<String>,
}

#[derive(Clone, Debug)]
struct SightingDraft {
    node_name: String,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
    host_pid: Option<i64>,
    comm: Option<String>,
    location_kind: String,
    address_or_path: Option<String>,
    context_preview: Option<String>,
}

fn scan_jwts_in_text(text: &str, source_kind: &str, path: &str) -> Vec<CoreJwtHit> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut seen = HashSet::new();
    while i + 30 < bytes.len() {
        if &bytes[i..i + 4] == b"eyJ0" || &bytes[i..i + 4] == b"eyJh" || &bytes[i..i + 3] == b"eyJ"
        {
            let mut end = i;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                {
                    end += 1;
                } else {
                    break;
                }
            }
            if end - i >= 32 {
                if let Ok(tok) = std::str::from_utf8(&bytes[i..end]) {
                    if tok.matches('.').count() == 2 {
                        if let Some(hit) = try_decode_jwt(tok, source_kind, None, path) {
                            if seen.insert(hit.raw_token.clone()) {
                                out.push(hit);
                            }
                        }
                    }
                }
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

fn normalize_secret_val(s: &str) -> String {
    s.trim_matches(['\0', '\r', '\n', ' ', '\t']).to_string()
}

fn secret_kind_rank(kind: &str) -> u8 {
    match kind {
        "k8s_sa_jwt" => 6,
        "jwt" => 5,
        "tls_private_key" => 4,
        "bearer_token" => 3,
        "env_secret" => 2,
        "runtime_credential" => 1,
        _ => 0,
    }
}

fn merge_secret_candidate(existing: &mut SecretCandidate, mut incoming: SecretCandidate) {
    let in_rank = secret_kind_rank(&incoming.secret_kind);
    let ex_rank = secret_kind_rank(&existing.secret_kind);
    if in_rank > ex_rank {
        existing.secret_kind = incoming.secret_kind;
        existing.key_or_label = incoming.key_or_label;
        if let Some(src) = incoming.origin_source.take() {
            existing.origin_source = Some(src);
        }
    } else if in_rank == ex_rank {
        if existing.key_or_label == "jwt_token" && incoming.key_or_label != "jwt_token" {
            existing.key_or_label = incoming.key_or_label;
        } else if incoming
            .origin_source
            .as_deref()
            .is_some_and(|s| s.contains("environ"))
            && !existing
                .origin_source
                .as_deref()
                .is_some_and(|s| s.contains("environ"))
        {
            existing.key_or_label = incoming.key_or_label;
            existing.origin_source = incoming.origin_source.take();
        }
    }
    if existing.origin_pod_uid.is_none() && incoming.origin_pod_uid.is_some() {
        existing.origin_pod_uid = incoming.origin_pod_uid;
        existing.origin_pod_name = incoming.origin_pod_name;
        if existing.origin_source.is_none() {
            existing.origin_source = incoming.origin_source;
        }
    }
    if existing.jwt_namespace.is_none()
        && (incoming.jwt_namespace.is_some() || incoming.jwt_issuer.is_some())
    {
        existing.jwt_issuer = incoming.jwt_issuer;
        existing.jwt_namespace = incoming.jwt_namespace;
        existing.jwt_service_account = incoming.jwt_service_account;
        existing.jwt_pod_name = incoming.jwt_pod_name;
        existing.jwt_pod_uid = incoming.jwt_pod_uid;
        existing.jwt_exp = incoming.jwt_exp;
    }
}

fn is_clean_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn scan_secret_kvs_in_text(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.len() > 4096 {
            continue;
        }
        let bytes = trimmed.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b != b'=' && b != b':' {
                continue;
            }
            if b == b':' && bytes.get(idx + 1..idx + 3) == Some(b"//") {
                continue;
            }
            let mut k_end = idx;
            while k_end > 0 && bytes[k_end - 1].is_ascii_whitespace() {
                k_end -= 1;
            }
            let mut quoted_key = false;
            if k_end > 0 && matches!(bytes[k_end - 1], b'"' | b'\'') {
                quoted_key = true;
                k_end -= 1;
            }
            let mut k_start = k_end;
            while k_start > 0 && is_clean_kv_key_byte(bytes[k_start - 1]) {
                k_start -= 1;
            }
            if k_end <= k_start || k_end - k_start > 64 || !bytes[k_start].is_ascii_alphabetic() {
                continue;
            }
            if k_start > 0 {
                let prev = bytes[k_start - 1];
                if quoted_key {
                    if !matches!(prev, b'"' | b'\'') {
                        continue;
                    }
                } else if !(prev.is_ascii_whitespace()
                    || matches!(
                        prev,
                        b';' | b',' | b'{' | b'[' | b'(' | b'|' | b'&' | b'"' | b'\'' | b'?'
                    ))
                {
                    continue;
                }
            } else if quoted_key {
                continue;
            }
            let Ok(key) = std::str::from_utf8(&bytes[k_start..k_end]) else {
                continue;
            };
            let key_lower = key.to_ascii_lowercase();
            let interesting = key == "STOLEN_CLUSTER_CREDENTIALS"
                || key_lower == "leaked_token"
                || is_secret_key_name(key);
            if !interesting {
                continue;
            }

            let mut v_start = idx + 1;
            while v_start < bytes.len() && bytes[v_start].is_ascii_whitespace() {
                v_start += 1;
            }
            if v_start < bytes.len() && matches!(bytes[v_start], b'"' | b'\'') {
                v_start += 1;
            }
            let mut v_end = v_start;
            while v_end < bytes.len()
                && !matches!(
                    bytes[v_end],
                    b'"' | b'\''
                        | b';'
                        | b'&'
                        | b','
                        | b'}'
                        | b']'
                        | b' '
                        | b'\t'
                        | b'\r'
                        | b'\n'
                        | b'\0'
                )
            {
                v_end += 1;
            }
            if v_end <= v_start {
                continue;
            }
            let Ok(raw_v) = std::str::from_utf8(&bytes[v_start..v_end]) else {
                continue;
            };
            let val = normalize_secret_val(raw_v);
            if val.len() < 6
                || val.contains('%')
                || val.contains("()")
                || matches!(val.as_str(), "true" | "false" | "null" | "None")
                || !val.bytes().all(|vb| (0x21..=0x7e).contains(&vb))
            {
                continue;
            }
            if seen.insert((key.to_string(), val.clone())) {
                out.push((key.to_string(), val, trimmed.chars().take(180).collect()));
            }
        }
    }
    out
}

fn is_credential_file_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("/usr/")
        || lower.starts_with("/lib/")
        || lower.starts_with("/proc/")
        || lower.starts_with("/sys/")
    {
        return false;
    }
    lower.ends_with("/token")
        || lower.ends_with("/.env")
        || lower.contains("serviceaccount")
        || lower.contains("credential")
        || lower.contains("secret")
        || lower.contains("stolen")
}

fn extract_secret_needle(raw: &str, kind: &str) -> Option<String> {
    if kind == "k8s_sa_jwt" || kind == "jwt" {
        if raw.len() >= 40 {
            return Some(raw[..raw.len().min(72)].to_string());
        }
        return None;
    }
    if raw.len() >= 8 {
        Some(raw.to_string())
    } else {
        None
    }
}

fn clean_preview(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.chars().count() >= max_len {
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn populate_secret_lineage(
    tx: &Transaction,
    node_name: &str,
    kernel_report: &KernelAnalysisReport,
    runtime_results: &[TargetAnalysisResult],
) -> Result<()> {
    // Load pods & processes on this node
    let mut pod_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let mut uid_by_ns_name: HashMap<(String, String), String> = HashMap::new();
    {
        let mut s = tx.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pod_inventory")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                let pname: Option<String> = r.get(1)?;
                let pns: Option<String> = r.get(2)?;
                if let (Some(ns), Some(n)) = (pns.as_ref(), pname.as_ref()) {
                    uid_by_ns_name.insert((ns.clone(), n.clone()), uid.clone());
                }
                pod_by_uid.insert(uid, (pname, pns));
            }
        }
    }

    #[derive(Clone)]
    struct ProcRow {
        host_pid: i64,
        comm: String,
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_namespace: Option<String>,
        environ: Vec<String>,
    }
    let mut env_by_pid: HashMap<i64, Vec<String>> = HashMap::new();
    for kp in &kernel_report.processes {
        env_by_pid.insert(kp.host_pid, kp.environ.clone());
    }

    let mut procs = Vec::new();
    let mut proc_by_target: HashMap<String, ProcRow> = HashMap::new();
    {
        let mut s = tx.prepare(
            "SELECT host_pid, target_id, comm, pod_uid, pod_name, pod_namespace FROM processes ORDER BY host_pid",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let pid: i64 = r.get(0)?;
            let tid: Option<String> = r.get(1)?;
            let pr = ProcRow {
                host_pid: pid,
                comm: r.get(2)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(3)?.as_deref()),
                pod_name: r.get(4)?,
                pod_namespace: r.get(5)?,
                environ: env_by_pid.get(&pid).cloned().unwrap_or_default(),
            };
            if let Some(t) = tid {
                proc_by_target.insert(t, pr.clone());
            }
            procs.push(pr);
        }
    }

    // Deduplicate secrets by normalized raw_value across all capture layers
    let mut by_key: BTreeMap<String, SecretCandidate> = BTreeMap::new();
    let mut upsert_secret = |mut cand: SecretCandidate| {
        cand.raw_value = normalize_secret_val(&cand.raw_value);
        if cand.raw_value.is_empty() {
            return;
        }
        cand.sha256_prefix = sha256_prefix_8(&cand.raw_value);
        let key = cand.raw_value.clone();
        match by_key.get_mut(&key) {
            Some(ex) => merge_secret_candidate(ex, cand),
            None => {
                by_key.insert(key, cand);
            }
        }
    };

    let register_jwt = |jwt: &CoreJwtHit,
                        origin_uid_hint: Option<String>,
                        origin_name_hint: Option<String>,
                        upsert: &mut dyn FnMut(SecretCandidate)| {
        let claim_uid = normalize_pod_uid(jwt.k8s_pod_uid.as_deref()).or_else(|| {
            match (jwt.k8s_namespace.as_ref(), jwt.k8s_pod_name.as_ref()) {
                (Some(ns), Some(n)) => uid_by_ns_name.get(&(ns.clone(), n.clone())).cloned(),
                _ => None,
            }
        });
        let kind = if jwt.k8s_namespace.is_some()
            || jwt.k8s_serviceaccount.is_some()
            || jwt.k8s_pod_name.is_some()
        {
            "k8s_sa_jwt"
        } else {
            "jwt"
        };
        let label = match (
            &jwt.k8s_namespace,
            &jwt.k8s_serviceaccount,
            &jwt.k8s_pod_name,
        ) {
            (Some(ns), Some(sa), Some(pn)) => format!("sa:{ns}/{sa} (pod:{pn})"),
            (Some(ns), Some(sa), None) => format!("sa:{ns}/{sa}"),
            _ => "jwt_token".to_string(),
        };
        let eff_uid = claim_uid.clone().or(origin_uid_hint);
        let eff_name = eff_uid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
            .or_else(|| jwt.k8s_pod_name.clone())
            .or(origin_name_hint);
        upsert(SecretCandidate {
            secret_kind: kind.to_string(),
            key_or_label: label,
            sha256_prefix: jwt.sha256_prefix.clone(),
            raw_value: jwt.raw_token.clone(),
            jwt_issuer: jwt.iss.clone(),
            jwt_namespace: jwt.k8s_namespace.clone(),
            jwt_service_account: jwt.k8s_serviceaccount.clone(),
            jwt_pod_name: jwt.k8s_pod_name.clone(),
            jwt_pod_uid: claim_uid.or_else(|| normalize_pod_uid(jwt.k8s_pod_uid.as_deref())),
            jwt_exp: jwt.exp,
            origin_pod_uid: eff_uid,
            origin_pod_name: eff_name,
            origin_source: Some(jwt.source_kind.clone()),
        });
    };

    // Recover dcache credential files (<= 256 KiB) to catch tokens / .env files
    let mut recovered_dcache_texts: Vec<(String, Option<String>, String)> = Vec::new();
    for dc in &kernel_report.dcache_files {
        if !is_credential_file_path(&dc.path) || dc.size_bytes <= 0 || dc.size_bytes > 262_144 {
            continue;
        }
        let Ok(bytes) = recover_file_bytes(
            &kernel_report.kernel.case,
            dc.size_bytes as u64,
            &dc.extents,
        ) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes)
            .trim_matches('\0')
            .to_string();
        if text.is_empty() {
            continue;
        }
        let parsed = parse_pod_path(&dc.path);
        let puid = parsed.as_ref().and_then(|p| p.pod_uid.clone());
        let pname = puid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
            .or_else(|| parsed.and_then(|p| p.pod_name));
        for jwt in scan_jwts_in_text(&text, "dcache_projected_file", &dc.path) {
            register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
        }
        for (k, v, _) in scan_secret_kvs_in_text(&text) {
            upsert_secret(SecretCandidate {
                secret_kind: "env_secret".to_string(),
                key_or_label: k,
                sha256_prefix: sha256_prefix_8(&v),
                raw_value: v,
                jwt_issuer: None,
                jwt_namespace: None,
                jwt_service_account: None,
                jwt_pod_name: None,
                jwt_pod_uid: None,
                jwt_exp: None,
                origin_pod_uid: puid.clone(),
                origin_pod_name: pname.clone(),
                origin_source: Some("dcache_file".to_string()),
            });
        }
        recovered_dcache_texts.push((dc.path.clone(), puid, text));
    }

    // 2. VFS residual credential files
    let mut vfs_texts: Vec<(String, Option<String>, String)> = Vec::new();
    for vf in &kernel_report.slab.vfs_residuals {
        let path = vf.path.as_str();
        if path.is_empty() {
            continue;
        }
        let Some(ref prev) = vf.preview_text else {
            continue;
        };
        if !is_credential_file_path(path) && !prev.contains("eyJ") {
            continue;
        }
        let parsed = parse_pod_path(path);
        let puid = parsed.as_ref().and_then(|p| p.pod_uid.clone());
        let pname = puid
            .as_deref()
            .and_then(|u| pod_by_uid.get(u).and_then(|(n, _)| n.clone()))
            .or_else(|| parsed.and_then(|p| p.pod_name));
        for jwt in scan_jwts_in_text(prev, "vfs_projected_file", path) {
            register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
        }
        for (k, v, _) in scan_secret_kvs_in_text(prev) {
            upsert_secret(SecretCandidate {
                secret_kind: "runtime_credential".to_string(),
                key_or_label: k,
                sha256_prefix: sha256_prefix_8(&v),
                raw_value: v,
                jwt_issuer: None,
                jwt_namespace: None,
                jwt_service_account: None,
                jwt_pod_name: None,
                jwt_pod_uid: None,
                jwt_exp: None,
                origin_pod_uid: puid.clone(),
                origin_pod_name: pname.clone(),
                origin_source: Some("vfs_residual".to_string()),
            });
        }
        vfs_texts.push((path.to_string(), puid, prev.clone()));
    }

    // 3. Process environ from kernel task_struct
    for pr in &procs {
        for kv in &pr.environ {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let v_trim = normalize_secret_val(v);
            if v_trim.starts_with("eyJ") && v_trim.matches('.').count() == 2 {
                if let Some(jwt) = try_decode_jwt(&v_trim, "process_environ", None, k) {
                    register_jwt(
                        &jwt,
                        pr.pod_uid.clone(),
                        pr.pod_name.clone(),
                        &mut upsert_secret,
                    );
                }
            } else if is_secret_key_name(k)
                && v_trim.len() >= 6
                && !v_trim.contains('%')
                && v_trim.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                upsert_secret(SecretCandidate {
                    secret_kind: "env_secret".to_string(),
                    key_or_label: k.to_string(),
                    sha256_prefix: sha256_prefix_8(&v_trim),
                    raw_value: v_trim,
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: pr.pod_uid.clone(),
                    origin_pod_name: pr.pod_name.clone(),
                    origin_source: Some(format!("process_environ:pid={}", pr.host_pid)),
                });
            }
        }
    }

    // 4. PodDump Core generic scan (env, JWT, secret KVs) + decoded runtime objects
    for rt in runtime_results {
        let pmeta = proc_by_target.get(&rt.target_id);
        let puid = pmeta.and_then(|p| p.pod_uid.clone());
        let pname = pmeta.and_then(|p| p.pod_name.clone());
        if let Some(ref scan) = rt.core_scan {
            for jwt in &scan.jwts {
                register_jwt(jwt, puid.clone(), pname.clone(), &mut upsert_secret);
            }
            for ev in &scan.env_vars {
                let ev_val = normalize_secret_val(&ev.value);
                if ev_val.starts_with("eyJ") && ev_val.matches('.').count() == 2 {
                    if let Some(jwt) = try_decode_jwt(&ev_val, "core_environ", None, &ev.name) {
                        register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                    }
                } else if is_secret_key_name(&ev.name) && ev_val.len() >= 6 && !ev_val.contains('%')
                {
                    upsert_secret(SecretCandidate {
                        secret_kind: "env_secret".to_string(),
                        key_or_label: ev.name.clone(),
                        sha256_prefix: sha256_prefix_8(&ev_val),
                        raw_value: ev_val,
                        jwt_issuer: None,
                        jwt_namespace: None,
                        jwt_service_account: None,
                        jwt_pod_name: None,
                        jwt_pod_uid: None,
                        jwt_exp: None,
                        origin_pod_uid: puid.clone(),
                        origin_pod_name: pname.clone(),
                        origin_source: Some(format!("core_environ:{}", rt.target_id)),
                    });
                }
            }
            for kv in &scan.secret_kvs {
                upsert_secret(SecretCandidate {
                    secret_kind: "runtime_credential".to_string(),
                    key_or_label: kv.key.clone(),
                    sha256_prefix: kv.sha256_prefix.clone(),
                    raw_value: kv.value.clone(),
                    jwt_issuer: None,
                    jwt_namespace: None,
                    jwt_service_account: None,
                    jwt_pod_name: None,
                    jwt_pod_uid: None,
                    jwt_exp: None,
                    origin_pod_uid: puid.clone(),
                    origin_pod_name: pname.clone(),
                    origin_source: Some(kv.source_kind.clone()),
                });
            }
        }
        // Check structured runtime objects (e.g. C++ TokenHandler, Go values, Rust maps)
        for obj in &rt.runtime_objects {
            if let Some(rec) = rt.records.iter().find(|r| r.record_id == obj.object_id) {
                let s = rec.payload.to_string();
                if s.contains("eyJ") {
                    let tname = if obj.type_name.is_empty() {
                        "-"
                    } else {
                        obj.type_name.as_str()
                    };
                    for jwt in scan_jwts_in_text(&s, "runtime_object", tname) {
                        register_jwt(&jwt, puid.clone(), pname.clone(), &mut upsert_secret);
                    }
                }
            }
        }
    }

    // Also scan session_buffers, tty_buffers, carved_artifacts, and kernel_socket_states for leaked secrets/JWTs
    struct BufferRow {
        pod_uid: Option<String>,
        pod_name: Option<String>,
        pod_ns: Option<String>,
        host_pid: Option<i64>,
        comm: Option<String>,
        location_kind: String,
        address_or_path: Option<String>,
        text: String,
    }
    let mut text_buffers: Vec<BufferRow> = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, host_pid, comm, source_kind, COALESCE(remote_endpoint, address_or_offset), preview_utf8
             FROM session_buffers WHERE preview_utf8 IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(7)?;
            text_buffers.push(BufferRow {
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                pod_name: r.get(1)?,
                pod_ns: r.get(2)?,
                host_pid: r.get(3)?,
                comm: r.get(4)?,
                location_kind: r.get(5)?,
                address_or_path: r.get(6)?,
                text: txt,
            });
        }
    }
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, tty_name, COALESCE(read_buf_utf8, '') || ' ' || COALESCE(echo_buf_utf8, '') || ' ' || COALESCE(flip_active_utf8, '') || ' ' || COALESCE(flip_free_residual_utf8, '')
             FROM kernel_tty_buffers",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(2)?;
            if !txt.trim().is_empty() {
                let puid = normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref());
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                text_buffers.push(BufferRow {
                    pod_uid: puid,
                    pod_name: pname,
                    pod_ns: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "tty_buffer".to_string(),
                    address_or_path: r.get(1)?,
                    text: txt,
                });
            }
        }
    }
    {
        let mut s = tx.prepare(
            "SELECT pod_uid, pod_name, pod_namespace, host_pid, kind, address_or_path, text_preview
             FROM carved_artifacts WHERE text_preview IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let txt: String = r.get(6)?;
            text_buffers.push(BufferRow {
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(0)?.as_deref()),
                pod_name: r.get(1)?,
                pod_ns: r.get(2)?,
                host_pid: r.get(3)?,
                comm: None,
                location_kind: format!("carved:{}", r.get::<_, String>(4)?),
                address_or_path: r.get(5)?,
                text: txt,
            });
        }
    }
    for tb in &text_buffers {
        for jwt in scan_jwts_in_text(
            &tb.text,
            &tb.location_kind,
            tb.address_or_path.as_deref().unwrap_or("-"),
        ) {
            register_jwt(
                &jwt,
                tb.pod_uid.clone(),
                tb.pod_name.clone(),
                &mut upsert_secret,
            );
        }
        for (k, v, _) in scan_secret_kvs_in_text(&tb.text) {
            upsert_secret(SecretCandidate {
                secret_kind: "runtime_credential".to_string(),
                key_or_label: k,
                sha256_prefix: sha256_prefix_8(&v),
                raw_value: v,
                jwt_issuer: None,
                jwt_namespace: None,
                jwt_service_account: None,
                jwt_pod_name: None,
                jwt_pod_uid: None,
                jwt_exp: None,
                origin_pod_uid: tb.pod_uid.clone(),
                origin_pod_name: tb.pod_name.clone(),
                origin_source: Some(tb.location_kind.clone()),
            });
        }
    }

    // Persist secret_lineage and secret_sightings
    let mut stmt_lin = tx.prepare(
        "INSERT OR REPLACE INTO secret_lineage(
            secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
            jwt_issuer, jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_exp,
            origin_node, origin_pod_uid, origin_pod_name, origin_source,
            sighting_count, cross_pod_spread, cross_node_spread, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
    )?;
    let mut stmt_sight = tx.prepare(
        "INSERT INTO secret_sightings(
            secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
            location_kind, address_or_path, is_origin_pod, context_preview
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    let mut sec_idx = 0usize;
    for (_, mut cand) in by_key {
        let Some(needle) = extract_secret_needle(&cand.raw_value, &cand.secret_kind) else {
            continue;
        };
        sec_idx += 1;
        let secret_id = format!("sec:{sec_idx}:{}", cand.sha256_prefix);
        let mut sightings: Vec<SightingDraft> = Vec::new();
        type SightingKey = (Option<String>, Option<i64>, String, Option<String>);
        let mut seen_s: HashSet<SightingKey> = HashSet::new();

        let mut push_sighting = |draft: SightingDraft| {
            let k = (
                draft.pod_uid.clone(),
                draft.host_pid,
                draft.location_kind.clone(),
                draft.address_or_path.clone(),
            );
            if seen_s.insert(k) {
                sightings.push(draft);
            }
        };

        for pr in &procs {
            for kv in &pr.environ {
                if kv.contains(&needle) {
                    let key_part = kv.split('=').next().unwrap_or("-");
                    push_sighting(SightingDraft {
                        node_name: node_name.to_string(),
                        pod_uid: pr.pod_uid.clone(),
                        pod_name: pr.pod_name.clone(),
                        pod_namespace: pr.pod_namespace.clone(),
                        host_pid: Some(pr.host_pid),
                        comm: Some(pr.comm.clone()),
                        location_kind: "process_environ".to_string(),
                        address_or_path: Some(key_part.to_string()),
                        context_preview: Some(clean_preview(kv, 160)),
                    });
                }
            }
        }
        for rt in runtime_results {
            let pmeta = proc_by_target.get(&rt.target_id);
            let Some(ref scan) = rt.core_scan else {
                continue;
            };
            for ev in &scan.env_vars {
                if ev.value.contains(&needle) {
                    push_sighting(SightingDraft {
                        node_name: node_name.to_string(),
                        pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                        pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                        pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                        host_pid: pmeta.map(|p| p.host_pid),
                        comm: pmeta.map(|p| p.comm.clone()),
                        location_kind: "core_environ".to_string(),
                        address_or_path: Some(ev.name.clone()),
                        context_preview: Some(clean_preview(
                            &format!("{}={}", ev.name, ev.value),
                            160,
                        )),
                    });
                }
            }
            for jwt in &scan.jwts {
                if jwt.raw_token.contains(&needle) {
                    push_sighting(SightingDraft {
                        node_name: node_name.to_string(),
                        pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                        pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                        pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                        host_pid: pmeta.map(|p| p.host_pid),
                        comm: pmeta.map(|p| p.comm.clone()),
                        location_kind: "core_rw_jwt".to_string(),
                        address_or_path: jwt
                            .va
                            .map(|a| format!("{a:#x}"))
                            .or_else(|| Some(jwt.mapping_path.clone())),
                        context_preview: Some(format!(
                            "sa={}/{} pod={}",
                            jwt.k8s_namespace.as_deref().unwrap_or("-"),
                            jwt.k8s_serviceaccount.as_deref().unwrap_or("-"),
                            jwt.k8s_pod_name.as_deref().unwrap_or("-")
                        )),
                    });
                }
            }
            for kv in &scan.secret_kvs {
                if kv.value.contains(&needle) {
                    push_sighting(SightingDraft {
                        node_name: node_name.to_string(),
                        pod_uid: pmeta.and_then(|p| p.pod_uid.clone()),
                        pod_name: pmeta.and_then(|p| p.pod_name.clone()),
                        pod_namespace: pmeta.and_then(|p| p.pod_namespace.clone()),
                        host_pid: pmeta.map(|p| p.host_pid),
                        comm: pmeta.map(|p| p.comm.clone()),
                        location_kind: "core_rw_kv".to_string(),
                        address_or_path: kv
                            .va
                            .map(|a| format!("{a:#x}"))
                            .or_else(|| Some(kv.mapping_path.clone())),
                        context_preview: Some(clean_preview(&kv.raw_line, 160)),
                    });
                }
            }
        }
        for (path, puid, text) in &recovered_dcache_texts {
            if text.contains(&needle) {
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: puid.clone(),
                    pod_name: pname,
                    pod_namespace: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "dcache_file".to_string(),
                    address_or_path: Some(path.clone()),
                    context_preview: Some(clean_preview(text, 160)),
                });
            }
        }
        for (path, puid, prev) in &vfs_texts {
            if prev.contains(&needle) {
                let (pname, pns) = puid
                    .as_deref()
                    .and_then(|u| pod_by_uid.get(u))
                    .cloned()
                    .unwrap_or((None, None));
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: puid.clone(),
                    pod_name: pname,
                    pod_namespace: pns,
                    host_pid: None,
                    comm: None,
                    location_kind: "vfs_residual".to_string(),
                    address_or_path: Some(path.clone()),
                    context_preview: Some(clean_preview(prev, 160)),
                });
            }
        }
        for tb in &text_buffers {
            if tb.text.contains(&needle) {
                push_sighting(SightingDraft {
                    node_name: node_name.to_string(),
                    pod_uid: tb.pod_uid.clone(),
                    pod_name: tb.pod_name.clone(),
                    pod_namespace: tb.pod_ns.clone(),
                    host_pid: tb.host_pid,
                    comm: tb.comm.clone(),
                    location_kind: tb.location_kind.clone(),
                    address_or_path: tb.address_or_path.clone(),
                    context_preview: Some(clean_preview(&tb.text, 160)),
                });
            }
        }

        if sightings.is_empty() {
            continue;
        }
        // Resolve origin_node when origin_pod_uid is on this node
        let origin_node = if cand
            .origin_pod_uid
            .as_deref()
            .map(|u| pod_by_uid.contains_key(u))
            .unwrap_or(false)
        {
            Some(node_name.to_string())
        } else {
            sightings.first().map(|s| s.node_name.clone())
        };
        if cand.origin_pod_uid.is_none() {
            cand.origin_pod_uid = sightings.iter().find_map(|s| s.pod_uid.clone());
            cand.origin_pod_name = sightings.iter().find_map(|s| s.pod_name.clone());
        }

        let distinct_pods: HashSet<&str> = sightings
            .iter()
            .filter_map(|s| s.pod_uid.as_deref())
            .collect();
        let outside_origin = cand
            .origin_pod_uid
            .as_deref()
            .map(|orig| {
                sightings
                    .iter()
                    .any(|s| s.pod_uid.as_deref().map(|u| u != orig).unwrap_or(false))
            })
            .unwrap_or(false);
        let cross_pod_spread = if distinct_pods.len() > 1 || outside_origin {
            1i64
        } else {
            0i64
        };

        stmt_lin.execute(params![
            secret_id,
            cand.secret_kind,
            cand.key_or_label,
            cand.sha256_prefix,
            cand.raw_value,
            cand.jwt_issuer,
            cand.jwt_namespace,
            cand.jwt_service_account,
            cand.jwt_pod_name,
            cand.jwt_pod_uid,
            cand.jwt_exp,
            origin_node,
            cand.origin_pod_uid,
            cand.origin_pod_name,
            cand.origin_source,
            sightings.len() as i64,
            cross_pod_spread,
            0i64,
            json!({
                "distinct_pods": distinct_pods.len(),
                "distinct_nodes": 1,
            })
            .to_string(),
        ])?;

        for st in sightings {
            let is_origin = match (&cand.origin_pod_uid, &st.pod_uid) {
                (Some(o), Some(s)) if o == s => 1i64,
                _ => 0i64,
            };
            stmt_sight.execute(params![
                secret_id,
                st.node_name,
                st.pod_uid,
                st.pod_name,
                st.pod_namespace,
                st.host_pid,
                st.comm,
                st.location_kind,
                st.address_or_path,
                is_origin,
                st.context_preview,
            ])?;
        }
    }

    Ok(())
}

/// Merge per-node `secret_lineage` + `secret_sightings` into cluster `analysis.db`
/// and scan all nodes for cross-node / cross-pod sightings of each recovered secret.
pub(crate) fn merge_cluster_secret_lineage(
    tx: &Transaction,
    node_dirs: &[(String, PathBuf)],
) -> Result<()> {
    let mut pod_node_by_uid: HashMap<String, (String, Option<String>, Option<String>)> =
        HashMap::new();
    let mut uid_by_ns_name: HashMap<(String, String), (String, String)> = HashMap::new();
    {
        let mut s =
            tx.prepare("SELECT node_name, pod_uid, pod_name, pod_namespace FROM pod_inventory")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let node: String = r.get(0)?;
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(1)?)) {
                let pname: Option<String> = r.get(2)?;
                let pns: Option<String> = r.get(3)?;
                if let (Some(ns), Some(n)) = (pns.as_ref(), pname.as_ref()) {
                    uid_by_ns_name.insert((ns.clone(), n.clone()), (uid.clone(), node.clone()));
                }
                pod_node_by_uid.insert(uid, (node, pname, pns));
            }
        }
    }

    let mut merged: BTreeMap<String, SecretCandidate> = BTreeMap::new();
    let mut sightings_by_sec: HashMap<String, Vec<SightingDraft>> = HashMap::new();
    let mut origin_node_by_sec: HashMap<String, String> = HashMap::new();

    for (_, dir) in node_dirs {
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
        if !has_table("secret_lineage") || !has_table("secret_sightings") {
            continue;
        }
        let mut id_to_key: HashMap<String, String> = HashMap::new();
        {
            let mut s = ndb.prepare(
                "SELECT secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
                        jwt_issuer, jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_exp,
                        origin_node, origin_pod_uid, origin_pod_name, origin_source
                 FROM secret_lineage",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let sid: String = r.get(0)?;
                let skind: String = r.get(1)?;
                let raw_val =
                    normalize_secret_val(&r.get::<_, Option<String>>(4)?.unwrap_or_default());
                if raw_val.is_empty() {
                    continue;
                }
                let key = raw_val.clone();
                id_to_key.insert(sid, key.clone());
                let j_uid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
                let o_uid = normalize_pod_uid(r.get::<_, Option<String>>(12)?.as_deref());
                let onode_opt: Option<String> = r.get(11)?;
                let cand = SecretCandidate {
                    secret_kind: skind,
                    key_or_label: r.get(2)?,
                    sha256_prefix: sha256_prefix_8(&raw_val),
                    raw_value: raw_val,
                    jwt_issuer: r.get(5)?,
                    jwt_namespace: r.get(6)?,
                    jwt_service_account: r.get(7)?,
                    jwt_pod_name: r.get(8)?,
                    jwt_pod_uid: j_uid.clone(),
                    jwt_exp: r.get(10)?,
                    origin_pod_uid: o_uid.or(j_uid),
                    origin_pod_name: r.get(13)?,
                    origin_source: r.get(14)?,
                };
                match merged.get_mut(&key) {
                    Some(ex) => {
                        let had_origin = ex.origin_pod_uid.is_some();
                        merge_secret_candidate(ex, cand);
                        if !had_origin && ex.origin_pod_uid.is_some() {
                            if let Some(onode) = onode_opt {
                                origin_node_by_sec.insert(key, onode);
                            }
                        } else if let Some(onode) = onode_opt {
                            origin_node_by_sec.entry(key).or_insert(onode);
                        }
                    }
                    None => {
                        if let Some(onode) = onode_opt {
                            origin_node_by_sec.insert(key.clone(), onode);
                        }
                        merged.insert(key, cand);
                    }
                }
            }
        }
        {
            let mut s = ndb.prepare(
                "SELECT secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
                        location_kind, address_or_path, context_preview
                 FROM secret_sightings",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let sid: String = r.get(0)?;
                let Some(key) = id_to_key.get(&sid).cloned() else {
                    continue;
                };
                sightings_by_sec
                    .entry(key)
                    .or_default()
                    .push(SightingDraft {
                        node_name: r.get(1)?,
                        pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref()),
                        pod_name: r.get(3)?,
                        pod_namespace: r.get(4)?,
                        host_pid: r.get(5)?,
                        comm: r.get(6)?,
                        location_kind: r.get(7)?,
                        address_or_path: r.get(8)?,
                        context_preview: r.get(9)?,
                    });
            }
        }
    }

    // Cross-node sweep against cluster session_buffers so tokens sent over network appear cleanly on peers
    type ClusterSessionRow = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        String,
        Option<String>,
        String,
    );
    let mut cluster_sessions: Vec<ClusterSessionRow> = Vec::new();
    {
        let mut s = tx.prepare(
            "SELECT node_name, pod_uid, pod_name, pod_namespace, host_pid, comm, source_kind, COALESCE(remote_endpoint, address_or_offset), preview_utf8
             FROM session_buffers WHERE preview_utf8 IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            cluster_sessions.push((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ));
        }
    }

    let mut stmt_lin = tx.prepare(
        "INSERT OR REPLACE INTO secret_lineage(
            secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
            jwt_issuer, jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_exp,
            origin_node, origin_pod_uid, origin_pod_name, origin_source,
            sighting_count, cross_pod_spread, cross_node_spread, basis_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
    )?;
    let mut stmt_sight = tx.prepare(
        "INSERT INTO secret_sightings(
            secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
            location_kind, address_or_path, is_origin_pod, context_preview
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    let mut sec_idx = 0usize;
    for (key, mut cand) in merged {
        let Some(needle) = extract_secret_needle(&cand.raw_value, &cand.secret_kind) else {
            continue;
        };
        sec_idx += 1;
        let secret_id = format!("cluster:sec:{sec_idx}:{}", cand.sha256_prefix);
        let mut sightings = sightings_by_sec.remove(&key).unwrap_or_default();

        // Cross-check cluster sessions for secrets received from another node
        for (nname, puid, pname, pns, hpid, comm, skind, addr, txt) in &cluster_sessions {
            if txt.contains(&needle) {
                sightings.push(SightingDraft {
                    node_name: nname.clone(),
                    pod_uid: puid.clone(),
                    pod_name: pname.clone(),
                    pod_namespace: pns.clone(),
                    host_pid: *hpid,
                    comm: comm.clone(),
                    location_kind: skind.clone(),
                    address_or_path: addr.clone(),
                    context_preview: Some(clean_preview(txt, 160)),
                });
            }
        }

        let mut dedup = Vec::new();
        let mut seen = HashSet::new();
        for s in sightings {
            if seen.insert((
                s.node_name.clone(),
                s.pod_uid.clone(),
                s.host_pid,
                s.location_kind.clone(),
                s.address_or_path.clone(),
            )) {
                dedup.push(s);
            }
        }
        if dedup.is_empty() {
            continue;
        }

        // Resolve true origin node/pod for cluster-wide JWTs
        let mut origin_node = origin_node_by_sec.get(&key).cloned();
        if let Some(ref ouid) = cand
            .jwt_pod_uid
            .clone()
            .or_else(|| cand.origin_pod_uid.clone())
        {
            if let Some((onode, opname, _)) = pod_node_by_uid.get(ouid) {
                origin_node = Some(onode.clone());
                if cand.origin_pod_name.is_none() {
                    cand.origin_pod_name = opname.clone();
                }
                cand.origin_pod_uid = Some(ouid.clone());
            }
        } else if let (Some(ns), Some(n)) = (&cand.jwt_namespace, &cand.jwt_pod_name) {
            if let Some((uid, onode)) = uid_by_ns_name.get(&(ns.clone(), n.clone())) {
                origin_node = Some(onode.clone());
                cand.origin_pod_uid = Some(uid.clone());
                cand.origin_pod_name = Some(n.clone());
            }
        }
        if origin_node.is_none() {
            origin_node = dedup.first().map(|s| s.node_name.clone());
        }

        let distinct_pods: HashSet<&str> =
            dedup.iter().filter_map(|s| s.pod_uid.as_deref()).collect();
        let distinct_nodes: HashSet<&str> = dedup.iter().map(|s| s.node_name.as_str()).collect();
        let outside_origin_pod = cand
            .origin_pod_uid
            .as_deref()
            .map(|orig| {
                dedup
                    .iter()
                    .any(|s| s.pod_uid.as_deref().map(|u| u != orig).unwrap_or(false))
            })
            .unwrap_or(false);
        let outside_origin_node = origin_node
            .as_deref()
            .map(|onode| dedup.iter().any(|s| s.node_name != onode))
            .unwrap_or(false);

        let cross_pod = if distinct_pods.len() > 1 || outside_origin_pod {
            1i64
        } else {
            0i64
        };
        let cross_node = if distinct_nodes.len() > 1 || outside_origin_node {
            1i64
        } else {
            0i64
        };

        stmt_lin.execute(params![
            secret_id,
            cand.secret_kind,
            cand.key_or_label,
            cand.sha256_prefix,
            cand.raw_value,
            cand.jwt_issuer,
            cand.jwt_namespace,
            cand.jwt_service_account,
            cand.jwt_pod_name,
            cand.jwt_pod_uid,
            cand.jwt_exp,
            origin_node,
            cand.origin_pod_uid,
            cand.origin_pod_name,
            cand.origin_source,
            dedup.len() as i64,
            cross_pod,
            cross_node,
            json!({
                "distinct_pods": distinct_pods.len(),
                "distinct_nodes": distinct_nodes.len(),
                "nodes_seen": distinct_nodes.into_iter().collect::<Vec<_>>(),
            })
            .to_string(),
        ])?;

        for st in dedup {
            let is_origin = match (&cand.origin_pod_uid, &st.pod_uid) {
                (Some(o), Some(s)) if o == s => 1i64,
                _ => 0i64,
            };
            stmt_sight.execute(params![
                secret_id,
                st.node_name,
                st.pod_uid,
                st.pod_name,
                st.pod_namespace,
                st.host_pid,
                st.comm,
                st.location_kind,
                st.address_or_path,
                is_origin,
                st.context_preview,
            ])?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::scan_secret_kvs_in_text;

    #[test]
    fn kv_scanner_rejects_json_fragment_keys_and_extracts_clean_secrets() {
        let sample = r#"{"request_id":"EXPLOIT-REQ-20261113-0099","operation":"exfiltrate-k8s-secret","payload":"target=k8s-auth;privilege=escalated;token=ATTACKER_INJECTED_TOKEN_9999"}"#;
        let hits = scan_secret_kvs_in_text(sample);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "token");
        assert_eq!(hits[0].1, "ATTACKER_INJECTED_TOKEN_9999");

        let json_secret = r#"{"leaked_token":"k8s-root-token-xyz999","source":"pod/frontend-pod"}"#;
        let hits2 = scan_secret_kvs_in_text(json_secret);
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0].0, "leaked_token");
        assert_eq!(hits2[0].1, "k8s-root-token-xyz999");
    }
}
