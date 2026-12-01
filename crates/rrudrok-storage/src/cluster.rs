//! Multi-node analysis orchestration, Schema v4 DB merge, and 4-tier horizontal correlation.

use anyhow::{Context, Result};
use chrono::Utc;
use rayon::prelude::*;
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::{
    load_container_core_manifest, load_pod_manifest_detailed, PodManifestLoaded, PodTarget,
};
use rrudrok_core::isf::Isf;
use rrudrok_core::progress::Reporter;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::net::{
    format_capture_timestamp, is_loopback_or_unspecified, normalize_ip, normalize_tcp_state,
    slugify_node,
};
use crate::writer::{new_run_id, resolve_isf_for_kernel, SingleNodeWriteSummary, WriteParams};

/// Explicit analysis input specification for one cluster node.
#[derive(Debug, Clone, Default)]
pub struct NodeInputSpec {
    pub kernel_dump_dir: PathBuf,
    pub isf_candidates: Vec<PathBuf>,
    pub pod_manifest_paths: Vec<PathBuf>,
    pub pod_core_dirs: Vec<PathBuf>,
    pub container_core_manifests: Vec<PathBuf>,
    pub daemon_core_paths: Vec<PathBuf>,
    pub snapshot_pod_ips: BTreeMap<String, IpAddr>,
    pub verify_hashes: bool,
    pub skip_aead_core_scan: bool,
    pub isolation_options: rrudrok_core::isolation::IsolationOptions,
    pub control_socket_options: rrudrok_core::control_socket::ControlSocketOptions,
}

/// Summary returned after multi-node analysis + 4-tier horizontal correlation.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterWriteSummary {
    pub out_dir: PathBuf,
    pub run_id: String,
    pub overall_status: String,
    pub node_count: usize,
    pub total_pods: usize,
    pub relation_count: usize,
    pub cross_node_relation_count: usize,
    pub intra_node_relation_count: usize,
    pub no_cross_link_nodes: Vec<String>,
    pub nodes: Vec<NodeRunSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRunSummary {
    pub node_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub overall_status: String,
    pub sub_output_dir: String,
    pub cross_node_link_count: usize,
    pub isolation_status: String,
}

#[derive(Debug, Clone, Default)]
pub struct NodeNetworkEvidence {
    pub node_name: String,
    pub capture_started_utc: Option<String>,
    pub pods: Vec<PodRow>,
    pub sockets: Vec<SocketRow>,
    pub timewaits: Vec<TimewaitRow>,
    pub conntracks: Vec<ConntrackRow>,
}

#[derive(Debug, Clone, Default)]
pub struct PodRow {
    pub pod_uid: String,
    pub pod_name: Option<String>,
    pub pod_ip: Option<String>,
    pub netns_inum: Option<i64>,
    pub ram_artifacts: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SocketRow {
    pub protocol: String,
    pub state: String,
    pub src_ip: String,
    pub src_port: i64,
    pub dst_ip: String,
    pub dst_port: i64,
    pub first_owner_pid: Option<i64>,
    pub netns_inum: Option<i64>,
    pub snd_nxt: Option<i64>,
    pub rcv_nxt: Option<i64>,
    pub snd_una: Option<i64>,
    pub copied_seq: Option<i64>,
    pub payload_preview: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TimewaitRow {
    pub src_ip: String,
    pub src_port: i64,
    pub dst_ip: String,
    pub dst_port: i64,
    pub netns_inum: Option<i64>,
    pub tw_snd_nxt: Option<i64>,
    pub tw_rcv_nxt: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ConntrackRow {
    pub protocol: String,
    pub orig_src_ip: String,
    pub orig_src_port: i64,
    pub orig_dst_ip: String,
    pub orig_dst_port: i64,
    pub reply_src_ip: String,
    pub reply_src_port: i64,
    pub reply_dst_ip: String,
    pub reply_dst_port: i64,
    pub status_bits: i64,
}

#[derive(Debug, Clone, Default)]
pub struct CorrelatedRelation {
    pub relation_id: String,
    pub relation_kind: String,
    pub tier: String,
    pub src_node: String,
    pub src_pod_uid: String,
    pub src_pod_name: Option<String>,
    pub src_pid: Option<i64>,
    pub src_endpoint: String,
    pub dst_node: String,
    pub dst_pod_uid: String,
    pub dst_pod_name: Option<String>,
    pub dst_pid: Option<i64>,
    pub dst_endpoint: String,
    pub service_vip: Option<String>,
    pub observed_clock_domain: Option<String>,
    pub observed_at: Option<String>,
    pub confidence: String,
    pub basis_json: String,
    pub flow_category: String,
}

/// Analyze a node: kernel, parallel PodDump targets, then SQLite output.
pub fn analyze_single_node(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
) -> Result<SingleNodeWriteSummary> {
    analyze_single_node_with_progress(spec, out_dir, run_id, &Reporter::default())
}

pub fn analyze_single_node_with_progress(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
    progress: &Reporter,
) -> Result<SingleNodeWriteSummary> {
    analyze_single_node_with_indicators(spec, out_dir, run_id, progress, &[])
}
pub fn analyze_single_node_with_indicators(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
    progress: &Reporter,
    malicious_images: &[String],
) -> Result<SingleNodeWriteSummary> {
    analyze_single_node_inner(spec, out_dir, run_id, None, progress, malicious_images)
        .map(|(summary, _)| summary)
}

fn analyze_single_node_inner(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
    preloaded_isf: Option<(PathBuf, Arc<Isf>)>,
    progress: &Reporter,
    malicious_images: &[String],
) -> Result<(SingleNodeWriteSummary, Connection)> {
    let started_at = Utc::now().to_rfc3339();
    let rid = run_id.map(str::to_string).unwrap_or_else(new_run_id);

    let stage = progress.start(
        "input",
        if spec.verify_hashes {
            "KernelDump / SHA-256 verification"
        } else {
            "open KernelDump (no payload hash check)"
        },
    );
    let case = Arc::new(
        DumpCase::open(&spec.kernel_dump_dir, spec.verify_hashes).with_context(|| {
            format!(
                "Failed to open kernel dump {}",
                spec.kernel_dump_dir.display()
            )
        })?,
    );
    stage.finish("complete");
    let progress = progress.for_node(case.source_node_name());
    let stage = progress.start("input", "select / load ISF");
    let (isf_path, isf) = match preloaded_isf {
        Some((p, cached)) => (p, cached),
        None => {
            let p = resolve_isf_for_kernel(&case, &spec.isf_candidates)?;
            let loaded = Arc::new(
                Isf::load(&p).with_context(|| format!("Failed to load ISF {}", p.display()))?,
            );
            (p, loaded)
        }
    };
    stage.finish("complete");

    let mut manifests: Vec<PodManifestLoaded> = Vec::new();
    let mut pod_targets: Vec<PodTarget> = Vec::new();
    for mp in &spec.pod_manifest_paths {
        let stage = progress.start(
            "input",
            &format!(
                "PodDump manifest{}: {}",
                if spec.verify_hashes {
                    " / SHA-256 verification"
                } else {
                    ""
                },
                mp.display()
            ),
        );
        let loaded = load_pod_manifest_detailed(mp, &spec.pod_core_dirs, spec.verify_hashes)?;
        stage.finish("complete");
        pod_targets.extend(loaded.targets.iter().cloned());
        manifests.push(loaded);
    }
    for mp in &spec.container_core_manifests {
        let stage = progress.start(
            "input",
            &format!("external container Core: {}", mp.display()),
        );
        let (_, targets) = load_container_core_manifest(mp, spec.verify_hashes)?;
        pod_targets.extend(targets);
        stage.finish("complete");
    }
    let target_pids: HashSet<i64> = pod_targets.iter().map(|t| t.host_pid).collect();

    let kernel_stage = progress.start("kernel", "kernel analysis");
    let kernel_report = rrudrok_kernel::analyze_kernel_with_isolation_options_and_progress(
        Arc::clone(&case),
        isf,
        &target_pids,
        &spec.daemon_core_paths,
        &rrudrok_core::control_socket::CaptureScope {
            capture_id: crate::v12_store::deterministic_capture_id(
                case.source_node_name(),
                case.source_boot_id(),
                &case.manifest_sha256,
                case.image_size,
            ),
            node_name: case.source_node_name().into(),
            boot_id: case.source_boot_id().into(),
        },
        &spec.control_socket_options,
        &spec.isolation_options,
        &progress,
    )?;
    kernel_stage.finish("complete");

    // Only show a recovered name when the same Pod UID has one unique name.
    // Keep targets and stored analysis facts unchanged.
    let mut pod_names: HashMap<&str, HashSet<&str>> = HashMap::new();
    for hint in &kernel_report.slab.pod_hints {
        if let Some(name) = hint.pod_name.as_deref() {
            pod_names.entry(&hint.pod_uid).or_default().insert(name);
        }
    }
    // Run PodDump ELF Core runtime analyses in parallel using rayon
    let mut runtime_results: Vec<rrudrok_runtime::TargetAnalysisResult> = pod_targets
        .par_iter()
        .map(|target| {
            let mut target_progress = progress.for_target(target);
            if target.pod_name.is_none() {
                if let Some(names) = target.pod_uid.as_deref().and_then(|uid| pod_names.get(uid)) {
                    if names.len() == 1 {
                        target_progress =
                            target_progress.with_pod_name(names.iter().next().unwrap());
                    }
                }
            }
            rrudrok_runtime::analyze_target_with_progress(target, &target_progress)
        })
        .collect();

    // Host daemon Go runtime analysis: explicit --daemon-core files + resident LiME daemon VMAs
    let daemon_stage = progress.start("runtime", "host daemon Go runtime extraction");
    let daemon_runtime_results = analyze_host_daemons(spec, &case, &kernel_report, &progress);
    runtime_results.extend(daemon_runtime_results);
    daemon_stage.finish("complete");

    let finished_at = Utc::now().to_rfc3339();
    let wp = WriteParams {
        out_dir,
        run_id: &rid,
        kernel_report: &kernel_report,
        isf_path: &isf_path,
        pod_manifests: &manifests,
        pod_targets: &pod_targets,
        pod_core_dirs: &spec.pod_core_dirs,
        runtime_results: &runtime_results,
        verify_hashes: spec.verify_hashes,
        started_at: &started_at,
        finished_at: &finished_at,
    };
    let stage = progress.start("storage", "write node results / correlate evidence");
    let result = crate::writer::project(
        &wp,
        &progress,
        spec.skip_aead_core_scan,
        crate::observations::Inputs::Capture,
        out_dir,
        malicious_images,
        &spec.snapshot_pod_ips,
    )?;
    drop(kernel_report);
    drop(runtime_results);
    stage.finish("complete");
    Ok(result)
}

/// Analyze >= 2 nodes in parallel, merge node DBs into root `out_dir/analysis.db`, and run 4-tier correlation.
pub fn analyze_and_write_cluster(
    node_specs: &[NodeInputSpec],
    out_dir: &Path,
) -> Result<ClusterWriteSummary> {
    analyze_and_write_cluster_with_progress(node_specs, out_dir, &Reporter::default())
}

pub fn analyze_and_write_cluster_with_progress(
    node_specs: &[NodeInputSpec],
    out_dir: &Path,
    progress: &Reporter,
) -> Result<ClusterWriteSummary> {
    analyze_cluster_with_indicators(node_specs, out_dir, progress, &[])
}
pub fn analyze_cluster_with_indicators(
    node_specs: &[NodeInputSpec],
    out_dir: &Path,
    progress: &Reporter,
    malicious_images: &[String],
) -> Result<ClusterWriteSummary> {
    anyhow::ensure!(
        !node_specs.is_empty(),
        "analyze_and_write_cluster requires at least one node"
    );
    fs::create_dir_all(out_dir)?;
    fs::create_dir_all(out_dir.join("nodes"))?;
    fs::create_dir_all(out_dir.join("details"))?;

    let started_at = Utc::now().to_rfc3339();
    let cluster_run_id = new_run_id();

    // Assign deterministic unique node slugs before spawning parallel workers
    let mut used_slugs: HashSet<String> = HashSet::new();
    let mut node_plans: Vec<(String, PathBuf, &NodeInputSpec)> =
        Vec::with_capacity(node_specs.len());
    let stage = progress.start("input", "prepare node inputs");
    for (idx, spec) in node_specs.iter().enumerate() {
        let raw_name = DumpCase::open(&spec.kernel_dump_dir, false)
            .ok()
            .map(|c| c.source_node_name().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                spec.kernel_dump_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("node_{}", idx + 1))
            });
        let base_slug = slugify_node(&raw_name);
        let mut slug = base_slug.clone();
        let mut suffix = 2usize;
        while !used_slugs.insert(slug.clone()) {
            slug = format!("{base_slug}_{suffix}");
            suffix += 1;
        }
        let sub_dir = out_dir.join("nodes").join(&slug);
        node_plans.push((slug, sub_dir, spec));
    }
    stage.finish("complete");

    // Preload distinct resolved ISFs once so nodes sharing an ISF don't parse JSON multiple times.
    let mut isf_cache: HashMap<PathBuf, Arc<Isf>> = HashMap::new();
    let mut preloaded_isfs: Vec<Option<(PathBuf, Arc<Isf>)>> = Vec::with_capacity(node_plans.len());
    for (slug, _, spec) in &node_plans {
        let node_progress = progress.for_node(slug);
        let stage = node_progress.start("input", "resolve / parse shared ISF");
        let cached = if let Ok(c) = DumpCase::open(&spec.kernel_dump_dir, false) {
            if let Ok(p) = resolve_isf_for_kernel(&c, &spec.isf_candidates) {
                let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
                if let Some(arc) = isf_cache.get(&canon) {
                    Some((p, Arc::clone(arc)))
                } else {
                    let loaded = Arc::new(
                        Isf::load(&p)
                            .with_context(|| format!("Failed to load ISF {}", p.display()))?,
                    );
                    isf_cache.insert(canon, Arc::clone(&loaded));
                    Some((p, loaded))
                }
            } else {
                None
            }
        } else {
            None
        };
        preloaded_isfs.push(cached);
        stage.finish("complete");
    }

    // Run each node in parallel with rayon!
    let node_results: Vec<NodeProjection> = node_plans
        .par_iter()
        .zip(preloaded_isfs.par_iter())
        .map(|((slug, sub_dir, spec), isf_opt)| {
            let (_, rows) = analyze_single_node_inner(
                spec,
                sub_dir,
                Some(&cluster_run_id),
                isf_opt.clone(),
                &progress.for_node(slug),
                malicious_images,
            )?;
            Ok(NodeProjection {
                slug: slug.clone(),
                dir: sub_dir.clone(),
                rows,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let stage = progress.start("cluster", "merge nodes / cross-node evidence chains");
    let result = merge_projections_with_finish(
        out_dir,
        &cluster_run_id,
        &started_at,
        None,
        &node_results,
        malicious_images,
    )?;
    stage.finish("complete");
    Ok(result)
}

/// Re-run merge and 4-tier correlation across existing per-node output directories.
pub fn correlate_existing_node_dirs(
    out_dir: &Path,
    node_dirs: &[(String, PathBuf)],
) -> Result<ClusterWriteSummary> {
    let started_at = Utc::now().to_rfc3339();
    let run_id = new_run_id();
    let projections = open_legacy_catalogs(node_dirs)?;
    merge_projections(out_dir, &run_id, &started_at, &projections)
}

fn ndb_has_table(conn: &Connection, table: &str) -> bool {
    crate::result_store::has_table(conn, table)
}

fn ndb_has_col(conn: &Connection, table: &str, col: &str) -> bool {
    let q = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
    if let Ok(mut stmt) = conn.prepare(&q) {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let Ok(name) = r.get::<_, String>(1) {
                    if name == col {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_ram_tokens(text: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    if text.trim().is_empty() || out.len() >= 96 {
        return;
    }
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '{' | '}' | '[' | ']' | '<' | '>'
            )
    }) {
        if out.len() >= 96 {
            break;
        }
        let t = tok.trim();
        if t.len() < 8 || t.len() > 200 {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "http/1.1"
                | "http/1.0"
                | "http/2.0"
                | "localhost"
                | "application/json"
                | "text/plain"
                | "user-agent"
                | "content-type"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "accept-encoding"
        ) {
            continue;
        }
        let is_high_signal = lower.starts_with("http://")
            || lower.starts_with("https://")
            || (t.starts_with('/')
                && t.len() >= 6
                && !t.starts_with("/usr/")
                && !t.starts_with("/lib"))
            || t.contains("://")
            || (t.len() >= 10
                && (t.contains('/') || t.contains('=') || t.contains(':'))
                && t.chars().all(|c| c.is_ascii_graphic()));
        if is_high_signal && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
}

fn read_json_record_slice(base_dir: &Path, rel: &str, off: i64, len: i64) -> Option<Value> {
    if off < 0 || len <= 0 || len > 512 * 1024 {
        return None;
    }
    let mut f = File::open(base_dir.join(rel)).ok()?;
    f.seek(SeekFrom::Start(off as u64)).ok()?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn load_node_network_evidence(
    node_id: &str,
    node_dir: &Path,
    conn: &Connection,
) -> Result<NodeNetworkEvidence> {
    let (node_name, cap_start): (String, Option<String>) = conn
        .query_row(
            "SELECT node_name, capture_started_utc FROM capture_nodes LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or_else(|_| (node_id.to_string(), None));

    let mut pid_to_uid: HashMap<i64, String> = HashMap::new();
    let mut target_to_uid: HashMap<String, String> = HashMap::new();
    let mut pkey_to_uid: HashMap<String, String> = HashMap::new();
    if ndb_has_table(conn, "processes") {
        let mut stmt = conn.prepare(
            "SELECT process_key, host_pid, target_id, pod_uid FROM processes WHERE pod_uid IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let pkey: String = r.get(0)?;
            let pid: i64 = r.get(1)?;
            let tid: Option<String> = r.get(2)?;
            let uid: String = r.get(3)?;
            pkey_to_uid.insert(pkey, uid.clone());
            pid_to_uid.entry(pid).or_insert_with(|| uid.clone());
            if let Some(t) = tid {
                target_to_uid.insert(t, uid);
            }
        }
    }

    let mut artifacts_by_uid: HashMap<String, (Vec<String>, HashSet<String>)> = HashMap::new();
    let mut add_pod_text = |uid: &str, txt: &str| {
        let entry = artifacts_by_uid
            .entry(uid.to_string())
            .or_insert_with(|| (Vec::new(), HashSet::new()));
        extract_ram_tokens(txt, &mut entry.0, &mut entry.1);
    };

    if ndb_has_table(conn, "kernel_syscall_buffers") {
        let mut stmt = conn.prepare(
            "SELECT process_key, preview_utf8 FROM kernel_syscall_buffers WHERE preview_utf8 IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let pk: String = r.get(0)?;
            let txt: String = r.get(1)?;
            if let Some(uid) = pkey_to_uid.get(&pk) {
                add_pod_text(uid, &txt);
            }
        }
    }

    if ndb_has_table(conn, "kernel_tty_buffers") {
        let mut stmt = conn.prepare(
            "SELECT pod_uid, COALESCE(read_buf_utf8, '') || ' ' || COALESCE(echo_buf_utf8, '') || ' ' || COALESCE(flip_active_utf8, '') || ' ' || COALESCE(flip_free_residual_utf8, '') FROM kernel_tty_buffers WHERE pod_uid IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let uid: String = r.get(0)?;
            let txt: String = r.get(1)?;
            add_pod_text(&uid, &txt);
        }
    }

    if ndb_has_table(conn, "runtime_objects") && ndb_has_table(conn, "record_refs") {
        let mut stmt = conn.prepare(
            "SELECT ro.target_id, ro.object_kind, ro.type_name, rr.path, rr.byte_offset, rr.byte_length
             FROM runtime_objects ro
             JOIN record_refs rr ON rr.record_id = ro.record_id
             WHERE ro.object_kind IN ('go_value', 'rust_string', 'rust_hashmap', 'rust_vec', 'http_request', 'url')
             LIMIT 600",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let tid: String = r.get(0)?;
            let Some(uid) = target_to_uid.get(&tid).cloned() else {
                continue;
            };
            let rel: String = r.get(3)?;
            let off: i64 = r.get(4)?;
            let len: i64 = r.get(5)?;
            if let Some(val) = read_json_record_slice(node_dir, &rel, off, len) {
                let s = val.to_string();
                add_pod_text(&uid, &s);
            }
        }
    }

    let mut sockets = Vec::new();
    {
        let has_states = ndb_has_table(conn, "kernel_socket_states");
        let sql = if has_states {
            "SELECT COALESCE(s.protocol, 'TCP'), COALESCE(s.state, ''), s.src_ip, COALESCE(s.src_port, 0),
                    s.dst_ip, COALESCE(s.dst_port, 0), s.owner_pids_json, s.netns_inum,
                    st.snd_nxt, st.rcv_nxt, st.snd_una, st.copied_seq, st.payload_preview_utf8
             FROM kernel_sockets s
             LEFT JOIN kernel_socket_states st ON st.sock_address = s.sock_address
             WHERE s.src_ip IS NOT NULL AND s.dst_ip IS NOT NULL AND s.dst_port IS NOT NULL AND s.dst_port > 0"
        } else {
            "SELECT COALESCE(protocol, 'TCP'), COALESCE(state, ''), src_ip, COALESCE(src_port, 0),
                    dst_ip, COALESCE(dst_port, 0), owner_pids_json, netns_inum,
                    NULL, NULL, NULL, NULL, NULL
             FROM kernel_sockets
             WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL AND dst_port > 0"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let Some(sip) = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref()) else {
                continue;
            };
            let Some(dip) = normalize_ip(r.get::<_, Option<String>>(4)?.as_deref()) else {
                continue;
            };
            let owners_json: Option<String> = r.get(6)?;
            let first_pid = owners_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<i64>>(s).ok())
                .and_then(|v| v.into_iter().next());
            let payload_preview: Option<String> = r.get(12)?;
            if let (Some(pid), Some(ref prev)) = (first_pid, &payload_preview) {
                if let Some(uid) = pid_to_uid.get(&pid).cloned() {
                    add_pod_text(&uid, prev);
                }
            }
            sockets.push(SocketRow {
                protocol: r.get(0)?,
                state: r.get(1)?,
                src_ip: sip,
                src_port: r.get(3)?,
                dst_ip: dip,
                dst_port: r.get(5)?,
                first_owner_pid: first_pid,
                netns_inum: r.get(7)?,
                snd_nxt: r.get(8)?,
                rcv_nxt: r.get(9)?,
                snd_una: r.get(10)?,
                copied_seq: r.get(11)?,
                payload_preview,
            });
        }
    }

    let mut pods = Vec::new();
    {
        let mut stmt =
            conn.prepare("SELECT pod_uid, pod_name, pod_ip, netns_inum FROM pod_inventory")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let uid: String = r.get(0)?;
            let ram_artifacts = artifacts_by_uid
                .remove(&uid)
                .map(|(v, _)| v)
                .unwrap_or_default();
            pods.push(PodRow {
                pod_uid: uid,
                pod_name: r.get(1)?,
                pod_ip: normalize_ip(r.get::<_, Option<String>>(2)?.as_deref()),
                netns_inum: r.get(3)?,
                ram_artifacts,
            });
        }
    }

    let mut timewaits = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT src_ip, COALESCE(src_port, 0), dst_ip, COALESCE(dst_port, 0), netns_inum, tw_snd_nxt, tw_rcv_nxt
             FROM kernel_timewait_sockets
             WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL AND dst_port > 0",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let Some(sip) = normalize_ip(r.get::<_, Option<String>>(0)?.as_deref()) else {
                continue;
            };
            let Some(dip) = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref()) else {
                continue;
            };
            timewaits.push(TimewaitRow {
                src_ip: sip,
                src_port: r.get(1)?,
                dst_ip: dip,
                dst_port: r.get(3)?,
                netns_inum: r.get(4)?,
                tw_snd_nxt: r.get(5)?,
                tw_rcv_nxt: r.get(6)?,
            });
        }
    }

    let mut conntracks = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT COALESCE(protocol, 'TCP'), orig_src_ip, COALESCE(orig_src_port, 0), orig_dst_ip, COALESCE(orig_dst_port, 0),
                    reply_src_ip, COALESCE(reply_src_port, 0), reply_dst_ip, COALESCE(reply_dst_port, 0), COALESCE(status_bits, 0)
             FROM kernel_conntrack",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let Some(os) = normalize_ip(r.get::<_, Option<String>>(1)?.as_deref()) else {
                continue;
            };
            let Some(od) = normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()) else {
                continue;
            };
            let Some(rs) = normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()) else {
                continue;
            };
            let Some(rd) = normalize_ip(r.get::<_, Option<String>>(7)?.as_deref()) else {
                continue;
            };
            conntracks.push(ConntrackRow {
                protocol: r.get(0)?,
                orig_src_ip: os,
                orig_src_port: r.get(2)?,
                orig_dst_ip: od,
                orig_dst_port: r.get(4)?,
                reply_src_ip: rs,
                reply_src_port: r.get(6)?,
                reply_dst_ip: rd,
                reply_dst_port: r.get(8)?,
                status_bits: r.get(9)?,
            });
        }
    }

    Ok(NodeNetworkEvidence {
        node_name,
        capture_started_utc: cap_start,
        pods,
        sockets,
        timewaits,
        conntracks,
    })
}

fn tcp_seq_wrap_delta(a: i64, b: i64) -> u32 {
    let ua = (a as u64) as u32;
    let ub = (b as u64) as u32;
    ua.abs_diff(ub)
        .min(ub.wrapping_sub(ua))
        .min(ua.wrapping_sub(ub))
}

fn check_tcp_seq_pair(
    src_sock: Option<&SocketRow>,
    src_tw: Option<&TimewaitRow>,
    dst_sock: Option<&SocketRow>,
    dst_tw: Option<&TimewaitRow>,
) -> Value {
    let src_snd = src_sock
        .and_then(|s| s.snd_nxt)
        .or_else(|| src_tw.and_then(|t| t.tw_snd_nxt));
    let src_rcv = src_sock
        .and_then(|s| s.rcv_nxt)
        .or_else(|| src_tw.and_then(|t| t.tw_rcv_nxt));
    let dst_rcv = dst_sock
        .and_then(|s| s.rcv_nxt)
        .or_else(|| dst_tw.and_then(|t| t.tw_rcv_nxt));
    let dst_snd = dst_sock
        .and_then(|s| s.snd_nxt)
        .or_else(|| dst_tw.and_then(|t| t.tw_snd_nxt));

    let fwd_delta = match (src_snd, dst_rcv) {
        (Some(a), Some(b)) if a > 0 && b > 0 => Some(tcp_seq_wrap_delta(a, b)),
        _ => None,
    };
    let rev_delta = match (dst_snd, src_rcv) {
        (Some(a), Some(b)) if a > 0 && b > 0 => Some(tcp_seq_wrap_delta(a, b)),
        _ => None,
    };
    let matched = matches!(fwd_delta, Some(d) if d <= 16 * 1024 * 1024)
        || matches!(rev_delta, Some(d) if d <= 16 * 1024 * 1024);
    json!({
        "available": fwd_delta.is_some() || rev_delta.is_some(),
        "matched": matched,
        "src_snd_nxt": src_snd,
        "dst_rcv_nxt": dst_rcv,
        "fwd_delta_bytes": fwd_delta,
        "dst_snd_nxt": dst_snd,
        "src_rcv_nxt": src_rcv,
        "rev_delta_bytes": rev_delta,
    })
}

fn collect_peer_ram_matches(
    src_pod: &PodRow,
    src_sock: Option<&SocketRow>,
    dst_pod: &PodRow,
    dst_sock: Option<&SocketRow>,
) -> Vec<String> {
    let mut src_toks = Vec::new();
    let mut src_seen = HashSet::new();
    for a in &src_pod.ram_artifacts {
        if src_seen.insert(a.clone()) {
            src_toks.push(a.clone());
        }
    }
    if let Some(prev) = src_sock.and_then(|s| s.payload_preview.as_deref()) {
        extract_ram_tokens(prev, &mut src_toks, &mut src_seen);
    }

    let mut dst_seen: HashSet<String> = dst_pod.ram_artifacts.iter().cloned().collect();
    if let Some(prev) = dst_sock.and_then(|s| s.payload_preview.as_deref()) {
        let mut dummy = Vec::new();
        extract_ram_tokens(prev, &mut dummy, &mut dst_seen);
    }

    let mut shared = Vec::new();
    for t in &src_toks {
        if dst_seen.contains(t) && shared.len() < 12 {
            shared.push(t.clone());
        }
    }
    shared
}

fn classify_flow_category(
    src_port: i64,
    dst_port: i64,
    src_pid: Option<i64>,
    dst_pid: Option<i64>,
) -> String {
    let infra_port = matches!(src_port, 53 | 9153 | 10250 | 10256)
        || matches!(dst_port, 53 | 9153 | 10250 | 10256);
    if infra_port && (src_pid.is_none() || dst_pid.is_none()) {
        "cni_infra".to_string()
    } else {
        "workload".to_string()
    }
}

/// Core 4-tier horizontal correlation algorithm across nodes.
pub fn correlate_nodes(nodes: &[NodeNetworkEvidence]) -> Vec<CorrelatedRelation> {
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut node_host_ips: HashSet<String> = HashSet::new();
    for n in nodes {
        for p in &n.pods {
            if let Some(ref ip) = p.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_insert(0) += 1;
                    // Pods sharing netns with PID 1 or hostNetwork proxies carry host IP; track duplicates
                    let proxy_ni = n
                        .pods
                        .iter()
                        .find(|hp| {
                            hp.pod_name
                                .as_deref()
                                .is_some_and(|s| s.starts_with("kube-proxy"))
                                && hp.netns_inum.is_some()
                        })
                        .and_then(|hp| hp.netns_inum);
                    if proxy_ni.is_some() && p.netns_inum == proxy_ni {
                        node_host_ips.insert(ip.clone());
                    }
                }
            }
        }
    }
    let mut ip_to_pod: HashMap<String, (&NodeNetworkEvidence, &PodRow)> = HashMap::new();
    let mut netns_to_pod: HashMap<(String, i64), (&NodeNetworkEvidence, &PodRow)> = HashMap::new();
    for n in nodes {
        for p in &n.pods {
            if let Some(ref ip) = p.pod_ip {
                if !is_loopback_or_unspecified(Some(ip))
                    && ip_counts.get(ip).copied().unwrap_or(0) == 1
                    && !node_host_ips.contains(ip)
                {
                    ip_to_pod.insert(ip.clone(), (n, p));
                }
            }
            if let Some(ni) = p.netns_inum {
                netns_to_pod.insert((n.node_name.clone(), ni), (n, p));
            }
        }
    }
    // Attribute `TIME_WAIT` & live socket IPs via netns_inum even when dead pod lost its pod_ip!
    let mut netns_ip_counts: HashMap<String, usize> = HashMap::new();
    for n in nodes {
        for tw in &n.timewaits {
            if !is_loopback_or_unspecified(Some(&tw.src_ip)) && !ip_to_pod.contains_key(&tw.src_ip)
            {
                if let Some(ni) = tw.netns_inum {
                    if netns_to_pod.contains_key(&(n.node_name.clone(), ni)) {
                        *netns_ip_counts.entry(tw.src_ip.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        for sk in &n.sockets {
            if !is_loopback_or_unspecified(Some(&sk.src_ip)) && !ip_to_pod.contains_key(&sk.src_ip)
            {
                if let Some(ni) = sk.netns_inum {
                    if netns_to_pod.contains_key(&(n.node_name.clone(), ni)) {
                        *netns_ip_counts.entry(sk.src_ip.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    for n in nodes {
        for tw in &n.timewaits {
            if !is_loopback_or_unspecified(Some(&tw.src_ip))
                && !ip_to_pod.contains_key(&tw.src_ip)
                && !node_host_ips.contains(&tw.src_ip)
                && netns_ip_counts.get(&tw.src_ip).copied().unwrap_or(0) == 1
            {
                if let Some(ni) = tw.netns_inum {
                    if let Some(&(pn, pp)) = netns_to_pod.get(&(n.node_name.clone(), ni)) {
                        ip_to_pod.insert(tw.src_ip.clone(), (pn, pp));
                    }
                }
            }
        }
        for sk in &n.sockets {
            if !is_loopback_or_unspecified(Some(&sk.src_ip))
                && !ip_to_pod.contains_key(&sk.src_ip)
                && !node_host_ips.contains(&sk.src_ip)
                && netns_ip_counts.get(&sk.src_ip).copied().unwrap_or(0) == 1
            {
                if let Some(ni) = sk.netns_inum {
                    if let Some(&(pn, pp)) = netns_to_pod.get(&(n.node_name.clone(), ni)) {
                        ip_to_pod.insert(sk.src_ip.clone(), (pn, pp));
                    }
                }
            }
        }
    }

    // Index sockets & timewait tuples per node: (src_ip, src_port, dst_ip, dst_port)
    let mut sock_map: HashMap<(String, String, i64, String, i64), &SocketRow> = HashMap::new();
    let mut tw_map: HashMap<(String, String, i64, String, i64), &TimewaitRow> = HashMap::new();
    for n in nodes {
        for sk in &n.sockets {
            sock_map.insert(
                (
                    n.node_name.clone(),
                    sk.src_ip.clone(),
                    sk.src_port,
                    sk.dst_ip.clone(),
                    sk.dst_port,
                ),
                sk,
            );
        }
        for tw in &n.timewaits {
            tw_map.insert(
                (
                    n.node_name.clone(),
                    tw.src_ip.clone(),
                    tw.src_port,
                    tw.dst_ip.clone(),
                    tw.dst_port,
                ),
                tw,
            );
        }
    }

    let mut relations: Vec<CorrelatedRelation> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String, String)> = HashSet::new();
    let mut rel_seq = 0usize;

    let clock_for = |n: &NodeNetworkEvidence| -> (Option<String>, Option<String>) {
        let (dom, disp) = format_capture_timestamp(n.capture_started_utc.as_deref());
        (dom.map(str::to_string), (!disp.is_empty()).then_some(disp))
    };

    // Tier 1 & Tier 3: Conntrack DNAT and Conntrack-only
    for ct_node in nodes {
        for ct in &ct_node.conntracks {
            if is_loopback_or_unspecified(Some(&ct.orig_src_ip))
                || is_loopback_or_unspecified(Some(&ct.reply_src_ip))
            {
                continue;
            }
            let Some((src_node, src_pod)) = ip_to_pod.get(&ct.orig_src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&ct.reply_src_ip).copied() else {
                continue;
            };
            if src_pod.pod_uid == dst_pod.pod_uid {
                continue;
            }
            let is_dnat =
                ct.orig_dst_ip != ct.reply_src_ip || ct.orig_dst_port != ct.reply_src_port;

            // Check src endpoint socket or timewait on src_node (may target VIP or direct dst)
            let src_sock = sock_map
                .get(&(
                    src_node.node_name.clone(),
                    ct.orig_src_ip.clone(),
                    ct.orig_src_port,
                    ct.orig_dst_ip.clone(),
                    ct.orig_dst_port,
                ))
                .or_else(|| {
                    sock_map.get(&(
                        src_node.node_name.clone(),
                        ct.orig_src_ip.clone(),
                        ct.orig_src_port,
                        ct.reply_src_ip.clone(),
                        ct.reply_src_port,
                    ))
                })
                .copied();
            let src_tw = if src_sock.is_none() {
                tw_map
                    .get(&(
                        src_node.node_name.clone(),
                        ct.orig_src_ip.clone(),
                        ct.orig_src_port,
                        ct.orig_dst_ip.clone(),
                        ct.orig_dst_port,
                    ))
                    .or_else(|| {
                        tw_map.get(&(
                            src_node.node_name.clone(),
                            ct.orig_src_ip.clone(),
                            ct.orig_src_port,
                            ct.reply_src_ip.clone(),
                            ct.reply_src_port,
                        ))
                    })
                    .copied()
            } else {
                None
            };

            // Check dst endpoint socket or timewait on dst_node
            let dst_sock = sock_map
                .get(&(
                    dst_node.node_name.clone(),
                    ct.reply_src_ip.clone(),
                    ct.reply_src_port,
                    ct.reply_dst_ip.clone(),
                    ct.reply_dst_port,
                ))
                .or_else(|| {
                    sock_map.get(&(
                        dst_node.node_name.clone(),
                        ct.reply_src_ip.clone(),
                        ct.reply_src_port,
                        ct.orig_src_ip.clone(),
                        ct.orig_src_port,
                    ))
                })
                .copied();
            let dst_tw = if dst_sock.is_none() {
                tw_map
                    .get(&(
                        dst_node.node_name.clone(),
                        ct.reply_src_ip.clone(),
                        ct.reply_src_port,
                        ct.reply_dst_ip.clone(),
                        ct.reply_dst_port,
                    ))
                    .or_else(|| {
                        tw_map.get(&(
                            dst_node.node_name.clone(),
                            ct.reply_src_ip.clone(),
                            ct.reply_src_port,
                            ct.orig_src_ip.clone(),
                            ct.orig_src_port,
                        ))
                    })
                    .copied()
            } else {
                None
            };

            let src_ep = format!("{}:{}", ct.orig_src_ip, ct.orig_src_port);
            let dst_ep = format!("{}:{}", ct.reply_src_ip, ct.reply_src_port);
            let edge_key = (
                src_pod.pod_uid.clone(),
                dst_pod.pod_uid.clone(),
                src_ep.clone(),
                dst_ep.clone(),
            );
            if !seen_edges.insert(edge_key) {
                continue;
            }

            let src_present = src_sock.is_some() || src_tw.is_some();
            let dst_present = dst_sock.is_some() || dst_tw.is_some();
            let tcp_seq = check_tcp_seq_pair(src_sock, src_tw, dst_sock, dst_tw);
            let peer_matches = collect_peer_ram_matches(src_pod, src_sock, dst_pod, dst_sock);
            let seq_ok = tcp_seq
                .get("matched")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (rel_kind, tier, mut confidence) = if is_dnat && (src_present || dst_present) {
                if src_tw.is_some() || dst_tw.is_some() || !src_present || !dst_present {
                    ("conntrack_dnat_timewait", "tier1_conntrack_dnat", "HIGH")
                } else {
                    ("conntrack_dnat", "tier1_conntrack_dnat", "HIGH")
                }
            } else if !is_dnat && src_present && dst_present {
                if src_tw.is_some() || dst_tw.is_some() {
                    ("direct_tcp_timewait", "tier2_direct_tcp", "HIGH")
                } else {
                    ("direct_tcp_5tuple", "tier2_direct_tcp", "HIGH")
                }
            } else {
                ("conntrack_only", "tier3_conntrack", "MEDIUM")
            };
            if seq_ok || !peer_matches.is_empty() {
                confidence = "HIGH";
            }
            let src_pid = src_sock.and_then(|s| s.first_owner_pid);
            let dst_pid = dst_sock.and_then(|s| s.first_owner_pid);
            let flow_category =
                classify_flow_category(ct.orig_src_port, ct.reply_src_port, src_pid, dst_pid);

            rel_seq += 1;
            let (dom, obs_at) = clock_for(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: rel_kind.to_string(),
                tier: tier.to_string(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_pid,
                src_endpoint: src_ep,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: is_dnat.then(|| format!("{}:{}", ct.orig_dst_ip, ct.orig_dst_port)),
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: confidence.to_string(),
                basis_json: serde_json::to_string(&json!({
                    "conntrack_node": ct_node.node_name,
                    "protocol": ct.protocol,
                    "status_bits": ct.status_bits,
                    "orig": format!("{}:{}->{}:{}", ct.orig_src_ip, ct.orig_src_port, ct.orig_dst_ip, ct.orig_dst_port),
                    "reply": format!("{}:{}->{}:{}", ct.reply_src_ip, ct.reply_src_port, ct.reply_dst_ip, ct.reply_dst_port),
                    "src_socket": src_sock.is_some(),
                    "src_timewait": src_tw.is_some(),
                    "dst_socket": dst_sock.is_some(),
                    "dst_timewait": dst_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                }))
                .unwrap_or_default(),
                flow_category,
            });
        }
    }

    // Tier 2: Direct TCP 5-tuple (active<->active, active<->timewait, timewait<->active/timewait) without NAT
    for src_node in nodes {
        for sk_a in &src_node.sockets {
            if is_loopback_or_unspecified(Some(&sk_a.src_ip))
                || is_loopback_or_unspecified(Some(&sk_a.dst_ip))
            {
                continue;
            }
            let Some((_, src_pod)) = ip_to_pod.get(&sk_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&sk_a.dst_ip).copied() else {
                continue;
            };
            if src_pod.pod_uid == dst_pod.pod_uid || src_node.node_name == dst_node.node_name {
                continue;
            }
            let rev_sock = sock_map
                .get(&(
                    dst_node.node_name.clone(),
                    sk_a.dst_ip.clone(),
                    sk_a.dst_port,
                    sk_a.src_ip.clone(),
                    sk_a.src_port,
                ))
                .copied();
            let rev_tw = if rev_sock.is_none() {
                tw_map
                    .get(&(
                        dst_node.node_name.clone(),
                        sk_a.dst_ip.clone(),
                        sk_a.dst_port,
                        sk_a.src_ip.clone(),
                        sk_a.src_port,
                    ))
                    .copied()
            } else {
                None
            };
            if rev_sock.is_none() && rev_tw.is_none() {
                continue;
            }
            let src_ep = format!("{}:{}", sk_a.src_ip, sk_a.src_port);
            let dst_ep = format!("{}:{}", sk_a.dst_ip, sk_a.dst_port);
            let edge_key = (
                src_pod.pod_uid.clone(),
                dst_pod.pod_uid.clone(),
                src_ep.clone(),
                dst_ep.clone(),
            );
            let rev_key = (
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key) || !seen_edges.insert(edge_key) {
                continue;
            }
            let kind = if rev_tw.is_some() {
                "direct_tcp_timewait"
            } else {
                "direct_tcp_5tuple"
            };
            let tcp_seq = check_tcp_seq_pair(Some(sk_a), None, rev_sock, rev_tw);
            let peer_matches = collect_peer_ram_matches(src_pod, Some(sk_a), dst_pod, rev_sock);
            let src_pid = sk_a.first_owner_pid;
            let dst_pid = rev_sock.and_then(|s| s.first_owner_pid);
            let flow_category =
                classify_flow_category(sk_a.src_port, sk_a.dst_port, src_pid, dst_pid);
            rel_seq += 1;
            let (dom, obs_at) = clock_for(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: kind.to_string(),
                tier: "tier2_direct_tcp".to_string(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_pid,
                src_endpoint: src_ep,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: None,
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: "HIGH".to_string(),
                basis_json: serde_json::to_string(&json!({
                    "protocol": sk_a.protocol,
                    "state": sk_a.state,
                    "peer_in_timewait": rev_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                }))
                .unwrap_or_default(),
                flow_category,
            });
        }

        // Timewait-originated edges (when src pod died before capture)
        for tw_a in &src_node.timewaits {
            if is_loopback_or_unspecified(Some(&tw_a.src_ip))
                || is_loopback_or_unspecified(Some(&tw_a.dst_ip))
            {
                continue;
            }
            let Some((_, src_pod)) = ip_to_pod.get(&tw_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&tw_a.dst_ip).copied() else {
                continue;
            };
            if src_pod.pod_uid == dst_pod.pod_uid || src_node.node_name == dst_node.node_name {
                continue;
            }
            let rev_sock = sock_map
                .get(&(
                    dst_node.node_name.clone(),
                    tw_a.dst_ip.clone(),
                    tw_a.dst_port,
                    tw_a.src_ip.clone(),
                    tw_a.src_port,
                ))
                .copied();
            let rev_tw = if rev_sock.is_none() {
                tw_map
                    .get(&(
                        dst_node.node_name.clone(),
                        tw_a.dst_ip.clone(),
                        tw_a.dst_port,
                        tw_a.src_ip.clone(),
                        tw_a.src_port,
                    ))
                    .copied()
            } else {
                None
            };
            if rev_sock.is_none() && rev_tw.is_none() {
                continue;
            }
            let src_ep = format!("{}:{}", tw_a.src_ip, tw_a.src_port);
            let dst_ep = format!("{}:{}", tw_a.dst_ip, tw_a.dst_port);
            let edge_key = (
                src_pod.pod_uid.clone(),
                dst_pod.pod_uid.clone(),
                src_ep.clone(),
                dst_ep.clone(),
            );
            let rev_key = (
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key) || !seen_edges.insert(edge_key) {
                continue;
            }
            let tcp_seq = check_tcp_seq_pair(None, Some(tw_a), rev_sock, rev_tw);
            let peer_matches = collect_peer_ram_matches(src_pod, None, dst_pod, rev_sock);
            let dst_pid = rev_sock.and_then(|s| s.first_owner_pid);
            let flow_category = classify_flow_category(tw_a.src_port, tw_a.dst_port, None, dst_pid);
            rel_seq += 1;
            let (dom, obs_at) = clock_for(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: "direct_tcp_timewait".to_string(),
                tier: "tier2_direct_tcp".to_string(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_pid: None,
                src_endpoint: src_ep,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: None,
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: "HIGH".to_string(),
                basis_json: serde_json::to_string(&json!({
                    "protocol": "TCP",
                    "state": "TIME_WAIT",
                    "src_in_timewait": true,
                    "peer_in_timewait": rev_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                }))
                .unwrap_or_default(),
                flow_category,
            });
        }
    }

    // Tier 4: Unmatched active cross-node pod-to-pod socket
    for src_node in nodes {
        for sk_a in &src_node.sockets {
            let st_norm = normalize_tcp_state(Some(&sk_a.state)).unwrap_or_default();
            if st_norm == "LISTEN"
                || is_loopback_or_unspecified(Some(&sk_a.src_ip))
                || is_loopback_or_unspecified(Some(&sk_a.dst_ip))
            {
                continue;
            }
            let Some((_, src_pod)) = ip_to_pod.get(&sk_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&sk_a.dst_ip).copied() else {
                continue;
            };
            if src_pod.pod_uid == dst_pod.pod_uid || src_node.node_name == dst_node.node_name {
                continue;
            }
            let src_ep = format!("{}:{}", sk_a.src_ip, sk_a.src_port);
            let dst_ep = format!("{}:{}", sk_a.dst_ip, sk_a.dst_port);
            let edge_key = (
                src_pod.pod_uid.clone(),
                dst_pod.pod_uid.clone(),
                src_ep.clone(),
                dst_ep.clone(),
            );
            let rev_key = (
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key) || !seen_edges.insert(edge_key) {
                continue;
            }
            let peer_matches = collect_peer_ram_matches(src_pod, Some(sk_a), dst_pod, None);
            let rel_kind = if peer_matches.is_empty() {
                "unmatched_cross_node_active"
            } else {
                "peer_ram_payload"
            };
            let confidence = if peer_matches.is_empty() {
                "PARTIAL"
            } else {
                "HIGH"
            };
            let src_pid = sk_a.first_owner_pid;
            let flow_category = classify_flow_category(sk_a.src_port, sk_a.dst_port, src_pid, None);
            rel_seq += 1;
            let (dom, obs_at) = clock_for(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: rel_kind.to_string(),
                tier: "tier4_unmatched_socket".to_string(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_pid,
                src_endpoint: src_ep,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_pid: None,
                dst_endpoint: dst_ep,
                service_vip: None,
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: confidence.to_string(),
                basis_json: serde_json::to_string(&json!({
                    "protocol": sk_a.protocol,
                    "state": sk_a.state,
                    "peer_ram_payload_matches": peer_matches,
                }))
                .unwrap_or_default(),
                flow_category,
            });
        }
    }

    relations
}

pub(crate) fn open_legacy_catalogs(dirs: &[(String, PathBuf)]) -> Result<Vec<NodeProjection>> {
    dirs.iter()
        .map(|(slug, dir)| {
            let rows = Connection::open_with_flags(
                dir.join("analysis.db"),
                OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let uv: i64 = rows
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap_or(0);
            if uv >= 12 {
                crate::v12_views::bind(
                    &rows,
                    &mut crate::reader::DbCapabilities::default(),
                    None,
                    false,
                )?;
            }
            Ok(NodeProjection {
                slug: slug.clone(),
                dir: dir.clone(),
                rows,
            })
        })
        .collect()
}

pub(crate) struct NodeProjection {
    pub slug: String,
    pub dir: PathBuf,
    pub rows: Connection,
}

pub(crate) fn merge_projections(
    out_dir: &Path,
    cluster_run_id: &str,
    started_at: &str,
    node_dirs: &[NodeProjection],
) -> Result<ClusterWriteSummary> {
    merge_projections_with_finish(out_dir, cluster_run_id, started_at, None, node_dirs, &[])
}

pub(crate) fn merge_projections_with_finish(
    out_dir: &Path,
    cluster_run_id: &str,
    started_at: &str,
    fixed_finished_at: Option<&str>,
    node_dirs: &[NodeProjection],
    malicious_images: &[String],
) -> Result<ClusterWriteSummary> {
    let mut evidences = Vec::with_capacity(node_dirs.len());
    anyhow::ensure!(
        malicious_images.is_empty(),
        "Schema v12 does not generate MITRE mappings; omit --malicious-image"
    );
    for node in node_dirs {
        evidences.push(load_node_network_evidence(
            &node.slug, &node.dir, &node.rows,
        )?);
    }

    let cross_relations = correlate_nodes(&evidences);

    // Count cross-node links per node name
    let mut cross_links_by_node: HashMap<String, usize> = HashMap::new();
    for r in &cross_relations {
        if r.src_node != r.dst_node {
            *cross_links_by_node.entry(r.src_node.clone()).or_default() += 1;
            *cross_links_by_node.entry(r.dst_node.clone()).or_default() += 1;
        }
    }

    let mut v12_conn = crate::v12_store::init_v12_catalog(&out_dir.join("analysis.db"))?;
    v12_conn.execute(
        "INSERT INTO analysis_runs(
            run_id, capture_id, started_at, overall_status, boot_id, node_name,
            kernel_release, view_state, dashboard_view_state, catalog_complete,
            translation_json, post_analysis_hash_verified, summary_json_path
         ) VALUES (?1, ?1, ?2, 'running', 'multi-node', 'cluster', '', 'building', 'building', 0, '{}', 0, 'details/result.json')",
        params![cluster_run_id, started_at],
    )?;

    let stg_path = out_dir.join(".staging_cluster_v12.db");
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(PathBuf::from(format!("{}{}", stg_path.display(), suffix)));
    }
    let mut conn = crate::writer::create_catalog_at(&stg_path, false)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;",
    )?;

    let finished_at = fixed_finished_at
        .map(str::to_string)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO analysis_runs(
            run_id, started_at, ended_at, overall_status, boot_id, node_name,
            kernel_release, translation_json, post_analysis_hash_verified, summary_json_path
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            cluster_run_id,
            started_at,
            finished_at,
            "complete",
            "multi-node",
            "cluster",
            "",
            "{}",
            0i64,
            "details/result.json",
        ],
    )?;

    let mut total_pods = 0usize;
    let mut intra_count = 0usize;
    let mut node_summaries: Vec<NodeRunSummary> = Vec::new();
    let mut overall_partial = false;
    let mut all_nodes_hash_verified = !node_dirs.is_empty();
    let mut engine_totals: HashMap<String, (i64, i64)> = HashMap::new();

    for NodeProjection {
        slug, rows: ndb, ..
    } in node_dirs
    {
        let sub_rel = format!("nodes/{slug}");

        let node_hash_ok: i64 = ndb
            .query_row(
                "SELECT COALESCE(post_analysis_hash_verified, 0) FROM analysis_runs LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if node_hash_ok == 0 {
            all_nodes_hash_verified = false;
        }
        if let Ok(mut s) = ndb.prepare(
            "SELECT engine_name, COALESCE(error_count, 0), COALESCE(warning_count, 0) FROM engine_runs",
        ) {
            if let Ok(mut rows) = s.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let eng: String = r.get(0)?;
                    let ec: i64 = r.get(1)?;
                    let wc: i64 = r.get(2)?;
                    let entry = engine_totals.entry(eng).or_insert((0, 0));
                    entry.0 += ec;
                    entry.1 += wc;
                }
            }
        }

        crate::control_socket::merge_control_tables(&tx, ndb, &sub_rel)?;

        // Read node metadata
        type NodeMetaRow = (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
            i64,
        );
        let (node_name, boot_id, krel, cstart, cend, cpol, atomic, pd_cnt): NodeMetaRow = ndb.query_row(
            "SELECT node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc, capture_policy, COALESCE(atomic, 0), COALESCE(poddump_count, 0) FROM capture_nodes LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )?;
        let policy_summary_json: Option<String> =
            if ndb_has_col(ndb, "capture_nodes", "policy_summary_json") {
                ndb.query_row(
                    "SELECT policy_summary_json FROM capture_nodes LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .ok()
                .flatten()
            } else {
                None
            };
        let node_status: String = ndb
            .query_row(
                "SELECT overall_status FROM analysis_runs LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "complete".to_string());
        if node_status != "complete" {
            overall_partial = true;
        }

        tx.execute(
            "INSERT OR REPLACE INTO capture_nodes(
                node_id, node_name, boot_id, kernel_release, capture_started_utc,
                capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir,
                policy_summary_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                slug,
                node_name,
                boot_id,
                krel,
                cstart,
                cend,
                cpol,
                atomic,
                pd_cnt,
                sub_rel,
                policy_summary_json,
            ],
        )?;

        // Copy `inputs`
        {
            let mut s = ndb.prepare("SELECT input_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status FROM inputs")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let iid: String = r.get(0)?;
                tx.execute(
                    "INSERT OR IGNORE INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        format!("{slug}:{iid}"),
                        cluster_run_id,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, String>(7)?,
                    ],
                )?;
            }
        }

        crate::isolation::merge_isolation_tables(&tx, ndb, &sub_rel)?;
        crate::api_usage::merge_api_usage(&tx, ndb, slug)?;

        // Copy `processes`
        {
            let mut s = ndb.prepare(
                "SELECT process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
                        pod_name, pod_namespace, pod_uid, container_id, container_name, cgroup_path,
                        core_input_id, match_status, runtime_family, runtime_version, detail_file, json_pointer, runtime_kind
                 FROM processes",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(0)?;
                let tid: Option<String> = r.get(1)?;
                let ciid: Option<String> = r.get(14)?;
                let df: String = r.get(18)?;
                tx.execute(
                    "INSERT OR IGNORE INTO processes(
                        process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
                        pod_name, pod_namespace, pod_uid, container_id, container_name, cgroup_path,
                        core_input_id, match_status, runtime_family, runtime_version, detail_file, json_pointer,
                        node_name, runtime_kind
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                    params![
                        format!("{slug}:{pk}"),
                        tid.map(|t| format!("{slug}:{t}")),
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        ciid.map(|i| format!("{slug}:{i}")),
                        r.get::<_, String>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                        format!("{sub_rel}/{df}"),
                        r.get::<_, String>(19)?,
                        node_name,
                        r.get::<_, Option<String>>(20)?,
                    ],
                )?;
            }
        }

        // Copy `kernel_sockets` + `socket_owners`
        {
            let mut s = ndb.prepare(
                "SELECT sock_address, file_address, inode_number, netns_inum, family, protocol, state,
                        src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json, detail_file, json_pointer
                 FROM kernel_sockets",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let df: String = r.get(13)?;
                let owners_json: Option<String> = r.get(12)?;
                tx.execute(
                    "INSERT INTO kernel_sockets(
                        sock_address, file_address, inode_number, netns_inum, family, protocol, state,
                        src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json, detail_file, json_pointer
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        owners_json,
                        format!("{sub_rel}/{df}"),
                        r.get::<_, String>(14)?,
                    ],
                )?;
                let sock_id = tx.last_insert_rowid();
                if let Some(ref oj) = owners_json {
                    if let Ok(pids) = serde_json::from_str::<Vec<i64>>(oj) {
                        for pid in pids {
                            tx.execute(
                                "INSERT OR IGNORE INTO socket_owners(socket_id, host_pid) VALUES (?1, ?2)",
                                params![sock_id, pid],
                            )?;
                        }
                    }
                }
            }
        }

        // Copy `pod_inventory`
        {
            let mut s = ndb.prepare(
                "SELECT node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, pause_pid,
                        netns_inum, mntns_inum, live_proc_count, dead_slab_count, target_dump_count,
                        death_cause, confidence, basis_json
                 FROM pod_inventory",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                total_pods += 1;
                tx.execute(
                    "INSERT OR REPLACE INTO pod_inventory(
                        node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, pause_pid,
                        netns_inum, mntns_inum, live_proc_count, dead_slab_count, target_dump_count,
                        death_cause, confidence, basis_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, i64>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<String>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                    ],
                )?;
            }
        }

        // Copy `kernel_files_dcache` + `goroutines` + `diagnostics` + `capabilities` + intra-node `horizontal_relations`
        {
            let mut s = ndb.prepare(
                "SELECT file_id, path, inode_address, inode_number, size_bytes, cached_pages, cached_bytes, status, detail_file, line_number, byte_offset, byte_length FROM kernel_files_dcache",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let fid: String = r.get(0)?;
                let df: String = r.get(8)?;
                tx.execute(
                    "INSERT OR IGNORE INTO kernel_files_dcache(
                        file_id, path, inode_address, inode_number, size_bytes, cached_pages, cached_bytes,
                        status, detail_file, line_number, byte_offset, byte_length
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        format!("{slug}:{fid}"),
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        format!("{sub_rel}/{df}"),
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, Option<i64>>(11)?,
                    ],
                )?;
            }
        }

        {
            let mut s = ndb.prepare(
                "SELECT target_id, goid, g_address, atomicstatus, status_label, waitreason, top_func_name,
                        top_pc, stack_lo, stack_hi, frame_count, detail_file, json_pointer FROM goroutines",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                let df: String = r.get(11)?;
                tx.execute(
                    "INSERT INTO goroutines(
                        target_id, goid, g_address, atomicstatus, status_label, waitreason, top_func_name,
                        top_pc, stack_lo, stack_hi, frame_count, detail_file, json_pointer
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        format!("{slug}:{tid}"),
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        format!("{sub_rel}/{df}"),
                        r.get::<_, String>(12)?,
                    ],
                )?;
            }
        }

        {
            let completeness = if ndb_has_col(ndb, "capabilities", "completeness") {
                "completeness"
            } else {
                "NULL"
            };
            let mut s = ndb.prepare(&format!("SELECT engine, feature, target_id, status, record_id, {completeness} FROM capabilities"))?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: Option<String> = r.get(2)?;
                let feature: String = r.get(1)?;
                tx.execute(
                    "INSERT OR IGNORE INTO capabilities(engine, feature, target_id, status, record_id, completeness) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        r.get::<_, String>(0)?,
                        feature,
                        tid.map(|t| if matches!(feature.as_str(),"control_sockets"|"share_host"|"host_access") {t} else {format!("{slug}:{t}")}),
                        r.get::<_, String>(3)?,
                        Option::<String>::None,
                        r.get::<_, Option<String>>(5)?,
                    ],
                )?;
            }
        }

        {
            let mut s = ndb.prepare(
                "SELECT engine_name, severity, code, target_id, address, message, detail_json FROM diagnostics",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: Option<String> = r.get(3)?;
                tx.execute(
                    "INSERT INTO diagnostics(engine_name, severity, code, target_id, address, message, detail_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        tid.map(|t| format!("{slug}:{t}")),
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ],
                )?;
            }
        }

        {
            let has_flow_cat = ndb_has_col(ndb, "horizontal_relations", "flow_category");
            let sql = if has_flow_cat {
                "SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                        observed_clock_domain, observed_at, confidence, basis_json, COALESCE(flow_category, 'workload')
                 FROM horizontal_relations"
            } else {
                "SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                        observed_clock_domain, observed_at, confidence, basis_json, 'workload'
                 FROM horizontal_relations"
            };
            let mut s = ndb.prepare(sql)?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                intra_count += 1;
                let rid: String = r.get(0)?;
                tx.execute(
                    "INSERT OR IGNORE INTO horizontal_relations(
                        relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                        observed_clock_domain, observed_at, confidence, basis_json, flow_category
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                    params![
                        format!("{slug}:{rid}"),
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<i64>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<String>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                        r.get::<_, String>(18)?,
                    ],
                )?;
            }
        }

        // Copy `slab_dead_tasks`, `slab_namespaces`, `vfs_residual_files`, `kernel_code_anomalies`, `kernel_tty_buffers`, `carved_artifacts`
        if ndb_has_table(ndb, "slab_dead_tasks") {
            let mut s = ndb.prepare(
                "SELECT node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
                        parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json
                 FROM slab_dead_tasks",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                tx.execute(
                    "INSERT OR IGNORE INTO slab_dead_tasks(
                        node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
                        parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, i64>(13)?,
                        r.get::<_, Option<String>>(14)?,
                    ],
                )?;
            }
        }
        if ndb_has_table(ndb, "slab_namespaces") {
            let mut s = ndb.prepare(
                "SELECT node_name, nsproxy_address, nodename, netns_inum, mntns_inum, status, live_owners_json
                 FROM slab_namespaces",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                tx.execute(
                    "INSERT OR IGNORE INTO slab_namespaces(node_name, nsproxy_address, nodename, netns_inum, mntns_inum, status, live_owners_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ],
                )?;
            }
        }
        if ndb_has_table(ndb, "vfs_residual_files") {
            let mut s = ndb.prepare(
                "SELECT node_name, inode_address, inode_number, fs_kind, path, nlink, unlinked, size_bytes, cached_pages, is_elf, vfs_state, preview
                 FROM vfs_residual_files",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                tx.execute(
                    "INSERT OR IGNORE INTO vfs_residual_files(node_name, inode_address, inode_number, fs_kind, path, nlink, unlinked, size_bytes, cached_pages, is_elf, vfs_state, preview)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                    ],
                )?;
            }
        }
        if ndb_has_table(ndb, "kernel_code_anomalies") {
            let mut s = ndb.prepare(
                "SELECT node_name, process_key, host_pid, comm, pod_uid, kind, vma_start, vma_end, perms, backing_path, modified_pages, preview_hex, detail_json
                 FROM kernel_code_anomalies",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(1)?;
                tx.execute(
                    "INSERT INTO kernel_code_anomalies(node_name, process_key, host_pid, comm, pod_uid, kind, vma_start, vma_end, perms, backing_path, modified_pages, preview_hex, detail_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        r.get::<_, String>(0)?,
                        format!("{slug}:{pk}"),
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                    ],
                )?;
            }
        }
        if ndb_has_table(ndb, "kernel_tty_buffers") {
            let mut s = ndb.prepare(
                "SELECT node_name, tty_address, tty_name, driver_name, index_num, pgrp_pid, session_pid, owner_pids_json, pod_uid, source, read_buf_utf8, echo_buf_utf8, flip_active_utf8, flip_free_residual_utf8, recovered_bytes
                 FROM kernel_tty_buffers",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                tx.execute(
                    "INSERT INTO kernel_tty_buffers(node_name, tty_address, tty_name, driver_name, index_num, pgrp_pid, session_pid, owner_pids_json, pod_uid, source, read_buf_utf8, echo_buf_utf8, flip_active_utf8, flip_free_residual_utf8, recovered_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, i64>(14)?,
                    ],
                )?;
            }
        }
        if ndb_has_table(ndb, "carved_artifacts") {
            let mut s = ndb.prepare(
                "SELECT node_name, kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, address_or_path, text_preview, detail_json
                 FROM carved_artifacts",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                tx.execute(
                    "INSERT INTO carved_artifacts(node_name, kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, address_or_path, text_preview, detail_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                    ],
                )?;
            }
        }

        // Also copy artifacts pointing under `nodes/<slug>/...`
        {
            let mut s = ndb.prepare("SELECT path, kind, sha256, size_bytes FROM artifacts")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let p: String = r.get(0)?;
                tx.execute(
                    "INSERT OR REPLACE INTO artifacts(path, kind, sha256, size_bytes) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        format!("{sub_rel}/{p}"),
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ],
                )?;
            }
        }

        let links = *cross_links_by_node.get(&node_name).unwrap_or(&0);
        let iso = if links == 0 {
            "NO_CROSS_LINK"
        } else {
            "LINKED"
        };
        node_summaries.push(NodeRunSummary {
            node_id: slug.clone(),
            node_name,
            boot_id: boot_id.unwrap_or_else(|| "unknown".to_string()),
            kernel_release: krel.unwrap_or_default(),
            capture_policy: cpol.unwrap_or_else(|| "unknown".to_string()),
            overall_status: node_status,
            sub_output_dir: sub_rel,
            cross_node_link_count: links,
            isolation_status: iso.to_string(),
        });
    }

    // Insert cross-node horizontal_relations
    for rel in &cross_relations {
        tx.execute(
            "INSERT OR REPLACE INTO horizontal_relations(
                relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                observed_clock_domain, observed_at, confidence, basis_json, flow_category
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                rel.relation_id,
                rel.relation_kind,
                rel.tier,
                rel.src_node,
                rel.src_pod_uid,
                rel.src_pod_name,
                rel.src_pid,
                rel.src_endpoint,
                rel.dst_node,
                rel.dst_pod_uid,
                rel.dst_pod_name,
                rel.dst_pid,
                rel.dst_endpoint,
                rel.service_vip,
                rel.observed_clock_domain,
                rel.observed_at,
                rel.confidence,
                rel.basis_json,
                rel.flow_category,
            ],
        )?;
    }

    crate::cross_layer::populate_cluster_cross_layer(&tx, node_dirs)?;
    crate::lineage::merge_cluster_secret_lineage(&tx, node_dirs)?;
    crate::cross_layer::populate_credential_mismatch_chains_from_db(&tx, "cluster", None)?;

    let no_cross_link_nodes: Vec<String> = node_summaries
        .iter()
        .filter(|n| n.cross_node_link_count == 0)
        .map(|n| n.node_name.clone())
        .collect();
    let overall_status = if overall_partial {
        "partial"
    } else {
        "complete"
    }
    .to_string();

    let summary_json = json!({
        "run_id": cluster_run_id,
        "status": overall_status,
        "node_count": node_summaries.len(),
        "total_pods": total_pods,
        "cross_node_relation_count": cross_relations.len(),
        "intra_node_relation_count": intra_count,
        "no_cross_link_nodes": no_cross_link_nodes,
        "nodes": node_summaries,
    });
    let summary_bytes = serde_json::to_vec_pretty(&summary_json)?;
    fs::write(out_dir.join("details/result.json"), &summary_bytes)?;
    let sum_sha = hex::encode(Sha256::digest(&summary_bytes));
    tx.execute(
        "INSERT OR REPLACE INTO artifacts(path, kind, sha256, size_bytes) VALUES (?1, ?2, ?3, ?4)",
        params![
            "details/result.json",
            "summary",
            sum_sha,
            summary_bytes.len() as i64
        ],
    )?;

    let manifest_bytes = serde_json::to_vec_pretty(&json!({
        "storage_version": 12,
        "cluster": true,
        "node_count": node_summaries.len(),
        "packs": [],
    }))?;
    fs::write(out_dir.join("manifest.json"), &manifest_bytes)?;
    let man_sha = hex::encode(Sha256::digest(&manifest_bytes));
    tx.execute(
        "INSERT OR REPLACE INTO artifacts(path, kind, sha256, size_bytes) VALUES (?1, ?2, ?3, ?4)",
        params![
            "manifest.json",
            "storage_manifest",
            man_sha,
            manifest_bytes.len() as i64
        ],
    )?;

    tx.execute(
        "UPDATE analysis_runs SET overall_status = ?1, post_analysis_hash_verified = ?2 WHERE run_id = ?3",
        params![
            overall_status,
            if all_nodes_hash_verified { 1i64 } else { 0i64 },
            cluster_run_id
        ],
    )?;
    for eng in ["kernel", "runtime"] {
        let (ec, wc) = engine_totals.get(eng).copied().unwrap_or((0, 0));
        tx.execute(
            "INSERT OR REPLACE INTO engine_runs(engine_name, run_id, status, started_at, ended_at, error_count, warning_count, detail_manifest_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![eng, cluster_run_id, overall_status, started_at, finished_at, ec, wc],
        )?;
    }
    crate::api_usage::finalize_cluster_api_usage(&tx)?;
    crate::indicators::materialize(&tx)?;
    tx.commit()?;
    for node in node_dirs {
        if !out_dir
            .join("nodes")
            .join(&node.slug)
            .join("records/details.jsonl")
            .is_file()
        {
            let ptx = conn.transaction()?;
            crate::result_store::save_packs(
                &ptx,
                &node.dir,
                &format!("nodes/{}/", node.slug),
                false,
            )?;
            ptx.commit()?;
        }
    }
    crate::reader::materialize_schema_v9_views_at(out_dir, &stg_path, &mut conn)?;
    drop(conn);

    let node_dir_pairs: Vec<(String, &Path)> = node_dirs
        .iter()
        .map(|n| (n.slug.clone(), n.dir.as_path()))
        .collect();
    crate::v12_store::seal_cluster_staging_into_v12(
        &mut v12_conn,
        &stg_path,
        &node_dir_pairs,
        started_at,
        &finished_at,
        cluster_run_id,
    )?;
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(PathBuf::from(format!("{}{}", stg_path.display(), suffix)));
    }

    Ok(ClusterWriteSummary {
        out_dir: out_dir.to_path_buf(),
        run_id: cluster_run_id.to_string(),
        overall_status,
        node_count: node_summaries.len(),
        total_pods,
        relation_count: cross_relations.len() + intra_count,
        cross_node_relation_count: cross_relations.len(),
        intra_node_relation_count: intra_count,
        no_cross_link_nodes,
        nodes: node_summaries,
    })
}

fn is_host_cri_daemon_proc(kp: &rrudrok_kernel::processes::ProcessRecord) -> bool {
    if kp.pod_uid.is_some() {
        return false;
    }
    let comm_base = kp
        .comm
        .rsplit('/')
        .next()
        .unwrap_or(&kp.comm)
        .to_ascii_lowercase();
    let exe_base = kp
        .exe_path
        .as_deref()
        .and_then(|p| p.rsplit('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    if comm_base.contains("shim") || exe_base.contains("shim") {
        return false;
    }
    let is_name = |n: &str| {
        matches!(
            n,
            "containerd"
                | "k3s"
                | "k3s-server"
                | "k3s-agent"
                | "kubelet"
                | "crio"
                | "cri-o"
                | "dockerd"
        )
    };
    is_name(&comm_base) || (!exe_base.is_empty() && is_name(&exe_base))
}

#[allow(clippy::too_many_arguments)]
fn build_daemon_provenance_item(
    target_id: &str,
    input_id: &str,
    memory_source: &str,
    core_path: &Path,
    kp: Option<&rrudrok_kernel::processes::ProcessRecord>,
    pid_fallback: i64,
    comm_fallback: &str,
    case: &DumpCase,
    vma_avail: &rrudrok_core::elf_core::VmaAvailabilitySummary,
) -> rrudrok_runtime::EvidenceRecordItem {
    let payload = json!({
        "target_role": "host_daemon",
        "memory_source": memory_source,
        "core_path": core_path.to_string_lossy(),
        "input_id": input_id,
        "process_identity": {
            "process_key": kp.map(|p| p.process_key.as_str()),
            "host_pid": kp.map(|p| p.host_pid).unwrap_or(pid_fallback),
            "ppid": kp.map(|p| p.ppid),
            "comm": kp.map(|p| p.comm.as_str()).unwrap_or(comm_fallback),
            "exe_path": kp.and_then(|p| p.exe_path.as_deref()),
            "argv": kp.map(|p| &p.argv),
            "starttime_ticks": kp.map(|p| p.starttime_ticks),
            "task_address": kp.map(|p| p.task_address.as_str()),
            "cgroup_path": kp.and_then(|p| p.cgroup_path.as_deref()),
        },
        "capture_window": {
            "started_at": case.started_at(),
            "finished_at": case.finished_at(),
            "capture_policy": case.capture_policy(),
        },
        "vma_availability": vma_avail,
    });
    rrudrok_runtime::EvidenceRecordItem {
        record_id: format!("runtime:core:{target_id}:host_daemon_provenance"),
        target_id: target_id.to_string(),
        input_id: input_id.to_string(),
        kind: "host_daemon_provenance".to_string(),
        detail_file: None,
        json_pointer: None,
        payload,
    }
}

fn analyze_host_daemons(
    spec: &NodeInputSpec,
    case: &Arc<DumpCase>,
    kernel_report: &rrudrok_kernel::KernelAnalysisReport,
    progress: &Reporter,
) -> Vec<rrudrok_runtime::TargetAnalysisResult> {
    use rrudrok_core::elf_core::{ElfCore, PodTarget, ResidentThreadSpec, ResidentVmaSpec};
    use rrudrok_core::paging::PageTable;

    let mut out = Vec::new();
    let mut covered_pids: HashSet<i64> = HashSet::new();

    // 1. Explicit --daemon-core ELF core dumps
    for (idx, path) in spec.daemon_core_paths.iter().enumerate() {
        let core = match ElfCore::open(path) {
            Ok(core) => core,
            Err(error) => {
                let target_id = format!("daemon:core:{idx}");
                let record = build_daemon_provenance_item(
                    &target_id,
                    &format!("core:{target_id}"),
                    "daemon_core",
                    path,
                    None,
                    0,
                    "unknown",
                    case,
                    &Default::default(),
                );
                out.push(rrudrok_runtime::TargetAnalysisResult {
                    engine: "runtime".into(),
                    runtime: "unknown".into(),
                    status: "failed".into(),
                    records: vec![record],
                    runtime_issues: vec![rrudrok_runtime::RuntimeIssueRecord {
                        code: "daemon_core_unavailable".into(),
                        severity: "error".into(),
                        target_id: target_id.clone(),
                        runtime: "unknown".into(),
                        message: format!("Cannot read supplied daemon Core: {error:#}"),
                    }],
                    target_id,
                    ..Default::default()
                });
                continue;
            }
        };
        let vma_avail = core.summarize_vma_availability();
        let elf_pid = core
            .prpsinfo
            .as_ref()
            .map(|p| p.pid as i64)
            .filter(|&p| p > 0)
            .or_else(|| {
                core.prstatus
                    .first()
                    .map(|p| p.pid as i64)
                    .filter(|&p| p > 0)
            });
        let elf_comm = core
            .prpsinfo
            .as_ref()
            .map(|p| p.fname.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                core.main_image_path()
                    .and_then(|p| p.rsplit('/').next())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "daemon".to_string());

        let matched_proc = elf_pid
            .and_then(|pid| {
                kernel_report
                    .processes
                    .iter()
                    .find(|kp| kp.pod_uid.is_none() && kp.host_pid == pid)
            })
            .or_else(|| {
                let cands: Vec<_> = kernel_report
                    .processes
                    .iter()
                    .filter(|kp| {
                        is_host_cri_daemon_proc(kp) && kp.comm.eq_ignore_ascii_case(&elf_comm)
                    })
                    .collect();
                (cands.len() == 1).then(|| cands[0])
            });

        let pid = matched_proc.map(|p| p.host_pid).or(elf_pid).unwrap_or(0);
        let comm = matched_proc.map(|p| p.comm.clone()).unwrap_or(elf_comm);
        if pid > 0 {
            covered_pids.insert(pid);
        }
        let target_id = if pid > 0 {
            format!("daemon:{comm}:{pid}")
        } else {
            format!("daemon:core:{idx}")
        };
        let target = PodTarget {
            target_id: target_id.clone(),
            host_pid: pid,
            starttime_ticks: matched_proc.map(|p| p.starttime_ticks).unwrap_or(0),
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup: matched_proc.and_then(|p| p.cgroup_path.clone()),
            executable: matched_proc
                .and_then(|p| p.exe_path.clone())
                .or_else(|| core.main_image_path().map(str::to_string)),
            args: matched_proc.map(|p| p.argv.clone()).unwrap_or_default(),
            capture_status: "daemon_core".to_string(),
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            core_path: path.clone(),
            manifest_path: PathBuf::new(),
            manifest_mappings: Vec::new(),
        };
        let mut res = rrudrok_runtime::analyze_elf_core_with_target(&target, &core, progress);
        let input_id = format!("core:{target_id}");
        res.records.push(build_daemon_provenance_item(
            &target_id,
            &input_id,
            "daemon_core",
            path,
            matched_proc,
            pid,
            &comm,
            case,
            &vma_avail,
        ));
        out.push(res);
    }

    // 2. Opportunistic resident host CRI daemon VMAs from KernelDump / raw LiME
    for kp in &kernel_report.processes {
        if !is_host_cri_daemon_proc(kp) || covered_pids.contains(&kp.host_pid) {
            continue;
        }
        let Some(pgd_phys) = kp.mm_pgd_phys else {
            continue;
        };
        let vmas: Vec<ResidentVmaSpec> = kernel_report
            .vmas
            .iter()
            .filter(|v| v.process_key == kp.process_key && v.vm_end > v.vm_start)
            .map(|v| {
                let mut flags = 0u32;
                if v.vm_flags & 0x1 != 0 {
                    flags |= 4;
                }
                if v.vm_flags & 0x2 != 0 {
                    flags |= 2;
                }
                if v.vm_flags & 0x4 != 0 {
                    flags |= 1;
                }
                ResidentVmaSpec {
                    start: v.vm_start,
                    end: v.vm_end,
                    flags,
                    file_offset: v.vm_pgoff.saturating_mul(4096),
                    path: v.file_path.clone(),
                }
            })
            .collect();
        if vmas.is_empty() {
            continue;
        }
        let threads: Vec<ResidentThreadSpec> = kernel_report
            .threads
            .iter()
            .filter(|t| t.process_key == kp.process_key)
            .filter_map(|t| {
                let va = u64::from_str_radix(t.task_address.trim_start_matches("0x"), 16).ok()?;
                let prstatus = kernel_report.kernel.read_task_prstatus(va, t.tid as i32)?;
                Some(ResidentThreadSpec {
                    tid: t.tid as i32,
                    prstatus,
                })
            })
            .collect();
        let auxv = kernel_report.kernel.read_mm_auxv(kp.mm_address);
        let pt = PageTable::new(Arc::clone(case), pgd_phys);
        let virtual_path = PathBuf::from(kp.exe_path.as_deref().unwrap_or(&kp.comm));
        let Ok((core, vma_avail)) = ElfCore::from_resident_process_memory(
            virtual_path,
            &pt,
            kp.host_pid as i32,
            kp.ppid as i32,
            &kp.comm,
            &kp.argv.join(" "),
            &vmas,
            &threads,
            &auxv,
        ) else {
            continue;
        };

        let target_id = format!("daemon:{}:{}", kp.comm, kp.host_pid);
        let prov_item = build_daemon_provenance_item(
            &target_id,
            "lime:primary",
            "resident_kernel_lime",
            &case.image_path,
            Some(kp),
            kp.host_pid,
            &kp.comm,
            case,
            &vma_avail,
        );

        if vma_avail.available_bytes == 0 || vma_avail.heap_rw_available_bytes == 0 {
            let msg = format!(
                "Host daemon {} pid={} resident VMA coverage insufficient in {} (available={}B, heap_rw={}B, policy_excluded={}B, unmapped={}B)",
                kp.comm,
                kp.host_pid,
                case.capture_policy(),
                vma_avail.available_bytes,
                vma_avail.heap_rw_available_bytes,
                vma_avail.policy_excluded_bytes,
                vma_avail.unmapped_bytes,
            );
            let runtime_issues = if vma_avail.policy_excluded_bytes > 0 {
                Vec::new()
            } else {
                vec![rrudrok_runtime::RuntimeIssueRecord {
                    code: "daemon_lime_vma_unavailable".to_string(),
                    severity: "warning".to_string(),
                    target_id: target_id.clone(),
                    runtime: "go".to_string(),
                    message: msg,
                }]
            };
            out.push(rrudrok_runtime::TargetAnalysisResult {
                target_id,
                engine: "runtime".to_string(),
                runtime: "go".to_string(),
                version: None,
                status: "unavailable_by_capture_policy".to_string(),
                records: vec![prov_item],
                observations: Vec::new(),
                code_units: Vec::new(),
                code_reps: Vec::new(),
                blobs: Vec::new(),
                runtime_objects: Vec::new(),
                goroutines: Vec::new(),
                capabilities: Vec::new(),
                runtime_issues,
                ..Default::default()
            });
            continue;
        }

        let target = PodTarget {
            target_id: target_id.clone(),
            host_pid: kp.host_pid,
            starttime_ticks: kp.starttime_ticks,
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup: kp.cgroup_path.clone(),
            executable: kp.exe_path.clone(),
            args: kp.argv.clone(),
            capture_status: "resident_daemon_lime".to_string(),
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            core_path: case.image_path.clone(),
            manifest_path: PathBuf::new(),
            manifest_mappings: Vec::new(),
        };
        let mut res = rrudrok_runtime::analyze_elf_core_with_target(&target, &core, progress);
        for rec in &mut res.records {
            rec.input_id = "lime:primary".to_string();
        }
        for cu in &mut res.code_units {
            cu.input_id = "lime:primary".to_string();
        }
        for b in &mut res.blobs {
            b.input_id = "lime:primary".to_string();
        }
        for obj in &mut res.runtime_objects {
            obj.input_id = "lime:primary".to_string();
        }
        res.records.push(prov_item);
        out.push(res);
    }

    out
}
