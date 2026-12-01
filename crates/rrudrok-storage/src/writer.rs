//! Single-node SQLite writer for kernel and runtime evidence, relationships and completed analyses.

use anyhow::{Context, Result};
use chrono::Utc;
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::{PodManifestLoaded, PodTarget};
use rrudrok_kernel::processes::{KernelThreadRecord, ProcessRecord};
use rrudrok_kernel::tty::KernelTtyBufferRecord;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::net::{
    norm_hex, normalize_container_id, normalize_ip, normalize_pod_uid, normalize_tcp_state,
};
use crate::pod_inventory::{
    backfill_snapshot_pod_ips, derive_intra_node_relations, populate_pod_inventory_and_backfill,
};

pub const SCHEMA_V1: &str = include_str!("../sql/schema.sql");
pub const SCHEMA_V2: &str = include_str!("../sql/schema_v2.sql");
pub const SCHEMA_V10: &str = include_str!("../sql/schema_v10.sql");
pub const SCHEMA_V11: &str = concat!(
    include_str!("../sql/core_inventory.sql"),
    "\n",
    include_str!("../sql/kernel_inventory.sql"),
    "\n",
    include_str!("../sql/schema_v11.sql"),
    "\n",
    include_str!("../sql/memory_resources.sql"),
);
pub const SCHEMA_V9: &str = include_str!("../sql/schema_v9.sql");
pub const SCHEMA_V8: &str = include_str!("../sql/schema_v8.sql");
pub const SCHEMA_V7: &str = include_str!("../sql/schema_v7.sql");
pub const SCHEMA_V6: &str = include_str!("../sql/schema_v6.sql");
pub const SCHEMA_V5: &str = include_str!("../sql/schema_v5.sql");
pub const SCHEMA_V4: &str = include_str!("../sql/schema_v4.sql");

/// Input bundle required to persist a single-node analysis result directory.
pub struct WriteParams<'a> {
    pub out_dir: &'a Path,
    pub run_id: &'a str,
    pub kernel_report: &'a KernelAnalysisReport,
    pub isf_path: &'a Path,
    pub pod_manifests: &'a [PodManifestLoaded],
    pub pod_targets: &'a [PodTarget],
    pub pod_core_dirs: &'a [PathBuf],
    pub runtime_results: &'a [TargetAnalysisResult],
    pub verify_hashes: bool,
    pub started_at: &'a str,
    pub finished_at: &'a str,
}

/// Summary returned after committing a single-node analysis output directory.
#[derive(Debug, Clone)]
pub struct SingleNodeWriteSummary {
    pub out_dir: PathBuf,
    pub run_id: String,
    pub overall_status: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub post_analysis_hash_verified: bool,
    pub record_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

pub(crate) struct JsonlPackWriter {
    rel_path: String,
    writer: BufWriter<File>,
    file_hasher: Sha256,
    offset: u64,
    total_bytes: u64,
}

impl JsonlPackWriter {
    pub(crate) fn create(out_dir: &Path, rel_path: &str) -> Result<Self> {
        let abs_path = out_dir.join(rel_path);
        if let Some(parent) = abs_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&abs_path)
            .with_context(|| format!("Failed to create {}", abs_path.display()))?;
        Ok(Self {
            rel_path: rel_path.replace('\\', "/"),
            writer: BufWriter::with_capacity(256 * 1024, file),
            file_hasher: Sha256::new(),
            offset: 0,
            total_bytes: 0,
        })
    }

    pub(crate) fn append_value(&mut self, value: &Value) -> Result<(u64, u64, String)> {
        let json_bytes = serde_json::to_vec(value)?;
        self.append_raw_line(&json_bytes)
    }

    fn append_raw_line(&mut self, json_bytes: &[u8]) -> Result<(u64, u64, String)> {
        let off = self.offset;
        let len = json_bytes.len() as u64;
        let item_sha = hex::encode(Sha256::digest(json_bytes));
        self.writer.write_all(json_bytes)?;
        self.writer.write_all(b"\n")?;
        self.file_hasher.update(json_bytes);
        self.file_hasher.update(b"\n");
        self.offset += len + 1;
        self.total_bytes += len + 1;
        Ok((off, len.max(1), item_sha))
    }

    pub(crate) fn finish(mut self) -> Result<(String, u64, String)> {
        self.writer.flush()?;
        let sha = hex::encode(self.file_hasher.finalize());
        Ok((self.rel_path, self.total_bytes, sha))
    }
}

pub(crate) struct BinPackWriter {
    rel_path: String,
    writer: BufWriter<File>,
    file_hasher: Sha256,
    offset: u64,
}

impl BinPackWriter {
    pub(crate) fn create(out_dir: &Path, rel_path: &str) -> Result<Self> {
        let abs_path = out_dir.join(rel_path);
        if let Some(parent) = abs_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&abs_path)
            .with_context(|| format!("Failed to create {}", abs_path.display()))?;
        Ok(Self {
            rel_path: rel_path.replace('\\', "/"),
            writer: BufWriter::with_capacity(256 * 1024, file),
            file_hasher: Sha256::new(),
            offset: 0,
        })
    }

    pub(crate) fn append_bytes(&mut self, data: &[u8]) -> Result<(u64, u64, String)> {
        let off = self.offset;
        let len = data.len() as u64;
        let item_sha = hex::encode(Sha256::digest(data));
        self.writer.write_all(data)?;
        self.file_hasher.update(data);
        self.offset += len;
        Ok((off, len, item_sha))
    }

    pub(crate) fn finish(mut self) -> Result<(String, u64, String)> {
        self.writer.flush()?;
        let sha = hex::encode(self.file_hasher.finalize());
        Ok((self.rel_path, self.offset, sha))
    }
}

pub(crate) fn input_fingerprint(
    path: &Path,
    verify_hashes: bool,
    precomputed_sha: Option<&str>,
) -> Result<(String, u64)> {
    let meta =
        fs::metadata(path).with_context(|| format!("Missing input file {}", path.display()))?;
    let size = meta.len();
    if let Some(sha) = precomputed_sha {
        return Ok((sha.to_string(), size));
    }
    if verify_hashes {
        let sha = rrudrok_core::capture::sha256_file(path)?;
        return Ok((sha, size));
    }
    #[cfg(windows)]
    let mtime_ns = {
        use std::os::windows::fs::MetadataExt;
        (meta.last_write_time() as u128).saturating_mul(100)
    };
    #[cfg(not(windows))]
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok((format!("stat:{size}:{mtime_ns}"), size))
}

fn write_atomic_json(path: &Path, val: &Value) -> Result<(u64, String)> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(val)?;
    let size = bytes.len() as u64;
    let sha = hex::encode(Sha256::digest(&bytes));
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, path)?;
    Ok((size, sha))
}

fn register_artifact(
    tx: &Transaction<'_>,
    rel_path: &str,
    kind: &str,
    size_bytes: u64,
    sha: &str,
) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO artifacts(path, kind, sha256, size_bytes) VALUES (?1, ?2, ?3, ?4)",
        params![rel_path.replace('\\', "/"), kind, sha, size_bytes as i64],
    )?;
    Ok(())
}

/// Write a complete analysis bundle (`analysis.db`, JSONL record packs, binary blobs, and manifests).
pub fn write_analysis_outputs(p: &WriteParams<'_>) -> Result<SingleNodeWriteSummary> {
    write_analysis_outputs_with_progress(p, &rrudrok_core::progress::Reporter::default())
}

pub fn write_analysis_outputs_with_progress(
    p: &WriteParams<'_>,
    progress: &rrudrok_core::progress::Reporter,
) -> Result<SingleNodeWriteSummary> {
    write_analysis_outputs_with_progress_options(p, progress, false)
}

pub fn write_analysis_outputs_with_progress_options(
    p: &WriteParams<'_>,
    progress: &rrudrok_core::progress::Reporter,
    skip_aead_core_scan: bool,
) -> Result<SingleNodeWriteSummary> {
    project(
        p,
        progress,
        skip_aead_core_scan,
        crate::observations::Inputs::Capture,
        p.out_dir,
        &[],
        &BTreeMap::new(),
    )
    .map(|(summary, _)| summary)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn create_catalog(dir: &Path, include_node_evidence: bool) -> Result<Connection> {
    create_catalog_at(&dir.join("analysis.db"), include_node_evidence)
}

pub(crate) fn create_catalog_at(path: &Path, include_node_evidence: bool) -> Result<Connection> {
    // Reserve the output before creating any record packs. Concurrent writers must not share it.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Cannot create a new catalog at {}", path.display()))?;
    let mut conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
    )?;
    if include_node_evidence {
        crate::evidence::install(&conn)?;
    }
    let tx = conn.transaction()?;
    for schema in [
        SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9,
        SCHEMA_V10, SCHEMA_V11,
    ] {
        tx.execute_batch(schema)?;
    }
    tx.commit()?;
    Ok(conn)
}

pub(crate) fn project(
    p: &WriteParams<'_>,
    progress: &rrudrok_core::progress::Reporter,
    skip_aead_core_scan: bool,
    inputs: crate::observations::Inputs<'_>,
    published_dir: &Path,
    malicious_images: &[String],
    snapshot_pod_ips: &BTreeMap<String, IpAddr>,
) -> Result<(SingleNodeWriteSummary, Connection)> {
    anyhow::ensure!(
        malicious_images.is_empty(),
        "Schema v12 does not generate MITRE mappings; omit --malicious-image"
    );
    let stage = progress.start("storage", "input fingerprints / evidence records");
    fs::create_dir_all(p.out_dir)?;
    fs::create_dir_all(p.out_dir.join("details/memory_reads"))?;
    fs::create_dir_all(p.out_dir.join("records"))?;
    fs::create_dir_all(p.out_dir.join("blobs"))?;

    let mut v12_conn = crate::v12_store::init_v12_catalog(&p.out_dir.join("analysis.db"))?;
    let staging_path = p.out_dir.join(".staging_v12.db");
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(PathBuf::from(format!(
            "{}{}",
            staging_path.display(),
            suffix
        )));
    }
    let mut conn = create_catalog_at(&staging_path, true)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;",
    )?;

    let case = &p.kernel_report.kernel.case;
    let node_name = if p.kernel_report.node_name.is_empty() {
        let sn = case.source_node_name();
        if sn.is_empty() {
            "node".to_string()
        } else {
            sn.to_string()
        }
    } else {
        p.kernel_report.node_name.clone()
    };
    let boot_id = if p.kernel_report.boot_id.is_empty() {
        let sb = case.source_boot_id();
        if sb.is_empty() {
            "unknown".to_string()
        } else {
            sb.to_string()
        }
    } else {
        p.kernel_report.boot_id.clone()
    };
    let node_id = crate::net::slugify_node(&node_name);
    let det_capture_id = crate::v12_store::deterministic_capture_id(
        &node_name,
        &boot_id,
        &case.manifest_sha256,
        case.image_size,
    );
    let kernel_release = if p.kernel_report.kernel_release.is_empty() {
        p.kernel_report
            .kernel
            .read_kernel_banner()
            .unwrap_or_else(|| case.kernel_banner().unwrap_or("").to_string())
    } else {
        p.kernel_report.kernel_release.clone()
    };
    let capture_policy = if p.kernel_report.capture_policy.is_empty() {
        let cp = case.capture_policy();
        if cp.is_empty() {
            "unknown".to_string()
        } else {
            cp.to_string()
        }
    } else {
        p.kernel_report.capture_policy.clone()
    };

    let rt_by_target: HashMap<&str, &TargetAnalysisResult> = p
        .runtime_results
        .iter()
        .map(|r| (r.target_id.as_str(), r))
        .collect();

    let is_opportunistic_resident_daemon = |r: &TargetAnalysisResult| -> bool {
        r.records.iter().any(|rec| {
            rec.kind == "host_daemon_provenance"
                && rec.payload.get("memory_source").and_then(Value::as_str)
                    == Some("resident_kernel_lime")
        })
    };
    let significant_rts: Vec<&TargetAnalysisResult> = p
        .runtime_results
        .iter()
        .filter(|r| !is_opportunistic_resident_daemon(r))
        .collect();
    let runtime_status = if significant_rts.is_empty() {
        if p.pod_targets.is_empty() {
            if p.runtime_results.is_empty()
                || p.runtime_results
                    .iter()
                    .all(|r| r.status == "unavailable_by_capture_policy")
            {
                "not_requested"
            } else {
                "partial"
            }
        } else {
            "partial"
        }
    } else if significant_rts.iter().any(|r| r.status == "failed") {
        if significant_rts
            .iter()
            .any(|r| matches!(r.status.as_str(), "complete" | "partial"))
        {
            "partial"
        } else {
            "failed"
        }
    } else if significant_rts
        .iter()
        .any(|r| r.status == "partial" || r.status == "unsupported")
    {
        "partial"
    } else {
        "complete"
    };
    let kernel_status =
        if p.kernel_report.processes.is_empty() || !p.kernel_report.scan_warnings.is_empty() {
            "partial"
        } else {
            "complete"
        };

    let mut manifest_warnings: Vec<String> = Vec::new();
    for m in p.pod_manifests {
        manifest_warnings.extend(m.warnings.iter().cloned());
    }

    let overall_status = if kernel_status == "failed" && runtime_status == "failed" {
        "failed"
    } else if kernel_status == "partial"
        || matches!(runtime_status, "partial" | "failed")
        || !manifest_warnings.is_empty()
    {
        "partial"
    } else {
        "complete"
    };

    let translation_val = json!({
        "root_pgt_physical": norm_hex(p.kernel_report.root_pgt_physical),
        "kaslr_slide": norm_hex(p.kernel_report.kaslr_slide),
        "relocation": norm_hex(p.kernel_report.kernel.relocation),
        "direct_base": norm_hex(p.kernel_report.kernel.direct_base),
        "vmemmap_base": norm_hex(p.kernel_report.kernel.vmemmap_base),
        "node_name": node_name,
        "boot_id": boot_id,
        "kernel_release": kernel_release,
    });
    let (trans_sz, trans_sha) = write_atomic_json(
        &p.out_dir.join("details/translation.json"),
        &translation_val,
    )?;

    let req_val = json!({
        "kernel_dump_dir": case.directory.to_string_lossy(),
        "isf_path": p.isf_path.to_string_lossy(),
        "poddump_manifests": p.pod_manifests.iter().map(|m| m.manifest_path.to_string_lossy().to_string()).collect::<Vec<_>>(),
        "poddump_core_dirs": p.pod_core_dirs.iter().map(|d| d.to_string_lossy().to_string()).collect::<Vec<_>>(),
        "output_dir": published_dir.to_string_lossy(),
        "verify_hashes": p.verify_hashes,
        "clock_ticks": 100,
    });
    let (req_sz, req_sha) = write_atomic_json(&p.out_dir.join("details/request.json"), &req_val)?;

    let ctx_val = json!({
        "run_id": p.run_id,
        "node_name": node_name,
        "boot_id": boot_id,
        "kernel_release": kernel_release,
        "kernel_dump_dir": case.directory.to_string_lossy(),
        "lime_path": case.image_path.to_string_lossy(),
        "isf_path": p.isf_path.to_string_lossy(),
        "target_count": p.pod_targets.len(),
    });
    let (ctx_sz, ctx_sha) = write_atomic_json(&p.out_dir.join("details/context.json"), &ctx_val)?;

    // Build compact kernel summary JSON so `detail_file` pointers resolve deterministically.
    let kernel_summary_val = build_kernel_summary_json(p.kernel_report, &node_name, &boot_id);
    let (ksum_sz, ksum_sha) = write_atomic_json(
        &p.out_dir.join("details/kernel/summary.json"),
        &kernel_summary_val,
    )?;

    let mut details_pack = JsonlPackWriter::create(p.out_dir, "records/details.jsonl")?;
    let mut files_pack = JsonlPackWriter::create(p.out_dir, "details/kernel/files/files.jsonl")?;
    let mut blob_pack = BinPackWriter::create(p.out_dir, "blobs/captured.bin")?;

    let mut record_count = 0usize;
    let mut warning_count = manifest_warnings.len();
    let mut error_count = 0usize;

    // Reserve `capture_nodes` + initial `view_state='building'` row in v12 DB immediately.
    let trans_str = serde_json::to_string(&translation_val)?;
    {
        let vtx = v12_conn.transaction()?;
        vtx.execute(
            "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_policy, atomic, poddump_count)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0)",
            params![node_id, node_name, boot_id, kernel_release, capture_policy],
        )?;
        vtx.execute(
            "INSERT INTO analysis_runs(
                run_id, capture_id, started_at, overall_status, boot_id, node_name,
                kernel_release, view_state, dashboard_view_state, catalog_complete,
                translation_json, post_analysis_hash_verified, summary_json_path
            ) VALUES (?1, ?2, ?3, 'running', ?4, ?5, ?6, 'building', 'building', 0, ?7, ?8, 'details/result.json')",
            params![
                p.run_id,
                det_capture_id,
                p.started_at,
                boot_id,
                node_name,
                kernel_release,
                trans_str,
                if p.verify_hashes { 1i64 } else { 0i64 },
            ],
        )?;
        vtx.commit()?;
    }

    let v12_mem_tx = v12_conn.transaction()?;
    let mut next_note_id: i64 = 1;
    let tx = conn.transaction()?;

    // 1. `analysis_runs` (exact 1 row in staging)
    tx.execute(
        "INSERT INTO analysis_runs(
            run_id, started_at, ended_at, overall_status, boot_id, node_name,
            kernel_release, translation_json, post_analysis_hash_verified, summary_json_path
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            p.run_id,
            p.started_at,
            p.finished_at,
            overall_status,
            boot_id,
            node_name,
            kernel_release,
            trans_str,
            if p.verify_hashes { 1 } else { 0 },
            "details/result.json",
        ],
    )?;

    // 2. `inputs` (preserving exact Python input_ids/input_kinds!)
    let (lime_sha, lime_sz) = inputs.fingerprint(&case.image_path, p.verify_hashes, None)?;
    let cap_start = case.started_at();
    let cap_end = case.finished_at();
    let kernel_cap_status = case
        .manifest
        .get("status")
        .and_then(|x| x.as_str())
        .unwrap_or("complete_for_policy");

    crate::v12_store::stream_physical_to_v12(
        &v12_mem_tx,
        &node_id,
        p.run_id,
        case,
        cap_start,
        cap_end,
        &lime_sha,
        lime_sz,
        kernel_cap_status,
    )
    .context("stream LiME physical inventory to v12")?;

    let mut inserted_input_ids: HashSet<String> = HashSet::new();
    tx.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            "lime:primary",
            p.run_id,
            "kernel_lime",
            case.image_path.to_string_lossy().as_ref(),
            lime_sha,
            lime_sz as i64,
            cap_start,
            cap_end,
            kernel_cap_status,
        ],
    )?;
    inserted_input_ids.insert("lime:primary".to_string());

    if let Some(man_path) = inputs.kernel_manifest(&case.directory)? {
        let (man_sha, man_sz) =
            inputs.fingerprint(&man_path, p.verify_hashes, Some(&case.manifest_sha256))?;
        tx.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                "kernel:manifest",
                p.run_id,
                "kernel_manifest",
                man_path.to_string_lossy().as_ref(),
                man_sha,
                man_sz as i64,
                cap_start,
                cap_end,
                kernel_cap_status,
            ],
        )?;
        inserted_input_ids.insert("kernel:manifest".to_string());
    }

    if case.ledger_path != case.image_path && inputs.exists(&case.ledger_path)? {
        let (rng_sha, rng_sz) = inputs.fingerprint(&case.ledger_path, p.verify_hashes, None)?;
        tx.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                "kernel:ranges",
                p.run_id,
                "kernel_ranges",
                case.ledger_path.to_string_lossy().as_ref(),
                rng_sha,
                rng_sz as i64,
                cap_start,
                cap_end,
                kernel_cap_status,
            ],
        )?;
        inserted_input_ids.insert("kernel:ranges".to_string());
    }

    let (isf_sha, isf_sz) = inputs.fingerprint(p.isf_path, p.verify_hashes, None)?;
    tx.execute(
        "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            "kernel:isf",
            p.run_id,
            "kernel_isf",
            p.isf_path.to_string_lossy().as_ref(),
            isf_sha,
            isf_sz as i64,
            Option::<String>::None,
            Option::<String>::None,
            "provided",
        ],
    )?;
    inserted_input_ids.insert("kernel:isf".to_string());

    for (idx, m) in p.pod_manifests.iter().enumerate() {
        let (_, m_sz) = inputs.fingerprint(&m.manifest_path, false, Some(&m.manifest_sha256))?;
        let mid = format!("pod:manifest:{idx}");
        tx.execute(
            "INSERT OR IGNORE INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                mid,
                p.run_id,
                "poddump_manifest",
                m.manifest_path.to_string_lossy().as_ref(),
                m.manifest_sha256,
                m_sz as i64,
                m.begin_ns.map(|v| v.to_string()),
                m.end_ns.map(|v| v.to_string()),
                m.status.as_deref().unwrap_or("provided"),
            ],
        )?;
        inserted_input_ids.insert(mid);
    }

    let mut external_manifests = HashSet::new();
    for t in p.pod_targets {
        if !t.target_id.starts_with("container:")
            || !external_manifests.insert(t.manifest_path.clone())
        {
            continue;
        }
        let input_id = format!("container:manifest:{}", external_manifests.len() - 1);
        let (sha, size) = inputs.fingerprint(&t.manifest_path, true, None)?;
        tx.execute(
            "INSERT INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
             VALUES (?1, ?2, 'container_core_manifest', ?3, ?4, ?5, 'provided')",
            params![
                input_id,
                p.run_id,
                t.manifest_path.to_string_lossy().as_ref(),
                sha,
                size as i64,
            ],
        )?;
        inserted_input_ids.insert(input_id);
    }

    let manifest_gaps: HashMap<_, _> = p
        .pod_manifests
        .iter()
        .enumerate()
        .flat_map(|(index, m)| {
            m.memory_gaps.iter().map(move |(target, gaps)| {
                (
                    (m.manifest_path.as_path(), target.as_str()),
                    (format!("pod:manifest:{index}"), gaps.as_slice()),
                )
            })
        })
        .collect();
    let mut target_input_ids: HashMap<String, String> = HashMap::new();
    for t in p.pod_targets {
        let input_id = format!("core:{}", t.target_id);
        let pre = if p.verify_hashes {
            t.core_sha256.as_deref()
        } else {
            None
        };
        let (c_sha, c_sz) = if inputs.exists(&t.core_path)? {
            inputs.fingerprint(&t.core_path, p.verify_hashes, pre)?
        } else {
            (pre.unwrap_or("").to_string(), 0)
        };
        tx.execute(
            "INSERT OR IGNORE INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                input_id,
                p.run_id,
                if t.target_id.starts_with("container:") { "container_core" } else { "poddump_core" },
                t.core_path.to_string_lossy().as_ref(),
                c_sha,
                c_sz as i64,
                t.begin_ns.map(|v| v.to_string()),
                t.end_ns.map(|v| v.to_string()),
                t.capture_status,
            ],
        )?;
        if inserted_input_ids.insert(input_id.clone()) {
            let b_str = t.begin_ns.map(|v| v.to_string());
            let e_str = t.end_ns.map(|v| v.to_string());
            let ikind = if t.target_id.starts_with("container:") {
                "container_core"
            } else {
                "poddump_core"
            };
            crate::v12_store::stream_core_to_v12(
                &v12_mem_tx,
                &node_id,
                p.run_id,
                inputs,
                &input_id,
                &t.target_id,
                ikind,
                &t.core_path,
                &c_sha,
                c_sz,
                b_str.as_deref(),
                e_str.as_deref(),
                &t.capture_status,
                Some(t),
                manifest_gaps
                    .get(&(t.manifest_path.as_path(), t.target_id.as_str()))
                    .map(|(id, gaps)| (id.as_str(), *gaps)),
                &mut next_note_id,
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO memory_sources(input_id, address_space, target_id, inventory_status, detail)
                 VALUES (?1, 'process_virtual', ?2, 'complete', NULL)",
                params![input_id, t.target_id],
            )?;
        } else {
            let prior: String = tx.query_row(
                "SELECT file_path FROM inputs WHERE input_id=?",
                [&input_id],
                |row| row.get(0),
            )?;
            anyhow::ensure!(
                prior == t.core_path.to_string_lossy(),
                "Conflicting Core files for input {input_id}"
            );
        }
        target_input_ids.insert(t.target_id.clone(), input_id);
    }

    // 3. `engine_runs`
    let kernel_warning_count = p.kernel_report.scan_warnings.len() as i64;
    tx.execute(
        "INSERT INTO engine_runs(engine_name, run_id, status, started_at, ended_at, error_count, warning_count, detail_manifest_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            "kernel",
            p.run_id,
            kernel_status,
            p.started_at,
            p.finished_at,
            0i64,
            kernel_warning_count,
            Option::<String>::None,
        ],
    )?;
    for rt in p.runtime_results {
        for iss in &rt.runtime_issues {
            if iss.severity == "error" {
                error_count += 1;
            } else {
                warning_count += 1;
            }
        }
    }
    tx.execute(
        "INSERT INTO engine_runs(engine_name, run_id, status, started_at, ended_at, error_count, warning_count, detail_manifest_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            "runtime",
            p.run_id,
            runtime_status,
            p.started_at,
            p.finished_at,
            error_count as i64,
            warning_count as i64,
            Option::<String>::None,
        ],
    )?;

    // 4. `capture_nodes`
    let cap_started_utc = cap_start.map(str::to_string).or_else(|| {
        case.manifest
            .get("start_ns")
            .and_then(|x| x.as_u64())
            .map(|v| v.to_string())
    });
    let cap_finished_utc = cap_end.map(str::to_string).or_else(|| {
        case.manifest
            .get("end_ns")
            .and_then(|x| x.as_u64())
            .map(|v| v.to_string())
    });
    let is_atomic = case
        .manifest
        .get("atomic")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let policy_summary_json = serde_json::to_string(&p.kernel_report.policy_summary)?;
    tx.execute(
        "INSERT OR REPLACE INTO capture_nodes(
            node_id, node_name, boot_id, kernel_release, capture_started_utc,
            capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir,
            policy_summary_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            node_name,
            node_name,
            boot_id,
            kernel_release,
            cap_started_utc,
            cap_finished_utc,
            capture_policy,
            if is_atomic { 1 } else { 0 },
            p.pod_targets
                .iter()
                .filter(|t| !t.target_id.starts_with("container:"))
                .count() as i64,
            Option::<String>::None,
            policy_summary_json,
        ],
    )?;

    // 5. `processes` (kernel live processes matched safely against PodTargets with full candidate audit)
    let mut targets_by_pid: HashMap<i64, Vec<&PodTarget>> = HashMap::new();
    for t in p.pod_targets {
        targets_by_pid.entry(t.host_pid).or_default().push(t);
    }
    let mut kernel_pid_counts: HashMap<i64, usize> = HashMap::new();
    for kp in &p.kernel_report.processes {
        *kernel_pid_counts.entry(kp.host_pid).or_default() += 1;
    }

    let mut matched_target_ids: HashSet<String> = HashSet::new();
    let mut targets_with_candidates: HashSet<String> = HashSet::new();
    let mut process_key_by_pid: HashMap<i64, String> = HashMap::new();
    let mut process_key_by_target: HashMap<String, String> = HashMap::new();
    let mut inserted_process_keys: HashSet<String> = HashSet::new();
    let mut kproc_by_pkey: HashMap<String, &ProcessRecord> = HashMap::new();
    let mut pod_uid_by_pid: HashMap<i64, String> = HashMap::new();
    let mut attribution_basis: HashMap<String, &'static str> = HashMap::new();
    let mut attribution_candidates: Vec<crate::v12_store::ProcessAttributionCandidate> = Vec::new();
    let mut process_idx = 0usize;

    {
        let mut stmt_proc = tx.prepare(
            "INSERT OR REPLACE INTO processes(
                process_key, target_id, task_address, host_pid, host_tgid, ppid, comm, starttime_ticks,
                pod_name, pod_namespace, pod_uid, container_id, container_name, cgroup_path,
                core_input_id, match_status, runtime_family, runtime_version, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;
        let mut stmt_psec = tx.prepare(
            "INSERT OR IGNORE INTO process_sections(process_key, section, engine, record_id, status)
             VALUES (?1, ?2, 'kernel', ?3, ?4)",
        )?;

        for kp in &p.kernel_report.processes {
            let pkey = kp.process_key.clone();
            let k_pod = normalize_pod_uid(kp.pod_uid.as_deref());
            let k_cid = normalize_container_id(kp.container_id.as_deref());

            let pid_targets = targets_by_pid.get(&kp.host_pid);
            let k_pid_cnt = kernel_pid_counts.get(&kp.host_pid).copied().unwrap_or(0);
            let t_pid_cnt = pid_targets.map_or(0, Vec::len);

            let mut eligible: Vec<(&PodTarget, &'static str)> = Vec::new();
            if let Some(vec) = pid_targets {
                for t in vec {
                    targets_with_candidates.insert(t.target_id.clone());
                    let cand_key = format!("cand:{pkey}");
                    let mut push_cand = |status: &'static str, basis: &str| {
                        attribution_candidates.push(
                            crate::v12_store::ProcessAttributionCandidate {
                                target_id: t.target_id.clone(),
                                candidate_key: cand_key.clone(),
                                host_pid: kp.host_pid,
                                core_starttime_ticks: Some(t.starttime_ticks),
                                kernel_process_key: Some(pkey.clone()),
                                kernel_starttime_ticks: Some(kp.starttime_ticks),
                                task_address: Some(kp.task_address.clone()),
                                candidate_status: status,
                                basis: basis.to_string(),
                            },
                        );
                    };

                    if t.target_id.starts_with("container:") && t.starttime_ticks == 0 {
                        push_cand(
                            "rejected_identity_conflict",
                            "external container Core missing starttime_ticks; PID alone is unsafe",
                        );
                        continue;
                    }
                    let mut conflict: Option<&str> = None;
                    if t.target_id.starts_with("container:") {
                        if let (Some(kcg), Some(tcg)) =
                            (kp.cgroup_path.as_deref(), t.cgroup.as_deref())
                        {
                            if kcg != tcg {
                                conflict =
                                    Some("cgroup_path mismatch between Core and kernel task");
                            }
                        }
                    }
                    if conflict.is_none() {
                        if let (Some(ku), Some(tu)) = (
                            k_pod.as_deref(),
                            normalize_pod_uid(t.pod_uid.as_deref()).as_deref(),
                        ) {
                            if ku != tu {
                                conflict = Some("pod_uid mismatch between Core and kernel task");
                            }
                        }
                    }
                    if conflict.is_none() {
                        if let (Some(kc), Some(tc)) = (
                            k_cid.as_deref(),
                            normalize_container_id(t.container_id.as_deref()).as_deref(),
                        ) {
                            if kc != tc {
                                conflict =
                                    Some("container_id mismatch between Core and kernel task");
                            }
                        }
                    }
                    if let Some(reason) = conflict {
                        push_cand("rejected_identity_conflict", reason);
                        continue;
                    }

                    if kp.starttime_ticks > 0 && t.starttime_ticks > 0 {
                        if (kp.starttime_ticks - t.starttime_ticks).abs() <= 2 {
                            eligible.push((*t, "verified_ticks"));
                        } else {
                            push_cand(
                                "rejected_tick_mismatch",
                                &format!(
                                    "starttime_ticks delta {} exceeds +-2 tolerance (core={}, kernel={})",
                                    (kp.starttime_ticks - t.starttime_ticks).abs(),
                                    t.starttime_ticks,
                                    kp.starttime_ticks
                                ),
                            );
                        }
                    } else if t_pid_cnt == 1 && k_pid_cnt == 1 {
                        eligible.push((*t, "pid_only_unverified_ticks"));
                    } else {
                        push_cand(
                            "ambiguous_multiple_candidates",
                            &format!(
                                "starttime_ticks unavailable (core={}, kernel={}) with non-unique PID {} (cores={}, tasks={})",
                                t.starttime_ticks, kp.starttime_ticks, kp.host_pid, t_pid_cnt, k_pid_cnt
                            ),
                        );
                    }
                }
            }

            let (matched, basis_label) = if eligible.len() == 1 {
                let (t, bl) = eligible[0];
                let status = if bl == "verified_ticks" {
                    "matched_verified_ticks"
                } else {
                    "matched_pid_only_unique"
                };
                attribution_candidates.push(crate::v12_store::ProcessAttributionCandidate {
                    target_id: t.target_id.clone(),
                    candidate_key: format!("cand:{pkey}"),
                    host_pid: kp.host_pid,
                    core_starttime_ticks: Some(t.starttime_ticks),
                    kernel_process_key: Some(pkey.clone()),
                    kernel_starttime_ticks: Some(kp.starttime_ticks),
                    task_address: Some(kp.task_address.clone()),
                    candidate_status: status,
                    basis: if bl == "verified_ticks" {
                        format!(
                            "host_pid={} verified with starttime_ticks core={} kernel={}",
                            kp.host_pid, t.starttime_ticks, kp.starttime_ticks
                        )
                    } else {
                        format!(
                            "unique host_pid={} match without non-zero starttime_ticks pair",
                            kp.host_pid
                        )
                    },
                });
                (Some(t), bl)
            } else if eligible.len() > 1 {
                for (t, _) in &eligible {
                    attribution_candidates.push(crate::v12_store::ProcessAttributionCandidate {
                        target_id: t.target_id.clone(),
                        candidate_key: format!("cand:{pkey}"),
                        host_pid: kp.host_pid,
                        core_starttime_ticks: Some(t.starttime_ticks),
                        kernel_process_key: Some(pkey.clone()),
                        kernel_starttime_ticks: Some(kp.starttime_ticks),
                        task_address: Some(kp.task_address.clone()),
                        candidate_status: "ambiguous_multiple_candidates",
                        basis: format!(
                            "{} eligible Core candidates for host_pid={}",
                            eligible.len(),
                            kp.host_pid
                        ),
                    });
                }
                (None, "ambiguous_candidates")
            } else {
                (None, "kernel_only")
            };
            attribution_basis.insert(pkey.clone(), basis_label);
            let match_status = if matched.is_some() {
                "matched"
            } else if eligible.len() > 1 {
                "ambiguous"
            } else {
                "kernel_only"
            };

            let target_id = matched.map(|t| t.target_id.clone());
            let core_input_id = matched.map(|t| format!("core:{}", t.target_id));
            let pod_uid =
                k_pod.or_else(|| matched.and_then(|t| normalize_pod_uid(t.pod_uid.as_deref())));
            let container_id = k_cid.or_else(|| {
                matched.and_then(|t| normalize_container_id(t.container_id.as_deref()))
            });
            let pod_name = matched.and_then(|t| t.pod_name.clone());
            let pod_namespace = matched.and_then(|t| t.pod_namespace.clone());
            let container_name = matched.and_then(|t| t.container_name.clone());
            let cgroup = kp
                .cgroup_path
                .clone()
                .or_else(|| matched.and_then(|t| t.cgroup.clone()));

            let rt = target_id
                .as_deref()
                .and_then(|tid| rt_by_target.get(tid).copied());
            let rt_family = rt.map(|r| r.runtime.clone());
            let rt_version = rt.and_then(|r| r.version.clone());

            let jptr = format!("/processes/{process_idx}");
            process_idx += 1;

            stmt_proc.execute(params![
                pkey,
                target_id,
                kp.task_address,
                kp.host_pid,
                kp.host_tgid,
                kp.ppid,
                kp.comm,
                kp.starttime_ticks,
                pod_name,
                pod_namespace,
                pod_uid,
                container_id,
                container_name,
                cgroup,
                core_input_id,
                match_status,
                rt_family,
                rt_version,
                "details/kernel/summary.json",
                jptr,
            ])?;

            tx.execute(
                "UPDATE processes SET node_name = ?1, runtime_kind = ?2 WHERE process_key = ?3",
                params![node_name, rt_family, pkey],
            )?;

            let go_mod_path = rt.and_then(|r| {
                r.records.iter().find_map(|rec| {
                    if matches!(rec.kind.as_str(), "identity" | "go_identification") {
                        rec.payload
                            .get("go_module_path")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
            });
            let go_main_mod = rt.and_then(|r| {
                r.records.iter().find_map(|rec| {
                    if matches!(rec.kind.as_str(), "identity" | "go_identification") {
                        rec.payload
                            .get("go_main_module")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
            });
            let stack_argv = rt.and_then(|r| {
                r.records.iter().find_map(|rec| {
                    if rec.kind == "native_process_vector" {
                        rec.payload.get("argv").and_then(|v| v.as_array()).map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect::<Vec<_>>()
                        })
                    } else {
                        None
                    }
                })
            });

            // Emit kernel identity observation record including argv/environ/uts_nodename/mm_pgd_phys/mntns_inum
            let krec_id = format!("kernel:proc:{}:identity", pkey);
            let krec_val = json!({
                "process_key": pkey,
                "host_pid": kp.host_pid,
                "host_tgid": kp.host_tgid,
                "ppid": kp.ppid,
                "comm": kp.comm,
                "parent_comm": kp.parent_comm,
                "is_shim_exec_child": kp.is_shim_exec_child,
                "delta_ticks_after_sandbox": kp.delta_ticks_after_sandbox,
                "host_mounts": kp.host_mounts,
                "spoofed_comm": kp.spoofed_comm,
                "exe_unlinked": kp.exe_unlinked,
                "task_address": kp.task_address,
                "starttime_ticks": kp.starttime_ticks,
                "pod_uid": pod_uid,
                "pod_namespace": pod_namespace,
                "pod_name": pod_name,
                "container_id": container_id,
                "cgroup_path": cgroup,
                "uts_nodename": kp.uts_nodename,
                "netns_inum": kp.netns_inum,
                "mntns_inum": kp.mntns_inum,
                "mm_address": norm_hex(kp.mm_address),
                "mm_pgd_phys": kp.mm_pgd_phys.map(norm_hex),
                "exe_path": kp.exe_path,
                "argv": kp.argv,
                "stack_argv": stack_argv,
                "go_module_path": go_mod_path,
                "go_main_module": go_main_mod,
                "environ": kp.environ,
            });
            let (off, len, rsha) = details_pack.append_value(&krec_val)?;
            record_count += 1;
            tx.execute(
                "INSERT OR IGNORE INTO record_refs(record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version)
                 VALUES (?1, 'identity', 'kernel', ?2, 'lime:primary', 'records/details.jsonl', ?3, ?4, ?5, 'details/kernel/summary.json', ?6, 2)",
                params![krec_id, target_id, off as i64, len as i64, rsha, jptr],
            )?;
            stmt_psec.execute(params![pkey, "identity", krec_id, "available"])?;

            if let Some(ref puid) = pod_uid {
                pod_uid_by_pid
                    .entry(kp.host_pid)
                    .or_insert_with(|| puid.clone());
            }
            if let Some(tid) = target_id {
                matched_target_ids.insert(tid.clone());
                process_key_by_target.insert(tid, pkey.clone());
            }
            kproc_by_pkey.insert(pkey.clone(), kp);
            inserted_process_keys.insert(pkey.clone());
            process_key_by_pid.entry(kp.host_pid).or_insert(pkey);
        }

        // Insert any PodTarget not matched to a live kernel task (`core_only`)
        for (i, t) in p.pod_targets.iter().enumerate() {
            if matched_target_ids.contains(&t.target_id) {
                continue;
            }
            if !targets_with_candidates.contains(&t.target_id) {
                attribution_candidates.push(crate::v12_store::ProcessAttributionCandidate {
                    target_id: t.target_id.clone(),
                    candidate_key: format!("core_only:{}", t.target_id),
                    host_pid: t.host_pid,
                    core_starttime_ticks: Some(t.starttime_ticks),
                    kernel_process_key: None,
                    kernel_starttime_ticks: None,
                    task_address: None,
                    candidate_status: "core_only_no_task",
                    basis: format!("No live kernel task observed for host_pid={}", t.host_pid),
                });
            }
            let pkey = format!("core_only:{}", t.target_id);
            attribution_basis.insert(pkey.clone(), "core_only");
            let comm = inputs
                .core(t)
                .ok()
                .and_then(|c| c.prpsinfo.as_ref().map(|pr| pr.fname.clone()))
                .or_else(|| {
                    t.executable.as_deref().and_then(|e| {
                        Path::new(e)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(str::to_string)
                    })
                })
                .unwrap_or_else(|| "-".to_string());
            let rt = rt_by_target.get(t.target_id.as_str()).copied();
            let rt_family = rt.map(|r| r.runtime.clone());
            let rt_version = rt.and_then(|r| r.version.clone());
            let input_id = format!("core:{}", t.target_id);
            let pod_uid = normalize_pod_uid(t.pod_uid.as_deref());
            let container_id = normalize_container_id(t.container_id.as_deref());

            stmt_proc.execute(params![
                pkey,
                t.target_id,
                Option::<String>::None,
                t.host_pid,
                t.host_pid,
                Option::<i64>::None,
                comm,
                t.starttime_ticks,
                t.pod_name,
                t.pod_namespace,
                pod_uid,
                container_id,
                t.container_name,
                t.cgroup,
                input_id,
                "core_only",
                rt_family,
                rt_version,
                "details/kernel/summary.json",
                format!("/core_only/{i}"),
            ])?;
            tx.execute(
                "UPDATE processes SET node_name = ?1, runtime_kind = ?2 WHERE process_key = ?3",
                params![node_name, rt_family, pkey],
            )?;
            inserted_process_keys.insert(pkey.clone());
            process_key_by_target.insert(t.target_id.clone(), pkey.clone());
            process_key_by_pid.entry(t.host_pid).or_insert(pkey);
        }

        // Link host daemon runtime results (--daemon-core and resident LiME daemon VMAs)
        // without polling PodInventory (`pod_uid` remains NULL).
        for rt in p.runtime_results {
            let Some(prov) = rt
                .records
                .iter()
                .find(|r| r.kind == "host_daemon_provenance")
            else {
                continue;
            };
            let mem_src = prov
                .payload
                .get("memory_source")
                .and_then(Value::as_str)
                .unwrap_or("resident_kernel_lime");
            let input_id = prov
                .payload
                .get("input_id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("core:{}", rt.target_id));

            if mem_src == "daemon_core" {
                if let Some(cpath) = prov.payload.get("core_path").and_then(Value::as_str) {
                    let cp = PathBuf::from(cpath);
                    let (dsha, dsz, status) = match inputs.fingerprint(&cp, p.verify_hashes, None) {
                        Ok((sha, size)) => (sha, size, "provided"),
                        Err(error) => {
                            tx.execute("INSERT INTO diagnostics(engine_name,severity,code,target_id,message) VALUES('memory_inventory','warning','daemon_input_unavailable',?,?)",params![rt.target_id,format!("{error:#}")])?;
                            (String::new(), 0, "unavailable")
                        }
                    };
                    tx.execute(
                            "INSERT OR IGNORE INTO inputs(input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![
                                input_id,
                                p.run_id,
                                "daemon_core",
                                cpath,
                                dsha,
                                dsz as i64,
                                cap_start,
                                cap_end,
                                status,
                            ],
                        )?;
                    if inserted_input_ids.insert(input_id.clone()) {
                        crate::v12_store::stream_core_to_v12(
                            &v12_mem_tx,
                            &node_id,
                            p.run_id,
                            inputs,
                            &input_id,
                            &rt.target_id,
                            "daemon_core",
                            &cp,
                            &dsha,
                            dsz,
                            cap_start,
                            cap_end,
                            status,
                            None,
                            None,
                            &mut next_note_id,
                        )?;
                        tx.execute(
                            "INSERT OR IGNORE INTO memory_sources(input_id, address_space, target_id, inventory_status, detail)
                             VALUES (?1, 'process_virtual', ?2, 'complete', NULL)",
                            params![input_id, rt.target_id],
                        )?;
                    } else {
                        let prior: String = tx.query_row(
                            "SELECT file_path FROM inputs WHERE input_id=?",
                            [&input_id],
                            |row| row.get(0),
                        )?;
                        anyhow::ensure!(
                            prior == cpath,
                            "Conflicting daemon Core files for input {input_id}"
                        );
                    }
                }
            }
            if inserted_input_ids.contains(&input_id) {
                target_input_ids.insert(rt.target_id.clone(), input_id.clone());
            } else if inserted_input_ids.contains("lime:primary") {
                target_input_ids.insert(rt.target_id.clone(), "lime:primary".to_string());
            }

            let pkey = prov
                .payload
                .get("process_identity")
                .and_then(|pi| pi.get("process_key"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    prov.payload
                        .get("process_identity")
                        .and_then(|pi| pi.get("host_pid"))
                        .and_then(Value::as_i64)
                        .filter(|pid| *pid > 0)
                        .and_then(|pid| process_key_by_pid.get(&pid).cloned())
                });
            if let Some(ref pk) = pkey {
                let mstatus = if mem_src == "daemon_core" {
                    "daemon_core"
                } else {
                    "daemon_lime_resident"
                };
                tx.execute(
                    "UPDATE processes SET target_id = ?1, core_input_id = ?2, match_status = ?3, runtime_family = ?4, runtime_version = ?5, runtime_kind = ?4 WHERE process_key = ?6",
                    params![
                        rt.target_id,
                        input_id,
                        mstatus,
                        rt.runtime,
                        rt.version,
                        pk,
                    ],
                )?;
                process_key_by_target.insert(rt.target_id.clone(), pk.clone());
            }
        }
    }

    // 6. `kernel_fds` + `resources` + `resource_owners` + `evidence_links` (excluding ANON_INODE_FS_MAGIC)
    const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
    let mut fd_file_by_pkey_fd: HashMap<(String, i64), String> = HashMap::new();
    let mut fds_count_by_pkey: HashMap<String, usize> = HashMap::new();
    {
        let mut stmt_fd = tx.prepare(
            "INSERT INTO kernel_fds(
                process_key, host_pid, fd, file_address, kind, path, inode_address, inode_number,
                sk_address, filesystem_magic, unlinked, superblock_address, mapping_address,
                detail_file, json_pointer, binding_pointer, observed_process_key
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )?;
        let mut stmt_res = tx.prepare(
            "INSERT OR IGNORE INTO resources(
                resource_id, engine, kind, label, file_address, inode_address, sock_address,
                detail_file, json_pointer
            ) VALUES (?1, 'kernel', ?2, ?3, ?4, ?5, ?6, 'details/kernel/summary.json', ?7)",
        )?;
        let mut stmt_rowner = tx.prepare(
            "INSERT OR IGNORE INTO resource_owners(
                resource_id, process_key, fd, binding_pointer, observation_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut stmt_rref = tx.prepare(
            "INSERT OR IGNORE INTO record_refs(
                record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256,
                source_file, source_pointer, schema_version
            ) VALUES (?1, 'evidence_link', 'kernel', NULL, 'lime:primary', 'records/details.jsonl', ?2, ?3, ?4, 'details/kernel/summary.json', ?5, 2)",
        )?;
        let mut stmt_elink = tx.prepare(
            "INSERT OR IGNORE INTO evidence_links(
                link_id, engine, source_id, target_id, relationship, status, record_id
            ) VALUES (?1, 'kernel', ?2, ?3, 'open_fd', 'observed', ?4)",
        )?;

        for (i, fd) in p.kernel_report.fds.iter().enumerate() {
            let pkey = if inserted_process_keys.contains(&fd.process_key) {
                fd.process_key.clone()
            } else if let Some(pk) = process_key_by_pid.get(&fd.host_pid) {
                pk.clone()
            } else {
                continue;
            };
            *fds_count_by_pkey.entry(pkey.clone()).or_default() += 1;
            fd_file_by_pkey_fd
                .entry((pkey.clone(), fd.fd))
                .or_insert_with(|| fd.file_address.clone());
            let jptr = format!("/fds/{i}");
            stmt_fd.execute(params![
                pkey,
                fd.host_pid,
                fd.fd,
                fd.file_address,
                fd.kind,
                fd.path,
                fd.inode_address,
                fd.inode_number,
                fd.sk_address,
                fd.filesystem_magic.map(|v| v as i64),
                fd.unlinked,
                fd.superblock_address,
                fd.mapping_address,
                "details/kernel/summary.json",
                jptr,
                jptr,
                fd.process_key,
            ])?;

            let resource_id = if let Some(ref sk) = fd.sk_address {
                format!("res:sock:{sk}")
            } else if let Some(ref ino) = fd.inode_address {
                format!("res:inode:{ino}")
            } else {
                format!("res:file:{}", fd.file_address)
            };
            let res_kind = if fd.sk_address.is_some() {
                "socket"
            } else {
                fd.kind.as_str()
            };
            let obs_ptr = format!("{pkey}:fd:{}:{}", fd.fd, fd.file_address);
            stmt_res.execute(params![
                resource_id,
                res_kind,
                fd.path,
                fd.file_address,
                fd.inode_address,
                fd.sk_address,
                jptr,
            ])?;
            stmt_rowner.execute(params![resource_id, pkey, fd.fd, jptr, obs_ptr])?;

            if fd.filesystem_magic != Some(ANON_INODE_FS_MAGIC) {
                let rec_id = format!("kernel:link:{pkey}:fd:{}", fd.fd);
                let lval = json!({
                    "source_id": pkey,
                    "target_id": resource_id,
                    "fd": fd.fd,
                    "kind": fd.kind,
                    "path": fd.path,
                    "filesystem_magic": fd.filesystem_magic,
                });
                let (off, len, rsha) = details_pack.append_value(&lval)?;
                record_count += 1;
                stmt_rref.execute(params![rec_id, off as i64, len as i64, rsha, jptr])?;
                let link_id = format!("link:{pkey}:fd:{}", fd.fd);
                stmt_elink.execute(params![link_id, pkey, resource_id, rec_id])?;
            }
        }
    }

    // 7. `kernel_sockets` + `socket_owners` + `kernel_socket_states` + `kernel_timewait_sockets` + `kernel_conntrack` + `kernel_arp_neighbors`
    {
        let mut stmt_sock = tx.prepare(
            "INSERT INTO kernel_sockets(
                sock_address, file_address, inode_number, netns_inum, family, protocol, state,
                src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        let mut stmt_own =
            tx.prepare("INSERT OR IGNORE INTO socket_owners(socket_id, host_pid) VALUES (?1, ?2)")?;
        for (i, sk) in p.kernel_report.network.sockets.iter().enumerate() {
            let owners_json = serde_json::to_string(&sk.owner_pids)?;
            let state_norm =
                normalize_tcp_state(Some(&sk.state)).unwrap_or_else(|| sk.state.clone());
            stmt_sock.execute(params![
                sk.sock_address,
                sk.file_address,
                sk.inode_number,
                sk.netns_inum,
                sk.family,
                sk.protocol,
                state_norm,
                normalize_ip(sk.src_ip.as_deref()),
                sk.src_port,
                normalize_ip(sk.dst_ip.as_deref()),
                sk.dst_port,
                sk.unix_path,
                owners_json,
                "details/kernel/summary.json",
                format!("/sockets/{i}"),
            ])?;
            let sock_id = tx.last_insert_rowid();
            for &pid in &sk.owner_pids {
                stmt_own.execute(params![sock_id, pid])?;
            }
        }
    }

    {
        let mut stmt_st = tx.prepare(
            "INSERT OR REPLACE INTO kernel_socket_states(
                sock_address, file_address, protocol, state, netns_inum,
                src_ip, src_port, dst_ip, dst_port,
                receive_unread_bytes, send_not_sent_bytes, send_unacknowledged_bytes,
                peer_receive_window_bytes, queued_bytes,
                copied_seq, rcv_nxt, write_seq, snd_nxt, snd_una, snd_wnd, packets_out,
                payload_recovered_bytes, payload_status, payload_preview_utf8, payload_preview_hex,
                detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
        )?;
        // Aggregate SocketQueuePayloadRecord per sock_address preserving raw bytes in hex
        let mut payload_agg: HashMap<&str, (i64, Vec<String>, Vec<u8>)> = HashMap::new();
        for sp in &p.kernel_report.network.socket_payloads {
            let entry = payload_agg.entry(sp.sock_address.as_str()).or_default();
            entry.0 += sp.bytes_len;
            if entry.2.len() < 4096 {
                if !sp.raw_bytes.is_empty() {
                    let take = sp.raw_bytes.len().min(4096 - entry.2.len());
                    entry.2.extend_from_slice(&sp.raw_bytes[..take]);
                } else if let Some(ref ph) = sp.payload_hex {
                    if let Ok(raw) = hex::decode(ph) {
                        let take = raw.len().min(4096 - entry.2.len());
                        entry.2.extend_from_slice(&raw[..take]);
                    }
                }
            }
            if let Some(ref line) = sp.http_start_line {
                if !line.trim().is_empty() && entry.1.len() < 4 {
                    entry.1.push(line.clone());
                }
            }
            if !sp.cri_messages.is_empty() && entry.1.len() < 4 {
                let methods: Vec<&str> = sp
                    .cri_messages
                    .iter()
                    .take(3)
                    .filter_map(|m| m.method.as_deref().or(m.http2_path.as_deref()))
                    .collect();
                entry.1.push(format!(
                    "CRI({} msg: {})",
                    sp.cri_messages.len(),
                    if methods.is_empty() {
                        "-".to_string()
                    } else {
                        methods.join(",")
                    }
                ));
            }
            if let Some(ref txt) = sp.text_preview {
                if !txt.trim().is_empty() && entry.1.len() < 4 {
                    entry.1.push(txt.clone());
                }
            }
        }

        for (i, st) in p.kernel_report.network.socket_states.iter().enumerate() {
            let (rec_bytes, p_status, p_utf8, p_hex) =
                match payload_agg.get(st.sock_address.as_str()) {
                    Some((total, parts, raw_bytes)) => {
                        let joined = parts.join(" | ");
                        let utf8 = if joined.is_empty() {
                            None
                        } else {
                            Some(joined)
                        };
                        let hex_s = if !raw_bytes.is_empty() {
                            Some(hex::encode(raw_bytes))
                        } else {
                            utf8.as_ref().map(|s| hex::encode(s.as_bytes()))
                        };
                        (*total, "recovered", utf8, hex_s)
                    }
                    None => (0i64, "not_captured", None, None),
                };

            stmt_st.execute(params![
                st.sock_address,
                st.file_address,
                st.protocol,
                normalize_tcp_state(Some(&st.state)).unwrap_or_else(|| st.state.clone()),
                st.netns_inum,
                normalize_ip(st.src_ip.as_deref()),
                st.src_port,
                normalize_ip(st.dst_ip.as_deref()),
                st.dst_port,
                st.receive_unread_bytes,
                st.send_not_sent_bytes,
                st.send_unacknowledged_bytes,
                Option::<i64>::None,
                st.receive_unread_bytes
                    .saturating_add(st.send_not_sent_bytes),
                st.copied_seq,
                st.rcv_nxt,
                st.write_seq,
                st.snd_nxt,
                st.snd_una,
                st.snd_wnd,
                st.packets_out,
                rec_bytes,
                p_status,
                p_utf8,
                p_hex,
                "details/kernel/summary.json",
                format!("/socket_states/{i}"),
            ])?;
        }
    }

    {
        let mut stmt_tw = tx.prepare(
            "INSERT INTO kernel_timewait_sockets(
                sk_address, family, state, src_ip, src_port, dst_ip, dst_port,
                netns_address, netns_inum, tw_substate, tw_rcv_nxt, tw_snd_nxt, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        for (i, tw) in p.kernel_report.network.timewait_sockets.iter().enumerate() {
            stmt_tw.execute(params![
                tw.sk_address,
                tw.family,
                normalize_tcp_state(Some(&tw.state)).unwrap_or_else(|| "TIME_WAIT".to_string()),
                normalize_ip(tw.src_ip.as_deref()),
                tw.src_port,
                normalize_ip(tw.dst_ip.as_deref()),
                tw.dst_port,
                tw.netns_address,
                tw.netns_inum,
                tw.tw_substate,
                tw.tw_rcv_nxt,
                tw.tw_snd_nxt,
                "details/kernel/summary.json",
                format!("/timewait_sockets/{i}"),
            ])?;
        }
    }

    {
        let mut stmt_ct = tx.prepare(
            "INSERT INTO kernel_conntrack(
                sock_address, file_address, ct_address, netns_address, zone, status_bits, protocol,
                orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port,
                reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port,
                owner_pids_json, peer_sk_addresses_json, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        )?;
        for (i, ct) in p.kernel_report.network.conntrack.iter().enumerate() {
            stmt_ct.execute(params![
                Option::<String>::None,
                Option::<String>::None,
                ct.ct_address,
                Some(&ct.netns_address),
                ct.zone_id,
                ct.status_bits as i64,
                ct.protocol,
                normalize_ip(Some(&ct.orig_src_ip)),
                ct.orig_src_port,
                normalize_ip(Some(&ct.orig_dst_ip)),
                ct.orig_dst_port,
                normalize_ip(Some(&ct.reply_src_ip)),
                ct.reply_src_port,
                normalize_ip(Some(&ct.reply_dst_ip)),
                ct.reply_dst_port,
                "[]",
                "[]",
                "details/kernel/summary.json",
                format!("/conntrack/{i}"),
            ])?;
        }
    }

    {
        let mut stmt_arp = tx.prepare(
            "INSERT INTO kernel_arp_neighbors(
                neighbour_address, ip_address, mac_address, nud_state, interface, net_device_address, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (i, arp) in p.kernel_report.network.arp_neighbors.iter().enumerate() {
            stmt_arp.execute(params![
                arp.neighbour_address,
                normalize_ip(Some(&arp.ip_address)).unwrap_or_else(|| arp.ip_address.clone()),
                arp.mac_address,
                arp.nud_state,
                arp.interface,
                Option::<String>::None,
                "details/kernel/summary.json",
                format!("/arp_neighbors/{i}"),
            ])?;
        }
    }

    // 8. `kernel_threads`, `kernel_thread_activities`, `kernel_syscall_buffers`
    let mut thread_by_pkey_tid: HashMap<(String, i64), &KernelThreadRecord> = HashMap::new();
    let mut threads_count_by_pkey: HashMap<String, usize> = HashMap::new();
    {
        let mut stmt_th = tx.prepare(
            "INSERT INTO kernel_threads(process_key, tid, task_address, comm, rip, rsp, rbp, source, detail_file, json_pointer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for (i, th) in p.kernel_report.threads.iter().enumerate() {
            if !inserted_process_keys.contains(&th.process_key) {
                continue;
            }
            *threads_count_by_pkey
                .entry(th.process_key.clone())
                .or_default() += 1;
            thread_by_pkey_tid
                .entry((th.process_key.clone(), th.tid))
                .or_insert(th);
            stmt_th.execute(params![
                th.process_key,
                th.tid,
                th.task_address,
                th.comm,
                th.rip,
                th.rsp,
                th.rbp,
                "kernel_task",
                "details/kernel/summary.json",
                format!("/threads/{i}"),
            ])?;
        }
    }

    {
        let mut stmt_act = tx.prepare(
            "INSERT INTO kernel_thread_activities(
                process_key, tid, task_address, syscall_name, syscall_status, saved_rip, saved_rsp,
                vma_path, vma_perms, is_anonymous_exec, exe_path, exe_unlinked, backing_status,
                target_fd, target_file_address, source, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        for (i, act) in p.kernel_report.thread_activities.iter().enumerate() {
            if !inserted_process_keys.contains(&act.process_key) {
                continue;
            }
            let th_opt = thread_by_pkey_tid.get(&(act.process_key.clone(), act.tid));
            let taddr = th_opt.map(|t| t.task_address.as_str());
            let saved_rip = th_opt.and_then(|t| t.rip.as_deref());
            let saved_rsp = th_opt.and_then(|t| t.rsp.as_deref());
            let target_fd = act.target_fd.or(act.fd_hint);
            let tfile = act.target_file_address.as_deref().or_else(|| {
                target_fd.and_then(|fd| {
                    fd_file_by_pkey_fd
                        .get(&(act.process_key.clone(), fd))
                        .map(String::as_str)
                })
            });
            let sys_status = act
                .wait_channel
                .as_deref()
                .map(str::to_string)
                .or_else(|| act.syscall_nr.map(|n| format!("nr:{n}")));
            let vma_path = act.vma_path.as_deref().filter(|s| !s.is_empty());
            let vma_perms = act.vma_perms.as_deref().filter(|s| !s.is_empty());
            let kp_opt = kproc_by_pkey.get(&act.process_key).copied();
            let exe_path = kp_opt.and_then(|kp| kp.exe_path.as_deref());
            let exe_unlinked = kp_opt.map(|kp| if kp.exe_unlinked { 1i64 } else { 0i64 });
            let backing_status = if act.is_anonymous_exec {
                Some("anon_exec")
            } else if kp_opt.map(|kp| kp.exe_unlinked).unwrap_or(false) {
                Some("unlinked_exec")
            } else if vma_path.is_some() {
                Some("file_backed")
            } else {
                None
            };

            stmt_act.execute(params![
                act.process_key,
                act.tid,
                taddr,
                act.syscall_name,
                sys_status,
                saved_rip,
                saved_rsp,
                vma_path,
                vma_perms,
                if act.is_anonymous_exec { 1i64 } else { 0i64 },
                exe_path,
                exe_unlinked,
                backing_status,
                target_fd,
                tfile,
                "kernel",
                "details/kernel/summary.json",
                format!("/thread_activities/{i}"),
            ])?;
        }
    }

    {
        let mut stmt_buf = tx.prepare(
            "INSERT INTO kernel_syscall_buffers(
                process_key, tid, fd, current_file_address, argument, role, buffer_va,
                requested_bytes, recovered_bytes, source, preview_utf8, preview_hex, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        for (i, b) in p.kernel_report.syscall_buffers.iter().enumerate() {
            if !inserted_process_keys.contains(&b.process_key) {
                continue;
            }
            let tfile = b.fd.and_then(|fd| {
                fd_file_by_pkey_fd
                    .get(&(b.process_key.clone(), fd))
                    .map(String::as_str)
            });
            let recovered_bytes = b
                .raw_hex
                .as_ref()
                .map(|h| (h.len() / 2) as i64)
                .unwrap_or_else(|| b.preview_text.len() as i64);
            let preview_hex = b
                .raw_hex
                .clone()
                .unwrap_or_else(|| hex::encode(b.preview_text.as_bytes()));
            stmt_buf.execute(params![
                b.process_key,
                b.tid,
                b.fd,
                tfile,
                b.syscall_nr.to_string(),
                b.direction,
                Option::<String>::None,
                b.requested_bytes,
                recovered_bytes,
                "kernel",
                b.preview_text,
                preview_hex,
                "details/kernel/summary.json",
                format!("/syscall_buffers/{i}"),
            ])?;
        }
    }

    // 9. `kernel_files_dcache` + `file_records` + `details/kernel/files/files.jsonl`
    {
        let mut stmt_fdcache = tx.prepare(
            "INSERT INTO kernel_files_dcache(
                file_id, path, inode_address, inode_number, size_bytes, cached_pages, cached_bytes,
                status, detail_file, line_number, byte_offset, byte_length
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        let mut stmt_rref = tx.prepare(
            "INSERT OR IGNORE INTO record_refs(
                record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256,
                source_file, source_pointer, schema_version
            ) VALUES (?1, 'file', 'kernel', NULL, 'lime:primary', ?2, ?3, ?4, ?5, ?2, ?6, 2)",
        )?;
        let mut stmt_frec =
            tx.prepare("INSERT OR IGNORE INTO file_records(file_id, record_id) VALUES (?1, ?2)")?;

        for (idx, f) in p.kernel_report.dcache_files.iter().enumerate() {
            let fid = if f.file_id.is_empty() {
                (idx + 1).to_string()
            } else {
                f.file_id.clone()
            };
            let rec_id = format!("kernel:file:{fid}");
            let jline = serde_json::json!({
                "file_id": fid,
                "path": f.path,
                "fs_type": f.fs_type,
                "inode_address": f.inode_address,
                "inode_number": f.inode_number,
                "size": f.size_bytes,
                "cached_pages": f.cached_pages,
                "available_bytes": f.cached_bytes,
                "unlinked": f.unlinked,
                "status": f.status,
                "issues": f.issues,
                "extents": f.extents.iter().map(|e| serde_json::json!({
                    "file_offset": e.file_offset,
                    "phys_addr": norm_hex(e.phys_addr),
                    "phys_u64": e.phys_addr,
                    "length": e.length,
                })).collect::<Vec<_>>(),
            });
            let (off, len, rsha) = files_pack.append_value(&jline)?;
            record_count += 1;

            stmt_fdcache.execute(params![
                fid,
                f.path,
                f.inode_address,
                f.inode_number,
                f.size_bytes,
                f.cached_pages,
                f.cached_bytes,
                f.status,
                "details/kernel/files/files.jsonl",
                (idx + 1) as i64,
                off as i64,
                len as i64,
            ])?;
            stmt_rref.execute(params![
                rec_id,
                "details/kernel/files/files.jsonl",
                off as i64,
                len as i64,
                rsha,
                format!("/{}", idx),
            ])?;
            stmt_frec.execute(params![fid, rec_id])?;
        }
    }

    // 10. `printk_events`
    {
        let mut stmt_pk = tx.prepare(
            "INSERT INTO printk_events(seq, ts_nsec, level, facility, caller, message, detail_file, json_pointer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (i, ev) in p.kernel_report.printk_events.iter().enumerate() {
            stmt_pk.execute(params![
                ev.seq,
                ev.ts_nsec,
                ev.level,
                ev.facility,
                ev.caller,
                ev.message,
                "details/kernel/summary.json",
                format!("/printk/{i}"),
            ])?;
        }
    }

    // 11. `slab_dead_tasks`, `slab_namespaces`, `vfs_residual_files`
    {
        let mut stmt_dt = tx.prepare(
            "INSERT OR IGNORE INTO slab_dead_tasks(
                node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
                parent_comm, pod_uid, pod_name, container_id, cgroup_path, spoofed_kthread, fields_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for dt in &p.kernel_report.slab.dead_tasks {
            let fields_val: Option<Value> = serde_json::from_str(&dt.fields_json).ok();
            let parent_comm = fields_val
                .as_ref()
                .and_then(|v| v.get("parent_comm"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let spoofed_kthread = fields_val
                .as_ref()
                .and_then(|v| v.get("spoofed_kthread"))
                .and_then(|v| {
                    v.as_bool()
                        .map(|b| if b { 1i64 } else { 0i64 })
                        .or_else(|| v.as_i64())
                })
                .unwrap_or(0);
            stmt_dt.execute(params![
                node_name,
                dt.task_address,
                dt.host_pid,
                dt.host_tgid,
                dt.comm,
                dt.state,
                dt.exit_code,
                dt.start_boottime_ns,
                parent_comm,
                normalize_pod_uid(dt.pod_uid.as_deref()),
                dt.pod_name,
                normalize_container_id(dt.container_id.as_deref()),
                dt.cgroup_path,
                spoofed_kthread,
                dt.fields_json,
            ])?;
        }
    }

    {
        let mut stmt_ns = tx.prepare(
            "INSERT OR IGNORE INTO slab_namespaces(node_name, nsproxy_address, nodename, netns_inum, mntns_inum, status, live_owners_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for ns in &p.kernel_report.slab.namespaces {
            stmt_ns.execute(params![
                node_name,
                ns.nsproxy_address,
                ns.nodename,
                ns.netns_inum,
                ns.mntns_inum,
                ns.status,
                "[]",
            ])?;
        }
    }

    {
        let mut stmt_vfs = tx.prepare(
            "INSERT OR IGNORE INTO vfs_residual_files(
                node_name, inode_address, inode_number, fs_kind, path, nlink, unlinked, size_bytes,
                cached_pages, is_elf, vfs_state, preview
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for vf in &p.kernel_report.slab.vfs_residuals {
            let cached_pages = vf.cached_bytes.map(|b| (b.max(0) + 4095) / 4096);
            stmt_vfs.execute(params![
                node_name,
                vf.inode_address,
                Option::<String>::None,
                vf.fs_kind,
                vf.path,
                Option::<i64>::None,
                vf.unlinked,
                vf.size_bytes,
                cached_pages,
                0i64,
                vf.vfs_state,
                vf.preview_text,
            ])?;
        }
    }

    // 11b. `kernel_vmas`, `kernel_code_anomalies`, `kernel_tty_buffers`, `carved_artifacts`, and `process_sections`
    let mut vmas_count_by_pkey: HashMap<String, usize> = HashMap::new();
    {
        let mut stmt_vma = tx.prepare(
            "INSERT INTO kernel_vmas(
                node_name, process_key, host_pid, start_va, end_va, flags, perms,
                file_path, inode_address, unlinked, is_anon_exec, file_path_basis, file_path_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for v in &p.kernel_report.vmas {
            let pkey = if inserted_process_keys.contains(&v.process_key) {
                v.process_key.clone()
            } else if let Some(pk) = process_key_by_pid.get(&v.host_pid) {
                pk.clone()
            } else {
                continue;
            };
            *vmas_count_by_pkey.entry(pkey.clone()).or_default() += 1;
            let fpath = (!v.file_path.is_empty()).then_some(v.file_path.as_str());
            stmt_vma.execute(params![
                node_name,
                pkey,
                v.host_pid,
                norm_hex(v.vm_start),
                norm_hex(v.vm_end),
                v.vm_flags as i64,
                v.perms,
                fpath,
                v.inode_address,
                if v.is_unlinked_exec { 1i64 } else { 0i64 },
                if v.is_anonymous_exec { 1i64 } else { 0i64 },
                v.file_path_basis,
                v.file_path_error,
            ])?;
        }
    }

    {
        let mut stmt_anom = tx.prepare(
            "INSERT INTO kernel_code_anomalies(
                node_name, process_key, host_pid, comm, pod_uid, kind, vma_start, vma_end,
                perms, backing_path, modified_pages, preview_hex, detail_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for ca in &p.kernel_report.code_anomalies {
            let pkey = if inserted_process_keys.contains(&ca.process_key) {
                ca.process_key.as_str()
            } else if let Some(pk) = process_key_by_pid.get(&ca.host_pid) {
                pk.as_str()
            } else {
                ca.process_key.as_str()
            };
            let bpath = (!ca.path.is_empty()).then_some(ca.path.as_str());
            let mod_pages = if ca.page_va.is_some() { 1i64 } else { 0i64 };
            let detail_json = json!({
                "page_va": ca.page_va.map(norm_hex),
                "page_sha256": ca.page_sha256,
                "note": ca.note,
            })
            .to_string();
            stmt_anom.execute(params![
                node_name,
                pkey,
                ca.host_pid,
                ca.comm,
                pod_uid_by_pid.get(&ca.host_pid).cloned(),
                ca.anomaly_kind,
                norm_hex(ca.vm_start),
                norm_hex(ca.vm_end),
                ca.perms,
                bpath,
                mod_pages,
                ca.preview_hex,
                detail_json,
            ])?;
        }
    }

    {
        let mut dead_uid_by_pid: HashMap<i64, String> = HashMap::new();
        for dt in &p.kernel_report.slab.dead_tasks {
            if let (Some(pid), Some(uid)) = (dt.host_pid, normalize_pod_uid(dt.pod_uid.as_deref()))
            {
                dead_uid_by_pid.entry(pid).or_insert(uid);
            }
        }
        let mut by_tty: BTreeMap<&str, Vec<&KernelTtyBufferRecord>> = BTreeMap::new();
        for t in &p.kernel_report.tty_buffers {
            by_tty.entry(t.tty_address.as_str()).or_default().push(t);
        }
        let mut stmt_tty = tx.prepare(
            "INSERT INTO kernel_tty_buffers(
                node_name, tty_address, tty_name, driver_name, index_num, pgrp_pid, session_pid,
                owner_pids_json, pod_uid, source, read_buf_utf8, echo_buf_utf8,
                flip_active_utf8, flip_free_residual_utf8, recovered_bytes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for (tty_addr, group) in by_tty {
            let first = group[0];
            let mut owner_pids: Vec<i64> = Vec::new();
            let mut pod_uid: Option<String> = None;
            let mut read_parts: Vec<&str> = Vec::new();
            let mut echo_parts: Vec<&str> = Vec::new();
            let mut flip_active_parts: Vec<&str> = Vec::new();
            let mut flip_free_parts: Vec<&str> = Vec::new();
            let mut sources: Vec<String> = Vec::new();
            let mut recovered_bytes = 0i64;

            for rec in &group {
                if let Some(pid) = rec.host_pid {
                    if !owner_pids.contains(&pid) {
                        owner_pids.push(pid);
                    }
                    if pod_uid.is_none() {
                        pod_uid = pod_uid_by_pid
                            .get(&pid)
                            .cloned()
                            .or_else(|| dead_uid_by_pid.get(&pid).cloned());
                    }
                }
                if pod_uid.is_none() {
                    pod_uid = normalize_pod_uid(rec.pod_uid.as_deref());
                }
                if !sources.iter().any(|s| s == &rec.reachability) {
                    sources.push(rec.reachability.clone());
                }
                recovered_bytes += rec.byte_len;
                match rec.source_kind.as_str() {
                    "n_tty_read" => read_parts.push(rec.preview_text.as_str()),
                    "n_tty_echo" => echo_parts.push(rec.preview_text.as_str()),
                    "flip_active" => flip_active_parts.push(rec.preview_text.as_str()),
                    "flip_free" => flip_free_parts.push(rec.preview_text.as_str()),
                    _ => {}
                }
            }

            let join_opt = |v: Vec<&str>| -> Option<String> {
                if v.is_empty() {
                    None
                } else {
                    Some(v.join("\n"))
                }
            };
            let src_label = if sources.is_empty() {
                "tty_scan".to_string()
            } else {
                sources.join(",")
            };
            stmt_tty.execute(params![
                node_name,
                tty_addr,
                first.name,
                first.driver_kind,
                first.index,
                Option::<i64>::None,
                Option::<i64>::None,
                serde_json::to_string(&owner_pids)?,
                pod_uid,
                src_label,
                join_opt(read_parts),
                join_opt(echo_parts),
                join_opt(flip_active_parts),
                join_opt(flip_free_parts),
                recovered_bytes,
            ])?;
        }
    }

    {
        let mut stmt_carve = tx.prepare(
            "INSERT INTO carved_artifacts(
                node_name, kind, source, pod_uid, pod_name, pod_namespace, container_id,
                host_pid, address_or_path, text_preview, detail_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for ca in &p.kernel_report.carved_artifacts {
            let puid = normalize_pod_uid(ca.pod_uid.as_deref());
            let cid = normalize_container_id(ca.container_id.as_deref());
            let addr_or_path = ca.container_name.as_deref().or(ca.observed_utc.as_deref());
            let detail_json = json!({
                "comm": ca.comm,
                "container_name": ca.container_name,
                "reason": ca.reason,
                "observed_utc": ca.observed_utc,
                "raw_json": ca.raw_json,
            })
            .to_string();
            stmt_carve.execute(params![
                node_name,
                ca.artifact_kind,
                ca.source,
                puid,
                ca.pod_name,
                ca.pod_namespace,
                cid,
                ca.host_pid,
                addr_or_path,
                ca.summary,
                detail_json,
            ])?;
        }
    }

    {
        let mut stmt_rref_sec = tx.prepare(
            "INSERT OR IGNORE INTO record_refs(
                record_id, kind, engine, target_id, input_id, path, byte_offset, byte_length, sha256,
                source_file, source_pointer, schema_version
            ) VALUES (?1, 'process_section', 'kernel', NULL, 'lime:primary', 'records/details.jsonl', ?2, ?3, ?4, 'details/kernel/summary.json', ?5, 2)",
        )?;
        let mut stmt_psec2 = tx.prepare(
            "INSERT OR IGNORE INTO process_sections(process_key, section, engine, record_id, status)
             VALUES (?1, ?2, 'kernel', ?3, 'available')",
        )?;
        for pkey in &inserted_process_keys {
            for (sec, cnt) in [
                ("fds", fds_count_by_pkey.get(pkey).copied().unwrap_or(0)),
                (
                    "threads",
                    threads_count_by_pkey.get(pkey).copied().unwrap_or(0),
                ),
                ("vmas", vmas_count_by_pkey.get(pkey).copied().unwrap_or(0)),
            ] {
                if cnt == 0 {
                    continue;
                }
                let rec_id = format!("kernel:proc:{pkey}:{sec}");
                let sval = json!({
                    "process_key": pkey,
                    "section": sec,
                    "count": cnt,
                });
                let (off, len, rsha) = details_pack.append_value(&sval)?;
                record_count += 1;
                stmt_rref_sec.execute(params![
                    rec_id,
                    off as i64,
                    len as i64,
                    rsha,
                    format!("/process_sections/{pkey}/{sec}"),
                ])?;
                stmt_psec2.execute(params![pkey, sec, rec_id])?;
            }
        }
    }

    // 12. Runtime outputs: `record_refs`, `blob_refs`, `target_observations`, `code_units`,
    // `code_ranges`, `code_representations`, `runtime_objects`, `goroutines`, `capabilities`, `diagnostics`.
    let mut inserted_records: HashSet<String> = HashSet::new();
    let mut record_input_by_id: HashMap<String, Option<String>> = HashMap::new();
    {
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
        let mut stmt_obs = tx.prepare(
            "INSERT OR IGNORE INTO target_observations(target_id, section, engine, record_id, status)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut stmt_cu = tx.prepare(
            "INSERT OR REPLACE INTO code_units(unit_id, engine, target_id, input_id, module_id, name, kind, record_id, source_file, source_line, dialect)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
        let mut stmt_obj = tx.prepare(
            "INSERT OR REPLACE INTO runtime_objects(
                object_id, engine, target_id, input_id, address, type_name, object_kind, status, record_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut stmt_root = tx.prepare(
            "INSERT OR REPLACE INTO runtime_roots(
                root_id, engine, target_id, input_id, kind, goroutine_address, frame_index,
                slot_address, value_address, func_name, raw_pc, argp, frame_identity, status, record_id,
                root_kind, symbol_name, section_name, target_object_id, type_name, detail_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        )?;
        let mut stmt_rlink = tx.prepare(
            "INSERT OR REPLACE INTO evidence_links(
                link_id, engine, source_id, target_id, relationship, status, record_id, member_name, element_index
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut stmt_go = tx.prepare(
            "INSERT INTO goroutines(
                target_id, goid, g_address, atomicstatus, status_label, waitreason, top_func_name,
                top_pc, stack_lo, stack_hi, frame_count, detail_file, json_pointer
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        let mut stmt_cap = tx.prepare(
            "INSERT OR REPLACE INTO capabilities(engine, feature, target_id, status, record_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut stmt_diag = tx.prepare(
            "INSERT INTO diagnostics(engine_name, severity, code, target_id, address, message, detail_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;

        for msg in &manifest_warnings {
            stmt_diag.execute(params![
                "pipeline",
                "warning",
                "poddump_manifest",
                Option::<String>::None,
                Option::<String>::None,
                msg,
                Option::<String>::None,
            ])?;
        }
        for msg in &p.kernel_report.scan_warnings {
            stmt_diag.execute(params![
                "kernel",
                "warning",
                "kernel_scan_warning",
                Option::<String>::None,
                Option::<String>::None,
                msg,
                Option::<String>::None,
            ])?;
        }

        for rt in p.runtime_results {
            let core_input_id = target_input_ids
                .get(&rt.target_id)
                .filter(|id| inserted_input_ids.contains(id.as_str()))
                .cloned()
                .unwrap_or_else(|| {
                    let cand = format!("core:{}", rt.target_id);
                    if inserted_input_ids.contains(&cand) {
                        cand
                    } else {
                        "lime:primary".to_string()
                    }
                });

            let mut code_records = HashMap::new();
            for rec in &rt.records {
                if !rt.code_units.is_empty() {
                    code_records.insert(rec.record_id.as_str(), rec);
                }
                let (off, len, rsha) = details_pack.append_value(&rec.payload)?;
                record_count += 1;
                let rec_input =
                    if !rec.input_id.is_empty() && inserted_input_ids.contains(&rec.input_id) {
                        Some(rec.input_id.clone())
                    } else if inserted_input_ids.contains(&core_input_id) {
                        Some(core_input_id.clone())
                    } else {
                        None
                    };
                stmt_rref.execute(params![
                    rec.record_id,
                    rec.kind,
                    rt.engine,
                    rec.target_id,
                    rec_input,
                    off as i64,
                    len as i64,
                    rsha,
                    rec.json_pointer,
                ])?;
                inserted_records.insert(rec.record_id.clone());
                record_input_by_id.insert(rec.record_id.clone(), rec_input);
            }

            for b in &rt.blobs {
                if b.data.is_empty() {
                    continue;
                }
                let (boff, blen, bsha) = blob_pack.append_bytes(&b.data)?;
                let b_input = if !b.input_id.is_empty() && inserted_input_ids.contains(&b.input_id)
                {
                    b.input_id.as_str()
                } else {
                    core_input_id.as_str()
                };
                stmt_blob.execute(params![
                    b.blob_id,
                    rt.engine,
                    b_input,
                    b.address_space,
                    b.start_addr.to_be_bytes().as_slice(),
                    b.file_offset.unwrap_or(0) as i64,
                    boff as i64,
                    blen as i64,
                    bsha,
                ])?;
            }

            for obs in &rt.observations {
                if !inserted_records.contains(&obs.record_id) {
                    continue;
                }
                stmt_obs.execute(params![
                    obs.target_id,
                    obs.section,
                    rt.engine,
                    obs.record_id,
                    obs.status,
                ])?;
            }

            for cu in &rt.code_units {
                let rec_ref = inserted_records
                    .contains(&cu.record_id)
                    .then_some(cu.record_id.as_str());
                let cu_input =
                    if !cu.input_id.is_empty() && inserted_input_ids.contains(&cu.input_id) {
                        cu.input_id.as_str()
                    } else {
                        core_input_id.as_str()
                    };
                let fn_meta = code_records
                    .get(cu.record_id.as_str())
                    .and_then(|r| r.payload.get("function"));
                let source_file = fn_meta
                    .and_then(|f| f.get("source_file"))
                    .and_then(|v| v.as_str());
                let source_line = fn_meta
                    .and_then(|f| f.get("source_line"))
                    .and_then(|v| v.as_i64());
                let dialect = fn_meta
                    .and_then(|f| f.get("dialect"))
                    .and_then(|v| v.as_str());
                stmt_cu.execute(params![
                    cu.unit_id,
                    "runtime",
                    cu.target_id,
                    cu_input,
                    cu.module_id,
                    cu.name,
                    cu.kind,
                    rec_ref,
                    source_file,
                    source_line,
                    dialect,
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
            crate::reader::store_function_flows(&tx, rt, &code_records)?;

            for obj in &rt.runtime_objects {
                let record_id = if inserted_records.contains(&obj.object_id) {
                    obj.object_id.clone()
                } else {
                    let synth_id = format!("objrec:{}", obj.object_id);
                    let synth_val = json!({
                        "id": obj.object_id,
                        "kind": obj.object_kind,
                        "type": obj.type_name,
                        "address": obj.address.map(norm_hex),
                        "status": obj.status,
                    });
                    let (off, len, rsha) = details_pack.append_value(&synth_val)?;
                    record_count += 1;
                    stmt_rref.execute(params![
                        synth_id,
                        "runtime_object",
                        rt.engine,
                        obj.target_id,
                        Some(core_input_id.clone()),
                        off as i64,
                        len as i64,
                        rsha,
                        format!("/objects/{}", obj.object_id),
                    ])?;
                    inserted_records.insert(synth_id.clone());
                    synth_id
                };
                let addr_bytes = obj.address.unwrap_or(0).to_be_bytes();
                let obj_input =
                    if !obj.input_id.is_empty() && inserted_input_ids.contains(&obj.input_id) {
                        obj.input_id.as_str()
                    } else {
                        core_input_id.as_str()
                    };
                stmt_obj.execute(params![
                    obj.object_id,
                    rt.engine,
                    obj.target_id,
                    obj_input,
                    addr_bytes.as_slice(),
                    obj.type_name,
                    obj.object_kind,
                    obj.status,
                    record_id,
                ])?;
            }

            for (gi, g) in rt.goroutines.iter().enumerate() {
                stmt_go.execute(params![
                    rt.target_id,
                    g.goid.to_string(),
                    g.g_address,
                    g.atomicstatus,
                    g.status_label,
                    g.waitreason,
                    g.top_func_name,
                    g.top_pc,
                    g.stack_lo,
                    g.stack_hi,
                    g.frame_count,
                    "records/details.jsonl",
                    format!("/goroutines/{}/{gi}", rt.target_id),
                ])?;
            }

            for cap in &rt.capabilities {
                stmt_cap.execute(params![
                    "runtime",
                    cap.feature,
                    cap.target_id,
                    cap.status,
                    Option::<String>::None,
                ])?;
            }

            for root in &rt.runtime_roots {
                let r_rec_id = if inserted_records.contains(&root.root_id) {
                    root.root_id.clone()
                } else {
                    let root_val = json!({
                        "root_id": root.root_id,
                        "kind": root.kind,
                        "root_name": root.root_name,
                        "func_name": root.func_name,
                        "slot_address": norm_hex(root.slot_address),
                        "value_address": root.value_address.map(norm_hex),
                        "target_object_id": root.target_object_id,
                        "status": root.status,
                        "basis": root.basis,
                    });
                    let (off, len, rsha) = details_pack.append_value(&root_val)?;
                    record_count += 1;
                    stmt_rref.execute(params![
                        root.root_id,
                        "runtime_root",
                        rt.engine,
                        root.target_id,
                        Some(core_input_id.clone()),
                        off as i64,
                        len as i64,
                        rsha,
                        format!("/roots/{}", root.root_id),
                    ])?;
                    inserted_records.insert(root.root_id.clone());
                    root.root_id.clone()
                };
                let root_input =
                    if !root.input_id.is_empty() && inserted_input_ids.contains(&root.input_id) {
                        root.input_id.as_str()
                    } else {
                        core_input_id.as_str()
                    };
                let slot_bytes = root.slot_address.to_be_bytes();
                let val_bytes = root.value_address.map(|v| v.to_be_bytes());
                let pc_bytes = root.raw_pc.map(|v| v.to_be_bytes());
                let argp_bytes = root.argp.map(|v| v.to_be_bytes());
                let sym_name = root.root_name.as_deref();
                let sec_name = if root.basis.contains("bss") {
                    Some(".bss")
                } else if root.basis.contains("data") {
                    Some(".data")
                } else if root.kind.contains("stack") {
                    Some("[stack]")
                } else {
                    None
                };
                let obj_ty = root.target_object_id.as_ref().and_then(|oid| {
                    rt.runtime_objects
                        .iter()
                        .find(|o| &o.object_id == oid)
                        .map(|o| o.type_name.as_str())
                });
                let detail_json = serde_json::to_string(root).ok();
                stmt_root.execute(params![
                    root.root_id,
                    rt.engine,
                    root.target_id,
                    root_input,
                    root.kind,
                    root.goroutine_address,
                    root.frame_index,
                    slot_bytes.as_slice(),
                    val_bytes.as_ref().map(|b| b.as_slice()),
                    root.func_name,
                    pc_bytes.as_ref().map(|b| b.as_slice()),
                    argp_bytes.as_ref().map(|b| b.as_slice()),
                    root.frame_identity,
                    root.status,
                    r_rec_id,
                    root.kind,
                    sym_name,
                    sec_name,
                    root.target_object_id,
                    obj_ty,
                    detail_json,
                ])?;
            }

            for link in &rt.runtime_links {
                let l_rec_id = match link.record_id {
                    Some(ref rid) if inserted_records.contains(rid) => rid.clone(),
                    _ => {
                        let synth_id = format!("rlink:{}", link.link_id);
                        if !inserted_records.contains(&synth_id) {
                            let lval = json!({
                                "link_id": link.link_id,
                                "source_id": link.source_id,
                                "dst_id": link.dst_id,
                                "relationship": link.relationship,
                                "member_name": link.member_name,
                                "element_index": link.element_index,
                                "basis": link.basis,
                            });
                            let (off, len, rsha) = details_pack.append_value(&lval)?;
                            record_count += 1;
                            stmt_rref.execute(params![
                                synth_id,
                                "runtime_link",
                                rt.engine,
                                link.target_id,
                                Some(core_input_id.clone()),
                                off as i64,
                                len as i64,
                                rsha,
                                format!("/links/{}", link.link_id),
                            ])?;
                            inserted_records.insert(synth_id.clone());
                        }
                        synth_id
                    }
                };
                stmt_rlink.execute(params![
                    link.link_id,
                    rt.engine,
                    link.source_id,
                    link.dst_id,
                    link.relationship,
                    link.status,
                    l_rec_id,
                    link.member_name,
                    link.element_index,
                ])?;
            }

            for iss in &rt.runtime_issues {
                stmt_diag.execute(params![
                    "runtime",
                    iss.severity,
                    iss.code,
                    iss.target_id,
                    Option::<String>::None,
                    iss.message,
                    Option::<String>::None,
                ])?;
            }

            if let Some(prov) = rt
                .records
                .iter()
                .find(|r| r.kind == "host_daemon_provenance")
            {
                if let Some(pk) = process_key_by_target.get(&rt.target_id) {
                    tx.execute(
                        "INSERT OR REPLACE INTO process_sections(process_key, section, engine, record_id, status)
                         VALUES (?1, 'daemon_runtime', 'runtime', ?2, ?3)",
                        params![pk, prov.record_id, rt.status],
                    )?;
                }
            }
        }
    }

    stage.finish("complete");
    let stage = progress.start("storage", "source observations");
    v12_mem_tx.commit()?;
    crate::evidence::collect_staging(&tx, p, &node_name, &boot_id)?;
    crate::kernel_inventory::save_report_fields(&tx, p.kernel_report)
        .context("read kernel object fields from LiME")?;
    stage.finish("complete");
    let stage = progress.start("storage", "Pod inventory / intra-node relations");
    // 13. Derive Pod Inventory, backfill Pod metadata on live/dead tasks, and detect intra-node relations
    populate_pod_inventory_and_backfill(
        &tx,
        &node_name,
        p.pod_manifests,
        &p.kernel_report.slab.pod_hints,
        &p.kernel_report.processes,
        &p.kernel_report.network.socket_payloads,
    )?;
    backfill_snapshot_pod_ips(&tx, &node_name, snapshot_pod_ips)?;
    derive_intra_node_relations(&tx, &node_name, cap_started_utc.as_deref())?;
    stage.finish("complete");

    // 14. Container drift, runtime handles, session buffers, secret lineage, and cross-layer semantic chains
    let stage = progress.start("storage", "container drift / recovered ELF analysis");
    crate::drift::populate_container_drift_with_targets(
        inputs,
        &tx,
        &node_name,
        p.kernel_report,
        p.pod_targets,
        p.runtime_results,
        &mut details_pack,
        &mut blob_pack,
        &mut record_count,
        &mut inserted_records,
    )?;
    stage.finish("complete");
    crate::evidence::finish_extraction(&tx)?;
    let stage = progress.start("storage", "session handles and buffers");
    crate::cross_layer::populate_handles_and_sessions(
        &tx,
        &node_name,
        p.runtime_results,
        &target_input_ids,
        Some(&p.kernel_report.network),
        &mut details_pack,
        &mut record_count,
        &mut inserted_records,
    )?;
    stage.finish("complete");
    let stage = progress.start("storage", "credentials and API requests");
    record_count += crate::credentials::populate_credentials(&tx, p, inputs)?;
    stage.finish("complete");
    let stage = progress.start("storage", "AEAD recovery");
    crate::cross_layer::populate_symmetric_aead_decryption_with_targets(
        inputs,
        &tx,
        &node_name,
        p,
        Some(&mut blob_pack),
        skip_aead_core_scan,
    )?;
    stage.finish("complete");
    let stage = progress.start("storage", "control socket evidence");
    let control_summary = crate::control_socket::persist_control_trace(
        &tx,
        &p.kernel_report.control_trace,
        &mut details_pack,
        &mut blob_pack,
    )?;
    record_count += control_summary.records;
    stage.finish("complete");
    let stage = progress.start("storage", "isolation evidence");
    record_count += crate::isolation::persist_isolation(
        &tx,
        &p.kernel_report.isolation,
        &p.kernel_report.control_trace,
        &mut details_pack,
    )?;
    stage.finish("complete");
    let stage = progress.start("storage", "cross-layer evidence chains");
    crate::cross_layer::populate_cross_layer_chains_with_runtime(
        &tx,
        &node_name,
        &p.kernel_report.processes,
        Some(&p.kernel_report.network),
        &p.kernel_report.fds,
        Some(&p.kernel_report.control_trace),
        p.runtime_results,
        inputs,
        p.pod_targets,
    )?;
    crate::cross_layer::populate_common_forensic_chains_with_inputs(
        p.out_dir,
        inputs,
        &tx,
        &node_name,
        p.pod_targets,
        p.kernel_report,
    )?;
    crate::pod_discovery::link(&tx, &node_name, &p.kernel_report.boot_id, &det_capture_id)?;
    crate::evidence::correlate(&tx)?;
    stage.finish("complete");
    let stage = progress.start("storage", "flush records / commit database");

    // Flush pack writers and register every artifact in `artifacts`
    let (details_rel, details_sz, details_sha) = details_pack.finish()?;
    let (files_rel, files_sz, files_sha) = files_pack.finish()?;
    let (blob_rel, blob_sz, blob_sha) = blob_pack.finish()?;

    register_artifact(&tx, &details_rel, "records_pack", details_sz, &details_sha)?;
    register_artifact(&tx, &files_rel, "dcache_files_jsonl", files_sz, &files_sha)?;
    register_artifact(&tx, &blob_rel, "blob_pack", blob_sz, &blob_sha)?;
    register_artifact(
        &tx,
        "details/translation.json",
        "translation",
        trans_sz,
        &trans_sha,
    )?;
    register_artifact(&tx, "details/request.json", "request", req_sz, &req_sha)?;
    register_artifact(&tx, "details/context.json", "context", ctx_sz, &ctx_sha)?;
    register_artifact(
        &tx,
        "details/kernel/summary.json",
        "kernel_summary",
        ksum_sz,
        &ksum_sha,
    )?;

    let mut packs = Vec::new();
    let mut evidence_packs = tx.prepare(
        "SELECT path,size_bytes,sha256 FROM artifacts
         WHERE path LIKE 'blobs/%' OR path LIKE '%.jsonl' ORDER BY path",
    )?;
    for pack in evidence_packs.query_map([], |row| {
        Ok(json!({
            "path": row.get::<_, String>(0)?,
            "size_bytes": row.get::<_, u64>(1)?,
            "sha256": row.get::<_, String>(2)?,
        }))
    })? {
        packs.push(pack?);
    }
    drop(evidence_packs);
    let manifest_val = json!({
        "storage_version": 12,
        "evidence_format": 1,
        "packs": packs,
        "record_count": record_count,
    });
    let (m_sz, m_sha) = write_atomic_json(&p.out_dir.join("manifest.json"), &manifest_val)?;
    register_artifact(&tx, "manifest.json", "storage_manifest", m_sz, &m_sha)?;

    let result_val = json!({
        "run_id": p.run_id,
        "status": overall_status,
        "output_dir": published_dir.to_string_lossy(),
        "engines": [
            { "engine_name": "runtime", "status": runtime_status },
            { "engine_name": "kernel", "status": kernel_status },
        ],
        "post_analysis_hash_verified": p.verify_hashes,
        "aead_core_scan": if skip_aead_core_scan { "skipped" } else { "enabled" },
    });
    let (r_sz, r_sha) = write_atomic_json(&p.out_dir.join("details/result.json"), &result_val)?;
    register_artifact(&tx, "details/result.json", "summary", r_sz, &r_sha)?;

    let cri_wire_count: usize = p
        .kernel_report
        .network
        .socket_payloads
        .iter()
        .map(|sp| sp.cri_messages.len())
        .sum();
    let cri_heap_count: usize = p
        .runtime_results
        .iter()
        .flat_map(|r| r.records.iter())
        .filter(|rec| rec.kind == "go_cri_object")
        .count();
    let cri_obs_count = cri_wire_count + cri_heap_count;
    tx.execute(
        "INSERT OR REPLACE INTO storage_state(key, value) VALUES ('cri_index', ?1)",
        [serde_json::to_string(&json!({
            "version": 1,
            "available": cri_obs_count > 0,
            "partial": false,
            "scope": "saved_network_evidence",
            "observation_count": cri_obs_count,
            "wire_message_count": cri_wire_count,
            "heap_object_count": cri_heap_count,
        }))?],
    )?;

    crate::memory_resources::link(&tx, p.pod_targets)?;
    crate::indicators::materialize(&tx)?;
    tx.execute(
        "INSERT INTO storage_state(key,value) VALUES ('function_flow_views_version','1')",
        [],
    )?;
    tx.commit()?;
    crate::reader::materialize_schema_v9_views_at(p.out_dir, &staging_path, &mut conn)?;
    drop(conn);

    let summary = SingleNodeWriteSummary {
        out_dir: p.out_dir.to_path_buf(),
        run_id: p.run_id.to_string(),
        overall_status: overall_status.to_string(),
        node_name,
        boot_id,
        kernel_release,
        capture_policy,
        post_analysis_hash_verified: p.verify_hashes,
        record_count,
        warning_count,
        error_count,
    };

    {
        let ptx = v12_conn.transaction()?;
        crate::result_store::save_packs(&ptx, p.out_dir, "", true)?;
        ptx.commit()?;
    }
    crate::v12_store::seal_staging_into_v12(
        &mut v12_conn,
        &staging_path,
        &node_id,
        &det_capture_id,
        p,
        &summary,
        &attribution_basis,
        &attribution_candidates,
        cap_start,
        cap_end,
    )?;
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(PathBuf::from(format!(
            "{}{}",
            staging_path.display(),
            suffix
        )));
    }
    crate::v12_views::bind(
        &v12_conn,
        &mut crate::reader::DbCapabilities::default(),
        None,
        false,
    )?;
    stage.finish("complete");

    Ok((summary, v12_conn))
}

fn build_kernel_summary_json(
    report: &KernelAnalysisReport,
    node_name: &str,
    boot_id: &str,
) -> Value {
    let thread_activities: Vec<Value> = report
        .thread_activities
        .iter()
        .map(|a| {
            json!({
                "process_key": a.process_key,
                "tid": a.tid,
                "syscall_nr": a.syscall_nr,
                "syscall_name": a.syscall_name,
                "wait_channel": a.wait_channel,
                "vma_path": a.vma_path,
                "vma_perms": a.vma_perms,
                "is_anonymous_exec": a.is_anonymous_exec,
                "target_fd": a.target_fd.or(a.fd_hint),
                "target_file_address": a.target_file_address,
                "kernel_frames": a.kernel_frames,
            })
        })
        .collect();
    json!({
        "node_name": node_name,
        "boot_id": boot_id,
        "kernel_release": report.kernel_release,
        "capture_policy": report.capture_policy,
        "policy_summary": report.policy_summary,
        "root_pgt_physical": norm_hex(report.root_pgt_physical),
        "kaslr_slide": norm_hex(report.kaslr_slide),
        "process_count": report.processes.len(),
        "fd_count": report.fds.len(),
        "vma_count": report.vmas.len(),
        "code_anomaly_count": report.code_anomalies.len(),
        "socket_count": report.network.sockets.len(),
        "conntrack_count": report.network.conntrack.len(),
        "timewait_count": report.network.timewait_sockets.len(),
        "arp_count": report.network.arp_neighbors.len(),
        "dcache_file_count": report.dcache_files.len(),
        "printk_count": report.printk_events.len(),
        "slab_dead_task_count": report.slab.dead_tasks.len(),
        "slab_namespace_count": report.slab.namespaces.len(),
        "vfs_residual_count": report.slab.vfs_residuals.len(),
        "tty_buffer_count": report.tty_buffers.len(),
        "carved_artifact_count": report.carved_artifacts.len(),
        "cri_wire_message_count": report
            .network
            .socket_payloads
            .iter()
            .map(|sp| sp.cri_messages.len())
            .sum::<usize>(),
        "shim_exec_child_count": report.processes.iter().filter(|p| p.is_shim_exec_child).count(),
        "host_mount_exposure_count": report
            .processes
            .iter()
            .map(|p| p.host_mounts.len())
            .sum::<usize>(),
        "thread_activities": thread_activities,
    })
}

/// Generate a fresh UUIDv4-style run identifier without external dependencies.
pub fn new_run_id() -> String {
    let now = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
    let pid = std::process::id() as u64;
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    let d = hasher.finalize();
    format!(
        "{}-{}-{:04x}-{:04x}-{}",
        hex::encode(&d[0..4]),
        hex::encode(&d[4..6]),
        ((u16::from_be_bytes([d[6], d[7]]) & 0x0fff) | 0x4000),
        ((u16::from_be_bytes([d[8], d[9]]) & 0x3fff) | 0x8000),
        hex::encode(&d[10..16]),
    )
}

/// Inspect `DumpCase` metadata to resolve an ISF path from explicit file(s) or a symbols directory.
pub fn resolve_isf_for_kernel(case: &DumpCase, candidates: &[PathBuf]) -> Result<PathBuf> {
    if candidates.len() == 1 && candidates[0].is_file() {
        return Ok(candidates[0].clone());
    }
    let mut files = Vec::new();
    for cand in candidates {
        if cand.is_file() {
            files.push(cand.clone());
        } else if cand.is_dir() {
            for entry in fs::read_dir(cand)? {
                let p = entry?.path();
                if p.is_file() {
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if name.ends_with(".isf.json")
                        || name.ends_with(".isf.json.xz")
                        || name.ends_with(".json")
                    {
                        files.push(p);
                    }
                }
            }
        }
    }
    anyhow::ensure!(
        !files.is_empty(),
        "No ISF files found in provided --isf paths"
    );
    if files.len() == 1 {
        return Ok(files.into_iter().next().unwrap());
    }
    let scanned_banner;
    let banner = if let Some(b) = case.kernel_banner() {
        b
    } else {
        scanned_banner = case.scan_kernel_banner_ascii().unwrap_or_default();
        scanned_banner.as_str()
    };
    let release_token = banner
        .split_whitespace()
        .nth(2)
        .unwrap_or("")
        .to_ascii_lowercase();
    if !release_token.is_empty() {
        if let Some(found) = files.iter().find(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.to_ascii_lowercase().contains(&release_token))
                .unwrap_or(false)
        }) {
            return Ok(found.clone());
        }
    }
    // Fall back to trying banner `linux_banner` + `init_task` symbol address match.
    let cap_syms = case.source_symbols();
    if let (Some(&cap_b), Some(&cap_i)) = (cap_syms.get("linux_banner"), cap_syms.get("init_task"))
    {
        let cap_delta = cap_b.wrapping_sub(cap_i);
        for f in &files {
            if let Ok(isf) = rrudrok_core::isf::Isf::load(f) {
                if let (Some(ib), Some(ii)) = (
                    isf.symbol_addr("linux_banner"),
                    isf.symbol_addr("init_task"),
                ) {
                    if ib.wrapping_sub(ii) == cap_delta {
                        return Ok(f.clone());
                    }
                }
            }
        }
    }
    Ok(files[0].clone())
}
