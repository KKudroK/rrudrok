use super::{memory, records::*, Inputs};
use crate::writer::{self, SingleNodeWriteSummary, WriteParams};
use anyhow::{ensure, Context, Result};
use rrudrok_core::{
    capture::DumpCase,
    control_socket::ControlTrace,
    elf_core::{PodManifestLoaded, PodTarget},
    isf::Isf,
    linux::LinuxKernel,
    paging::PageTable,
    progress::Reporter,
};
use rrudrok_kernel::{network::NetworkScanResult, slab::SlabScanResult, KernelAnalysisReport};
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Serialize, Deserialize)]
pub(super) struct Header {
    pub run_id: String,
    pub node_name: String,
    pub started_at: String,
    pub(super) finished_at: String,
    pub(super) verify_hashes: bool,
    skip_aead_core_scan: bool,
    isf_path: PathBuf,
    pod_core_dirs: Vec<PathBuf>,
    directory: PathBuf,
    image_path: PathBuf,
    ledger_path: PathBuf,
    manifest: Value,
    capture_record: Option<Value>,
    pub(super) manifest_sha256: String,
    image_size: u64,
    ram_ranges: Vec<(u64, u64)>,
    selected_bytes: u64,
    policy_excluded_bytes: u64,
    pub(super) boot_id: String,
    kernel_release: String,
    capture_policy: String,
    kaslr_slide: u64,
    root_pgt_physical: u64,
    relocation: u64,
    banner_physical: u64,
    direct_base: u64,
    vmemmap_base: u64,
}
fn one<T: serde::de::DeserializeOwned>(db: &Connection, family: &str) -> Result<T> {
    let mut items = load(db, family)?;
    ensure!(items.len() == 1, "Expected one {family} record");
    Ok(items.pop().unwrap())
}
pub(super) fn header(db: &Connection) -> Result<Header> {
    let (s, hash): (String, [u8; 32]) = db.query_row(
        "SELECT metadata,digest FROM extraction WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(
        Sha256::digest(s.as_bytes())[..] == hash,
        "Invalid extraction metadata digest"
    );
    Ok(serde_json::from_str(&s)?)
}
fn case(db: &Connection, h: &Header) -> Result<DumpCase> {
    let physical = memory::load_physical(db)?;
    Ok(DumpCase {
        directory: h.directory.clone(),
        image_path: h.image_path.clone(),
        ledger_path: h.ledger_path.clone(),
        manifest: h.manifest.clone(),
        capture_record: h.capture_record.clone(),
        manifest_sha256: h.manifest_sha256.clone(),
        image_size: h.image_size,
        ram_ranges: h.ram_ranges.clone(),
        selected_bytes: h.selected_bytes,
        policy_excluded_bytes: h.policy_excluded_bytes,
        ranges: physical.ranges,
        map: physical.map,
        observed_offsets: Some(physical.offsets),
    })
}

pub(super) fn project(
    db: &Connection,
    h: &Header,
    out: &Path,
    published_dir: &Path,
    progress: &Reporter,
    malicious_images: &[String],
) -> Result<(SingleNodeWriteSummary, Connection)> {
    super::seal::verify(db)?;
    let case = Arc::new(case(db, h)?);
    let isf: Isf = one(db, "isf")?;
    let layer =
        PageTable::from_observations(case.clone(), h.root_pgt_physical, memory::translations(db)?);
    #[allow(clippy::arc_with_non_send_sync)]
    let kernel = Arc::new(LinuxKernel {
        case,
        isf: Arc::new(isf),
        layer,
        relocation: h.relocation,
        root_pgt_physical: h.root_pgt_physical,
        banner_physical: h.banner_physical,
        direct_base: h.direct_base,
        vmemmap_base: h.vmemmap_base,
    });
    let mut network = NetworkScanResult {
        sockets: load(db, "network.sockets")?,
        socket_states: load(db, "network.socket_states")?,
        timewait_sockets: load(db, "network.timewait_sockets")?,
        conntrack: load(db, "network.conntrack")?,
        socket_payloads: load(db, "network.socket_payloads")?,
        arp_neighbors: load(db, "network.arp_neighbors")?,
        ktls_sessions: load(db, "network.ktls_sessions")?,
        residual_tls_skbs: load(db, "network.residual_tls_skbs")?,
    };
    let mut slab = SlabScanResult {
        dead_tasks: load(db, "slab.dead_tasks")?,
        namespaces: load(db, "slab.namespaces")?,
        vfs_residuals: load(db, "slab.vfs_residuals")?,
        pod_hints: load(db, "slab.pod_hints")?,
        residual_tls_skbs: load(db, "slab.residual_tls_skbs")?,
    };
    let mut control_trace = ControlTrace {
        scope: one(db, "control_scope")?,
        connections: load(db, "control_trace.connections")?,
        evidence: load(db, "control_trace.evidence")?,
        calls: load(db, "control_trace.calls")?,
        diagnostics: load(db, "control_trace.diagnostics")?,
    };
    for (i, s) in network.socket_payloads.iter_mut().enumerate() {
        s.raw_bytes = load_bytes(db, "network.socket_payloads", i, 0)?;
    }
    for (i, s) in network.residual_tls_skbs.iter_mut().enumerate() {
        s.raw_bytes = load_bytes(db, "network.residual_tls_skbs", i, 0)?;
    }
    for (i, s) in slab.residual_tls_skbs.iter_mut().enumerate() {
        s.raw_bytes = load_bytes(db, "slab.residual_tls_skbs", i, 0)?;
    }
    for (i, s) in control_trace.evidence.iter_mut().enumerate() {
        for (j, span) in s.spans.iter_mut().enumerate() {
            span.bytes = load_bytes(db, "control_trace.evidence", i, j)?;
        }
    }
    let report = KernelAnalysisReport {
        kernel,
        node_name: h.node_name.clone(),
        boot_id: h.boot_id.clone(),
        kernel_release: h.kernel_release.clone(),
        capture_policy: h.capture_policy.clone(),
        root_pgt_physical: h.root_pgt_physical,
        kaslr_slide: h.kaslr_slide,
        policy_summary: one(db, "policy")?,
        isolation: one(db, "isolation")?,
        network,
        slab,
        control_trace,
        processes: load(db, "processes")?,
        fds: load(db, "fds")?,
        threads: load(db, "threads")?,
        thread_activities: load(db, "thread_activities")?,
        syscall_buffers: load(db, "syscall_buffers")?,
        vmas: load(db, "vmas")?,
        code_anomalies: load(db, "code_anomalies")?,
        dcache_files: load(db, "dcache_files")?,
        printk_events: load(db, "printk_events")?,
        tty_buffers: load(db, "tty_buffers")?,
        carved_artifacts: load(db, "carved_artifacts")?,
        scan_warnings: load(db, "scan_warnings")?,
    };
    let manifests: Vec<PodManifestLoaded> = load(db, "manifest")?;
    let targets: Vec<PodTarget> = load(db, "target")?;
    let runtime: Vec<TargetAnalysisResult> = load(db, "runtime")?;
    let p = WriteParams {
        out_dir: out,
        run_id: &h.run_id,
        kernel_report: &report,
        isf_path: &h.isf_path,
        pod_manifests: &manifests,
        pod_targets: &targets,
        pod_core_dirs: &h.pod_core_dirs,
        runtime_results: &runtime,
        verify_hashes: h.verify_hashes,
        started_at: &h.started_at,
        finished_at: &h.finished_at,
    };
    let cores = RefCell::new(HashMap::new());
    writer::project(
        &p,
        progress,
        h.skip_aead_core_scan,
        Inputs::observations(db, &cores),
        published_dir,
        malicious_images,
        &std::collections::BTreeMap::new(),
    )
    .context("Project stored node observations")
}
