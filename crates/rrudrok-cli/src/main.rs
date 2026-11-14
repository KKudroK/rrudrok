//! Command-line entrypoint for `rrudrok` (`analyze`, `show`, `inspect`, `read-memory`).

mod read_mem;
mod render;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use read_mem::{execute_read_memory, ReadMemoryArgs};
use render::{
    render_artifacts, render_between, render_cases, render_chains, render_cluster_analyze,
    render_code, render_diagnostics, render_drift, render_fds, render_files, render_find,
    render_goroutines, render_memory_reads, render_net, render_nodes, render_objects,
    render_pod_case, render_pods, render_printk, render_process_detail, render_processes,
    render_read_memory, render_save_file, render_secrets, render_sessions, render_single_analyze,
    render_slab, render_summary, render_threads, render_timeline, render_vfs, Colorizer,
};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::load_pod_manifest_detailed;
use rrudrok_storage::{
    analyze_and_write_cluster, analyze_single_node, save_file, AnalysisReader, NodeInputSpec,
    QueryFilter,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "rrudrok",
    version,
    about = "Rust Kubernetes kernel + container runtime memory forensics analyzer"
)]
struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    json: bool,

    #[arg(long, global = true, help = "Suppress informational output")]
    quiet: bool,

    #[arg(
        long,
        global = true,
        default_value = "auto",
        value_parser = ["auto", "always", "never"],
        help = "Terminal color mode"
    )]
    color: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze one node or multiple nodes (>=2 --kernel-dump triggers cluster mode)
    Analyze(AnalyzeCmd),
    /// Inspect stored SQLite analysis outputs (supports Schema v4 and Schema v2)
    Show(ShowCmd),
    /// Inspect a specific record_id, blob_id, file_id, pod, process, or code unit
    Inspect(InspectCmd),
    /// Read physical or virtual memory bytes from LiME kernel dumps or ELF cores
    #[command(name = "read-memory")]
    ReadMemory(ReadMemoryCmd),
}

#[derive(Args)]
struct AnalyzeCmd {
    #[arg(
        long = "kernel-dump",
        required = true,
        help = "KernelDump directory (repeatable for multi-node)"
    )]
    kernel_dumps: Vec<PathBuf>,

    #[arg(
        long = "isf",
        required = true,
        help = "ISF JSON/XZ symbol file or symbols directory"
    )]
    isf: Vec<PathBuf>,

    #[arg(
        long = "pod-manifest",
        help = "PodDump manifest.json path (repeatable)"
    )]
    pod_manifests: Vec<PathBuf>,

    #[arg(
        long = "pod-core-dir",
        help = "Directory searched for PodDump ELF core files (repeatable)"
    )]
    pod_core_dirs: Vec<PathBuf>,

    #[arg(
        long = "daemon-core",
        help = "Explicit containerd/shim ELF core dump path(s) for dead-pod metadata carving (repeatable)"
    )]
    daemon_cores: Vec<PathBuf>,

    #[arg(long = "out", required = true, help = "Output analysis directory")]
    out: PathBuf,

    #[arg(
        long = "verify-hashes",
        help = "Compute and verify SHA-256 hashes of inputs"
    )]
    verify_hashes: bool,

    #[arg(long = "timeout", help = "Soft analysis timeout budget in seconds")]
    timeout: Option<u64>,
}

#[derive(Args)]
struct ShowCmd {
    #[arg(long = "out", global = true, help = "Analysis output directory")]
    out: Option<PathBuf>,

    #[arg(
        long = "limit",
        global = true,
        default_value_t = 50,
        help = "Maximum rows to return"
    )]
    limit: usize,

    #[arg(
        long = "offset",
        global = true,
        default_value_t = 0,
        help = "Row offset"
    )]
    offset: usize,

    #[arg(
        long = "all",
        global = true,
        help = "Return all matching rows without pagination limit"
    )]
    all: bool,

    #[arg(long = "node", global = true, help = "Filter by node name")]
    node: Option<String>,

    #[arg(
        long = "pod",
        global = true,
        help = "Filter by pod UID, name, or namespace"
    )]
    pod: Option<String>,

    #[arg(long = "pid", global = true, help = "Filter by host PID")]
    pid: Option<i64>,

    #[arg(
        long = "target-id",
        global = true,
        help = "Filter by PodDump target_id"
    )]
    target_id: Option<String>,

    #[arg(
        long = "detail",
        global = true,
        help = "Load detailed JSONL record payloads where available"
    )]
    detail: bool,

    #[command(subcommand)]
    view: Option<ShowView>,
}

#[derive(Subcommand)]
enum ShowView {
    /// Run, node, capture window, and evidence count overview
    Summary,
    /// Per-node capture metadata, pod counts, and cross-node isolation status
    Nodes,
    /// Reconstructed Kubernetes pod inventory
    Pods,
    /// Full Section 01-12 forensic case dossier for a single pod (UID, name, or namespace/name)
    Pod {
        selector: String,
        #[arg(
            long = "section",
            value_delimiter = ',',
            help = "Comma-separated case sections to show (01..12 or boundary,slab,tree,tty,runtime,net,vfs,gaps,chains,secrets,sessions,drift)"
        )]
        sections: Vec<String>,
    },
    /// Section 01-12 forensic case dossiers across pods
    Cases {
        #[arg(
            long = "section",
            value_delimiter = ',',
            help = "Comma-separated case sections to show (01..12 or boundary,slab,tree,tty,runtime,net,vfs,gaps,chains,secrets,sessions,drift)"
        )]
        sections: Vec<String>,
    },
    /// Cross-node and intra-node pod communication relations + NO_CROSS_LINK summary
    #[command(visible_alias = "relations")]
    Between,
    /// Cross-layer semantic evidence chains (runtime -> FD -> socket/conntrack -> peer / dead-pod RAM)
    #[command(visible_alias = "chain")]
    Chains { query: Option<String> },
    /// Recovered ServiceAccount JWTs and environment/KV secret lineage across pods and nodes
    #[command(visible_alias = "lineage")]
    Secrets { query: Option<String> },
    /// Plaintext HTTP and wire request/response session buffers with correlation IDs
    Sessions { query: Option<String> },
    /// Post-start container filesystem drift, memfd/unlinked executables, and kernel ELF64 reconstructions
    Drift {
        #[arg(help = "Drift ID, file_id, or VFS path filter (used directly or with --save-to)")]
        selector: Option<String>,
        #[arg(
            long = "file-id",
            help = "Explicit file_id when extracting via --save-to"
        )]
        file_id: Option<String>,
        #[arg(
            long = "save-to",
            help = "Extract cached extents for a drift file into this directory without zero-padding"
        )]
        save_to: Option<PathBuf>,
        #[arg(
            long = "kernel-dump",
            help = "Optional override path to original KernelDump directory"
        )]
        kernel_dump: Option<PathBuf>,
    },
    /// Live and core_only processes (optionally rendered as --tree)
    Processes {
        #[arg(long, help = "Render PPID -> PID hierarchy tree")]
        tree: bool,
    },
    /// Detailed view for one process (PID, process_key, target_id, or comm)
    Process { selector: String },
    /// Kernel sockets, socket queue payloads, TIME_WAIT, conntrack, and ARP neighbors
    Net,
    /// Open file descriptors reconstructed from task fdtable
    Fds { query: Option<String> },
    /// Kernel threads, syscall activities, and captured syscall buffers
    Threads,
    /// Cached dcache files, plus --save-to page-cache extent extraction
    Files {
        #[arg(help = "File ID or VFS path (used directly or with --save-to)")]
        selector: Option<String>,
        #[arg(
            long = "file-id",
            help = "Explicit file_id when extracting via --save-to"
        )]
        file_id: Option<String>,
        #[arg(
            long = "save-to",
            help = "Extract cached extents into this directory without zero-padding"
        )]
        save_to: Option<PathBuf>,
        #[arg(
            long = "kernel-dump",
            help = "Optional override path to original KernelDump directory"
        )]
        kernel_dump: Option<PathBuf>,
    },
    /// Kernel dmesg / printk ringbuffer events
    Printk { query: Option<String> },
    /// SLAB dead task residuals and unreferenced namespaces
    Slab,
    /// VFS / tmpfs / proc residual files
    Vfs,
    /// Go goroutines and unsupported target diagnostics
    Goroutines,
    /// Native / Rust / runtime recovered code units and address ranges
    Code { query: Option<String> },
    /// Runtime heap/async objects recovered from PodDump cores
    Objects { query: Option<String> },
    /// Kernel & capture timeline separated by clock domain (CAPTURE_UTC vs KERN_BOOT_NS)
    Timeline,
    /// Engine warnings, unsupported runtime reasons, and pipeline diagnostics
    Diagnostics,
    /// Registered input files and output artifacts
    Artifacts,
    /// Saved `read-memory` JSON artifacts under details/memory_reads
    #[command(name = "memory-reads", visible_alias = "memory_reads")]
    MemoryReads,
    /// Search across pods, processes, files, code units, and diagnostics
    Find { query: String },
    /// Inspect raw JSONL pack or binary blob record by record_id or blob_id
    #[command(name = "raw-pointer", visible_alias = "raw_pointer")]
    RawPointer { target: String },
}

#[derive(Args)]
struct InspectCmd {
    #[arg(long = "out", required = true, help = "Analysis output directory")]
    out: PathBuf,

    #[arg(help = "Target record_id, blob_id, file_id, pod, PID, unit_id, or object_id")]
    target: String,
}

#[derive(Args)]
struct ReadMemoryCmd {
    #[arg(long = "out", help = "Analysis output directory")]
    out: Option<PathBuf>,

    #[arg(
        long = "input-id",
        help = "Input ID from analysis DB (e.g. lime:primary or core:<target_id>)"
    )]
    input_id: Option<String>,

    #[arg(
        long = "space",
        default_value = "virtual",
        value_parser = ["virtual", "physical"],
        help = "Address space"
    )]
    space: String,

    #[arg(
        long = "address",
        required = true,
        help = "Hex (0x...) or decimal address to read"
    )]
    address: String,

    #[arg(
        long = "size",
        visible_alias = "length",
        default_value_t = 64,
        help = "Byte count to read"
    )]
    size: usize,

    #[arg(
        long = "pgd",
        help = "Explicit page directory physical address for virtual LiME reads"
    )]
    pgd: Option<String>,

    #[arg(long = "pid", help = "Resolve PGD or PodDump core from host PID")]
    pid: Option<i64>,

    #[arg(long = "target-id", help = "Resolve PodDump core from target_id")]
    target_id: Option<String>,

    #[arg(long = "kernel-dump", help = "Direct KernelDump directory override")]
    kernel_dump: Option<PathBuf>,

    #[arg(long = "core-file", help = "Direct ELF core file override")]
    core_file: Option<PathBuf>,

    #[arg(
        long = "save",
        help = "Save read result JSON under --out/details/memory_reads/"
    )]
    save: bool,
}

fn ancestor_match(a: &Path, b: &Path) -> bool {
    let ca = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca.parent()
        .and_then(|pa| {
            cb.parent()
                .and_then(|pb| pa.parent().map(|gpa| (pa, pb, gpa)))
        })
        .map(|(pa, pb, gpa)| {
            pa == pb
                || gpa == pb
                || pb
                    .parent()
                    .map(|gpb| gpb == pa || gpb == gpa)
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn distribute_manifests_to_nodes(cmd: &AnalyzeCmd) -> Vec<NodeInputSpec> {
    let n = cmd.kernel_dumps.len();
    if n == 1 {
        return vec![NodeInputSpec {
            kernel_dump_dir: cmd.kernel_dumps[0].clone(),
            isf_candidates: cmd.isf.clone(),
            pod_manifest_paths: cmd.pod_manifests.clone(),
            pod_core_dirs: cmd.pod_core_dirs.clone(),
            daemon_core_paths: cmd.daemon_cores.clone(),
            verify_hashes: cmd.verify_hashes,
        }];
    }

    let node_meta: Vec<(String, String)> = cmd
        .kernel_dumps
        .iter()
        .map(|kd| {
            DumpCase::open(kd, false)
                .map(|c| {
                    (
                        c.source_node_name().to_ascii_lowercase(),
                        c.source_boot_id().to_ascii_lowercase(),
                    )
                })
                .unwrap_or_default()
        })
        .collect();

    let mut per_node_manifests: Vec<Vec<PathBuf>> = vec![Vec::new(); n];
    for (m_idx, mp) in cmd.pod_manifests.iter().enumerate() {
        let mut matched_idx = None;
        if let Ok(loaded) = load_pod_manifest_detailed(mp, &cmd.pod_core_dirs, false) {
            if let Some(ref bid) = loaded.boot_id {
                let b = bid.to_ascii_lowercase();
                if !b.is_empty() {
                    matched_idx = node_meta.iter().position(|(_, nb)| nb == &b);
                }
            }
            if matched_idx.is_none() {
                if let Some(ref mnode) = loaded.node {
                    let mn = mnode.to_ascii_lowercase();
                    if !mn.is_empty() {
                        matched_idx = node_meta.iter().position(|(nn, _)| nn == &mn);
                    }
                }
            }
        }
        if matched_idx.is_none() {
            matched_idx = cmd
                .kernel_dumps
                .iter()
                .position(|kd| ancestor_match(mp, kd));
        }
        let idx = matched_idx.unwrap_or(if cmd.pod_manifests.len() == n {
            m_idx
        } else {
            0
        });
        per_node_manifests[idx].push(mp.clone());
    }

    let mut per_node_daemons: Vec<Vec<PathBuf>> = vec![Vec::new(); n];
    for dc in &cmd.daemon_cores {
        if let Some(idx) = cmd
            .kernel_dumps
            .iter()
            .position(|kd| ancestor_match(dc, kd))
        {
            per_node_daemons[idx].push(dc.clone());
        } else {
            for slot in &mut per_node_daemons {
                slot.push(dc.clone());
            }
        }
    }

    cmd.kernel_dumps
        .iter()
        .enumerate()
        .map(|(i, kd)| NodeInputSpec {
            kernel_dump_dir: kd.clone(),
            isf_candidates: cmd.isf.clone(),
            pod_manifest_paths: per_node_manifests[i].clone(),
            pod_core_dirs: cmd.pod_core_dirs.clone(),
            daemon_core_paths: per_node_daemons[i].clone(),
            verify_hashes: cmd.verify_hashes,
        })
        .collect()
}

fn handle_analyze(cmd: &AnalyzeCmd, json_out: bool, quiet: bool, col: &Colorizer) -> Result<()> {
    let t0 = Instant::now();
    let specs = distribute_manifests_to_nodes(cmd);
    if specs.len() == 1 {
        let sum = analyze_single_node(&specs[0], &cmd.out, None)?;
        let elapsed_ms = t0.elapsed().as_millis();
        if let Some(budget) = cmd.timeout {
            if t0.elapsed().as_secs() > budget && !quiet && !json_out {
                eprintln!(
                    "warning: analysis exceeded soft --timeout {}s (took {}ms)",
                    budget, elapsed_ms
                );
            }
        }
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "mode": "single_node",
                    "run_id": sum.run_id,
                    "status": sum.overall_status,
                    "node_name": sum.node_name,
                    "boot_id": sum.boot_id,
                    "kernel_release": sum.kernel_release,
                    "capture_policy": sum.capture_policy,
                    "post_analysis_hash_verified": sum.post_analysis_hash_verified,
                    "record_count": sum.record_count,
                    "warning_count": sum.warning_count,
                    "error_count": sum.error_count,
                    "output_dir": sum.out_dir,
                    "elapsed_ms": elapsed_ms,
                }))?
            );
        } else if !quiet {
            render_single_analyze(&sum, elapsed_ms, col);
        }
    } else {
        let sum = analyze_and_write_cluster(&specs, &cmd.out)?;
        let elapsed_ms = t0.elapsed().as_millis();
        if json_out {
            let mut val = serde_json::to_value(&sum)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("elapsed_ms".to_string(), json!(elapsed_ms));
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else if !quiet {
            render_cluster_analyze(&sum, elapsed_ms, col);
        }
    }
    Ok(())
}

fn handle_show(cmd: &ShowCmd, json_out: bool, col: &Colorizer) -> Result<()> {
    let out_dir = cmd
        .out
        .as_ref()
        .context("Missing required --out <DIR> for `show`")?;
    let base_filter = QueryFilter {
        limit: cmd.limit,
        offset: cmd.offset,
        all: cmd.all,
        node: cmd.node.clone(),
        pod: cmd.pod.clone(),
        pid: cmd.pid,
        target_id: cmd.target_id.clone(),
        query: None,
        detail: cmd.detail,
    };

    if let Some(ShowView::Files {
        selector,
        file_id,
        save_to: Some(save_dir),
        kernel_dump,
    }) = &cmd.view
    {
        let fid = file_id
            .as_deref()
            .or(selector.as_deref())
            .context("--save-to requires <FILE_ID_OR_PATH> or --file-id <ID>")?;
        let res = save_file(out_dir, fid, save_dir, kernel_dump.as_deref())?;
        if json_out {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            render_save_file(&res, col);
        }
        return Ok(());
    }

    if let Some(ShowView::Drift {
        selector,
        file_id,
        save_to: Some(save_dir),
        kernel_dump,
    }) = &cmd.view
    {
        let fid = file_id
            .as_deref()
            .or(selector.as_deref())
            .context("--save-to requires <DRIFT_OR_FILE_ID_OR_PATH> or --file-id <ID>")?;
        let reader = AnalysisReader::open(out_dir)?;
        let (target_out_dir, raw_fid) = reader
            .resolve_drift_file_target(fid)
            .unwrap_or_else(|_| (out_dir.to_path_buf(), fid.to_string()));
        let res = save_file(&target_out_dir, &raw_fid, save_dir, kernel_dump.as_deref())?;
        if json_out {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            render_save_file(&res, col);
        }
        return Ok(());
    }

    let reader = AnalysisReader::open(out_dir)?;
    let view = cmd.view.as_ref().unwrap_or(&ShowView::Summary);
    match view {
        ShowView::Summary => {
            let data = reader.summary()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_summary(&data, col);
            }
        }
        ShowView::Nodes => {
            let data = reader.nodes()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_nodes(&data, col);
            }
        }
        ShowView::Pods => {
            let data = reader.pods(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_pods(&data, col);
            }
        }
        ShowView::Pod { selector, sections } => {
            let data = reader.pod_case(selector)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_pod_case(&data, sections, col);
            }
        }
        ShowView::Cases { sections } => {
            let data = reader.cases(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_cases(&data, sections, col);
            }
        }
        ShowView::Between => {
            let data = reader.between(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_between(&data, col);
            }
        }
        ShowView::Chains { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.chains(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_chains(&data, col);
            }
        }
        ShowView::Secrets { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.secrets(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_secrets(&data, col);
            }
        }
        ShowView::Sessions { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.sessions(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_sessions(&data, col);
            }
        }
        ShowView::Drift {
            selector, file_id, ..
        } => {
            let q = file_id.clone().or_else(|| selector.clone());
            let f = QueryFilter {
                query: q,
                ..base_filter
            };
            let data = reader.drift(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_drift(&data, col);
            }
        }
        ShowView::Processes { tree } => {
            let data = reader.processes(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_processes(&data, *tree, col);
            }
        }
        ShowView::Process { selector } => {
            let data = reader.process_detail(selector)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_process_detail(&data, col);
            }
        }
        ShowView::Net => {
            let data = reader.net(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_net(&data, col);
            }
        }
        ShowView::Fds { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.fds(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_fds(&data, col);
            }
        }
        ShowView::Threads => {
            let data = reader.threads(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_threads(&data, col);
            }
        }
        ShowView::Files {
            selector, file_id, ..
        } => {
            let q = file_id.clone().or_else(|| selector.clone());
            let f = QueryFilter {
                query: q,
                ..base_filter
            };
            let data = reader.files(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_files(&data, col);
            }
        }
        ShowView::Printk { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.printk(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_printk(&data, col);
            }
        }
        ShowView::Slab => {
            let data = reader.slab(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_slab(&data, col);
            }
        }
        ShowView::Vfs => {
            let data = reader.vfs(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_vfs(&data, col);
            }
        }
        ShowView::Goroutines => {
            let data = reader.goroutines(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_goroutines(&data, col);
            }
        }
        ShowView::Code { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.code(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_code(&data, col);
            }
        }
        ShowView::Objects { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.objects(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let hidden = if !f.all && f.query.is_none() {
                    reader.count_filtered_boilerplate_objects(&f).unwrap_or(0)
                } else {
                    0
                };
                render_objects(&data, hidden, col);
            }
        }
        ShowView::Timeline => {
            let data = reader.timeline(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_timeline(&data, col);
            }
        }
        ShowView::Diagnostics => {
            let data = reader.diagnostics(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_diagnostics(&data, col);
            }
        }
        ShowView::Artifacts => {
            let data = reader.artifacts()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_artifacts(&data, col);
            }
        }
        ShowView::MemoryReads => {
            let data = reader.memory_reads()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_memory_reads(&data, col);
            }
        }
        ShowView::Find { query } => {
            let data = reader.find(query, &base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_find(&data, col);
            }
        }
        ShowView::RawPointer { target } => {
            let data = reader.raw_pointer(target)?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let col = Colorizer::new(&cli.color);

    match &cli.command {
        Commands::Analyze(cmd) => handle_analyze(cmd, cli.json, cli.quiet, &col),
        Commands::Show(cmd) => handle_show(cmd, cli.json, &col),
        Commands::Inspect(cmd) => {
            let reader = AnalysisReader::open(&cmd.out)?;
            let data = reader.inspect(&cmd.target)?;
            println!("{}", serde_json::to_string_pretty(&data)?);
            Ok(())
        }
        Commands::ReadMemory(cmd) => {
            let res = execute_read_memory(&ReadMemoryArgs {
                out_dir: cmd.out.clone(),
                input_id: cmd.input_id.clone(),
                space: cmd.space.clone(),
                address: cmd.address.clone(),
                size: cmd.size,
                pgd: cmd.pgd.clone(),
                pid: cmd.pid,
                target_id: cmd.target_id.clone(),
                kernel_dump: cmd.kernel_dump.clone(),
                core_file: cmd.core_file.clone(),
                save: cmd.save,
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                render_read_memory(&res, &col);
            }
            Ok(())
        }
    }
}
