//! Command-line entrypoint for `rrudrok` (`init`, `analyze`, `use`, `show`, `read-memory`).

mod analysis_progress;
mod api_render;
mod progress_view;
mod read_mem;
mod render;
mod terminal;
mod workspace;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use read_mem::{execute_read_memory, ReadMemoryArgs};
use render::{
    render_between, render_cases, render_chains, render_cluster_analyze, render_code, render_diff,
    render_drift, render_fds, render_files, render_find, render_net, render_nodes, render_objects,
    render_pod_case, render_pods, render_printk, render_process_detail, render_processes,
    render_read_memory, render_requests, render_save_file, render_secrets, render_sessions,
    render_single_analyze, render_slab, render_summary, render_threads, render_timeline,
    render_vfs, Colorizer,
};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::load_pod_manifest_detailed;
use rrudrok_storage::diff::DiffOptions;
use rrudrok_storage::{
    analyze_and_write_cluster_with_progress, analyze_single_node_with_progress,
    save_file_with_limit, AnalysisReader, NodeInputSpec, QueryFilter,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "rrudrok",
    version,
    about = "Kubernetes memory forensics",
    after_help = "Start: rrudrok init case.json\nAnalyze: rrudrok analyze --case case.json -o result\nBrowse: rrudrok use result && rrudrok show pods"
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

    #[arg(long, global = true, value_parser = clap::value_parser!(u16).range(40..=500), help = "Display width (default: terminal width)")]
    width: Option<u16>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create an editable input bundle (existing files are preserved)
    Init {
        #[arg(default_value = "case.json")]
        path: PathBuf,
    },
    /// Select a result directory for subsequent commands in this directory
    Use { path: PathBuf },
    /// Analyze one node or multiple nodes (>=2 --kernel-dump triggers cluster mode)
    Analyze(AnalyzeCmd),
    /// Inspect stored findings across 3 investigation stages (Schema v7, v6, v5, v4, v2)
    Show(ShowCmd),
    /// Inspect stored evidence by ID (compatibility command)
    #[command(hide = true)]
    Inspect(InspectCmd),
    /// Read physical or virtual memory bytes from LiME kernel dumps or ELF cores
    #[command(name = "read-memory")]
    ReadMemory(ReadMemoryCmd),
}

#[derive(Args)]
struct AnalyzeCmd {
    #[arg(long = "case", conflicts_with_all = ["kernel_dumps", "isf", "pod_manifests", "pod_core_dirs", "daemon_cores"], help = "JSON bundle with explicit node-to-input mapping; paths relative to this file")]
    case_file: Option<PathBuf>,

    #[arg(
        long,
        help = "Validate input structure and node attribution without running analysis"
    )]
    check_inputs: bool,

    #[arg(
        long = "kernel-dump",
        required_unless_present = "case_file",
        help = "KernelDump directory (repeatable for multi-node)"
    )]
    kernel_dumps: Vec<PathBuf>,

    #[arg(
        long = "isf",
        required_unless_present = "case_file",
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
        help = "Host containerd/shim/kubelet ELF core dump path(s) for structured Go runtime analysis and dead-pod carving (repeatable)"
    )]
    daemon_cores: Vec<PathBuf>,

    #[arg(
        long = "out",
        short = 'o',
        default_value = "result",
        help = "New output analysis directory"
    )]
    out: PathBuf,

    #[arg(
        long = "verify-hashes",
        help = "Compute and verify SHA-256 hashes of inputs"
    )]
    verify_hashes: bool,

    #[arg(
        long = "skip-aead-core-scan",
        help = "Skip broad Pod Core ciphertext search while retaining targeted AEAD checks"
    )]
    skip_aead_core_scan: bool,

    #[arg(long = "timeout", help = "Soft analysis timeout budget in seconds")]
    timeout: Option<u64>,

    #[arg(
        long = "control-socket-path",
        help = "Additional exact pathname candidate (repeatable)"
    )]
    control_socket_paths: Vec<String>,
}

#[derive(Args)]
#[command(
    after_help = "Investigation Stages:\n  1. Overview & Diff  : summary, nodes, pods, diff [BASE] [TARGET], pod <POD|--all> [--section]\n  2. Key Findings     : drift [--kind], secrets [--kind|--mismatch-only|--service-account|--token], chains [--kind|--scope],\n                        sessions [--protocol|--source], requests, control-sockets, timeline [--kind]\n  3. Drill-Down       : processes [--tree], process <SEL>, between, net [--protocol|--external-only],\n                        share-host [--kind], files [--save-to], objects [--category], goroutines, code, find <QUERY>\n     Low-Level Kernel : fds, threads, vfs, slab, printk"
)]
struct ShowCmd {
    #[arg(
        long = "out",
        short = 'o',
        global = true,
        help = "Result directory (or use `rrudrok use <DIR>`)"
    )]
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
        help = "Filter by exact PodDump target_id (use --node or a node-qualified ID if ambiguous)"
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

#[derive(Clone, Copy, ValueEnum)]
enum HostKind {
    Sharing,
    Access,
}

#[derive(Subcommand)]
enum ShowView {
    /// Host namespace sharing, task credentials and resource access paths
    ShareHost {
        #[arg(
            long,
            value_enum,
            help = "Select sharing or access results (default: both)"
        )]
        kind: Option<HostKind>,
    },
    /// Runtime control socket peer links, FD holders and recovered CRI calls
    ControlSockets,
    /// Run, node, capture window, and evidence count overview
    Summary,
    /// Per-node capture metadata, pod counts, and cross-node link status
    Nodes,
    /// Reconstructed Kubernetes pod inventory
    Pods,
    /// Compare Pod replicas against cleanest peer baseline or compare two explicit Pods
    Diff {
        /// Optional baseline Pod selector (UID, name, or namespace/name)
        left: Option<String>,
        /// Optional target Pod selector (requires LEFT)
        right: Option<String>,
        #[arg(long, help = "Restrict auto-replica comparison to a namespace")]
        namespace: Option<String>,
    },
    /// Section 01-16 forensic case dossier for a single pod (or pass --all for all pods)
    Pod {
        /// Pod UID, name, or namespace/name (omit when using --all)
        selector: Option<String>,
        #[arg(
            long = "section",
            value_delimiter = ',',
            help = "Comma-separated case sections to show (01..16 or boundary,slab,tree,tty,runtime,net,vfs,gaps,chains,secrets,sessions,drift,control,share-host,host-access,api)"
        )]
        sections: Vec<String>,
    },
    /// Section 01-16 forensic case dossiers across pods
    #[command(hide = true)]
    Cases {
        #[arg(
            long = "section",
            value_delimiter = ',',
            help = "Comma-separated case sections to show (01..16 or boundary,slab,tree,tty,runtime,net,vfs,gaps,chains,secrets,sessions,drift,control,share-host,host-access,api)"
        )]
        sections: Vec<String>,
    },
    /// File/executable memory findings, runtime socket mounts, and identity mismatches
    Drift {
        #[arg(
            long,
            help = "Maximum exported bytes; keep captured chunks that fit, report omitted ranges"
        )]
        max_bytes: Option<u64>,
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
        #[arg(
            long,
            help = "Filter by drift kind (memfd_fileless, modified_exec_vma, host_socket_mount, identity_mismatch, unlinked_artifact, writable_container_artifact)"
        )]
        kind: Option<String>,
    },
    /// Credential lineage with SA request/response relations under --detail
    #[command(visible_alias = "lineage")]
    Secrets {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by secret kind (k8s_sa_jwt, env_secret, runtime_credential)"
        )]
        kind: Option<String>,
        #[arg(
            long = "mismatch-only",
            help = "Show only secrets with holder Pod UID mismatch or cross-Pod spread"
        )]
        mismatch_only: bool,
        #[arg(long, help = "Filter by ServiceAccount claim namespace/name")]
        service_account: Option<String>,
        #[arg(long, help = "Filter by exact shared SA token ID")]
        token: Option<String>,
    },
    /// Cross-layer semantic evidence chains (runtime -> FD -> socket/conntrack -> peer / dead-pod RAM)
    #[command(visible_alias = "chain")]
    Chains {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by chain kind (e.g. cri_exec_chain, conntrack_snat_egress, tls_egress_chain, credential_pod_mismatch, intra_pod_loopback, intra_pod_unix)"
        )]
        kind: Option<String>,
        #[arg(
            long,
            help = "Filter by chain scope (single_node, intra_node, cross_node, cluster)"
        )]
        scope: Option<String>,
    },
    /// Plaintext, decrypted Go TLS / AEAD, and CRI wire session buffers
    Sessions {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by session protocol (http, tls, aead, cri_grpc, http2)"
        )]
        protocol: Option<String>,
        #[arg(
            long,
            help = "Filter by buffer source (e.g. aead_runtime_frame, aead_socket_queue, aead_pipe_buffer, aead_cross_node_frame, go_tls_decrypted_skb, runtime_tls_decrypted_skb, ktls_decrypted_skb, go_http_client, kernel_cri_skb, core_rw_buffer)"
        )]
        source: Option<String>,
    },
    /// Typed runtime requests (Go HTTP/1, HTTP/2, gRPC, Rust h2), goroutine references, kernel sockets and peer Pods
    Requests {
        query: Option<String>,
        #[arg(long, help = "Filter typed requests by protocol (http1, http2, grpc)")]
        protocol: Option<String>,
    },
    /// Chronological kernel/process/SLAB/capture timeline separated by clock domain
    Timeline {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by event kind (sandbox, process, shim_exec, exited, printk, capture, residual)"
        )]
        kind: Option<String>,
    },
    /// Live and kernel-only processes (optionally rendered as --tree)
    Processes {
        #[arg(long, help = "Render PPID -> PID hierarchy tree")]
        tree: bool,
    },
    /// Detailed view for one process (PID, process_key, target_id, or comm)
    Process { selector: String },
    /// Cross-node and intra-node pod communication relations
    #[command(visible_alias = "relations")]
    Between,
    /// Kernel sockets, socket queue payloads, TIME_WAIT, conntrack, and ARP neighbors
    Net {
        #[arg(long, help = "Filter sockets/conntrack by protocol (tcp, udp, unix)")]
        protocol: Option<String>,
        #[arg(
            long = "external-only",
            help = "Show only non-cluster external endpoints"
        )]
        external_only: bool,
    },
    /// Cached dcache files, plus --save-to page-cache extent extraction
    Files {
        #[arg(
            long,
            help = "Maximum exported bytes; keep captured chunks that fit, report omitted ranges"
        )]
        max_bytes: Option<u64>,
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
    /// Runtime heap/async objects recovered from PodDump cores
    Objects {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter runtime objects by category (tls, crypto, net, cri, exec, k8s, db, ssh, io, config, runtime)"
        )]
        category: Option<String>,
    },
    /// Go goroutines and unsupported target boundaries
    Goroutines { query: Option<String> },
    /// Native / Rust / Go recovered code units and address ranges
    Code { query: Option<String> },
    /// Search across pods, processes, files, and code units
    Find { query: String },
    /// Open file descriptors reconstructed from task fdtable
    #[command(hide = true)]
    Fds { query: Option<String> },
    /// Kernel threads, syscall activities, and captured syscall buffers
    #[command(hide = true)]
    Threads,
    /// Kernel dmesg / printk ringbuffer events
    #[command(hide = true)]
    Printk { query: Option<String> },
    /// SLAB dead task residuals and unreferenced namespaces
    #[command(hide = true)]
    Slab,
    /// VFS / tmpfs / proc residual files
    #[command(hide = true)]
    Vfs,
}

#[derive(Args)]
struct InspectCmd {
    #[arg(long = "out", short = 'o', help = "Result directory")]
    out: Option<PathBuf>,

    #[arg(help = "Target record_id, blob_id, file_id, pod, PID, unit_id, or object_id")]
    target: String,
}

#[derive(Args)]
struct ReadMemoryCmd {
    #[arg(long = "out", short = 'o', help = "Result directory")]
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

    #[arg(long = "node", help = "Node name or ID when resolving cluster outputs")]
    node: Option<String>,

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

fn distribute_manifests_to_nodes(cmd: &AnalyzeCmd) -> Result<Vec<NodeInputSpec>> {
    let mut specs: Vec<NodeInputSpec> = cmd
        .kernel_dumps
        .iter()
        .map(|kd| NodeInputSpec {
            kernel_dump_dir: kd.clone(),
            isf_candidates: cmd.isf.clone(),
            pod_core_dirs: cmd.pod_core_dirs.clone(),
            verify_hashes: cmd.verify_hashes,
            ..Default::default()
        })
        .collect();
    if specs.len() == 1 {
        specs[0].pod_manifest_paths = cmd.pod_manifests.clone();
        specs[0].daemon_core_paths = cmd.daemon_cores.clone();
    } else {
        let meta = cmd
            .kernel_dumps
            .iter()
            .map(|p| {
                DumpCase::open(p, false).map(|c| {
                    (
                        c.source_node_name().to_owned(),
                        c.source_boot_id().to_owned(),
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for path in &cmd.pod_manifests {
            let pod = load_pod_manifest_detailed(path, &cmd.pod_core_dirs, false)?;
            let candidates = meta
                .iter()
                .enumerate()
                .filter(|(_, (name, boot))| {
                    let known_boot = pod.boot_id.as_deref().filter(|s| !s.is_empty());
                    let known_node = pod.node.as_deref().filter(|s| !s.is_empty());
                    (known_boot.is_some() || known_node.is_some())
                        && known_boot.is_none_or(|s| s.eq_ignore_ascii_case(boot))
                        && known_node.is_none_or(|s| s.eq_ignore_ascii_case(name))
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                candidates.len() == 1,
                "Cannot uniquely assign PodDump {}; use --case with explicit node inputs",
                path.display()
            );
            specs[candidates[0]].pod_manifest_paths.push(path.clone());
        }
        for path in &cmd.daemon_cores {
            let matches = cmd
                .kernel_dumps
                .iter()
                .enumerate()
                .filter(|(_, kd)| ancestor_match(path, kd))
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                matches.len() == 1,
                "Cannot uniquely assign daemon core {}; use --case",
                path.display()
            );
            specs[matches[0]].daemon_core_paths.push(path.clone());
        }
    }
    workspace::validate_specs(&specs)?;
    Ok(specs)
}

fn handle_analyze(cmd: &AnalyzeCmd, json_out: bool, quiet: bool, col: &Colorizer) -> Result<()> {
    let t0 = Instant::now();
    let mut progress = analysis_progress::AnalysisProgress::new(
        !quiet && !json_out && !cmd.check_inputs,
        t0,
        col.enabled(),
    );
    let stage = progress
        .reporter
        .start("input", "validate inputs / node and boot identity");
    let (cluster, mut specs) = if let Some(path) = &cmd.case_file {
        let (name, specs) = workspace::load_case(path, cmd.verify_hashes)?;
        (Some(name), specs)
    } else {
        (None, distribute_manifests_to_nodes(cmd)?)
    };
    for spec in &mut specs {
        spec.skip_aead_core_scan = cmd.skip_aead_core_scan;
        spec.control_socket_options
            .endpoint_rules
            .extend(cmd.control_socket_paths.iter().cloned());
    }
    if !cmd.check_inputs {
        progress.configure(&specs, cmd.verify_hashes)?;
    }
    stage.finish("complete");
    if cmd.check_inputs {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "input_structure_valid", "cluster": cluster,
                    "nodes": specs.len(), "payload_hash_verified": false,
                    "pod_manifests": specs.iter().map(|s| s.pod_manifest_paths.len()).sum::<usize>()
                }))?
            );
        } else if !quiet {
            println!(
                "INPUTS  {} nodes  {} PodDump manifests  structure valid",
                specs.len(),
                specs
                    .iter()
                    .map(|s| s.pod_manifest_paths.len())
                    .sum::<usize>()
            );
        }
        return Ok(());
    }
    anyhow::ensure!(
        !cmd.out.exists(),
        "Output already exists: {}; choose a new -o directory",
        cmd.out.display()
    );
    let outcome = (|| -> Result<()> {
        if specs.len() == 1 {
            let sum =
                analyze_single_node_with_progress(&specs[0], &cmd.out, None, &progress.reporter)?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            workspace::save_case_scope(&cmd.out, cluster.as_deref(), &specs)?;
            finalizing.finish("complete");
            progress.save(&cmd.out, cmd.verify_hashes, "finished")?;
            progress.finish();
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
            let sum =
                analyze_and_write_cluster_with_progress(&specs, &cmd.out, &progress.reporter)?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            workspace::save_case_scope(&cmd.out, cluster.as_deref(), &specs)?;
            finalizing.finish("complete");
            progress.save(&cmd.out, cmd.verify_hashes, "finished")?;
            progress.finish();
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
    })();
    let saved = progress.save(
        &cmd.out,
        cmd.verify_hashes,
        if outcome.is_ok() {
            "finished"
        } else {
            "failed"
        },
    );
    progress.finish();
    outcome?;
    saved?;
    Ok(())
}

fn handle_show(cmd: &ShowCmd, json_out: bool, col: &Colorizer) -> Result<()> {
    let resolved_out = workspace::resolve_output(cmd.out.as_deref())?;
    let out_dir = &resolved_out;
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
        ..Default::default()
    };

    if let Some(ShowView::Files {
        max_bytes,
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
        let res = save_file_with_limit(
            out_dir,
            fid,
            save_dir,
            kernel_dump.as_deref(),
            max_bytes.unwrap_or(u64::MAX),
        )?;
        if json_out {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            render_save_file(&res, col);
        }
        return Ok(());
    }

    if let Some(ShowView::Drift {
        max_bytes,
        selector,
        file_id,
        save_to: Some(save_dir),
        kernel_dump,
        ..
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
        let res = save_file_with_limit(
            &target_out_dir,
            &raw_fid,
            save_dir,
            kernel_dump.as_deref(),
            max_bytes.unwrap_or(u64::MAX),
        )?;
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
        ShowView::ShareHost {
            kind: Some(HostKind::Sharing),
        } => {
            let data = reader.isolation(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_share_host(&data, col);
            }
        }
        ShowView::ShareHost {
            kind: Some(HostKind::Access),
        } => {
            let data = reader.host_access(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_host_access(&data, col);
            }
        }
        ShowView::ShareHost { kind: None } => {
            let sharing = reader.isolation(&base_filter)?;
            let access = reader.host_access(&base_filter)?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"sharing": sharing, "access": access}))?
                );
            } else {
                render::render_share_host(&sharing, col);
                println!();
                render::render_host_access(&access, col);
            }
        }
        ShowView::ControlSockets => {
            let data = reader.control_sockets(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_control_sockets(&data, col);
            }
        }
        ShowView::Summary => {
            let data = reader.summary()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let diags = reader
                    .diagnostics(&QueryFilter {
                        all: true,
                        ..Default::default()
                    })
                    .unwrap_or_default();
                render_summary(&data, &diags, col);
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
            if let Some(sel) = selector {
                let data = reader.pod_case(sel)?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&data)?);
                } else {
                    render_pod_case(&data, sections, col);
                }
            } else if cmd.all || cmd.pod.is_some() {
                let data = reader.cases(&base_filter)?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&data)?);
                } else {
                    render_cases(&data, sections, col);
                }
            } else {
                anyhow::bail!(
                    "Specify a pod selector (`rrudrok show pod <POD>`) or pass `--all` to inspect all pod dossiers"
                );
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
        ShowView::Chains { query, kind, scope } => {
            let f = QueryFilter {
                query: query.clone(),
                kind: kind.clone(),
                scope: scope.clone(),
                ..base_filter
            };
            let data = reader.chains(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_chains(&data, col);
            }
        }
        ShowView::Diff {
            left,
            right,
            namespace,
        } => {
            let opts = DiffOptions {
                left: left.clone(),
                right: right.clone(),
                namespace: namespace.clone(),
                node: cmd.node.clone(),
            };
            let data = reader.diff(&opts)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_diff(&data, col);
            }
        }
        ShowView::Secrets {
            query,
            kind,
            mismatch_only,
            service_account,
            token,
        } => {
            let f = QueryFilter {
                query: query.clone(),
                kind: kind.clone(),
                mismatch_only: *mismatch_only,
                service_account: service_account.clone(),
                token: token.clone(),
                ..base_filter
            };
            let data = reader.secrets(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_secrets(&data, col);
            }
        }
        ShowView::Requests { query, protocol } => {
            let f = QueryFilter {
                query: query.clone(),
                protocol: protocol.clone(),
                ..base_filter
            };
            let data = reader.requests(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_requests(&data, col);
            }
        }
        ShowView::Sessions {
            query,
            protocol,
            source,
        } => {
            let f = QueryFilter {
                query: query.clone(),
                protocol: protocol.clone(),
                source: source.clone(),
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
            selector,
            file_id,
            kind,
            ..
        } => {
            let q = file_id.clone().or_else(|| selector.clone());
            let f = QueryFilter {
                query: q,
                kind: kind.clone(),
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
        ShowView::Net {
            protocol,
            external_only,
        } => {
            let f = QueryFilter {
                protocol: protocol.clone(),
                external_only: *external_only,
                ..base_filter
            };
            let data = reader.net(&f)?;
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
        ShowView::Goroutines { query } => {
            let f = QueryFilter {
                query: query.clone(),
                ..base_filter
            };
            let data = reader.goroutines(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_goroutines_with_query(&data, query.as_deref(), col);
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
        ShowView::Objects { query, category } => {
            let f = QueryFilter {
                query: query.clone(),
                category: category.clone(),
                ..base_filter
            };
            let data = reader.objects(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let hidden = if !f.all && f.query.is_none() && f.category.is_none() {
                    reader.count_filtered_boilerplate_objects(&f).unwrap_or(0)
                } else {
                    0
                };
                render_objects(&data, hidden, col);
            }
        }
        ShowView::Timeline { query, kind } => {
            let data = reader.timeline(&QueryFilter {
                query: query.clone(),
                kind: kind.clone(),
                ..base_filter
            })?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_timeline(&data, col);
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
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    terminal::configure(cli.width);
    let mut col = Colorizer::new(&cli.color);
    if let Commands::Show(cmd) = &cli.command {
        col.detail = cmd.detail;
    }

    match &cli.command {
        Commands::Init { path } => {
            workspace::init_case(path)?;
            if !cli.quiet {
                println!("{}", serde_json::to_string(&json!({"case": path}))?);
            }
            Ok(())
        }
        Commands::Use { path } => {
            let out = workspace::select_output(path)?;
            if !cli.quiet {
                println!("{}", serde_json::to_string(&json!({"out": out}))?);
            }
            Ok(())
        }
        Commands::Analyze(cmd) => handle_analyze(cmd, cli.json, cli.quiet, &col),
        Commands::Show(cmd) => handle_show(cmd, cli.json, &col),
        Commands::Inspect(cmd) => {
            let out = workspace::resolve_output(cmd.out.as_deref())?;
            let reader = AnalysisReader::open(&out)?;
            let data = reader.inspect(&cmd.target)?;
            if !cli.json && cmd.target.starts_with("api:") {
                api_render::inspect(&data, &col);
            } else if !cli.json
                && (cmd.target.starts_with("isolation:") || cmd.target.starts_with("host-access:"))
            {
                render::render_isolation_inspect(&data, &col);
            } else if !cli.json
                && data
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a[0].get("unit_id").is_some())
            {
                render::render_code_inspect(&data, &col);
            } else {
                println!("{}", serde_json::to_string_pretty(&data)?);
            }
            Ok(())
        }
        Commands::ReadMemory(cmd) => {
            let res = execute_read_memory(&ReadMemoryArgs {
                out_dir: if cmd.core_file.is_some() || cmd.kernel_dump.is_some() {
                    cmd.out.clone()
                } else {
                    Some(workspace::resolve_output(cmd.out.as_deref())?)
                },
                node: cmd.node.clone(),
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
