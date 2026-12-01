//! Command-line entrypoint for `rrudrok` (`init`, `use`, `analyze`, `show`).

mod analysis_progress;
mod api_render;
mod attack_evidence;
mod attack_report;
mod attack_server;
mod flow_show;
mod memory_show;
mod pod_show;
mod progress_view;
mod render;
mod terminal;
mod workspace;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use render::{
    render_between, render_chains, render_cluster_analyze, render_diff, render_drift, render_nodes,
    render_pods, render_requests, render_save_file, render_secrets, render_sessions,
    render_single_analyze, render_summary, render_timeline, Colorizer,
};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::load_pod_manifest_detailed;
use rrudrok_storage::diff::DiffOptions;
use rrudrok_storage::{
    analyze_cluster_with_indicators, analyze_single_node_with_indicators, save_file_with_limit,
    AnalysisReader, NodeInputSpec, QueryFilter,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "rrudrok",
    version,
    about = "Kubernetes memory forensics",
    after_help = "Start: rrudrok init case.json\nAnalyze: rrudrok analyze --case case.json -o result\nBrowse: rrudrok use result && rrudrok show summary"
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
    /// Recalculate a result from sealed node observation databases
    Replay {
        #[arg(
            long = "observations",
            required = true,
            help = "Legacy sealed database from an older rrudrok release (repeatable)"
        )]
        observations: Vec<PathBuf>,
        /// Legacy analyze option. New catalogs omit ATT&CK evaluation.
        #[arg(long, hide = true, value_name="SHA256_DIGEST", value_parser=parse_image_digest)]
        malicious_image: Vec<String>,

        #[arg(
            long,
            short = 'o',
            help = "Output directory for recalculated analysis.db and details"
        )]
        out: PathBuf,
    },
    /// Read saved Kubernetes findings and memory evidence (Schema v12..v2)
    Show(ShowCmd),
}

#[derive(Args)]
struct AnalyzeCmd {
    /// Legacy analyze option. New catalogs omit ATT&CK evaluation.
    #[arg(long, hide = true, value_name="SHA256_DIGEST", value_parser=parse_image_digest)]
    malicious_image: Vec<String>,

    #[arg(long = "case", conflicts_with_all = ["kernel_dumps", "isf", "pod_manifests", "pod_core_dirs", "container_core_manifests", "daemon_cores"], help = "JSON bundle with explicit node-to-input mapping; paths relative to this file")]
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
        long = "container-core-manifest",
        help = "Manifest for Core files captured from a container outside PodDump (repeatable)"
    )]
    container_core_manifests: Vec<PathBuf>,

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
    after_help = "Investigation Stages:\n  1. Cluster & Pod Overview : summary, nodes, pods, containers, diff [BASE] [TARGET], pod <POD|--all> [--section],\n                              memory [--input ID] [--threads|--resources|--gaps], memory --pod <POD> <QUERY>, structure <TYPE> <HEX_ADDR> [--field NAME]\n  2. K8s Control & Isolation: secrets [--kind|--mismatch-only|--service-account|--token],\n                              account-chains [--service-account], control-sockets, share-host [--kind]\n  3. Cross-Layer Evidence   : between, chains [--kind|--scope], image-flows, requests [--protocol],\n                              sessions [--protocol|--source], drift [--kind|--save-to], timeline [--kind],\n                              attack [--technique ID] [--chains] [--matrix PATH.html]\n  4. Program Flow           : flow [FUNCTION] [--detail]"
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
        help = "Maximum rows per list (default: 8 in text, 50 in JSON)"
    )]
    limit: Option<std::num::NonZeroUsize>,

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
        help = "Filter by exact Core target_id (use --node or a node-qualified ID if ambiguous)"
    )]
    target_id: Option<String>,

    #[arg(
        long = "detail",
        global = true,
        help = "Load stored evidence details where available"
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
    /// Read retained fields of one kernel structure and their original LiME offsets
    Structure {
        type_name: String,
        address: String,
        #[arg(long)]
        field: Option<String>,
    },
    /// Run, node, capture window, and Kubernetes evidence count overview
    Summary,
    /// Per-node capture metadata, pod counts, and cross-node link status
    Nodes,
    /// Processes analyzed from separately captured non-Pod container Cores
    Containers,
    /// Cross-account Kubernetes request and memory-reference candidates with explicit gaps
    AccountChains {
        #[arg(long, help = "Filter by new ServiceAccount claim namespace/name")]
        service_account: Option<String>,
    },
    /// Image identity, workload memory, and HTTP POST evidence with explicit gaps
    ImageFlows,
    /// Reconstructed Kubernetes pod inventory
    Pods {
        /// Show controller definitions recovered from memory, including ones with no Pod link
        #[arg(long)]
        controllers: bool,
    },
    /// Compare Pod replicas against cleanest peer baseline or compare two explicit Pods
    Diff {
        /// Optional baseline Pod selector (UID, name, or namespace/name)
        left: Option<String>,
        /// Optional target Pod selector (requires LEFT)
        right: Option<String>,
        #[arg(long, help = "Restrict auto-replica comparison to a namespace")]
        namespace: Option<String>,
    },
    /// Section 01-10 Kubernetes forensic dossier for a single pod (or pass --all for all pods)
    Pod {
        /// Pod UID, name, or namespace/name (omit when using --all)
        selector: Option<String>,
        #[arg(
            long = "section",
            value_parser = pod_show::parse_section,
            value_delimiter = ',',
            help = "Comma-separated case sections to show (01..10 or boundary,containers,between,chains,secrets,sessions,drift,control,share-host,gaps)"
        )]
        sections: Vec<String>,
    },
    /// Inspect saved memory inputs, regions, bytes, fields and Core notes, or find Pod runtime objects
    Memory(memory_show::MemoryArgs),
    /// Read saved calls, conditions, and repeat paths for recovered functions
    #[command(
        after_help = "Examples:\n  rrudrok show flow main.handle --pod api --calls-only\n  rrudrok show flow main.handle --pod api --callee os.\n  rrudrok show flow 0x401000 --pid 32 --detail --json"
    )]
    Flow {
        /// Function name, function ID, or hexadecimal address
        function: Option<String>,
        /// Filter by code language
        #[arg(long, value_enum)]
        language: Option<flow_show::Language>,
        /// Follow recovered calls in this process up to the given depth (maximum 6)
        #[arg(long, requires = "function", value_parser = flow_show::parse_depth)]
        depth: Option<usize>,
        /// Include the saved instruction listing or pseudocode for the selected function
        #[arg(long, value_enum, requires = "function")]
        representation: Option<flow_show::Representation>,
        /// Match a resolved callee name by substring (repeatable)
        #[arg(
            long,
            requires = "function",
            value_name = "NAME",
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        callee: Vec<String>,
        /// List calls and their inputs in code order. Use --detail for addresses and paths.
        #[arg(long, conflicts_with = "detail")]
        calls_only: bool,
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
    /// Runtime control socket peer links, FD holders and recovered CRI calls
    ControlSockets,
    /// Host namespace sharing, task credentials and resource access paths
    ShareHost {
        #[arg(
            long,
            value_enum,
            help = "Select sharing or access results (default: both)"
        )]
        kind: Option<HostKind>,
    },
    /// Cross-node and intra-node pod communication relations
    #[command(visible_alias = "relations")]
    Between,
    /// Read a legacy catalog with saved MITRE ATT&CK findings and evidence
    Attack {
        #[arg(
            long,
            help = "Select a Containers Matrix technique ID or host cron (T1053.003)"
        )]
        technique: Option<String>,
        /// Confirmed malicious OCI manifest digest from an independent investigation (repeatable)
        #[arg(long, value_name = "SHA256_DIGEST")]
        malicious_image: Vec<String>,
        /// Show connected multi-stage behavior chains derived from observed mappings
        #[arg(long, conflicts_with_all = ["technique", "matrix"])]
        chains: bool,
        /// Write a standalone Containers Matrix HTML report with all evidence in the selected scope
        #[arg(long,value_name="NEW_HTML_FILE",conflicts_with_all=["technique","chains","json","limit","offset","serve"])]
        matrix: Option<PathBuf>,
        /// Serve an interactive read-only Containers Matrix web dashboard on loopback (default 127.0.0.1:8787)
        #[arg(long, value_name = "BIND_ADDR", num_args = 0..=1, default_missing_value = "127.0.0.1:8787", conflicts_with_all = ["technique", "chains", "json", "limit", "offset", "matrix"])]
        serve: Option<String>,
        /// Render pre-exported attack.json and chains.json from the output directory (requires --matrix or --serve)
        #[arg(long)]
        from_saved: bool,
        /// Independently trusted SHA-256 of attack.json and chains.json bytes, in that order (for archives without the original evidence pack)
        #[arg(
            long,
            requires = "from_saved",
            value_delimiter = ',',
            value_name = "ATTACK_HASH,CHAINS_HASH"
        )]
        saved_digests: Vec<String>,
    },
    /// Cross-layer semantic evidence chains (runtime -> FD -> socket/conntrack -> peer / dead-pod RAM)
    #[command(visible_alias = "chain")]
    Chains {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by chain kind (e.g. cri_exec_chain, conntrack_snat_egress, tls_egress_chain, credential_pod_mismatch, privilege_escalation_chain, parent_child_credential_snapshot, host_service_chain, host_cron_chain, k8s_controller_chain, runtime_image_match, host_image_build_chain, rbac_binding_chain, audited_file_change, authorized_key_present, k8s_api_change)"
        )]
        kind: Option<String>,
        #[arg(
            long,
            help = "Filter by chain scope (single_node, intra_node, cross_node, cluster)"
        )]
        scope: Option<String>,
    },
    /// Typed runtime requests (Go HTTP/1, HTTP/2, gRPC, Rust h2), goroutine references, kernel sockets and peer Pods
    Requests {
        query: Option<String>,
        #[arg(long, help = "Filter typed requests by protocol (http1, http2, grpc)")]
        protocol: Option<String>,
    },
    /// Plaintext, decrypted Go TLS / AEAD, and CRI wire session buffers
    Sessions {
        query: Option<String>,
        #[arg(
            long,
            help = "Filter by session protocol (http, json, tls, aead, cri_grpc, http2)"
        )]
        protocol: Option<String>,
        #[arg(
            long,
            help = "Filter by buffer source (e.g. aead_runtime_frame, aead_socket_queue, aead_pipe_buffer, aead_cross_node_frame, go_tls_decrypted_skb, runtime_tls_decrypted_skb, ktls_decrypted_skb, go_http_client, kernel_cri_skb, core_rw_buffer)"
        )]
        source: Option<String>,
    },
    /// File/executable memory findings, runtime socket mounts, identity mismatches, and file recovery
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
            help = "Deprecated: supply the kernel dump to analyze; export reads the saved bytes"
        )]
        kernel_dump: Option<PathBuf>,
        #[arg(
            long,
            help = "Filter by drift kind (memfd_fileless, modified_exec_vma, host_socket_mount, identity_mismatch, unlinked_artifact, writable_container_artifact, host_persistence_config, host_build_artifact, oci_image_document, temporary_archive)"
        )]
        kind: Option<String>,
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
        specs[0].container_core_manifests = cmd.container_core_manifests.clone();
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
        for path in &cmd.container_core_manifests {
            let (manifest, _) = rrudrok_core::elf_core::load_container_core_manifest(path, false)?;
            let candidates = meta
                .iter()
                .enumerate()
                .filter(|(_, (name, boot))| {
                    manifest.node.eq_ignore_ascii_case(name)
                        && manifest.boot_id.eq_ignore_ascii_case(boot)
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                candidates.len() == 1,
                "Cannot uniquely assign container Core {}; use --case",
                path.display()
            );
            specs[candidates[0]]
                .container_core_manifests
                .push(path.clone());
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

fn parse_image_digest(value: &str) -> std::result::Result<String, String> {
    rrudrok_storage::attack::validate_image_digest(value)
        .map(str::to_owned)
        .ok_or_else(|| "Expected sha256: followed by 64 lowercase hexadecimal digits".to_owned())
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
    let (case, mut specs) = if let Some(path) = &cmd.case_file {
        let (case, specs) = workspace::load_case(path, cmd.verify_hashes)?;
        (Some(case), specs)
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
                    "status": "input_structure_valid", "cluster": case.as_ref().map(|case| &case.cluster),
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
    let scope = workspace::case_scope(case.as_ref(), &specs)?;
    let outcome = (|| -> Result<()> {
        if specs.len() == 1 {
            let sum = analyze_single_node_with_indicators(
                &specs[0],
                &cmd.out,
                None,
                &progress.reporter,
                &cmd.malicious_image,
            )?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            std::fs::write(cmd.out.join("case_scope.json"), &scope)?;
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
            let sum = analyze_cluster_with_indicators(
                &specs,
                &cmd.out,
                &progress.reporter,
                &cmd.malicious_image,
            )?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            std::fs::write(cmd.out.join("case_scope.json"), &scope)?;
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

fn read_list_page<T>(
    filter: &QueryFilter,
    json_out: bool,
    read: impl FnOnce(&QueryFilter) -> Result<Vec<T>>,
) -> Result<Vec<T>> {
    if json_out {
        return read(filter);
    }
    let limit = filter.effective_limit();
    let mut data = read(&QueryFilter {
        limit: limit.saturating_add(1),
        ..filter.clone()
    })?;
    let has_more = data.len() > limit;
    data.truncate(limit);
    let matches = if data.len() == 1 { "match" } else { "matches" };
    println!(
        "Showing {} {matches} (offset {})",
        data.len(),
        filter.offset
    );
    if has_more {
        println!(
            "Next: --offset {}   |   All matches: --all",
            filter.offset.saturating_add(limit)
        );
    }
    Ok(data)
}

fn handle_show(cmd: &ShowCmd, json_out: bool, col: &Colorizer) -> Result<()> {
    let resolved_out = workspace::resolve_output(cmd.out.as_deref())?;
    let out_dir = &resolved_out;
    let base_filter = QueryFilter {
        limit: cmd
            .limit
            .map(Into::into)
            .unwrap_or(if json_out { 50 } else { 8 }),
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

    if let Some(ShowView::Drift {
        max_bytes,
        selector,
        file_id,
        save_to: Some(save_dir),
        kernel_dump,
        ..
    }) = &cmd.view
    {
        anyhow::ensure!(cmd.target_id.is_none() && cmd.pid.is_none() && cmd.node.is_none() && cmd.pod.is_none(), "File export requires an exact file selection. Scope filters are supported in the drift listing.");
        let fid = file_id
            .as_deref()
            .or(selector.as_deref())
            .context("--save-to requires <DRIFT_OR_FILE_ID_OR_PATH> or --file-id <ID>")?;
        let reader = AnalysisReader::open(out_dir)?;
        anyhow::ensure!(reader.caps.has_table("cached_file_extents") && kernel_dump.is_none(), "File export reads retained bytes from analysis.db. Run analyze with the kernel dump in a new output directory.");
        let (target_out_dir, raw_fid) = reader.resolve_export_target(fid, file_id.is_some())?;
        if let Some((node, _)) = raw_fid.split_once(':') {
            if reader.caps.has_table("node_reader_tables") {
                let legacy:bool=reader.conn.query_row("SELECT EXISTS(SELECT 1 FROM node_reader_tables WHERE node_id=? AND source_schema_version<10)",[node],|r|r.get(0))?;
                anyhow::ensure!(
                    !legacy,
                    "No stored extents for this node. Run analyze in a new output directory."
                );
            }
        }
        let res = save_file_with_limit(
            &target_out_dir,
            &raw_fid,
            save_dir,
            None,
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
    let required = match view {
        ShowView::Diff { .. } => Some("pod_comparisons"),
        ShowView::Memory(args) if args.query.is_some() => Some("pod_dossiers"),
        ShowView::Pod { .. } => Some("pod_dossiers"),
        ShowView::Timeline { .. } => Some("timeline_events"),
        ShowView::AccountChains { .. } => Some("service_account_chains"),
        ShowView::ImageFlows => Some("workload_image_flows"),
        _ => None,
    };
    if let Some(table) = required {
        anyhow::ensure!(
            reader.caps.has_table(table),
            "This result has no saved {table}. Run analyze in a new output directory."
        );
    }
    anyhow::ensure!(cmd.target_id.is_none() || !matches!(view,ShowView::Summary | ShowView::Nodes | ShowView::Diff{..} | ShowView::Between | ShowView::Timeline{..}), "This view has no process-target attribution. Use show pods, chains, drift, sessions or requests with --target-id.");
    match view {
        ShowView::Flow {
            function,
            language,
            depth,
            representation,
            callee,
            calls_only,
        } => {
            let filter = QueryFilter {
                query: function.clone(),
                kind: language
                    .map(flow_show::Language::storage_name)
                    .map(str::to_owned),
                ..base_filter
            };
            let data = read_list_page(&filter, json_out, |query| reader.function_flows(query))?;
            flow_show::display(
                &reader,
                data,
                flow_show::DisplayOptions {
                    selected: function.is_some(),
                    detail: cmd.detail,
                    json: json_out,
                    depth: depth.unwrap_or_default(),
                    representation: *representation,
                    callee,
                    calls_only: *calls_only,
                },
            )?;
        }
        ShowView::Structure {
            type_name,
            address,
            field,
        } => {
            anyhow::ensure!(
                cmd.target_id.is_none() && cmd.pid.is_none() && cmd.pod.is_none(),
                "Select a kernel address with --node, type and address"
            );
            let value = u64::from_str_radix(address.trim_start_matches("0x"), 16)
                .context("Expected a hexadecimal kernel address")?;
            let data =
                reader.structure_fields(cmd.node.as_deref(), type_name, value, field.as_deref())?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_structure(
                    &data,
                    cmd.offset,
                    cmd.limit.map_or(16, |n| n.get()),
                    cmd.all,
                    col,
                );
            }
        }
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
        ShowView::Containers => {
            let data = read_list_page(&base_filter, json_out, |query| {
                reader.external_containers(query)
            })?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_external_containers(&data, col);
            }
        }
        ShowView::AccountChains { service_account } => {
            let f = QueryFilter {
                service_account: service_account.clone(),
                ..base_filter
            };
            let data = reader.account_chains(&f)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                api_render::render_account_chains(&data, col);
            }
        }
        ShowView::ImageFlows => {
            let data = reader.image_flows(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                api_render::render_image_flows(&data, col);
            }
        }
        ShowView::Pods { controllers: true } => {
            anyhow::ensure!(
                cmd.pod.is_none() && cmd.target_id.is_none(),
                "Controller definitions are node-scoped. Use --node or --pid to select the source."
            );
            let data = read_list_page(&base_filter, json_out, |q| reader.controllers(q))?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_controllers(&data, col);
            }
        }
        ShowView::Pods { controllers: false } => {
            let data = read_list_page(&base_filter, json_out, |query| reader.pods(query))?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_pods(&data, col);
            }
        }
        ShowView::Pod { selector, sections } => {
            pod_show::show(
                &reader,
                cmd,
                &base_filter,
                selector.as_deref(),
                sections,
                json_out,
                col,
            )?;
        }
        ShowView::Memory(args) => {
            memory_show::dispatch(&reader, cmd, &base_filter, args, json_out, col)?;
        }
        ShowView::Between => {
            let data = reader.between(&base_filter)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_between(&data, col);
            }
        }
        ShowView::Attack {
            technique,
            chains,
            matrix,
            serve,
            malicious_image,
            from_saved,
            saved_digests,
        } => {
            if *from_saved {
                anyhow::ensure!(
                    matrix.is_some() || serve.is_some(),
                    "--from-saved requires --matrix or --serve"
                );
                anyhow::ensure!(
                    technique.is_none()
                        && !*chains
                        && malicious_image.is_empty()
                        && cmd.node.is_none()
                        && cmd.pod.is_none()
                        && cmd.pid.is_none()
                        && cmd.target_id.is_none() && cmd.offset==0 && cmd.limit.is_none(),
                    "--from-saved renders pre-exported attack.json/chains.json and cannot combine with --malicious-image or scope/pagination filters"
                );
            }
            let record_source = if *from_saved {
                "saved_export"
            } else {
                "analysis_db"
            };
            let load_dashboard = || -> Result<_> {
                let f = QueryFilter {
                    all: true,
                    offset: 0,
                    detail: true,
                    ..base_filter.clone()
                };
                let diagnostics = reader.diagnostics(&f)?;
                let run_id =
                    reader
                        .conn
                        .query_row("SELECT run_id FROM analysis_runs LIMIT 1", [], |r| {
                            r.get::<_, String>(0)
                        })?;
                let mut nodes: Vec<String> = if reader.caps.has_table("capture_nodes") {
                    reader
                        .conn
                        .prepare("SELECT DISTINCT node_name FROM capture_nodes ORDER BY node_name")?
                        .query_map([], |r| r.get::<_, String>(0))?
                        .collect::<std::result::Result<Vec<_>, _>>()?
                } else {
                    Vec::new()
                };
                if let Some(query) = &f.node {
                    nodes.retain(|name| name.to_lowercase().contains(&query.to_lowercase()));
                }
                if f.pod.is_some() || f.pid.is_some() || f.target_id.is_some() {
                    nodes.clear();
                }
                if *from_saved {
                    let (data, chain_rows) = attack_report::load_saved(&reader, saved_digests)?;
                    Ok((data, chain_rows, diagnostics, run_id, nodes))
                } else {
                    let data = reader.attack_mappings_with_images(&f, None, malicious_image)?;
                    let chain_rows = reader.attack_chains(&f, malicious_image)?;
                    Ok((data, chain_rows, diagnostics, run_id, nodes))
                }
            };
            if *chains {
                let chain_rows = read_list_page(&base_filter, json_out, |f| {
                    reader.attack_chains(f, malicious_image)
                })?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&chain_rows)?);
                } else {
                    render::render_attack_chains(&chain_rows, col);
                }
                return Ok(());
            }
            if let Some(bind_addr) = serve {
                let listener = attack_server::bind_loopback(bind_addr)?;
                let (data, chain_rows, diagnostics, fallback_run, fallback_nodes) =
                    load_dashboard()?;
                let html = attack_report::render_html(
                    &data,
                    &chain_rows,
                    base_filter.pod.as_deref(),
                    record_source,
                    &diagnostics,
                    &fallback_run,
                    &fallback_nodes,
                )?;
                let json = serde_json::to_string_pretty(&attack_report::build_payload(
                    &data,
                    &chain_rows,
                    base_filter.pod.as_deref(),
                    record_source,
                    &diagnostics,
                    &fallback_run,
                    &fallback_nodes,
                )?)?;
                return attack_server::serve_listener(
                    listener,
                    std::sync::Arc::new(attack_server::ServerPayload { html, json }),
                );
            }
            if let Some(path) = matrix {
                let (data, chain_rows, diagnostics, fallback_run, fallback_nodes) =
                    load_dashboard()?;
                attack_report::write(
                    path,
                    &data,
                    &chain_rows,
                    base_filter.pod.as_deref(),
                    record_source,
                    &diagnostics,
                    &fallback_run,
                    &fallback_nodes,
                )?;
                println!("Wrote Containers Matrix report to {}", path.display());
                return Ok(());
            }
            let data = read_list_page(&base_filter, json_out, |f| {
                reader.attack_mappings_with_images(f, technique.as_deref(), malicious_image)
            })?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render::render_attack(&data, col);
                if technique.is_none() {
                    {
                        let chain_rows = reader.attack_chains(&base_filter, malicious_image)?;
                        if !chain_rows.is_empty() {
                            render::render_attack_chain_summary(&chain_rows, col);
                        }
                    }
                }
            }
        }
        ShowView::Chains { query, kind, scope } => {
            let f = QueryFilter {
                query: query.clone(),
                kind: kind.clone(),
                scope: scope.clone(),
                ..base_filter
            };
            let data = read_list_page(&f, json_out, |query| reader.chains(query))?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_chains(&data, col);
                if data.is_empty() {
                    let code = match kind.as_deref() {
                        Some("k8s_api_change") => Some("K8S_AUDIT_COVERAGE"),
                        Some("audited_file_change") => Some("LINUX_AUDIT_COVERAGE"),
                        _ => None,
                    };
                    if let Some(code) = code {
                        let notes: Vec<_> = reader
                            .diagnostics(&QueryFilter {
                                all: true,
                                ..Default::default()
                            })?
                            .into_iter()
                            .filter(|d| {
                                d.code == code
                                    && f.node.as_ref().is_none_or(|n| {
                                        d.message
                                            .split_once(": ")
                                            .is_some_and(|(node, _)| node.eq_ignore_ascii_case(n))
                                    })
                            })
                            .collect();
                        if notes.is_empty() {
                            println!("Audit coverage was not recorded for this selection.");
                        }
                        for note in notes {
                            println!("{}", rrudrok_core::elf_image::safe_text(&note.message));
                        }
                    }
                }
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
            let data = read_list_page(&f, json_out, |query| reader.secrets(query))?;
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
            let data = read_list_page(&f, json_out, |query| reader.requests(query))?;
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
            let data = read_list_page(&f, json_out, |query| reader.sessions(query))?;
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
            let data = if json_out {
                reader.drift(&f)?
            } else {
                let (data, total) = reader.drift_summary_page(&f)?;
                let end = f.offset.saturating_add(data.len());
                println!(
                    "Showing {} of {total} matches (offset {})",
                    data.len(),
                    f.offset
                );
                if end < total {
                    println!("Next: --offset {end}   |   All matches: --all");
                }
                data
            };
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_drift(&data, col);
            }
        }
        ShowView::Timeline { query, kind } => {
            let filter = QueryFilter {
                query: query.clone(),
                kind: kind.clone(),
                ..base_filter
            };
            let data = read_list_page(&filter, json_out, |query| reader.timeline(query))?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                render_timeline(&data, col);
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
        Commands::Replay {
            observations,
            out,
            malicious_image,
        } => {
            let t0 = Instant::now();
            let mut progress = analysis_progress::AnalysisProgress::new(
                !cli.quiet && !cli.json,
                t0,
                col.enabled(),
            );
            let mut verify_hashes = false;
            let outcome = (|| -> Result<()> {
                let stage = progress
                    .reporter
                    .start("input", "validate inputs / node and boot identity");
                let nodes = rrudrok_storage::observations::inspect_replay_nodes(observations)?;
                verify_hashes = nodes.iter().any(|(_, v)| *v);
                progress.configure_replay(&nodes);
                stage.finish("complete");
                rrudrok_storage::observations::replay_with_indicators(
                    observations,
                    out,
                    &progress.reporter,
                    malicious_image,
                )?;
                let fin = progress.reporter.start("finalize", "save timing records");
                fin.finish("complete");
                Ok(())
            })();
            let saved = if out.exists() {
                progress.save(
                    out,
                    verify_hashes,
                    if outcome.is_ok() {
                        "finished"
                    } else {
                        "failed"
                    },
                )
            } else {
                Ok(())
            };
            progress.finish();
            outcome?;
            saved?;
            let elapsed_ms = t0.elapsed().as_millis();
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "output": out,
                        "nodes": observations.len(),
                        "elapsed_ms": elapsed_ms,
                    })
                );
            } else if !cli.quiet {
                println!("{}", col.cyan("rrudrok observation replay complete"));
                println!("  nodes       : {}", observations.len());
                println!("  output_dir  : {} (analysis.db)", out.display());
                println!("  elapsed_ms  : {elapsed_ms}");
            }
            Ok(())
        }
        Commands::Analyze(cmd) => handle_analyze(cmd, cli.json, cli.quiet, &col),
        Commands::Show(cmd) => handle_show(cmd, cli.json, &col),
    }
}
