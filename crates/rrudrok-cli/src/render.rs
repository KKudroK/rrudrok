//! Neutral Unicode-aware terminal rendering for `show`, `inspect`, `analyze`, and `read-memory`.

use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::reader::{
    ArtifactsView, BetweenView, CodeUnitView, DcacheFileView, DiagnosticView, FdView, FindView,
    GoroutinesView, MemoryReadArtifactView, NetView, NodeView, PodDetailView, PodView, PrintkView,
    ProcessDetailView, ProcessView, RuntimeObjectView, SlabView, SummaryView, ThreadsView,
    TimelineEntry, VfsView,
};
use rrudrok_storage::{ClusterWriteSummary, SaveFileResult, SingleNodeWriteSummary};
use std::collections::HashMap;
use unicode_width::UnicodeWidthStr;

use crate::read_mem::ReadMemoryResult;

pub struct Colorizer {
    enabled: bool,
}

impl Colorizer {
    pub fn new(mode: &str) -> Self {
        use std::io::IsTerminal;
        let enabled = match mode {
            "always" => true,
            "never" => false,
            _ => std::io::stdout().is_terminal(),
        };
        Self { enabled }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn cyan(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[36m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn badge(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        let u = s.to_ascii_uppercase();
        if u == "HIGH" || u == "COMPLETE" || u == "LINKED" || u == "RECOVERED" {
            format!("\x1b[32m{s}\x1b[0m")
        } else if u == "MEDIUM" || u == "PARTIAL" || u == "UNSUPPORTED" || u == "NO_CROSS_LINK" {
            format!("\x1b[33m{s}\x1b[0m")
        } else if u == "FAILED" || u == "ERROR" {
            format!("\x1b[31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

fn pad_display(s: &str, target_w: usize) -> String {
    let w = UnicodeWidthStr::width(s);
    if w >= target_w {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(target_w - w))
    }
}

fn truncate_display(s: &str, max_w: usize) -> String {
    let clean = safe_text(s);
    if UnicodeWidthStr::width(clean.as_str()) <= max_w {
        return clean;
    }
    let mut out = String::new();
    let mut cur = 0usize;
    for ch in clean.chars() {
        let cw = UnicodeWidthStr::width(ch.encode_utf8(&mut [0u8; 4]) as &str);
        if cur + cw + 3 > max_w {
            out.push_str("...");
            break;
        }
        out.push(ch);
        cur += cw;
    }
    out
}

pub fn print_table(headers: &[&str], rows: &[Vec<String>], col: &Colorizer) {
    if rows.is_empty() {
        println!("(no rows)");
        return;
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| UnicodeWidthStr::width(*h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(UnicodeWidthStr::width(cell.as_str()));
            }
        }
    }
    let hdr_line: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| pad_display(h, widths[i]))
        .collect();
    println!("{}", col.bold(&hdr_line.join("  ")));
    let sep_line: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep_line.join("  "));
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let w = *widths.get(i).unwrap_or(&0);
                pad_display(c, w)
            })
            .collect();
        println!("{}", cells.join("  "));
    }
}

pub fn render_single_analyze(res: &SingleNodeWriteSummary, elapsed_ms: u128, col: &Colorizer) {
    println!("{}", col.cyan("rrudrok single-node analysis complete"));
    println!("  run_id      : {}", res.run_id);
    println!("  status      : {}", col.badge(&res.overall_status));
    println!(
        "  node        : {} (boot_id={})",
        res.node_name, res.boot_id
    );
    println!("  kernel      : {}", res.kernel_release);
    println!("  policy      : {}", res.capture_policy);
    println!("  records     : {}", res.record_count);
    println!(
        "  warnings    : {}, errors: {}",
        res.warning_count, res.error_count
    );
    println!("  output_dir  : {}", res.out_dir.display());
    println!("  elapsed_ms  : {elapsed_ms}");
}

pub fn render_cluster_analyze(res: &ClusterWriteSummary, elapsed_ms: u128, col: &Colorizer) {
    println!(
        "{}",
        col.cyan("rrudrok multi-node cluster analysis complete")
    );
    println!("  run_id      : {}", res.run_id);
    println!("  status      : {}", col.badge(&res.overall_status));
    println!(
        "  nodes       : {}, total_pods: {}",
        res.node_count, res.total_pods
    );
    println!(
        "  relations   : cross_node={} intra_node={}",
        res.cross_node_relation_count, res.intra_node_relation_count
    );
    if !res.no_cross_link_nodes.is_empty() {
        println!(
            "  NO_CROSS_LINK nodes: {}",
            res.no_cross_link_nodes.join(", ")
        );
    }
    println!("  output_dir  : {}", res.out_dir.display());
    println!("  elapsed_ms  : {elapsed_ms}");
}

pub fn render_summary(v: &SummaryView, col: &Colorizer) {
    println!("{}", col.bold("Analysis Summary"));
    println!("  run_id        : {}", v.run_id);
    println!(
        "  status        : {} (schema v{})",
        col.badge(&v.overall_status),
        v.schema_version
    );
    println!(
        "  scope         : {} (cluster={})",
        v.node_name, v.is_cluster
    );
    if !v.kernel_release.is_empty() {
        println!("  kernel        : {}", v.kernel_release);
    }
    println!();
    println!("{}", col.bold("Capture Windows"));
    let wrows: Vec<Vec<String>> = v
        .capture_windows
        .iter()
        .map(|w| {
            vec![
                w.node_name.clone(),
                w.clock_domain.clone(),
                w.started.clone(),
                w.finished.clone(),
                w.capture_policy.clone(),
                w.kernel_release.clone(),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "CLOCK_DOMAIN",
            "STARTED",
            "FINISHED",
            "POLICY",
            "KERNEL",
        ],
        &wrows,
        col,
    );

    println!();
    println!("{}", col.bold("Inventory & Evidence Counts"));
    let c = &v.counts;
    println!(
        "  nodes={}  pods={}  processes={} (matched_targets={})  inputs={}",
        c.nodes, c.pods, c.processes, c.matched_targets, c.inputs
    );
    println!(
        "  sockets={}  conntrack={}  timewait={}  fds={}  dcache_files={}",
        c.sockets, c.conntrack, c.timewait_sockets, c.fds, c.dcache_files
    );
    println!(
        "  slab_dead_tasks={}  vfs_residuals={}  goroutines={}  code_units={}  runtime_objects={}",
        c.slab_dead_tasks, c.vfs_residuals, c.goroutines, c.code_units, c.runtime_objects
    );
    println!(
        "  horizontal_relations={}  diagnostics={}",
        c.horizontal_relations, c.diagnostics
    );
    if !v.engines.is_empty() {
        println!();
        let erows: Vec<Vec<String>> = v
            .engines
            .iter()
            .map(|e| {
                vec![
                    e.engine_name.clone(),
                    e.status.clone(),
                    e.error_count.to_string(),
                    e.warning_count.to_string(),
                ]
            })
            .collect();
        print_table(&["ENGINE", "STATUS", "ERRORS", "WARNINGS"], &erows, col);
    }
}

pub fn render_nodes(nodes: &[NodeView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = nodes
        .iter()
        .map(|n| {
            vec![
                n.node_name.clone(),
                n.clock_domain.clone(),
                n.capture_started.clone(),
                n.capture_policy.clone(),
                n.pod_count.to_string(),
                n.process_count.to_string(),
                n.poddump_count.to_string(),
                n.cross_node_links.to_string(),
                n.isolation_status.clone(),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "CLOCK_DOMAIN",
            "CAPTURE_START",
            "POLICY",
            "PODS",
            "PROCS",
            "PODDUMPS",
            "CROSS_LINKS",
            "LINK_STATE",
        ],
        &rows,
        col,
    );
}

pub fn render_pods(pods: &[PodView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = pods
        .iter()
        .map(|p| {
            vec![
                p.node_name.clone(),
                p.pod_namespace.clone().unwrap_or_else(|| "-".to_string()),
                p.pod_name.clone().unwrap_or_else(|| "-".to_string()),
                p.pod_uid.clone(),
                p.pod_ip.clone().unwrap_or_else(|| "-".to_string()),
                p.state.clone(),
                p.live_proc_count.to_string(),
                p.dead_slab_count.to_string(),
                p.target_dump_count.to_string(),
                p.confidence.clone(),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "NAMESPACE",
            "POD_NAME",
            "POD_UID",
            "POD_IP",
            "STATE",
            "LIVE",
            "DEAD_SLAB",
            "DUMPS",
            "CONFIDENCE",
        ],
        &rows,
        col,
    );
}

pub fn render_pod_detail(v: &PodDetailView, col: &Colorizer) {
    println!("{}", col.bold("Pod Overview"));
    println!("  node       : {}", v.pod.node_name);
    println!(
        "  namespace  : {}",
        v.pod.pod_namespace.as_deref().unwrap_or("-")
    );
    println!(
        "  name       : {}",
        v.pod.pod_name.as_deref().unwrap_or("-")
    );
    println!("  uid        : {}", v.pod.pod_uid);
    println!("  ip         : {}", v.pod.pod_ip.as_deref().unwrap_or("-"));
    println!(
        "  state      : {} (live={}, dead_slab={}, target_dumps={})",
        v.pod.state, v.pod.live_proc_count, v.pod.dead_slab_count, v.pod.target_dump_count
    );
    if !v.processes.is_empty() {
        println!();
        render_processes(&v.processes, false, col);
    }
    if !v.relations.is_empty() {
        println!();
        let bv = BetweenView {
            relations: v.relations.clone(),
            no_cross_link_nodes: vec![],
            no_cross_link_pods: vec![],
        };
        render_between(&bv, col);
    }
}

pub fn render_between(v: &BetweenView, col: &Colorizer) {
    println!(
        "{}",
        col.bold("Observed Pod & Node Communication Relations")
    );
    let rows: Vec<Vec<String>> = v
        .relations
        .iter()
        .map(|r| {
            let src = format!(
                "{}:{} ({})",
                r.src_node.as_deref().unwrap_or("-"),
                r.src_pod_name
                    .as_deref()
                    .unwrap_or(r.src_pod_uid.as_deref().unwrap_or("-")),
                r.src_endpoint.as_deref().unwrap_or("-")
            );
            let dst = format!(
                "{}:{} ({})",
                r.dst_node.as_deref().unwrap_or("-"),
                r.dst_pod_name
                    .as_deref()
                    .unwrap_or(r.dst_pod_uid.as_deref().unwrap_or("-")),
                r.dst_endpoint.as_deref().unwrap_or("-")
            );
            vec![
                r.relation_kind.clone(),
                r.confidence.clone().unwrap_or_else(|| "-".to_string()),
                src,
                dst,
                r.service_vip.clone().unwrap_or_else(|| "-".to_string()),
                format!(
                    "{} {}",
                    r.observed_clock_domain.as_deref().unwrap_or("-"),
                    r.observed_at.as_deref().unwrap_or("")
                ),
            ]
        })
        .collect();
    print_table(
        &[
            "KIND",
            "CONFIDENCE",
            "SOURCE",
            "DESTINATION",
            "SERVICE_VIP",
            "OBSERVED",
        ],
        &rows,
        col,
    );
    if !v.no_cross_link_nodes.is_empty() {
        println!();
        println!("NO_CROSS_LINK nodes: {}", v.no_cross_link_nodes.join(", "));
    }
    if !v.no_cross_link_pods.is_empty() {
        println!("NO_CROSS_LINK pods : {}", v.no_cross_link_pods.join(", "));
    }
}

pub fn render_processes(procs: &[ProcessView], tree: bool, col: &Colorizer) {
    if tree {
        let mut by_node: HashMap<&str, Vec<&ProcessView>> = HashMap::new();
        for p in procs {
            by_node.entry(p.node_name.as_str()).or_default().push(p);
        }
        for (node, list) in by_node {
            println!("{}", col.bold(&format!("Node: {node}")));
            let pid_set: HashMap<i64, &ProcessView> =
                list.iter().map(|p| (p.host_pid, *p)).collect();
            let mut children: HashMap<i64, Vec<&ProcessView>> = HashMap::new();
            let mut roots = Vec::new();
            for p in &list {
                let ppid = p.ppid.unwrap_or(0);
                if ppid > 0 && ppid != p.host_pid && pid_set.contains_key(&ppid) {
                    children.entry(ppid).or_default().push(*p);
                } else {
                    roots.push(*p);
                }
            }
            fn walk<'a>(
                p: &'a ProcessView,
                depth: usize,
                children: &HashMap<i64, Vec<&'a ProcessView>>,
            ) {
                let indent = "  ".repeat(depth);
                let rt = p
                    .runtime_family
                    .as_deref()
                    .map(|f| {
                        format!(
                            " [{}{}]",
                            f,
                            p.runtime_version
                                .as_deref()
                                .map(|v| format!(" {v}"))
                                .unwrap_or_default()
                        )
                    })
                    .unwrap_or_default();
                let pod = p
                    .pod_name
                    .as_deref()
                    .or(p.pod_uid.as_deref())
                    .map(|n| format!(" pod={n}"))
                    .unwrap_or_default();
                println!("{indent}{} {}{}{}", p.host_pid, p.comm, rt, pod);
                if let Some(ch) = children.get(&p.host_pid) {
                    for c in ch {
                        walk(c, depth + 1, children);
                    }
                }
            }
            for r in roots {
                walk(r, 0, &children);
            }
        }
        return;
    }

    let rows: Vec<Vec<String>> = procs
        .iter()
        .map(|p| {
            vec![
                p.node_name.clone(),
                p.host_pid.to_string(),
                p.ppid
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                truncate_display(&p.comm, 24),
                p.pod_name
                    .clone()
                    .or_else(|| p.pod_uid.clone())
                    .unwrap_or_else(|| "-".to_string()),
                p.match_status.clone(),
                p.runtime_family.clone().unwrap_or_else(|| "-".to_string()),
                p.runtime_version.clone().unwrap_or_else(|| "-".to_string()),
                p.target_id.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "PID",
            "PPID",
            "COMM",
            "POD",
            "MATCH",
            "RUNTIME",
            "VERSION",
            "TARGET_ID",
        ],
        &rows,
        col,
    );
}

pub fn render_process_detail(v: &ProcessDetailView, col: &Colorizer) {
    println!("{}", col.bold("Process Detail"));
    println!(
        "  process_key : {} (node={}, pid={}, ppid={})",
        v.process.process_key,
        v.process.node_name,
        v.process.host_pid,
        v.process.ppid.unwrap_or(-1)
    );
    println!(
        "  comm        : {}  match={}  target_id={}",
        v.process.comm,
        v.process.match_status,
        v.process.target_id.as_deref().unwrap_or("-")
    );
    println!(
        "  pod         : {} / {} ({})",
        v.process.pod_namespace.as_deref().unwrap_or("-"),
        v.process.pod_name.as_deref().unwrap_or("-"),
        v.process.pod_uid.as_deref().unwrap_or("-")
    );
    println!(
        "  runtime     : {} {}",
        v.process.runtime_family.as_deref().unwrap_or("-"),
        v.process.runtime_version.as_deref().unwrap_or("")
    );
    if let Some(ref id) = v.identity_record {
        if let Some(exe) = id.get("exe_path").and_then(|x| x.as_str()) {
            println!("  exe_path    : {}", safe_text(exe));
        }
        if let Some(argv) = id.get("argv").and_then(|x| x.as_array()) {
            let joined: Vec<String> = argv
                .iter()
                .filter_map(|x| x.as_str())
                .map(safe_text)
                .collect();
            if !joined.is_empty() {
                println!("  argv        : {}", joined.join(" "));
            }
        }
        if let Some(env) = id.get("environ").and_then(|x| x.as_array()) {
            let items: Vec<String> = env
                .iter()
                .filter_map(|x| x.as_str())
                .map(safe_text)
                .collect();
            if !items.is_empty() {
                println!("  environ ({}):", items.len());
                for item in items.iter().take(40) {
                    println!("    {item}");
                }
            }
        }
    }
    if !v.capabilities.is_empty() {
        println!();
        let crows: Vec<Vec<String>> = v
            .capabilities
            .iter()
            .map(|(e, f, s)| vec![e.clone(), f.clone(), s.clone()])
            .collect();
        print_table(&["ENGINE", "FEATURE", "STATUS"], &crows, col);
    }
    if !v.fds.is_empty() {
        println!();
        render_fds(&v.fds, col);
    }
    if !v.diagnostics.is_empty() {
        println!();
        render_diagnostics(&v.diagnostics, col);
    }
}

pub fn render_net(v: &NetView, col: &Colorizer) {
    println!("{}", col.bold("Kernel Sockets"));
    let srows: Vec<Vec<String>> = v
        .sockets
        .iter()
        .map(|s| {
            vec![
                s.node_name.clone(),
                s.protocol.clone(),
                s.state.clone().unwrap_or_else(|| "-".to_string()),
                format!(
                    "{}:{}",
                    s.src_ip.as_deref().unwrap_or("*"),
                    s.src_port.unwrap_or(0)
                ),
                format!(
                    "{}:{}",
                    s.dst_ip.as_deref().unwrap_or("*"),
                    s.dst_port.unwrap_or(0)
                ),
                s.owner_pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                s.payload_preview
                    .as_deref()
                    .map(|p| truncate_display(p, 48))
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE", "PROTO", "STATE", "LOCAL", "REMOTE", "PIDS", "PAYLOAD",
        ],
        &srows,
        col,
    );

    if !v.timewait_sockets.is_empty() {
        println!();
        println!("{}", col.bold("TIME_WAIT Sockets"));
        let trows: Vec<Vec<String>> = v
            .timewait_sockets
            .iter()
            .map(|t| {
                vec![
                    t.node_name.clone(),
                    t.state.clone(),
                    format!(
                        "{}:{}",
                        t.src_ip.as_deref().unwrap_or("*"),
                        t.src_port.unwrap_or(0)
                    ),
                    format!(
                        "{}:{}",
                        t.dst_ip.as_deref().unwrap_or("*"),
                        t.dst_port.unwrap_or(0)
                    ),
                    t.netns_inum
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        print_table(&["NODE", "STATE", "LOCAL", "REMOTE", "NETNS"], &trows, col);
    }

    if !v.conntrack.is_empty() {
        println!();
        println!("{}", col.bold("Conntrack Entries"));
        let crows: Vec<Vec<String>> = v
            .conntrack
            .iter()
            .map(|c| {
                vec![
                    c.node_name.clone(),
                    c.protocol.clone().unwrap_or_else(|| "-".to_string()),
                    format!(
                        "{}:{} -> {}:{}",
                        c.orig_src_ip.as_deref().unwrap_or("*"),
                        c.orig_src_port.unwrap_or(0),
                        c.orig_dst_ip.as_deref().unwrap_or("*"),
                        c.orig_dst_port.unwrap_or(0)
                    ),
                    format!(
                        "{}:{} -> {}:{}",
                        c.reply_src_ip.as_deref().unwrap_or("*"),
                        c.reply_src_port.unwrap_or(0),
                        c.reply_dst_ip.as_deref().unwrap_or("*"),
                        c.reply_dst_port.unwrap_or(0)
                    ),
                    c.status_bits
                        .map(|b| format!("{b:#x}"))
                        .unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        print_table(
            &["NODE", "PROTO", "ORIG_TUPLE", "REPLY_TUPLE", "STATUS"],
            &crows,
            col,
        );
    }

    if !v.arp_neighbors.is_empty() {
        println!();
        println!("{}", col.bold("ARP Neighbors"));
        let arows: Vec<Vec<String>> = v
            .arp_neighbors
            .iter()
            .map(|a| {
                vec![
                    a.node_name.clone(),
                    a.ip_address.clone().unwrap_or_else(|| "-".to_string()),
                    a.mac_address.clone().unwrap_or_else(|| "-".to_string()),
                    a.nud_state.clone().unwrap_or_else(|| "-".to_string()),
                    a.interface.clone().unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        print_table(&["NODE", "IP", "MAC", "NUD", "IFACE"], &arows, col);
    }
}

pub fn render_fds(fds: &[FdView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = fds
        .iter()
        .map(|f| {
            vec![
                f.node_name.clone(),
                f.host_pid.to_string(),
                f.fd.to_string(),
                f.kind.clone().unwrap_or_else(|| "-".to_string()),
                f.unlinked
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                truncate_display(f.path.as_deref().unwrap_or("-"), 72),
            ]
        })
        .collect();
    print_table(
        &["NODE", "PID", "FD", "KIND", "UNLINKED", "PATH"],
        &rows,
        col,
    );
}

pub fn render_threads(v: &ThreadsView, col: &Colorizer) {
    println!("{}", col.bold("Kernel Threads"));
    let trows: Vec<Vec<String>> = v
        .threads
        .iter()
        .map(|t| {
            vec![
                t.node_name.clone(),
                t.process_key.clone(),
                t.tid.to_string(),
                t.comm.clone().unwrap_or_else(|| "-".to_string()),
                t.rip.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    print_table(&["NODE", "PROCESS", "TID", "COMM", "RIP"], &trows, col);

    if !v.syscall_buffers.is_empty() {
        println!();
        println!("{}", col.bold("Syscall Buffers"));
        let brows: Vec<Vec<String>> = v
            .syscall_buffers
            .iter()
            .map(|b| {
                vec![
                    b.node_name.clone(),
                    b.tid.to_string(),
                    b.role.clone().unwrap_or_else(|| "-".to_string()),
                    b.fd.map(|f| f.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    b.recovered_bytes
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "0".to_string()),
                    truncate_display(b.preview_utf8.as_deref().unwrap_or("-"), 60),
                ]
            })
            .collect();
        print_table(
            &["NODE", "TID", "DIR", "FD", "BYTES", "PREVIEW"],
            &brows,
            col,
        );
    }
}

pub fn render_files(files: &[DcacheFileView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = files
        .iter()
        .map(|f| {
            vec![
                f.node_name.clone(),
                f.file_id.clone(),
                f.size_bytes
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "0".to_string()),
                f.cached_bytes
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "0".to_string()),
                f.status.clone().unwrap_or_else(|| "-".to_string()),
                truncate_display(&f.path, 72),
            ]
        })
        .collect();
    print_table(
        &["NODE", "FILE_ID", "SIZE", "CACHED_BYTES", "STATUS", "PATH"],
        &rows,
        col,
    );
}

pub fn render_save_file(res: &SaveFileResult, col: &Colorizer) {
    println!("{}", col.cyan("Page-cache file recovery complete"));
    println!("  file_id         : {}", res.file_id);
    println!("  source_path     : {}", safe_text(&res.path));
    println!("  status          : {}", res.status);
    println!(
        "  recovered_bytes : {} / {}",
        res.recovered_bytes, res.size_bytes
    );
    if let Some(ref s) = res.sha256 {
        println!("  sha256          : {s}");
    }
    println!("  report_path     : {}", res.report_path);
    for w in &res.written_files {
        println!("  written         : {w}");
    }
}

pub fn render_printk(events: &[PrintkView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| {
            vec![
                e.node_name.clone(),
                e.seq.clone(),
                format!("KERN_BOOT_NS:{}", e.ts_seconds),
                e.level
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                truncate_display(&e.message, 80),
            ]
        })
        .collect();
    print_table(&["NODE", "SEQ", "TIME", "LVL", "MESSAGE"], &rows, col);
}

pub fn render_slab(v: &SlabView, col: &Colorizer) {
    println!("{}", col.bold("SLAB Dead Tasks"));
    let drows: Vec<Vec<String>> = v
        .dead_tasks
        .iter()
        .map(|d| {
            vec![
                d.node_name.clone(),
                d.host_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                d.comm.clone().unwrap_or_else(|| "-".to_string()),
                d.exit_code
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                d.pod_name
                    .clone()
                    .or_else(|| d.pod_uid.clone())
                    .unwrap_or_else(|| "-".to_string()),
                d.spoofed_kthread.to_string(),
                d.task_address.clone(),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "PID",
            "COMM",
            "EXIT",
            "POD",
            "SPOOFED_KT",
            "TASK_ADDR",
        ],
        &drows,
        col,
    );
    if !v.namespaces.is_empty() {
        println!();
        println!("{}", col.bold("SLAB Residual Namespaces"));
        let nrows: Vec<Vec<String>> = v
            .namespaces
            .iter()
            .map(|n| {
                vec![
                    n.node_name.clone(),
                    n.nodename.clone().unwrap_or_else(|| "-".to_string()),
                    n.netns_inum
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    n.mntns_inum
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    n.status.clone().unwrap_or_else(|| "-".to_string()),
                    n.nsproxy_address.clone(),
                ]
            })
            .collect();
        print_table(
            &["NODE", "NODENAME", "NETNS", "MNTNS", "STATUS", "NSPROXY"],
            &nrows,
            col,
        );
    }
}

pub fn render_vfs(files: &[VfsView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = files
        .iter()
        .map(|v| {
            vec![
                v.node_name.clone(),
                v.fs_kind.clone().unwrap_or_else(|| "-".to_string()),
                v.vfs_state.clone().unwrap_or_else(|| "-".to_string()),
                v.unlinked.to_string(),
                v.size_bytes
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                truncate_display(v.path.as_deref().unwrap_or("-"), 64),
                v.inode_address.clone(),
            ]
        })
        .collect();
    print_table(
        &["NODE", "FS", "STATE", "UNLINKED", "SIZE", "PATH", "INODE"],
        &rows,
        col,
    );
}

pub fn render_goroutines(v: &GoroutinesView, col: &Colorizer) {
    if !v.unsupported_targets.is_empty() {
        println!("{}", col.bold("Unsupported / Skipped Targets"));
        let urows: Vec<Vec<String>> = v
            .unsupported_targets
            .iter()
            .map(|u| {
                vec![
                    u.target_id.clone(),
                    u.runtime_family.clone().unwrap_or_else(|| "-".to_string()),
                    u.runtime_version.clone().unwrap_or_else(|| "-".to_string()),
                    u.status.clone(),
                    truncate_display(u.message.as_deref().unwrap_or("-"), 64),
                ]
            })
            .collect();
        print_table(
            &["TARGET_ID", "RUNTIME", "VERSION", "STATUS", "REASON"],
            &urows,
            col,
        );
        println!();
    }
    let rows: Vec<Vec<String>> = v
        .goroutines
        .iter()
        .map(|g| {
            vec![
                g.node_name.clone(),
                g.target_id.clone(),
                g.goid.clone(),
                g.status_label.clone().unwrap_or_else(|| "-".to_string()),
                g.waitreason.clone().unwrap_or_else(|| "-".to_string()),
                g.frame_count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "0".to_string()),
                truncate_display(g.top_func_name.as_deref().unwrap_or("-"), 48),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "TARGET",
            "GOID",
            "STATUS",
            "WAITREASON",
            "FRAMES",
            "TOP_FUNC",
        ],
        &rows,
        col,
    );
}

pub fn render_code(units: &[CodeUnitView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = units
        .iter()
        .map(|u| {
            vec![
                u.node_name.clone(),
                u.target_id.clone(),
                u.kind.clone(),
                format!(
                    "{}..{}",
                    u.start_addr.as_deref().unwrap_or("-"),
                    u.end_addr.as_deref().unwrap_or("-")
                ),
                u.representations.join(","),
                truncate_display(&u.name, 56),
            ]
        })
        .collect();
    print_table(
        &["NODE", "TARGET", "KIND", "RANGE", "REPS", "NAME"],
        &rows,
        col,
    );
}

pub fn render_objects(objs: &[RuntimeObjectView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = objs
        .iter()
        .map(|o| {
            vec![
                o.node_name.clone(),
                o.target_id.clone(),
                o.object_kind.clone(),
                o.address.clone().unwrap_or_else(|| "-".to_string()),
                o.status.clone(),
                truncate_display(o.type_name.as_deref().unwrap_or("-"), 56),
            ]
        })
        .collect();
    print_table(
        &["NODE", "TARGET", "KIND", "ADDR", "STATUS", "TYPE"],
        &rows,
        col,
    );
}

pub fn render_timeline(entries: &[TimelineEntry], col: &Colorizer) {
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.clock_domain.clone(),
                e.timestamp_display.clone(),
                e.node_name.clone(),
                e.kind.clone(),
                truncate_display(&e.summary, 68),
            ]
        })
        .collect();
    print_table(
        &["CLOCK_DOMAIN", "TIME", "NODE", "KIND", "SUMMARY"],
        &rows,
        col,
    );
}

pub fn render_diagnostics(diags: &[DiagnosticView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = diags
        .iter()
        .map(|d| {
            vec![
                d.node_name.clone(),
                d.engine_name.clone(),
                d.severity.clone(),
                d.code.clone(),
                d.target_id.clone().unwrap_or_else(|| "-".to_string()),
                truncate_display(&d.message, 68),
            ]
        })
        .collect();
    print_table(
        &["NODE", "ENGINE", "SEVERITY", "CODE", "TARGET", "MESSAGE"],
        &rows,
        col,
    );
}

pub fn render_artifacts(v: &ArtifactsView, col: &Colorizer) {
    println!("{}", col.bold("Inputs"));
    let irows: Vec<Vec<String>> = v
        .inputs
        .iter()
        .map(|i| {
            vec![
                i.input_id.clone(),
                i.input_kind.clone(),
                i.size_bytes.to_string(),
                i.capture_status.clone(),
                truncate_display(&i.file_path, 60),
            ]
        })
        .collect();
    print_table(
        &["INPUT_ID", "KIND", "BYTES", "STATUS", "PATH"],
        &irows,
        col,
    );
    println!();
    println!("{}", col.bold("Output Artifacts"));
    let arows: Vec<Vec<String>> = v
        .artifacts
        .iter()
        .map(|a| {
            vec![
                a.kind.clone(),
                a.size_bytes.to_string(),
                a.path.clone(),
                a.sha256.chars().take(16).collect::<String>(),
            ]
        })
        .collect();
    print_table(&["KIND", "BYTES", "PATH", "SHA256_PREFIX"], &arows, col);
}

pub fn render_memory_reads(list: &[MemoryReadArtifactView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|m| {
            vec![
                m.node_name.clone(),
                m.size_bytes.to_string(),
                m.path.clone(),
            ]
        })
        .collect();
    print_table(&["NODE", "BYTES", "ARTIFACT_PATH"], &rows, col);
}

pub fn render_find(v: &FindView, col: &Colorizer) {
    println!("{}", col.bold(&format!("Search matches for '{}'", v.query)));
    if !v.pods.is_empty() {
        println!("\n[Pods]");
        render_pods(&v.pods, col);
    }
    if !v.processes.is_empty() {
        println!("\n[Processes]");
        render_processes(&v.processes, false, col);
    }
    if !v.files.is_empty() {
        println!("\n[Files]");
        render_files(&v.files, col);
    }
    if !v.code_units.is_empty() {
        println!("\n[Code Units]");
        render_code(&v.code_units, col);
    }
    if !v.diagnostics.is_empty() {
        println!("\n[Diagnostics]");
        render_diagnostics(&v.diagnostics, col);
    }
}

pub fn render_read_memory(res: &ReadMemoryResult, col: &Colorizer) {
    println!(
        "{} {} bytes at {} (space={}, kind={}, sha256={})",
        col.bold("Read"),
        res.bytes_read,
        res.address,
        res.space,
        res.source_kind,
        &res.sha256[..16.min(res.sha256.len())]
    );
    for line in &res.hexdump_lines {
        println!("{line}");
    }
}
