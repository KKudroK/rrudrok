//! Neutral Unicode-aware terminal rendering for `show`, `analyze`, and `read-memory`.

macro_rules! println {
    () => { crate::terminal::line(format_args!("")) };
    ($($arg:tt)*) => { crate::terminal::line(format_args!($($arg)*)) };
}

use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::diff::DiffView;
use rrudrok_storage::reader::{
    BetweenView, CaseProcessEntry, ChainView, CodeUnitView, DcacheFileView, DiagnosticView,
    DriftFileView, FdView, FindView, GoroutinesView, NetView, NodeView, PodCaseView, PodDetailView,
    PodView, PrintkView, ProcessDetailView, ProcessView, RuntimeObjectView, SecretLineageView,
    SessionBufferView, SlabDecayEntry, SlabView, SummaryView, ThreadsView, TimelineEntry, VfsView,
};
use rrudrok_storage::{ClusterWriteSummary, SaveFileResult, SingleNodeWriteSummary};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use unicode_width::UnicodeWidthStr;

use crate::read_mem::ReadMemoryResult;

mod code_display;

pub struct Colorizer {
    enabled: bool,
    pub detail: bool,
}

impl Colorizer {
    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn new(mode: &str) -> Self {
        use std::io::IsTerminal;
        let enabled = match mode {
            "always" => true,
            "never" => false,
            _ => std::io::stdout().is_terminal(),
        };
        Self {
            enabled,
            detail: false,
        }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[2m{s}\x1b[0m")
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

    pub fn green(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[32m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn yellow(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[33m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn magenta(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[35m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    #[allow(dead_code)]
    pub fn blue(&self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[34m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn badge(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        let u = s.to_ascii_uppercase();
        if matches!(
            u.as_str(),
            "HIGH"
                | "AVAILABLE"
                | "COMPLETE"
                | "LINKED"
                | "RECOVERED"
                | "RECOVERED_FULL"
                | "SANDBOX_ALIVE"
                | "LIVE"
        ) {
            format!("\x1b[32m{s}\x1b[0m")
        } else if matches!(
            u.as_str(),
            "MEDIUM"
                | "UNAVAILABLE"
                | "PARTIAL"
                | "UNSUPPORTED"
                | "NO_CROSS_LINK"
                | "SANDBOX_EMPTY_OR_RESTARTING"
                | "POLICY_BOUNDARY_ONLY"
                | "POLICY_EXCLUDED"
                | "BOUNDARY"
                | "WARN"
                | "WARNING"
        ) {
            format!("\x1b[33m{s}\x1b[0m")
        } else if matches!(
            u.as_str(),
            "FAILED"
                | "ERROR"
                | "SANDBOX_DEAD_RESIDUAL"
                | "DEAD"
                | "OOM_KILL"
                | "OOM_KILLED"
                | "SIGKILL"
        ) || u.starts_with("OOM_KILL")
            || u.starts_with("SIGKILL")
            || u.starts_with("EXIT_SIGNAL")
        {
            format!("\x1b[31m{s}\x1b[0m")
        } else if u == "PEER_RAM_PAYLOAD" || u.starts_with("TIER_") {
            format!("\x1b[35m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

/// Strip ANSI CSI escape sequences so column alignment reflects visible glyph width.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Compute terminal display column width ignoring ANSI CSI color codes.
pub fn visible_width(s: &str) -> usize {
    UnicodeWidthStr::width(strip_ansi(s).as_str())
}

fn pad_display(s: &str, target_w: usize) -> String {
    let w = visible_width(s);
    if w >= target_w {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(target_w - w))
    }
}

fn truncate_display(s: &str, _max_w: usize) -> String {
    safe_text(s)
}

pub fn print_table(headers: &[&str], rows: &[Vec<String>], col: &Colorizer) {
    if rows.is_empty() {
        println!("0 rows");
        return;
    }
    let styled: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(i, value)| {
                    if headers.get(i).is_some_and(|h| {
                        ["DATA", "VALUE", "PREVIEW", "MESSAGE", "CONTENT", "TEXT"]
                            .iter()
                            .any(|key| h.contains(key))
                    }) {
                        col.cyan(&crate::terminal::display_safe(value))
                    } else {
                        value.clone()
                    }
                })
                .collect()
        })
        .collect();
    let rows = styled.as_slice();
    let available = crate::terminal::width();
    let mut widths: Vec<usize> = headers.iter().map(|h| visible_width(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(widths.len()) {
            widths[i] = widths[i].max(
                crate::terminal::display_safe(cell)
                    .lines()
                    .map(visible_width)
                    .max()
                    .unwrap_or(0),
            );
        }
    }
    let minimum: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| widths[i].min(visible_width(h).max(10)))
        .collect();
    let gaps = headers.len().saturating_sub(1) * 3;
    if minimum.iter().sum::<usize>() + gaps > available {
        let key_width = headers
            .iter()
            .map(|h| visible_width(h))
            .max()
            .unwrap_or(0)
            .min(20);
        for (index, row) in rows.iter().enumerate() {
            evidence_divider(&format!("Record {} / {}", index + 1, rows.len()), col);
            for (i, value) in row.iter().enumerate().take(headers.len()) {
                println!(
                    "{}  {}",
                    col.dim(&pad_display(headers[i], key_width)),
                    value
                );
            }
        }
        return;
    }
    while widths.iter().sum::<usize>() + gaps > available {
        let index = (0..widths.len())
            .filter(|i| widths[*i] > minimum[*i])
            .max_by_key(|i| widths[*i])
            .unwrap();
        widths[index] -= 1;
    }
    let header = headers
        .iter()
        .enumerate()
        .map(|(i, h)| pad_display(h, widths[i]))
        .collect::<Vec<_>>()
        .join("   ");
    println!("{}", col.cyan(&col.bold(&header)));
    println!(
        "{}",
        col.dim(
            &widths
                .iter()
                .map(|w| "─".repeat(*w))
                .collect::<Vec<_>>()
                .join("   ")
        )
    );
    for row in rows {
        let wrapped = headers
            .iter()
            .enumerate()
            .map(|(i, _)| {
                crate::terminal::wrap(row.get(i).map(String::as_str).unwrap_or(""), widths[i])
            })
            .collect::<Vec<_>>();
        let height = wrapped.iter().map(Vec::len).max().unwrap_or(1);
        for line in 0..height {
            println!(
                "{}",
                wrapped
                    .iter()
                    .enumerate()
                    .map(|(i, lines)| pad_display(
                        lines.get(line).map(String::as_str).unwrap_or(""),
                        widths[i]
                    ))
                    .collect::<Vec<_>>()
                    .join("   ")
                    .trim_end()
            );
        }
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

pub fn render_summary(v: &SummaryView, diags: &[DiagnosticView], col: &Colorizer) {
    if !col.detail {
        let c = &v.counts;
        println!(
            "{}  {}  {} nodes  {} pods",
            col.bold("RRUDROK"),
            col.badge(&v.overall_status),
            c.nodes,
            c.pods
        );
        println!();
        let rows: Vec<Vec<String>> = [
            ("Processes with Core", c.core_processes),
            ("Processes from kernel only", c.kernel_only_processes),
            ("Processes total", c.processes),
            ("Sockets", c.sockets),
            ("Evidence chains", c.cross_layer_chains),
            ("Session buffers", c.session_buffers),
            ("Go HTTP requests", c.runtime_requests),
            ("Secrets", c.secrets),
            ("File / executable memory findings", c.drift_files),
            ("Code units", c.code_units),
            ("Runtime objects", c.runtime_objects),
        ]
        .into_iter()
        .map(|(name, count)| vec![name.into(), count.to_string()])
        .collect();
        print_table(&["EVIDENCE", "COUNT"], &rows, col);
        println!(
            "{}",
            col.dim(
                "Core = collected process memory. Kernel only = found in kernel memory, no Core input."
            )
        );
        if v.overall_status.eq_ignore_ascii_case("partial") && !diags.is_empty() {
            println!(
                "{}",
                col.dim(&format!(
                    "partial: {} boundary notes recorded (pass --detail to view)",
                    diags.len()
                ))
            );
        }
        return;
    }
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
        "  slab_dead_tasks={}  vfs_residuals={}  tty_buffers={}  code_anomalies={}  carved={}",
        c.slab_dead_tasks, c.vfs_residuals, c.tty_buffers, c.code_anomalies, c.carved_artifacts
    );
    println!(
        "  goroutines={}  code_units={}  runtime_objects={}  horizontal_relations={}  diagnostics={}",
        c.goroutines, c.code_units, c.runtime_objects, c.horizontal_relations, c.diagnostics
    );
    println!(
        "  chains={}  secrets={}  sessions={}  drift_files={} (reconstructed_elfs={})",
        c.cross_layer_chains, c.secrets, c.session_buffers, c.drift_files, c.reconstructed_elfs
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
    if !diags.is_empty() {
        println!("\n[Boundary & Partial Notes]");
        render_diagnostics(diags, col);
    }
}

pub fn render_nodes(nodes: &[NodeView], col: &Colorizer) {
    if !col.detail {
        let rows = nodes
            .iter()
            .map(|n| {
                vec![
                    n.node_name.clone(),
                    n.pod_count.to_string(),
                    n.poddump_count.to_string(),
                    n.cross_node_links.to_string(),
                    col.badge(&n.isolation_status),
                ]
            })
            .collect::<Vec<_>>();
        print_table(&["NODE", "PODS", "DUMPS", "LINKS", "STATE"], &rows, col);
        return;
    }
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
    if !col.detail {
        let rows = pods
            .iter()
            .map(|p| {
                vec![
                    p.node_name.clone(),
                    p.pod_namespace.clone().unwrap_or_else(|| "-".into()),
                    p.pod_name.clone().unwrap_or_else(|| p.pod_uid.clone()),
                    p.pod_ip.clone().unwrap_or_else(|| "-".into()),
                    col.badge(&p.state),
                    p.target_dump_count.to_string(),
                ]
            })
            .collect::<Vec<_>>();
        print_table(
            &["NODE", "NAMESPACE", "POD", "IP", "STATE", "DUMPS"],
            &rows,
            col,
        );
        return;
    }
    let rows: Vec<Vec<String>> = pods
        .iter()
        .map(|p| {
            let sandbox = p.sandbox_status.as_deref().unwrap_or("-");
            let cause = p.death_cause.as_deref().unwrap_or("-");
            vec![
                p.node_name.clone(),
                p.pod_namespace.clone().unwrap_or_else(|| "-".to_string()),
                p.pod_name.clone().unwrap_or_else(|| "-".to_string()),
                p.pod_uid.clone(),
                p.pod_ip.clone().unwrap_or_else(|| "-".to_string()),
                col.badge(&p.state),
                col.badge(sandbox),
                p.live_proc_count.to_string(),
                p.dead_slab_count.to_string(),
                p.target_dump_count.to_string(),
                truncate_display(cause, 32),
                col.badge(&p.confidence),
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
            "SANDBOX",
            "LIVE",
            "DEAD_SLAB",
            "DUMPS",
            "DEATH_CAUSE",
            "CONFIDENCE",
        ],
        &rows,
        col,
    );
}

#[allow(dead_code)]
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
            hidden_infra_count: 0,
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
                r.flow_category
                    .clone()
                    .unwrap_or_else(|| "workload".to_string()),
                col.badge(r.confidence.as_deref().unwrap_or("-")),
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
            "CATEGORY",
            "CONFIDENCE",
            "SOURCE",
            "DESTINATION",
            "SERVICE_VIP",
            "OBSERVED",
        ],
        &rows,
        col,
    );
    if v.hidden_infra_count > 0 {
        println!(
            "{}",
            col.dim(&format!(
                "  ({} cni_infra relations hidden by default; pass --all to include)",
                v.hidden_infra_count
            ))
        );
    }
    if !v.no_cross_link_nodes.is_empty() {
        println!();
        println!("NO_CROSS_LINK nodes: {}", v.no_cross_link_nodes.join(", "));
    }
    if !v.no_cross_link_pods.is_empty() {
        if col.detail {
            println!(
                "Unlinked pods ({}): {}",
                v.no_cross_link_pods.len(),
                v.no_cross_link_pods.join(", ")
            );
        } else {
            println!(
                "{}",
                col.dim(&format!(
                    "Unlinked pods: {} (--detail to list)",
                    v.no_cross_link_pods.len()
                ))
            );
        }
    }
}

fn section_enabled(sections: &[String], num: &str, aliases: &[&str]) -> bool {
    if sections.is_empty() {
        return true;
    }
    let short = num.trim_start_matches('0');
    sections.iter().any(|s| {
        let low = s.trim().to_ascii_lowercase();
        low == "all" || low == num || low == short || aliases.iter().any(|a| *a == low)
    })
}

fn section_header(num: &str, title: &str, col: &Colorizer) {
    println!();
    println!(
        "{}",
        col.cyan(&format!(
            "[{num}] {title} {}",
            "─".repeat(48usize.saturating_sub(title.len()))
        ))
    );
}

fn format_slab_decay_bar(entry: &SlabDecayEntry, col: &Colorizer) -> String {
    let mut cells = String::new();
    for f in &entry.fields {
        if f.intact {
            cells.push_str(&col.green("■"));
        } else {
            cells.push_str(&col.red("□"));
        }
    }
    let names: Vec<String> = entry
        .fields
        .iter()
        .map(|f| {
            if f.intact {
                col.green(&f.name)
            } else {
                col.dim(&f.name)
            }
        })
        .collect();
    format!(
        "[{cells}] ({}/9 intact: {})",
        entry.intact_count,
        names.join(" ")
    )
}

pub fn render_cases(cases: &[PodCaseView], sections: &[String], col: &Colorizer) {
    if cases.is_empty() {
        println!("(no pod cases matched)");
        return;
    }
    for (idx, c) in cases.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        render_pod_case(c, sections, col);
    }
}

fn decode_tty_safe_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 5 < chars.len() && chars[i + 1] == 'u' {
            let hex_str: String = chars[i + 2..i + 6].iter().collect();
            if let Ok(code) = u32::from_str_radix(&hex_str, 16) {
                if let Some(ch) = char::from_u32(code) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_allowed_sgr_param(params: &str) -> bool {
    if params.is_empty() {
        return true;
    }
    let parts: Vec<&str> = params.split(';').collect();
    let mut idx = 0;
    while idx < parts.len() {
        let Ok(n) = parts[idx].parse::<u16>() else {
            return false;
        };
        match n {
            0..=9 | 21..=29 | 30..=37 | 39 | 40..=47 | 49 | 90..=97 | 100..=107 => idx += 1,
            38 | 48 => {
                if idx + 2 < parts.len()
                    && parts[idx + 1] == "5"
                    && parts[idx + 2].parse::<u8>().is_ok()
                {
                    idx += 3;
                } else if idx + 4 < parts.len()
                    && parts[idx + 1] == "2"
                    && parts[idx + 2].parse::<u8>().is_ok()
                    && parts[idx + 3].parse::<u8>().is_ok()
                    && parts[idx + 4].parse::<u8>().is_ok()
                {
                    idx += 5;
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

#[derive(Clone)]
struct TtyCell {
    ch: char,
    sgr: String,
}

impl Default for TtyCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            sgr: String::new(),
        }
    }
}

fn emulate_virtual_tty_lines(
    raw_stream: &str,
    max_cols: usize,
    color_enabled: bool,
) -> Vec<String> {
    let decoded = decode_tty_safe_escapes(raw_stream);
    let bytes: Vec<char> = decoded.chars().collect();
    let cols = max_cols.clamp(40, 120);
    let mut grid: Vec<Vec<TtyCell>> = vec![vec![TtyCell::default(); cols]];
    let mut row: usize = 0;
    let mut col: usize = 0;
    let mut active_sgr = String::new();

    let ensure_row = |g: &mut Vec<Vec<TtyCell>>, r: usize| {
        while g.len() <= r {
            g.push(vec![TtyCell::default(); cols]);
        }
    };

    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        match ch {
            '\x1b' => {
                if i + 1 < bytes.len() && bytes[i + 1] == '[' {
                    // CSI sequence
                    let mut j = i + 2;
                    while j < bytes.len() && !('@'..='~').contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() {
                        let cmd = bytes[j];
                        let params: String = bytes[i + 2..j].iter().collect();
                        let p1 = params
                            .split(';')
                            .next()
                            .and_then(|s| s.parse::<usize>().ok());
                        match cmd {
                            'm' => {
                                if params.is_empty() || params == "0" {
                                    active_sgr.clear();
                                } else if is_allowed_sgr_param(&params) {
                                    active_sgr = params;
                                }
                            }
                            'A' => row = row.saturating_sub(p1.unwrap_or(1).max(1)),
                            'B' => {
                                row = (row + p1.unwrap_or(1).max(1)).min(64);
                                ensure_row(&mut grid, row);
                            }
                            'C' => col = (col + p1.unwrap_or(1).max(1)).min(cols - 1),
                            'D' => col = col.saturating_sub(p1.unwrap_or(1).max(1)),
                            'G' => col = p1.unwrap_or(1).saturating_sub(1).min(cols - 1),
                            'H' | 'f' => {
                                let mut it =
                                    params.split(';').filter_map(|s| s.parse::<usize>().ok());
                                let r = it.next().unwrap_or(1).saturating_sub(1).min(64);
                                let c = it.next().unwrap_or(1).saturating_sub(1).min(cols - 1);
                                row = r;
                                col = c;
                                ensure_row(&mut grid, row);
                            }
                            'J' => {
                                if p1.unwrap_or(0) == 2 {
                                    grid = vec![vec![TtyCell::default(); cols]];
                                    row = 0;
                                    col = 0;
                                } else {
                                    ensure_row(&mut grid, row);
                                    for cell in &mut grid[row][col..cols] {
                                        *cell = TtyCell::default();
                                    }
                                    grid.truncate(row + 1);
                                }
                            }
                            'K' => {
                                ensure_row(&mut grid, row);
                                match p1.unwrap_or(0) {
                                    2 => {
                                        for cell in &mut grid[row][0..cols] {
                                            *cell = TtyCell::default();
                                        }
                                    }
                                    1 => {
                                        for cell in &mut grid[row][0..=col.min(cols - 1)] {
                                            *cell = TtyCell::default();
                                        }
                                    }
                                    _ => {
                                        for cell in &mut grid[row][col..cols] {
                                            *cell = TtyCell::default();
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        i = j + 1;
                        continue;
                    }
                } else if i + 1 < bytes.len() && matches!(bytes[i + 1], ']' | 'P' | '^' | '_') {
                    // OSC / DCS / PM / APC: consume until BEL or ST (ESC \)
                    let mut j = i + 2;
                    while j < bytes.len() {
                        if bytes[j] == '\x07' {
                            j += 1;
                            break;
                        }
                        if bytes[j] == '\x1b' && j + 1 < bytes.len() && bytes[j + 1] == '\\' {
                            j += 2;
                            break;
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
                i += 1;
            }
            '\r' => {
                col = 0;
                i += 1;
            }
            '\n' => {
                row += 1;
                col = 0;
                ensure_row(&mut grid, row);
                i += 1;
            }
            '\t' => {
                col = ((col / 8) + 1) * 8;
                if col >= cols {
                    row += 1;
                    col = 0;
                    ensure_row(&mut grid, row);
                }
                i += 1;
            }
            '\x08' | '\x7f' => {
                if col > 0 {
                    col -= 1;
                    ensure_row(&mut grid, row);
                    grid[row][col] = TtyCell::default();
                }
                i += 1;
            }
            c if (c as u32) < 0x20 || ((0x80..=0x9f).contains(&(c as u32))) => {
                i += 1;
            }
            c => {
                if col >= cols {
                    row += 1;
                    col = 0;
                }
                ensure_row(&mut grid, row);
                grid[row][col] = TtyCell {
                    ch: c,
                    sgr: active_sgr.clone(),
                };
                col += 1;
                i += 1;
            }
        }
    }

    // Trim trailing empty rows while keeping at least 1 row
    while grid.len() > 1
        && grid
            .last()
            .is_some_and(|r| r.iter().all(|cell| cell.ch == ' ' && cell.sgr.is_empty()))
    {
        grid.pop();
    }

    grid.into_iter()
        .map(|cells| {
            let last_non_blank = cells
                .iter()
                .rposition(|c| c.ch != ' ' || !c.sgr.is_empty())
                .map(|p| p + 1)
                .unwrap_or(0);
            let mut line = String::new();
            let mut cur_sgr = String::new();
            for cell in cells.into_iter().take(last_non_blank) {
                if color_enabled && cell.sgr != cur_sgr {
                    if cell.sgr.is_empty() {
                        line.push_str("\x1b[0m");
                    } else {
                        line.push_str(&format!("\x1b[{}m", cell.sgr));
                    }
                    cur_sgr = cell.sgr;
                }
                line.push(cell.ch);
            }
            if color_enabled && !cur_sgr.is_empty() {
                line.push_str("\x1b[0m");
            }
            line
        })
        .collect()
}

fn render_virtual_tty_screen(title: &str, stream: &str, col: &Colorizer) {
    let term_w = crate::terminal::width().clamp(52, 100);
    let inner_w = term_w.saturating_sub(6);
    let lines = emulate_virtual_tty_lines(stream, inner_w, col.enabled());
    if lines.iter().all(|l| l.trim().is_empty()) {
        return;
    }
    let header_label = format!("─ {title} ");
    let fill_len = inner_w.saturating_sub(UnicodeWidthStr::width(header_label.as_str()));
    println!("  ┌{header_label}{}──┐", "─".repeat(fill_len));
    for line in &lines {
        let padded = pad_display(line, inner_w);
        println!("  │ {padded} │");
    }
    println!("  └{}┘", "─".repeat(inner_w + 2));
}

pub fn render_pod_case(v: &PodCaseView, sections: &[String], col: &Colorizer) {
    let ns = v.pod.pod_namespace.as_deref().unwrap_or("-");
    let name = v.pod.pod_name.as_deref().unwrap_or("-");
    let sandbox = v.pod.sandbox_status.as_deref().unwrap_or("UNSPECIFIED");
    let bar = "═".repeat(78);
    println!("{}", col.bold(&bar));
    println!(
        " {}  {}/{}   uid:{}   node:{}   [{}]",
        col.cyan("POD CASE"),
        col.bold(ns),
        col.bold(name),
        v.pod.pod_uid,
        v.pod.node_name,
        col.badge(sandbox)
    );
    println!("{}", col.bold(&bar));

    if section_enabled(sections, "01", &["boundary", "header", "capture"]) {
        section_header("01", "Capture Window & Policy Boundary", col);
        println!(
            "  pod_state     : {}   ip: {}   pause_pid: {}   netns: {}   mntns: {}",
            col.badge(&v.pod.state),
            v.pod.pod_ip.as_deref().unwrap_or("-"),
            v.pod
                .pause_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string()),
            v.pod
                .netns_inum
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string()),
            v.pod
                .mntns_inum
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string()),
        );
        println!(
            "  counts        : live_procs={}  dead_slab={}  target_dumps={}  confidence={}",
            v.pod.live_proc_count,
            v.pod.dead_slab_count,
            v.pod.target_dump_count,
            col.badge(&v.pod.confidence)
        );
        if let Some(ref cause) = v.pod.death_cause {
            println!("  death_cause   : {}", col.badge(cause));
        }
        println!(
            "  clock_window  : {}  {} -> {}",
            v.clock_domain.as_deref().unwrap_or("UNSPECIFIED"),
            v.capture_window_start.as_deref().unwrap_or("-"),
            v.capture_window_end.as_deref().unwrap_or("-")
        );
        let b = &v.capture_boundary;
        println!(
            "  policy        : {}  (excl_anon_pages={}  excl_free_pages={}  slab_pages={}  pagecache_pages={})",
            col.badge(&b.policy_mode),
            b.excluded_anon_pages,
            b.excluded_buddy_free_pages,
            b.captured_slab_pages,
            b.captured_pagecache_pages
        );
        println!(
            "  daemon_cores  : supplied={}  matched_cores={}  carved_artifacts={}",
            b.daemon_core_supplied, b.matched_cores, b.carved_count
        );
        if let Some(ref note) = b.policy_note {
            println!("  policy_note   : {}", col.dim(note));
        }
    }

    if section_enabled(sections, "02", &["slab", "decay"]) {
        section_header("02", "SLAB Dead-Task Decay & Namespace Audit", col);
        if v.slab_decay.is_empty() && v.slab_namespaces.is_empty() {
            println!("  (no SLAB dead tasks or namespace proxies matched this pod)");
        } else {
            for sd in &v.slab_decay {
                let spoof = if sd.spoofed_kthread != 0 {
                    format!(" {}", col.red("KTHREAD_NAME_MISMATCH"))
                } else {
                    String::new()
                };
                println!(
                    "  task {}  pid={} tgid={} comm={} state={} parent={}{}",
                    sd.task_address,
                    sd.host_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sd.host_tgid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    col.bold(sd.comm.as_deref().unwrap_or("-")),
                    sd.state.as_deref().unwrap_or("-"),
                    sd.parent_comm.as_deref().unwrap_or("-"),
                    spoof
                );
                println!("    decay       : {}", format_slab_decay_bar(sd, col));
                println!(
                    "    exit        : exit_code={} term_signal={} exit_status={} oom_score_adj={}",
                    sd.exit_code
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sd.term_signal
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sd.exit_status
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sd.oom_score_adj
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                );
                if let Some(ref cg) = sd.cgroup_path {
                    println!("    cgroup      : {}", col.dim(cg));
                }
            }
            for ns_entry in &v.slab_namespaces {
                println!(
                    "  nsproxy {}  nodename={}  netns={}  mntns={}  status={}",
                    ns_entry.nsproxy_address,
                    ns_entry.nodename.as_deref().unwrap_or("-"),
                    ns_entry
                        .netns_inum
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    ns_entry
                        .mntns_inum
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    ns_entry.status.as_deref().unwrap_or("-")
                );
            }
        }
    }

    if section_enabled(sections, "03", &["tree", "process", "processes", "env"]) {
        section_header(
            "03",
            "Process Tree, Execution Context & Code Anomalies",
            col,
        );
        if v.processes.is_empty() {
            println!("  (no matched live/core processes)");
        } else {
            for cp in &v.processes {
                render_case_process(cp, col);
            }
        }
    }

    if section_enabled(sections, "04", &["tty", "pty", "syscall"]) {
        section_header("04", "PTY/TTY Ring Buffers & Syscall Buffers", col);
        if v.tty_buffers.is_empty() && v.syscall_buffers.is_empty() {
            println!("  (no TTY/PTY or syscall buffer payloads captured for this pod)");
        } else {
            for tty in &v.tty_buffers {
                println!(
                    "  TTY {} ({}) driver={} pgrp={} sid={} bytes={} src={}",
                    col.bold(&tty.tty_name),
                    tty.tty_address,
                    tty.driver_name.as_deref().unwrap_or("-"),
                    tty.pgrp_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".into()),
                    tty.session_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".into()),
                    tty.recovered_bytes,
                    tty.source
                );
                let mut combined = String::new();
                if let Some(ref s) = tty.echo_buf_utf8 {
                    if !s.is_empty() {
                        combined.push_str(s);
                    }
                }
                if let Some(ref s) = tty.flip_active_utf8 {
                    if !s.is_empty() {
                        if !combined.is_empty() && !combined.ends_with('\n') {
                            combined.push('\n');
                        }
                        combined.push_str(s);
                    }
                }
                if combined.is_empty() {
                    if let Some(ref s) = tty.read_buf_utf8 {
                        if !s.is_empty() {
                            combined.push_str(s);
                        }
                    }
                }
                if combined.is_empty() {
                    if let Some(ref s) = tty.flip_free_residual_utf8 {
                        if !s.is_empty() {
                            combined.push_str(s);
                        }
                    }
                }
                if !combined.is_empty() {
                    render_virtual_tty_screen(
                        &format!("TTY {} (reconstructed)", tty.tty_name),
                        &combined,
                        col,
                    );
                }
                if col.detail {
                    if let Some(ref s) = tty.read_buf_utf8 {
                        if !s.is_empty() {
                            println!("    read_buf    : {}", col.green(s));
                        }
                    }
                    if let Some(ref s) = tty.echo_buf_utf8 {
                        if !s.is_empty() {
                            println!("    echo_buf    : {s}");
                        }
                    }
                    if let Some(ref s) = tty.flip_active_utf8 {
                        if !s.is_empty() {
                            println!("    flip_active : {}", col.yellow(s));
                        }
                    }
                    if let Some(ref s) = tty.flip_free_residual_utf8 {
                        if !s.is_empty() {
                            println!("    flip_free   : {}", col.magenta(s));
                        }
                    }
                }
            }
            for sb in &v.syscall_buffers {
                println!(
                    "  SYSCALL_BUF tid={} fd={:?} arg={} role={} bytes={:?}/{:?} :: {}",
                    sb.tid,
                    sb.fd,
                    sb.argument.as_deref().unwrap_or("-"),
                    sb.role.as_deref().unwrap_or("-"),
                    sb.recovered_bytes,
                    sb.requested_bytes,
                    sb.preview_utf8.as_deref().unwrap_or("")
                );
            }
        }
    }

    if section_enabled(sections, "05", &["runtime", "objects", "go", "rust"]) {
        section_header("05", "Runtime Decoded State (Go / Rust / Native)", col);
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        for obj in &v.runtime_objects {
            *by_kind.entry(obj.object_kind.as_str()).or_default() += 1;
        }
        let kind_summary: Vec<String> = by_kind
            .iter()
            .map(|(k, cnt)| format!("{k}={cnt}"))
            .collect();
        println!(
            "  goroutines={}  code_units={}  runtime_objects={} ({})  roots={}  links={}",
            v.goroutines_total,
            v.code_units_total,
            v.runtime_objects.len(),
            if kind_summary.is_empty() {
                "none".to_string()
            } else {
                kind_summary.join(", ")
            },
            v.runtime_roots.len(),
            v.evidence_links.len(),
        );
        let mut structured_shown = 0usize;
        let mut raw_shown = 0usize;
        let mut omitted = 0usize;
        for obj in &v.runtime_objects {
            let is_structured = matches!(
                obj.object_kind.as_str(),
                "go_value"
                    | "rust_hashmap"
                    | "rust_box_dyn"
                    | "rust_arc_dyn"
                    | "rust_ref_dyn"
                    | "rust_tokio_task"
                    | "rust_global"
                    | "native_global"
                    | "native_stdio_file"
                    | "cpp_vtable_instance"
            );
            if is_structured {
                if structured_shown >= 40 {
                    omitted += 1;
                    continue;
                }
                structured_shown += 1;
            } else {
                if raw_shown >= 15 {
                    omitted += 1;
                    continue;
                }
                raw_shown += 1;
            }
            let root_tag = if obj.roots.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = obj
                    .roots
                    .iter()
                    .take(2)
                    .map(|r| {
                        let k = r.get("kind").and_then(Value::as_str).unwrap_or("root");
                        let sym = r
                            .get("symbol_name")
                            .or_else(|| r.get("func_name"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let sec = r
                            .get("section_name")
                            .and_then(Value::as_str)
                            .map(|s| format!(" {s}"))
                            .unwrap_or_default();
                        format!("{k}:{sym}{sec}")
                    })
                    .collect();
                format!(" root=[{}]", parts.join(","))
            };
            let bind_tag = if obj.resource_bindings.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = obj
                    .resource_bindings
                    .iter()
                    .take(3)
                    .map(|b| {
                        let fd = b
                            .get("fd_number")
                            .and_then(Value::as_i64)
                            .map(|n| format!("fd={n}"))
                            .unwrap_or_else(|| "fd=?".into());
                        let bk = b.get("binding_kind").and_then(Value::as_str).unwrap_or("");
                        if bk.is_empty() {
                            fd
                        } else {
                            format!("{fd}({bk})")
                        }
                    })
                    .collect();
                format!(" bind=[{}]", parts.join(","))
            };
            println!(
                "  [{}] {} @ {} type={} ({}){}{} -> {}",
                col.cyan(&obj.object_kind),
                obj.comm.as_deref().unwrap_or(&obj.target_id),
                obj.address.as_deref().unwrap_or("-"),
                obj.type_name.as_deref().unwrap_or("-"),
                obj.status,
                root_tag,
                bind_tag,
                truncate_display(&obj.summary_text, 140)
            );
        }
        if omitted > 0 {
            println!(
                "  {}",
                col.dim(&format!(
                    "... +{omitted} additional runtime objects (pass --json for full inventory)"
                ))
            );
        }
        if v.filtered_boilerplate_objects > 0 {
            println!(
                "  {}",
                col.dim(&format!(
                    "... +{} runtime stdlib boilerplate objects filtered by default (use `show objects --all` to inspect)",
                    v.filtered_boilerplate_objects
                ))
            );
        }
    }

    if section_enabled(sections, "06", &["net", "network", "peer", "between"]) {
        section_header(
            "06",
            "Network Sockets, TIME_WAIT & Peer RAM Correlation",
            col,
        );
        println!(
            "  sockets={}  timewait_sockets={}  relations={}",
            v.sockets.len(),
            v.timewait_sockets.len(),
            v.relations.len()
        );
        for sk in v.sockets.iter().take(20) {
            let local = format!(
                "{}:{}",
                sk.src_ip.as_deref().unwrap_or("*"),
                sk.src_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "*".to_string())
            );
            let remote = format!(
                "{}:{}",
                sk.dst_ip.as_deref().unwrap_or("*"),
                sk.dst_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "*".to_string())
            );
            println!(
                "  SOCK {:5} {:11} {} -> {} netns={:?} pids={:?}{}",
                sk.protocol,
                sk.state.as_deref().unwrap_or("-"),
                local,
                remote,
                sk.netns_inum,
                sk.owner_pids,
                sk.payload_preview
                    .as_deref()
                    .map(|p| format!(" payload={}", truncate_display(p, 60)))
                    .unwrap_or_default()
            );
        }
        for tw in v.timewait_sockets.iter().take(12) {
            println!(
                "  TIME_WAIT  {}:{} -> {}:{} netns={:?}",
                tw.src_ip.as_deref().unwrap_or("*"),
                tw.src_port.unwrap_or(0),
                tw.dst_ip.as_deref().unwrap_or("*"),
                tw.dst_port.unwrap_or(0),
                tw.netns_inum
            );
        }
        for rel in &v.relations {
            let tier = rel.tier.as_deref().unwrap_or("-");
            let cat = rel.flow_category.as_deref().unwrap_or("workload");
            println!(
                "  REL {} [{} / {} / {}] {}:{} ({}) -> {}:{} ({}){}",
                rel.relation_kind,
                col.badge(tier),
                cat,
                col.badge(rel.confidence.as_deref().unwrap_or("-")),
                rel.src_node.as_deref().unwrap_or("-"),
                rel.src_pod_name.as_deref().unwrap_or("-"),
                rel.src_endpoint.as_deref().unwrap_or("-"),
                rel.dst_node.as_deref().unwrap_or("-"),
                rel.dst_pod_name.as_deref().unwrap_or("-"),
                rel.dst_endpoint.as_deref().unwrap_or("-"),
                rel.service_vip
                    .as_deref()
                    .map(|vip| format!(" via_vip={vip}"))
                    .unwrap_or_default()
            );
            render_relation_basis(&rel.basis, col);
        }
    }

    if section_enabled(sections, "07", &["vfs", "dcache", "carved", "oom"]) {
        section_header("07", "VFS Residuals & Carved Artifacts", col);
        if v.vfs_residuals.is_empty() && v.carved_artifacts.is_empty() {
            println!("  (no VFS residuals or carved artifacts matched this pod)");
        } else {
            for vf in v.vfs_residuals.iter().take(20) {
                println!(
                    "  VFS [{} / {}] unlinked={} size={:?} path={} {}",
                    vf.fs_kind.as_deref().unwrap_or("-"),
                    vf.vfs_state.as_deref().unwrap_or("-"),
                    vf.unlinked,
                    vf.size_bytes,
                    vf.path.as_deref().unwrap_or("-"),
                    vf.preview
                        .as_deref()
                        .map(|p| format!("| {}", truncate_display(p, 70)))
                        .unwrap_or_default()
                );
            }
            for ca in v.carved_artifacts.iter().take(25) {
                println!(
                    "  CARVED [{} / {}] pid={:?} addr={} :: {}",
                    col.magenta(&ca.kind),
                    ca.source,
                    ca.host_pid,
                    ca.address_or_path.as_deref().unwrap_or("-"),
                    truncate_display(ca.text_preview.as_deref().unwrap_or(""), 120)
                );
            }
        }
    }

    if section_enabled(sections, "08", &["gaps", "provenance", "boundary_gaps"]) {
        section_header("08", "Provenance & Evidence Gaps", col);
        if v.evidence_gaps.is_empty() {
            println!("  (no explicit evidence boundaries or diagnostics recorded)");
        } else {
            for gap in &v.evidence_gaps {
                println!(
                    "  [{}] {}: {}",
                    col.badge(&gap.severity),
                    col.badge(&gap.code),
                    gap.message
                );
            }
        }
    }

    if section_enabled(sections, "09", &["chains", "chain", "cross_layer"]) {
        section_header("09", "Cross-Layer Semantic Evidence Chains", col);
        if v.chains.is_empty() {
            println!("  (no cross-layer chains linked to this pod)");
        } else {
            render_chain_lines(&v.chains, 20, col);
        }
    }

    if section_enabled(sections, "10", &["secrets", "secret", "lineage", "jwt"]) {
        section_header("10", "Secret & ServiceAccount JWT Lineage", col);
        if v.secrets.is_empty() {
            println!("  (no unmasked secrets or ServiceAccount JWTs linked to this pod)");
        } else {
            render_secret_lines(&v.secrets, 20, col);
        }
    }

    if section_enabled(sections, "11", &["sessions", "session", "http", "wire"]) {
        section_header("11", "Plaintext Session Buffers (HTTP / Wire)", col);
        if v.sessions.is_empty() {
            println!("  (no plaintext session buffers matched this pod)");
        } else {
            render_session_lines(&v.sessions, 20, col);
        }
    }

    if section_enabled(sections, "12", &["drift", "elf", "container_drift"]) {
        section_header("12", "Container Drift & Kernel ELF Reconstruction", col);
        if v.drift_files.is_empty() {
            println!("  (no post-start container drift files matched this pod)");
        } else {
            render_drift_lines(&v.drift_files, 20, col);
        }
    }
    if section_enabled(sections, "13", &["control", "control-sockets"]) {
        section_header("13", "Runtime Control Sockets", col);
        render_control_sockets(&v.control, col);
    }
    if section_enabled(sections, "14", &["share-host"]) {
        section_header("14", "Host Sharing", col);
        render_share_host(&v.share_host, col);
    }
    if section_enabled(sections, "15", &["host-access"]) {
        section_header("15", "Host Access", col);
        render_host_access(&v.host_access, col);
    }
    if section_enabled(sections, "16", &["api", "api-usage"]) {
        section_header("16", "ServiceAccount token API usage", col);
        crate::api_render::render(&v.api, col);
    }
}

pub fn render_control_sockets(
    v: &rrudrok_storage::control_socket::ControlSocketView,
    col: &Colorizer,
) {
    println!("{}", col.cyan("RRUDROK  Runtime control sockets"));
    println!("{}", col.badge(&v.feature_status.to_uppercase()));
    for r in &v.reasons {
        println!("  {}", safe_text(r));
    }
    let rows: Vec<Vec<String>> = v
        .connections
        .iter()
        .map(|c| {
            vec![
                safe_text(&c.scope.node_name),
                c.holders
                    .iter()
                    .map(|h| {
                        format!(
                            "{}  {} pid={} fd={:?}",
                            safe_text(
                                h.pod_name
                                    .as_deref()
                                    .or(h.pod_uid.as_deref())
                                    .unwrap_or("host")
                            ),
                            safe_text(&h.comm),
                            h.host_pid,
                            h.fds
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                c.candidate_paths
                    .iter()
                    .map(|p| safe_text(p))
                    .collect::<Vec<_>>()
                    .join("\n"),
                if c.facts.iter().any(|f| f == "bidirectional_peer_observed") {
                    "reciprocal"
                } else if c.facts.iter().any(|f| f == "peer_link_observed") {
                    "observed"
                } else {
                    "unknown"
                }
                .into(),
                safe_text(&c.status),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "FD HOLDERS",
            "ENDPOINT CANDIDATE",
            "PEER",
            "COVERAGE",
        ],
        &rows,
        col,
    );
    for c in &v.connections {
        println!("\n{}", col.cyan(&safe_text(&c.id)));
        if col.detail {
            for e in &c.endpoints {
                println!(
                    "  Socket {:#x}  peer={}  name={}",
                    e.socket,
                    e.peer
                        .map(|p| format!("{p:#x}"))
                        .unwrap_or("unknown".into()),
                    safe_text(&e.name.display())
                );
            }
            println!("  Facts   {}", safe_text(&c.facts.join(", ")));
            println!("  Limits  {}", safe_text(&c.reasons.join(", ")));
            for h in &c.holders {
                println!(
                    "  Holder  pid={} fd={:?} role={} process={}",
                    h.host_pid,
                    h.fds,
                    safe_text(&h.caller_role),
                    safe_text(&h.process_key)
                );
            }
        }
        for call in v.calls.iter().filter(|call| call.connection_id == c.id) {
            println!(
                "  {}  stream={}  {}",
                safe_text(call.method.as_deref().unwrap_or("method unknown")),
                call.stream_id,
                col.badge(&call.status)
            );
            println!(
                "  RPC status={}  command exit={}  response={}",
                call.grpc_status
                    .map(|n| n.to_string())
                    .unwrap_or("unknown".into()),
                call.exit_code
                    .map(|n| n.to_string())
                    .unwrap_or("unknown".into()),
                safe_text(call.response_semantics.as_deref().unwrap_or("unknown"))
            );
            println!("  Bytes {}", safe_text(&call.byte_coverage.join(", ")));
            if col.detail {
                for (label, value) in [("Request", &call.request), ("Response", &call.response)] {
                    if let Some(v) = value {
                        println!("  {label} {}", safe_text(&v.to_string()));
                    }
                }
                println!("  Limits {}", safe_text(&call.reasons.join(", ")));
            }
            println!(
                "  {}",
                col.dim(&format!("Evidence {}", safe_text(&call.id)))
            );
        }
        if !v.calls.iter().any(|call| call.connection_id == c.id) {
            println!("  RPC unavailable: no decodable request/response retained");
        }
        if col.detail {
            for e in v.evidence.iter().filter(|e| e.connection_id == c.id) {
                println!(
                    "  {}",
                    col.dim(&format!(
                        "Evidence {}  {} bytes  consumed={:?}  {}",
                        e.id, e.original_length, e.consumed_offset, e.status
                    ))
                );
            }
        }
    }
    println!(
        "{}",
        col.dim("FD holder != proven sender. Retained bytes are not a complete call history.")
    );
}

fn render_case_process(cp: &CaseProcessEntry, col: &Colorizer) {
    let p = &cp.process;
    let rt = match (p.runtime_family.as_deref(), p.runtime_version.as_deref()) {
        (Some(f), Some(v)) => format!("{f} {v}"),
        (Some(f), None) => f.to_string(),
        _ => "unknown".to_string(),
    };
    println!(
        "  PID {} (ppid={:?}) {}  runtime=[{}]  match={}",
        p.host_pid,
        p.ppid,
        col.bold(&p.comm),
        rt,
        col.badge(&p.match_status)
    );
    if let Some(ref exe) = cp.exe_path {
        println!("    exe     : {exe}");
    }
    if !cp.cmdline.is_empty() {
        println!("    cmdline : {}", cp.cmdline.join(" "));
    }
    if !cp.environ.is_empty() {
        println!("    environ : {}", cp.environ.join("  "));
    }
    for act in cp.active_syscalls.iter().take(8) {
        println!(
            "    tid {:<6} syscall={} ({}) fd={:?} vma={} backing={}",
            act.tid,
            act.syscall_name.as_deref().unwrap_or("-"),
            act.syscall_status.as_deref().unwrap_or("-"),
            act.target_fd,
            act.vma_path.as_deref().unwrap_or("-"),
            act.backing_status.as_deref().unwrap_or("-")
        );
    }
    for anom in &cp.code_anomalies {
        println!(
            "    ANOMALY {} [{}..{}] perms={} pages={} backing={}",
            col.red(&anom.kind),
            anom.vma_start,
            anom.vma_end,
            anom.perms,
            anom.modified_pages,
            anom.backing_path.as_deref().unwrap_or("ANONYMOUS")
        );
    }
}

fn render_relation_basis(basis: &Value, col: &Colorizer) {
    if let Some(seq) = basis.get("tcp_seq_check") {
        let avail = seq
            .get("available")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let matched = seq
            .get("matched")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if avail {
            println!(
                "    tcp_seq_check     : matched={} src_snd_nxt={} dst_rcv_nxt={} fwd_delta={} dst_snd_nxt={} src_rcv_nxt={} rev_delta={}",
                matched,
                seq.get("src_snd_nxt").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                seq.get("dst_rcv_nxt").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                seq.get("fwd_delta_bytes").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                seq.get("dst_snd_nxt").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                seq.get("src_rcv_nxt").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                seq.get("rev_delta_bytes").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
            );
        }
    }
    if let Some(arr) = basis
        .get("peer_ram_payload_matches")
        .and_then(|v| v.as_array())
    {
        for m in arr.iter().take(6) {
            if let Some(tok) = m.as_str() {
                println!(
                    "    {}  token={}",
                    col.badge("PEER_RAM_PAYLOAD"),
                    truncate_display(tok, 110)
                );
            } else {
                let preview = m.get("preview").and_then(|v| v.as_str()).unwrap_or("-");
                println!(
                    "    {}  {}",
                    col.badge("PEER_RAM_PAYLOAD"),
                    truncate_display(preview, 110)
                );
            }
        }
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
                let source = if p.target_id.is_some() {
                    "CORE"
                } else {
                    "KERNEL ONLY"
                };
                println!("{indent}{} {}{}{} [{source}]", p.host_pid, p.comm, rt, pod);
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

    for has_core in [true, false] {
        let selected: Vec<_> = procs
            .iter()
            .filter(|p| p.target_id.is_some() == has_core)
            .collect();
        if selected.is_empty() {
            continue;
        }
        evidence_divider(
            &format!(
                "{} ({} shown)",
                if has_core {
                    "Core analysis targets"
                } else {
                    "Kernel observations without Core"
                },
                selected.len()
            ),
            col,
        );
        let rows: Vec<Vec<String>> = selected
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
                ]
            })
            .collect();
        print_table(
            &[
                "NODE", "PID", "PPID", "COMM", "POD", "MATCH", "RUNTIME", "VERSION",
            ],
            &rows,
            col,
        );
    }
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
        if let Some(pcomm) = id.get("parent_comm").and_then(|x| x.as_str()) {
            let shim = id
                .get("is_shim_exec_child")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let delta = id.get("delta_ticks_after_sandbox").and_then(|x| x.as_u64());
            println!(
                "  parent_comm : {}  shim_exec_child={}  delta_ticks_after_sandbox={}",
                safe_text(pcomm),
                shim,
                delta
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
        }
        if let Some(exe) = id.get("exe_path").and_then(|x| x.as_str()) {
            let unlinked = id
                .get("exe_unlinked")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let spoof = id
                .get("spoofed_comm")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            println!(
                "  exe_path    : {}{}{}",
                safe_text(exe),
                if unlinked { " (unlinked)" } else { "" },
                if spoof { " [COMM_EXE_DIVERGENCE]" } else { "" }
            );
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
        if let Some(sargv) = id.get("stack_argv").and_then(|x| x.as_array()) {
            let joined: Vec<String> = sargv
                .iter()
                .filter_map(|x| x.as_str())
                .map(safe_text)
                .collect();
            if !joined.is_empty() {
                println!("  stack_argv  : {}", joined.join(" "));
            }
        }
        if let Some(gmod) = id.get("go_module_path").and_then(|x| x.as_str()) {
            let gmain = id
                .get("go_main_module")
                .and_then(|x| x.as_str())
                .unwrap_or("-");
            println!(
                "  go_module   : {} (main={})",
                safe_text(gmod),
                safe_text(gmain)
            );
        }
        if let Some(prov) = id.get("host_daemon_provenance") {
            let mem_src = prov
                .get("memory_source")
                .and_then(|x| x.as_str())
                .unwrap_or("-");
            let cw = prov.get("capture_window");
            let started = cw
                .and_then(|c| c.get("started_at"))
                .and_then(|x| x.as_str())
                .unwrap_or("-");
            let finished = cw
                .and_then(|c| c.get("finished_at"))
                .and_then(|x| x.as_str())
                .unwrap_or("-");
            println!(
                "  daemon_src  : {}  capture={} -> {}",
                safe_text(mem_src),
                safe_text(started),
                safe_text(finished)
            );
            if let Some(va) = prov.get("vma_availability") {
                let total = va
                    .get("total_vma_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let avail = va
                    .get("available_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let unavail = va
                    .get("unavailable_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let pol_excl = va
                    .get("policy_excluded_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let unmap = va
                    .get("unmapped_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let heap_av = va
                    .get("heap_rw_available_bytes")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                println!(
                    "  vma_avail   : total={}B  available={}B (heap_rw={}B)  unavailable={}B (policy_excluded={}B unmapped={}B)",
                    total, avail, heap_av, unavail, pol_excl, unmap
                );
                if col.detail {
                    if let Some(ranges) = va.get("available_ranges").and_then(|x| x.as_array()) {
                        for r in ranges.iter().take(16) {
                            let s = r.get("start_va").and_then(|x| x.as_u64()).unwrap_or(0);
                            let e = r.get("end_va").and_then(|x| x.as_u64()).unwrap_or(0);
                            let perms = r.get("perms").and_then(|x| x.as_str()).unwrap_or("-");
                            let path = r.get("path").and_then(|x| x.as_str()).unwrap_or("");
                            println!(
                                "    vma_range : {:#x}..{:#x} {} {}",
                                s,
                                e,
                                safe_text(perms),
                                safe_text(path)
                            );
                        }
                    }
                }
            }
        }
        if let Some(mounts) = id.get("host_mounts").and_then(|x| x.as_array()) {
            let mut notable = Vec::new();
            let mut hidden_kubelet = 0usize;
            for m in mounts {
                let dst = m
                    .get("mountpoint")
                    .or_else(|| m.get("mount_point"))
                    .or_else(|| m.get("destination"))
                    .or_else(|| m.get("container_path"))
                    .or_else(|| m.get("path"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("-");
                let src = m
                    .get("source_path")
                    .or_else(|| m.get("source"))
                    .or_else(|| m.get("root"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("-");
                let kind = m
                    .get("exposure_kind")
                    .or_else(|| m.get("kind"))
                    .or_else(|| m.get("fs_type"))
                    .or_else(|| m.get("reason"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("-");
                if !col.detail && kind == "kubelet_dir" {
                    hidden_kubelet += 1;
                    continue;
                }
                notable.push((dst, src, kind));
            }
            if !notable.is_empty() || hidden_kubelet > 0 {
                println!(
                    "  host_mounts ({}{}):",
                    notable.len(),
                    if hidden_kubelet > 0 {
                        format!(" shown, {hidden_kubelet} kubelet_dir hidden; --detail")
                    } else {
                        String::new()
                    }
                );
                for (dst, src, kind) in notable {
                    println!(
                        "    {} <- {} ({})",
                        safe_text(dst),
                        safe_text(src),
                        safe_text(kind)
                    );
                }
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
                let show_n = if col.detail { items.len() } else { 40 };
                for item in items.iter().take(show_n) {
                    println!("    {item}");
                }
                if items.len() > show_n {
                    println!(
                        "    {}",
                        col.dim(&format!(
                            "... +{} more environ entries (--detail to show all)",
                            items.len() - show_n
                        ))
                    );
                }
            }
        }
    }
    if !v.threads.is_empty() {
        println!();
        println!("  {} ({})", col.bold("Kernel Threads"), v.threads.len());
        let t_limit = if col.detail { v.threads.len() } else { 16 };
        for th in v.threads.iter().take(t_limit) {
            println!(
                "    tid={}  comm={}  task={}  rip={}  rsp={}",
                th.tid,
                th.comm
                    .as_deref()
                    .map(safe_text)
                    .unwrap_or_else(|| "-".into()),
                th.task_address.as_deref().unwrap_or("-"),
                th.rip.as_deref().unwrap_or("-"),
                th.rsp.as_deref().unwrap_or("-"),
            );
        }
        if v.threads.len() > t_limit {
            println!(
                "    {}",
                col.dim(&format!(
                    "... +{} more threads (--detail)",
                    v.threads.len() - t_limit
                ))
            );
        }
    }
    if !v.goroutines.is_empty() {
        println!();
        let gv = GoroutinesView {
            goroutines: v.goroutines.clone(),
            unsupported_targets: Vec::new(),
        };
        render_goroutines(&gv, col);
    }
    if !v.runtime_objects.is_empty() {
        println!();
        render_objects(&v.runtime_objects, 0, col);
    }
    if !v.code_units.is_empty() {
        println!();
        render_code(&v.code_units, col);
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
    println!("{}", col.bold("Captured File Content Export"));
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
    println!("  missing_ranges  : {}", res.missing_gaps.len());
    println!("  output_limit    : {}", res.output_limit_reached);
    println!("  read_failures   : {}", res.read_failures.len());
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
            "KT_MISMATCH",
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

pub fn render_goroutines_with_query(v: &GoroutinesView, query: Option<&str>, col: &Colorizer) {
    if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
        println!(
            "  {}  {}  ({} matching goroutine(s))",
            col.bold("QUERY"),
            col.cyan(&safe_text(q)),
            v.goroutines.len()
        );
        println!();
    }
    render_goroutines(v, col);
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
    if col.detail {
        for g in &v.goroutines {
            let Some(frames) = g
                .detail
                .as_ref()
                .and_then(|d| d.get("frames"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            println!();
            println!(
                "  {}  goid={}  g_addr={}  status={}  wait={}  target={}",
                col.bold("GOROUTINE FRAMES"),
                g.goid,
                g.g_address.as_deref().unwrap_or("-"),
                g.status_label.as_deref().unwrap_or("-"),
                g.waitreason.as_deref().unwrap_or("-"),
                g.target_id
            );
            for (fallback_idx, fr) in frames.iter().enumerate() {
                let idx = fr
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(fallback_idx as u64);
                let pc = fr.get("pc").and_then(Value::as_str).unwrap_or("-");
                let sp = fr.get("sp").and_then(Value::as_str).unwrap_or("-");
                let func = fr
                    .get("function")
                    .or_else(|| fr.get("func_name"))
                    .and_then(Value::as_str)
                    .map(safe_text)
                    .unwrap_or_else(|| "-".to_string());
                let sfile = fr
                    .get("source_file")
                    .or_else(|| fr.get("file"))
                    .and_then(Value::as_str)
                    .map(safe_text);
                let sline = fr
                    .get("source_line")
                    .or_else(|| fr.get("line"))
                    .and_then(Value::as_i64);
                let loc = match (sfile, sline) {
                    (Some(f), Some(l)) if l > 0 => format!("  ({f}:{l})"),
                    (Some(f), _) => format!("  ({f})"),
                    _ => String::new(),
                };
                println!("    #{idx:<2}  {pc}  sp={sp}  {func}{loc}");
            }
        }
    }
}

fn format_code_source(u: &CodeUnitView) -> String {
    match (&u.source_file, u.source_line) {
        (Some(f), Some(ln)) if ln > 0 => format!("{}:{}", truncate_display(&safe_text(f), 28), ln),
        (Some(f), _) => truncate_display(&safe_text(f), 32),
        _ => "-".to_string(),
    }
}

fn render_code_text(text: &str, col: &Colorizer) {
    for line in code_display::lines(text, crate::terminal::width(), col) {
        crate::terminal::code_line(format_args!("{line}"));
    }
}

fn render_code_unit_detail(u: &CodeUnitView, max_disasm_lines: usize, col: &Colorizer) {
    println!();
    println!(
        "  {}  {}  unit={}  target={}  kind={}  dialect={}  range={}..{}",
        col.bold("CODE UNIT"),
        col.cyan(&safe_text(&u.name)),
        u.unit_id,
        u.target_id,
        u.kind,
        u.dialect.as_deref().unwrap_or("-"),
        u.start_addr.as_deref().unwrap_or("-"),
        u.end_addr.as_deref().unwrap_or("-")
    );
    let src = format_code_source(u);
    println!(
        "  source={}  module={}  reps={}",
        src,
        u.module_id
            .as_deref()
            .map(safe_text)
            .unwrap_or_else(|| "-".into()),
        if u.representations.is_empty() {
            "-".to_string()
        } else {
            u.representations.join(",")
        }
    );
    let Some(ref det) = u.detail else {
        return;
    };
    if let Some(pseudo) = det.get("pseudocode") {
        let mode = pseudo.get("mode").and_then(Value::as_str).unwrap_or("-");
        let complete = pseudo
            .get("status")
            .and_then(|s| s.get("complete"))
            .and_then(Value::as_bool);
        println!(
            "  {}  mode={mode}  complete={}",
            col.bold("[PSEUDOCODE]"),
            complete
                .map(|b| b.to_string())
                .unwrap_or_else(|| "-".into())
        );
        if let Some(text) = pseudo.get("text").and_then(Value::as_str) {
            render_code_text(text, col);
        }
        if let Some(lits) = pseudo.get("literals").and_then(Value::as_array) {
            if !lits.is_empty() {
                println!("  {} ({})", col.bold("[LITERALS]"), lits.len());
                for lit in lits.iter().take(16) {
                    let addr = lit.get("address").and_then(Value::as_str).unwrap_or("-");
                    let val = lit
                        .get("text")
                        .or_else(|| lit.get("value"))
                        .and_then(Value::as_str)
                        .map(safe_text)
                        .unwrap_or_else(|| safe_text(&lit.to_string()));
                    println!("    {addr}: {val}");
                }
            }
        }
    }
    if let Some(cfg) = det.get("control_flow") {
        let n_blocks = cfg
            .get("blocks")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        let n_edges = cfg
            .get("edges")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        let calls = cfg.get("calls").and_then(Value::as_array);
        let n_calls = calls.map(|a| a.len()).unwrap_or(0);
        let closed = cfg
            .get("cfg_closed")
            .and_then(Value::as_bool)
            .map(|b| b.to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "  {}  blocks={n_blocks}  edges={n_edges}  calls={n_calls}  cfg_closed={closed}",
            col.bold("[CONTROL FLOW]")
        );
        if let Some(call_list) = calls {
            for c in call_list.iter().take(24) {
                let target = c
                    .get("target_name")
                    .or_else(|| c.get("target"))
                    .and_then(Value::as_str)
                    .map(safe_text)
                    .unwrap_or_else(|| safe_text(&c.to_string()));
                let at = c
                    .get("call_site")
                    .or_else(|| c.get("pc"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                println!("    call @ {at} -> {target}");
            }
        }
    }
    if max_disasm_lines > 0 {
        if let Some(dis) = det.get("disassembly") {
            if let Some(text) = dis.get("text").and_then(Value::as_str) {
                let total = text.lines().count();
                println!("  {} ({total} lines)", col.bold("[DISASSEMBLY]"));
                for line in text.lines().take(max_disasm_lines) {
                    println!("    {}", safe_text(line));
                }
                if total > max_disasm_lines {
                    println!(
                        "    {}",
                        col.dim(&format!(
                            "... +{} more disassembly lines (use `rrudrok inspect <unit_id>`)",
                            total - max_disasm_lines
                        ))
                    );
                }
            }
        }
    }
}

fn primary_rust_body(detail: &Value) -> Option<(&str, bool)> {
    let record = detail.get("rust_like")?;
    let payload = record.get("payload").unwrap_or(record);
    if payload.get("primary").and_then(Value::as_bool) != Some(true)
        || payload.get("language").and_then(Value::as_str) != Some("rust")
    {
        return None;
    }
    Some((
        payload.get("text")?.as_str()?,
        payload.get("status")?.get("complete")?.as_bool()?,
    ))
}

pub fn render_code(units: &[CodeUnitView], col: &Colorizer) {
    let rows: Vec<Vec<String>> = units
        .iter()
        .map(|u| {
            vec![
                u.node_name.clone(),
                u.target_id.clone(),
                u.unit_id.clone(),
                u.kind.clone(),
                u.dialect.clone().unwrap_or_else(|| "-".to_string()),
                format_code_source(u),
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
        &[
            "NODE", "TARGET", "UNIT_ID", "KIND", "DIALECT", "SOURCE", "RANGE", "REPS", "NAME",
        ],
        &rows,
        col,
    );
    if col.detail {
        for u in units {
            render_code_unit_detail(u, 120, col);
        }
    }
    for unit in units {
        if let Some((text, complete)) = unit.detail.as_ref().and_then(primary_rust_body) {
            println!();
            println!(
                "{}  Rust source ({})",
                safe_text(&unit.name),
                if complete { "modeled" } else { "partial" }
            );
            render_code_text(text, col);
        }
    }
}

pub fn render_code_inspect(val: &Value, col: &Colorizer) {
    let units: Vec<CodeUnitView> = if val.is_array() {
        val.as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        serde_json::from_value::<CodeUnitViewHelper>(item.clone())
                            .ok()
                            .map(CodeUnitViewHelper::into_view)
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else if val.is_object() {
        serde_json::from_value::<CodeUnitViewHelper>(val.clone())
            .ok()
            .map(|h| vec![h.into_view()])
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if units.is_empty() {
        println!("{}", col.dim("(no matching code units)"));
        return;
    }
    for u in &units {
        render_code_unit_detail(u, 400, col);
    }
}

#[derive(serde::Deserialize)]
struct CodeUnitViewHelper {
    node_name: String,
    unit_id: String,
    target_id: String,
    module_id: Option<String>,
    name: String,
    kind: String,
    start_addr: Option<String>,
    end_addr: Option<String>,
    #[serde(default)]
    source_file: Option<String>,
    #[serde(default)]
    source_line: Option<i64>,
    #[serde(default)]
    dialect: Option<String>,
    #[serde(default)]
    representations: Vec<String>,
    #[serde(default)]
    detail: Option<Value>,
}

impl CodeUnitViewHelper {
    fn into_view(self) -> CodeUnitView {
        CodeUnitView {
            node_name: self.node_name,
            unit_id: self.unit_id,
            target_id: self.target_id,
            module_id: self.module_id,
            name: self.name,
            kind: self.kind,
            start_addr: self.start_addr,
            end_addr: self.end_addr,
            source_file: self.source_file,
            source_line: self.source_line,
            dialect: self.dialect,
            representations: self.representations,
            detail: self.detail,
        }
    }
}

fn summarize_object_root(rv: &Value) -> String {
    let rk = rv
        .get("root_kind")
        .or_else(|| rv.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("root");
    if let Some(sym) = rv.get("symbol_name").and_then(Value::as_str) {
        let sec = rv.get("section_name").and_then(Value::as_str);
        return match sec {
            Some(s) if !s.is_empty() => format!("global:{} ({})", safe_text(sym), safe_text(s)),
            _ => format!("global:{}", safe_text(sym)),
        };
    }
    if let Some(fnm) = rv.get("func_name").and_then(Value::as_str) {
        let fi = rv
            .get("frame_index")
            .and_then(Value::as_i64)
            .map(|n| format!("#{n}"))
            .unwrap_or_default();
        return format!("{rk}:{}{fi}", truncate_display(&safe_text(fnm), 24));
    }
    rk.to_string()
}

fn summarize_object_binding(bv: &Value) -> String {
    let bk = bv
        .get("binding_kind")
        .and_then(Value::as_str)
        .unwrap_or("binding");
    let fd = bv.get("fd_number").and_then(Value::as_i64);
    let rid = bv.get("resource_id").and_then(Value::as_str);
    match (fd, rid) {
        (Some(n), Some(r)) => format!("fd={n} {bk} ({})", truncate_display(&safe_text(r), 20)),
        (Some(n), None) => format!("fd={n} ({bk})"),
        (None, Some(r)) => format!("{bk}:{}", truncate_display(&safe_text(r), 22)),
        (None, None) => bk.to_string(),
    }
}

pub fn render_objects(objs: &[RuntimeObjectView], hidden_boilerplate: usize, col: &Colorizer) {
    let rows: Vec<Vec<String>> = objs
        .iter()
        .map(|o| {
            let root_s = o.roots.first().map(summarize_object_root);
            let bind_s = o.resource_bindings.first().map(summarize_object_binding);
            let mut rb = match (root_s, bind_s) {
                (Some(r), Some(b)) => format!("{r} -> {b}"),
                (Some(r), None) => r,
                (None, Some(b)) => b,
                (None, None) => "-".to_string(),
            };
            let extra =
                o.roots.len().saturating_sub(1) + o.resource_bindings.len().saturating_sub(1);
            if extra > 0 {
                rb.push_str(&format!(" (+{extra})"));
            }
            vec![
                o.node_name.clone(),
                o.target_id.clone(),
                o.object_id.clone(),
                o.object_kind.clone(),
                o.address.clone().unwrap_or_else(|| "-".to_string()),
                o.status.clone(),
                truncate_display(&rb, 48),
                truncate_display(o.type_name.as_deref().unwrap_or("-"), 48),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "TARGET",
            "ID",
            "KIND",
            "ADDR",
            "STATUS",
            "ROOT_AND_BINDING",
            "TYPE",
        ],
        &rows,
        col,
    );
    if col.detail {
        for o in objs {
            println!();
            println!(
                "  {}  {}  kind={}  addr={}  status={}  type={}",
                col.bold("OBJECT"),
                col.cyan(&o.object_id),
                o.object_kind,
                o.address.as_deref().unwrap_or("-"),
                o.status,
                o.type_name
                    .as_deref()
                    .map(safe_text)
                    .unwrap_or_else(|| "-".into())
            );
            for rv in &o.roots {
                println!(
                    "    ROOT     {}  slot={}  val={}  g={}",
                    summarize_object_root(rv),
                    rv.get("slot_address")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    rv.get("value_address")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    rv.get("goroutine_address")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                );
            }
            for bv in &o.resource_bindings {
                let conf = bv.get("confidence").and_then(Value::as_str).unwrap_or("-");
                let st = bv.get("status").and_then(Value::as_str).unwrap_or("-");
                let reason = bv
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(safe_text)
                    .unwrap_or_else(|| "-".into());
                println!(
                    "    BINDING  {}  status={st}  conf={conf}  reason={reason}",
                    summarize_object_binding(bv)
                );
            }
            if let Some(ref det) = o.detail {
                if let Some(cat) = det.get("category").and_then(Value::as_str) {
                    println!("    CATEGORY {}", safe_text(cat));
                }
                if let Some(sum) = det.get("semantic_summary").and_then(Value::as_str) {
                    println!("    SUMMARY  {}", safe_text(sum));
                }
                if let Some(fields) = det.get("fields").and_then(Value::as_object) {
                    for (k, v) in fields {
                        println!(
                            "    FIELD    {} = {}",
                            safe_text(k),
                            safe_text(&v.to_string())
                        );
                    }
                } else if let Some(fields) = det.get("fields").and_then(Value::as_array) {
                    for fv in fields.iter().take(32) {
                        println!("    FIELD    {}", safe_text(&fv.to_string()));
                    }
                }
                if let Some(entries) = det.get("entries").and_then(Value::as_array) {
                    for ev in entries.iter().take(16) {
                        println!("    ENTRY    {}", safe_text(&ev.to_string()));
                    }
                }
                for key in ["channel_state", "key_hex", "raw_preview", "value"] {
                    if let Some(v) = det.get(key) {
                        println!(
                            "    {} {}",
                            key.to_ascii_uppercase(),
                            safe_text(&v.to_string())
                        );
                    }
                }
            }
        }
    }
    if hidden_boilerplate > 0 {
        println!(
            "  {}",
            col.dim(&format!("stdlib hidden: {hidden_boilerplate}  (--all)"))
        );
    }
}

fn format_chain_side(c: &ChainView, is_dst: bool, detail: bool) -> String {
    let (node, pod, state, pid, comm, actor, fd, endpoint) = if is_dst {
        (
            c.dst_node.as_deref(),
            c.dst_pod_name.as_deref().or(c.dst_pod_uid.as_deref()),
            c.dst_pod_state.as_deref(),
            c.dst_pid,
            c.dst_comm.as_deref(),
            c.dst_runtime_actor.as_deref(),
            c.dst_fd,
            c.dst_endpoint.as_deref(),
        )
    } else {
        (
            c.src_node.as_deref(),
            c.src_pod_name.as_deref().or(c.src_pod_uid.as_deref()),
            c.src_pod_state.as_deref(),
            c.src_pid,
            c.src_comm.as_deref(),
            c.src_runtime_actor.as_deref(),
            c.src_fd,
            c.src_endpoint.as_deref(),
        )
    };
    let n = node.unwrap_or("-");
    let p = pod.unwrap_or("-");
    let proc_lbl = match (pid, comm) {
        (Some(id), Some(cm)) => format!("{cm}({id})"),
        (Some(id), None) => format!("pid={id}"),
        (None, Some(cm)) => cm.to_string(),
        _ => "-".to_string(),
    };
    let mut parts = vec![format!("{n}/{p}")];
    if let Some(st) = state {
        parts.push(format!("[{st}]"));
    }
    if proc_lbl != "-" {
        parts.push(proc_lbl);
    }
    if let Some(a) = actor.filter(|_| detail) {
        parts.push(format!("actor={}", truncate_display(a, 42)));
    }
    if let Some(f) = fd {
        parts.push(format!("fd={f}"));
    }
    if let Some(ep) = endpoint {
        parts.push(ep.to_string());
    }
    parts.join(" ")
}

fn render_chain_lines(chains: &[ChainView], limit: usize, col: &Colorizer) {
    for c in chains.iter().take(limit) {
        let src = format_chain_side(c, false, col.detail);
        let dst = format_chain_side(c, true, col.detail);
        evidence_divider(&c.chain_kind, col);
        println!(
            "{}  {}  {}",
            col.cyan(&c.chain_kind),
            col.badge(&c.confidence),
            col.dim(&c.scope)
        );
        let correlated = matches!(
            c.chain_kind.as_str(),
            "multi_hop_correlation" | "go_http_request_association"
        );
        println!("  {}  {src}", if correlated { "AT  " } else { "FROM" });
        if let Some(vip) = c.service_vip.as_deref() {
            println!("  VIA   {}", col.yellow(vip));
        }
        println!("  {}  {dst}", if correlated { "AND " } else { "TO  " });
        if !c.correlation_ids.is_empty() {
            recovered_text("MATCHING TEXT", &c.correlation_ids.join(", "), col);
        }
        if let Some(ref b) = c.basis {
            let mut basis_parts = Vec::new();
            if let Some(ek) = b.get("evidence_kind").and_then(Value::as_str) {
                basis_parts.push(format!("evidence_kind={ek}"));
            }
            if let Some(vt) = b.get("verdict_tier").and_then(Value::as_str) {
                basis_parts.push(format!("verdict_tier={vt}"));
            }
            if let Some(cs) = b.get("caller_scope").and_then(Value::as_str) {
                basis_parts.push(format!("caller_scope={cs}"));
            }
            if let Some(m) = b.get("cri_method").and_then(Value::as_str) {
                basis_parts.push(format!("cri_method={m}"));
            }
            if let Some(ew) = b.get("exit_code_wire_present").and_then(Value::as_bool) {
                basis_parts.push(format!("exit_code_wire_present={ew}"));
            }
            if let Some(sni) = b.get("sni").and_then(Value::as_str) {
                basis_parts.push(format!("sni={}", safe_text(sni)));
            }
            if let Some(cipher) = b.get("cipher_suite").and_then(Value::as_str) {
                basis_parts.push(format!("cipher={}", safe_text(cipher)));
            }
            if let Some(snat) = b.get("snat_reply_dst").and_then(Value::as_str) {
                basis_parts.push(format!("snat_reply_dst={}", safe_text(snat)));
            }
            if !basis_parts.is_empty() {
                println!("    basis           : {}", basis_parts.join("  "));
            }
            if col.detail {
                if let Some(cv) = b.get("command_verification").and_then(Value::as_object) {
                    let parts: Vec<String> = cv
                        .iter()
                        .map(|(k, v)| {
                            let state = if v == "unobserved" {
                                "unobserved".to_string()
                            } else {
                                let limit = if k == "daemon_go_runtime" { 180 } else { 64 };
                                truncate_display(&safe_text(&v.to_string()), limit)
                            };
                            format!("{k}={state}")
                        })
                        .collect();
                    if !parts.is_empty() {
                        println!("    cmd_verify      : {}", parts.join(" | "));
                    }
                }
                if let Some(lineage) = b.get("execution_lineage").and_then(Value::as_array) {
                    for step in lineage {
                        let role = step.get("role").and_then(Value::as_str).unwrap_or("-");
                        let pid = step
                            .get("host_pid")
                            .and_then(Value::as_i64)
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let comm = step.get("comm").and_then(Value::as_str).unwrap_or("-");
                        let exe = step.get("exe_path").and_then(Value::as_str).unwrap_or("-");
                        let rk = step
                            .get("runtime_kind")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let gcnt = step
                            .get("goroutine_count")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let ccnt = step
                            .get("code_unit_count")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let mut line = format!(
                            "role={role} pid={pid} comm={} exe={} runtime={rk} goroutines={gcnt} code_units={ccnt}",
                            safe_text(comm),
                            safe_text(exe)
                        );
                        if let Some(md) = step.get("memfd_drift").and_then(Value::as_object) {
                            let cov = md.get("byte_and_code_coverage");
                            let rbytes = md
                                .get("recovered_bytes")
                                .and_then(Value::as_i64)
                                .unwrap_or(0);
                            let ebytes = cov
                                .and_then(|c| c.get("expected_bytes"))
                                .and_then(Value::as_i64)
                                .unwrap_or(0);
                            let mbytes = cov
                                .and_then(|c| c.get("missing_bytes"))
                                .and_then(Value::as_i64)
                                .unwrap_or(0);
                            let sha = md.get("sha256").and_then(Value::as_str).unwrap_or("none");
                            line.push_str(&format!(
                                " memfd_bytes={rbytes}/{ebytes} missing={mbytes} sha256={sha}"
                            ));
                        }
                        println!("    lineage_step    : {line}");
                    }
                }
                if let Some(res) = b.get("post_exit_residuals").and_then(Value::as_object) {
                    let proven = res
                        .get("live_lineage_proven")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let dead_cnt = res
                        .get("slab_dead_tasks")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let memfd_cnt = res
                        .get("memfd_dcache_residuals")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    println!(
                        "    post_exit       : live_lineage_proven={proven} slab_dead_tasks={dead_cnt} memfd_residuals={memfd_cnt}"
                    );
                }
                if let Some(files) = b.get("file_impact_attribution").and_then(Value::as_array) {
                    for f in files {
                        let tier = f.get("tier").and_then(Value::as_str).unwrap_or("-");
                        let proven = f
                            .get("actor_proven")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let fpath = f.get("path").and_then(Value::as_str).unwrap_or("-");
                        let ino = f
                            .get("inode_address")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let sha = f.get("sha256").and_then(Value::as_str).unwrap_or("none");
                        println!(
                            "    file_impact     : tier={tier} actor_proven={proven} path={} inode={ino} sha256={sha}",
                            safe_text(fpath)
                        );
                    }
                }
            }
        }
        if col.detail && !c.data_artifacts.is_empty() {
            println!(
                "    data_artifacts  : {}",
                truncate_display(&c.data_artifacts.join("; "), 140)
            );
        }
        if let Some(ps) = c.payload_summary.as_ref().filter(|_| col.detail) {
            recovered_text("PAYLOAD", ps, col);
        }
    }
    if chains.len() > limit {
        println!(
            "  {}",
            col.dim(&format!(
                "... +{} more chains (use --all)",
                chains.len() - limit
            ))
        );
    }
}

pub fn render_chains(chains: &[ChainView], col: &Colorizer) {
    if chains.is_empty() {
        println!("0 chains");
        return;
    }
    println!(
        "{} ({} chains)",
        col.bold("Cross-Layer Evidence Chains"),
        chains.len()
    );
    render_chain_lines(chains, chains.len(), col);
}

fn render_secret_lines(secrets: &[SecretLineageView], limit: usize, col: &Colorizer) {
    for (idx, s) in secrets.iter().take(limit).enumerate() {
        evidence_divider(
            &format!("Secret {} / {}", idx + 1, secrets.len().min(limit)),
            col,
        );
        let mut flags = Vec::new();
        if s.cross_pod_spread {
            flags.push(col.yellow("CROSS_POD_SPREAD"));
        }
        if s.cross_node_spread {
            flags.push(col.red("CROSS_NODE_SPREAD"));
        }
        let holder_mismatch = s
            .basis
            .as_ref()
            .and_then(|b| b.get("holder_mismatch"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || s.basis
                .as_ref()
                .and_then(|b| b.get("anomaly_code"))
                .and_then(Value::as_str)
                == Some("TOKEN_POD_UID_MISMATCH");
        if holder_mismatch {
            flags.push(col.red("TOKEN_POD_UID_MISMATCH"));
        }
        let flag_str = if flags.is_empty() {
            col.green("LOCAL")
        } else {
            flags.join(" ")
        };
        let origin_pod = s
            .origin_pod_name
            .as_deref()
            .or(s.origin_pod_uid.as_deref())
            .unwrap_or("-");
        println!(
            "  [{}] {}  ({} sightings)  {}",
            col.cyan(&s.secret_kind),
            col.bold(&s.key_or_label),
            s.sighting_count,
            flag_str,
        );
        println!(
            "    Expected Owner   : {}/{}",
            s.origin_node.as_deref().unwrap_or("-"),
            origin_pod
        );
        if let Some(holders) = s
            .basis
            .as_ref()
            .and_then(|b| b.get("mismatched_holder_pods"))
            .and_then(Value::as_array)
        {
            let resolved: Vec<String> = holders
                .iter()
                .filter_map(Value::as_str)
                .map(|uid| {
                    if let Some(sg) = s
                        .sightings
                        .iter()
                        .find(|sg| sg.pod_uid.as_deref() == Some(uid))
                    {
                        let pname = sg.pod_name.as_deref().unwrap_or(uid);
                        match sg.host_pid {
                            Some(pid) => format!("{pname} (pid={pid})"),
                            None => pname.to_string(),
                        }
                    } else {
                        safe_text(uid)
                    }
                })
                .collect();
            if !resolved.is_empty() {
                println!("    Mismatched Holder: {}", col.red(&resolved.join(", ")));
            }
        }
        if let (Some(ns), Some(sa)) = (s.jwt_namespace.as_deref(), s.jwt_service_account.as_deref())
        {
            let exp_str = s
                .jwt_exp
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "    JWT Claims       : sa={ns}/{sa}  pod={}  exp={exp_str}  iss={}",
                s.jwt_pod_name.as_deref().unwrap_or("-"),
                s.jwt_issuer.as_deref().unwrap_or("-"),
            );
        }
        if !s.sightings.is_empty() {
            println!();
            let srows: Vec<Vec<String>> = s
                .sightings
                .iter()
                .map(|sg| {
                    let role = if sg.is_origin_pod {
                        "ORIGIN"
                    } else if holder_mismatch {
                        "MISMATCH"
                    } else {
                        "PEER_COPY"
                    };
                    vec![
                        role.to_string(),
                        sg.node_name.clone(),
                        sg.pod_name
                            .as_deref()
                            .or(sg.pod_uid.as_deref())
                            .unwrap_or("-")
                            .to_string(),
                        sg.host_pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".into()),
                        sg.comm.as_deref().unwrap_or("-").to_string(),
                        sg.location_kind.clone(),
                        sg.address_or_path.as_deref().unwrap_or("-").to_string(),
                    ]
                })
                .collect();
            print_table(
                &["ROLE", "NODE", "POD", "PID", "COMM", "LOCATION", "ADDRESS"],
                &srows,
                col,
            );
        }
        if col.detail {
            if let Some(api) = &s.api_usage {
                crate::api_render::render_secret_usage(api, col);
            }
        }
        if let Some(ref raw) = s.raw_value {
            println!();
            recovered_text(
                &format!("VALUE (raw, sha256:{})", s.sha256_prefix),
                raw,
                col,
            );
        }
    }
    if secrets.len() > limit {
        println!(
            "  {}",
            col.dim(&format!(
                "... +{} more secrets (use --all)",
                secrets.len() - limit
            ))
        );
    }
}

pub fn render_secrets(secrets: &[SecretLineageView], col: &Colorizer) {
    if secrets.is_empty() {
        println!("0 secrets");
        return;
    }
    println!(
        "{} ({} secrets)",
        col.bold("Secret & ServiceAccount JWT Lineage"),
        secrets.len()
    );
    render_secret_lines(secrets, secrets.len(), col);
}

fn evidence_divider(label: &str, col: &Colorizer) {
    println!();
    println!("{}", col.dim(&"─".repeat(crate::terminal::width().min(96))));
    println!("{}", col.bold(label));
}

fn recovered_text(label: &str, value: &str, col: &Colorizer) {
    println!("  {label}");
    for line in value.lines() {
        println!("    {}", col.cyan(&safe_text(line)));
    }
}

fn render_session_lines(sessions: &[SessionBufferView], limit: usize, col: &Colorizer) {
    for (index, s) in sessions.iter().take(limit).enumerate() {
        evidence_divider(
            &format!(
                "Session buffer {} / {}",
                index + 1,
                sessions.len().min(limit)
            ),
            col,
        );
        let ep = format!(
            "{} -> {}",
            s.local_endpoint.as_deref().unwrap_or("-"),
            s.remote_endpoint.as_deref().unwrap_or("-")
        );
        let peer = match (s.peer_node.as_deref(), s.peer_pod_name.as_deref()) {
            (Some(pn), Some(pp)) => format!("peer={pn}/{pp}"),
            (None, Some(pp)) => format!("peer={pp}"),
            _ => String::new(),
        };
        println!(
            "{}  {}  {}B  {}/{}  pid={}  {}",
            col.cyan(&s.protocol),
            s.direction.as_deref().unwrap_or("-"),
            s.byte_length,
            s.node_name,
            s.pod_name
                .as_deref()
                .or(s.pod_uid.as_deref())
                .unwrap_or("-"),
            s.host_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into()),
            s.source_kind,
        );
        if s.fd.is_some() || s.sock_address.is_some() || col.detail {
            let sock_part = s
                .sock_address
                .as_deref()
                .map(|sa| format!("  sock={sa}"))
                .unwrap_or_default();
            println!(
                "  SOCKET  {}  {}  {}{}",
                ep,
                peer,
                s.fd.map(|f| format!("fd={f}"))
                    .unwrap_or_else(|| "unresolved".into()),
                sock_part
            );
        }
        if s.method_or_status.is_some() || s.path_or_uri.is_some() || s.host_header.is_some() {
            let path = s
                .path_or_uri
                .as_deref()
                .map(|p| format!(" {p}"))
                .unwrap_or_default();
            let host = s
                .host_header
                .as_deref()
                .map(|h| format!("  Host={h}"))
                .unwrap_or_default();
            println!(
                "  HTTP  {}{path}{host}",
                col.cyan(s.method_or_status.as_deref().unwrap_or("-"))
            );
        }
        let tag_verified = s
            .basis
            .as_ref()
            .and_then(|b| b.get("tag_verified"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if tag_verified {
            if s.protocol == "aead" {
                let b = s.basis.as_ref();
                let cipher = b
                    .and_then(|v| v.get("cipher"))
                    .and_then(Value::as_str)
                    .unwrap_or("AEAD");
                let layout = b
                    .and_then(|v| v.get("layout"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let nonce = b
                    .and_then(|v| v.get("nonce_hex"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let key_label = b
                    .and_then(|v| v.get("key_label"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let key_sha = b
                    .and_then(|v| v.get("key_sha256_prefix"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                println!(
                    "  {}  {cipher}  layout={layout}  nonce={nonce}  key={key_label} ({key_sha})  {}",
                    col.bold("AEAD DECRYPT"),
                    col.green("tag=VERIFIED (128-bit)")
                );
                let owner_pod = b
                    .and_then(|v| v.get("key_owner_pod_uid"))
                    .and_then(Value::as_str);
                let cross_pod = b
                    .and_then(|v| v.get("cross_pod_key"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let cross_node = b
                    .and_then(|v| v.get("cross_node_peer_key"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let frame_src = b
                    .and_then(|v| v.get("frame_source"))
                    .and_then(Value::as_str);
                if cross_pod || cross_node || col.detail {
                    println!(
                        "  KEY SCOPE  owner_pod={}  cross_pod={}  cross_node={}  frame_source={}",
                        owner_pod.unwrap_or("-"),
                        cross_pod,
                        cross_node,
                        frame_src.unwrap_or("-")
                    );
                }
            } else {
                let aead = s
                    .basis
                    .as_ref()
                    .and_then(|b| b.get("aead_algorithm"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let tls_ver = s
                    .basis
                    .as_ref()
                    .and_then(|b| b.get("tls_version_label"))
                    .and_then(Value::as_str)
                    .unwrap_or("TLS");
                let seqs = s
                    .basis
                    .as_ref()
                    .and_then(|b| b.get("matched_seqs"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_u64)
                            .map(|x| x.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .filter(|x| !x.is_empty())
                    .unwrap_or_else(|| "-".into());
                let sni = s
                    .basis
                    .as_ref()
                    .and_then(|b| b.get("server_name"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                println!(
                    "  {}  {aead}  {tls_ver}  seq={seqs}  sni={sni}  {}",
                    col.bold("TLS DECRYPT"),
                    col.green("tag=VERIFIED (128-bit)")
                );
            }
        }
        if !s.correlation_ids.is_empty() {
            recovered_text("MATCHING TEXT", &s.correlation_ids.join(", "), col);
        }
        if let Some(ref prev) = s.preview_utf8 {
            let label = if tag_verified && s.protocol == "aead" {
                "DECRYPTED AEAD DATA"
            } else if tag_verified {
                "DECRYPTED TLS DATA"
            } else {
                "RECOVERED DATA"
            };
            recovered_text(label, prev, col);
        }
        if col.detail {
            if let Some(ref hex_p) = s.preview_hex {
                println!(
                    "  HEX PREVIEW  {}",
                    truncate_display(&safe_text(hex_p), 256)
                );
            }
        }
    }
    if sessions.len() > limit {
        println!(
            "  {}",
            col.dim(&format!(
                "... +{} more session buffers (use --all)",
                sessions.len() - limit
            ))
        );
    }
}

pub fn render_sessions(sessions: &[SessionBufferView], col: &Colorizer) {
    if sessions.is_empty() {
        println!("0 session buffers");
        return;
    }
    println!(
        "{} ({} session buffers)",
        col.bold("Session Buffers"),
        sessions.len()
    );
    println!("{}", col.dim("Matching text is a correlation clue. A memory fragment alone does not prove transmission."));
    render_session_lines(sessions, sessions.len(), col);
}

pub fn render_requests(requests: &[SessionBufferView], col: &Colorizer) {
    let all_http1 = requests.iter().all(|r| r.source_kind == "go_http_request");
    let hdr = if all_http1 {
        "Go HTTP/1 Server Requests"
    } else {
        "Typed Runtime Requests (HTTP/1, HTTP/2, gRPC)"
    };
    println!("{} ({} requests)", col.bold(hdr), requests.len());
    println!("{}",col.dim("Typed stream/response pointers and endpoint checks identify requests. Matching text is not used."));
    for r in requests {
        evidence_divider(
            &format!(
                "{}/{}  pid={}",
                r.node_name,
                r.pod_name.as_deref().unwrap_or("-"),
                r.host_pid.map(|p| p.to_string()).unwrap_or_default()
            ),
            col,
        );
        recovered_text(
            "REQUEST",
            &format!(
                "{} {}",
                r.method_or_status.as_deref().unwrap_or("-"),
                r.path_or_uri.as_deref().unwrap_or("-")
            ),
            col,
        );
        if r.source_kind != "go_http_request" {
            println!("  PROTOCOL   {}  ({})", r.protocol, r.source_kind);
        }
        let b = r.basis.as_ref();
        let get = |key: &str| {
            b.and_then(|v| v.get(key))
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map(safe_text).unwrap_or_else(|| v.to_string()))
                .unwrap_or_else(|| "-".into())
        };
        println!(
            "  STATE      {}  socket={}",
            get("request_state"),
            get("socket_status")
        );
        println!(
            "  GOROUTINE  {}  request={}  response={}",
            get("goid"),
            get("request_address"),
            get("response_address")
        );
        println!(
            "  SOCKET     fd={}  {} -> {}",
            r.fd.map(|f| f.to_string())
                .unwrap_or_else(|| "unresolved".into()),
            r.local_endpoint.as_deref().unwrap_or("-"),
            r.remote_endpoint.as_deref().unwrap_or("-")
        );
        println!(
            "  PEER POD   {}  uid={}",
            r.peer_pod_name.as_deref().unwrap_or("unresolved"),
            r.peer_pod_uid.as_deref().unwrap_or("-")
        );
        if col.detail {
            for key in [
                "basis",
                "goroutine_basis",
                "stack_references",
                "kernel_match_basis",
                "peer_basis",
            ] {
                recovered_text(key, &get(key), col);
            }
        }
    }
}

fn render_drift_lines(items: &[DriftFileView], limit: usize, col: &Colorizer) {
    if !col.detail {
        for d in items.iter().take(limit) {
            evidence_divider(&d.drift_id, col);
            println!(
                "{}/{}  {}",
                d.node_name,
                d.pod_name
                    .as_deref()
                    .or(d.pod_uid.as_deref())
                    .unwrap_or("-"),
                col.cyan(&d.path)
            );
            let meaning = match d.drift_kind.as_str() {
                "modified_exec_vma" if d.path.starts_with("anon_exec:") => {
                    "Executable memory with no backing file; modification is not established"
                }
                "modified_exec_vma" => "Executable memory differs from its backing evidence",
                "memfd_fileless" => "Memory-backed executable file (memfd)",
                "unlinked_artifact" => "Unlinked file still referenced in memory",
                "writable_container_artifact" => {
                    "File in a writable container area; creation time is not established"
                }
                "host_socket_mount" => {
                    "Host runtime socket or sensitive host path mounted inside container"
                }
                "identity_mismatch" => {
                    "Process comm, argv, exe path, or Go module identity fields diverge"
                }
                _ => "File or executable-memory evidence",
            };
            println!("  MEANING  {meaning}");
            println!(
                "  TYPE     {}{}",
                d.drift_kind,
                if d.unlinked { " (unlinked)" } else { "" }
            );
            let missing_bytes = d
                .basis
                .as_ref()
                .and_then(|b| b.get("byte_and_code_coverage"))
                .and_then(|c| c.get("missing_bytes"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let content_disp = d
                .recovered_bytes
                .map(|v| {
                    if v == 0 {
                        "0 B recovered".into()
                    } else if missing_bytes > 0 {
                        format!("{v} B captured ({missing_bytes} B missing)")
                    } else {
                        format!("{v} B captured")
                    }
                })
                .unwrap_or_else(|| "no recovered content recorded".into());
            println!(
                "  FILE     {}\n  SIZE     {}\n  CONTENT  {}",
                d.file_id.as_deref().unwrap_or("no cached file ID"),
                d.size_bytes
                    .map(|v| format!("{v} B"))
                    .unwrap_or_else(|| "not established".into()),
                content_disp
            );
            if let Some(prev) = &d.preview_text {
                recovered_text("RECOVERED DATA", prev, col);
            }
            render_drift_aead_decrypt(d, false, col);
        }
        return;
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .take(limit)
        .map(|d| {
            let cls = d.elf_classification.as_deref().unwrap_or("-");
            let cls_styled = match cls {
                "valid_elf64_x86_64" => col.green(cls),
                "elf_magic_payload_only" => col.yellow(cls),
                _ => cls.to_string(),
            };
            vec![
                d.node_name.clone(),
                d.pod_name
                    .clone()
                    .or_else(|| d.pod_uid.clone())
                    .unwrap_or_else(|| "-".to_string()),
                d.drift_kind.clone(),
                cls_styled,
                d.reconstructed_unit_count.to_string(),
                d.unlinked.to_string(),
                d.file_id.clone().unwrap_or_else(|| "-".to_string()),
                truncate_display(&d.path, 52),
            ]
        })
        .collect();
    print_table(
        &[
            "NODE",
            "POD",
            "DRIFT_KIND",
            "ELF_CLASS",
            "RECON_UNITS",
            "UNLINKED",
            "FILE_ID",
            "PATH",
        ],
        &rows,
        col,
    );
    for d in items.iter().take(limit) {
        if let Some(cov) = d
            .basis
            .as_ref()
            .and_then(|b| b.get("byte_and_code_coverage"))
            .and_then(Value::as_object)
        {
            let mode = cov
                .get("reconstruction_mode")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let rbytes = cov
                .get("recovered_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ebytes = cov
                .get("expected_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mbytes = cov
                .get("missing_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let pc = cov
                .get("page_cache_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let vma = cov
                .get("core_vma_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sha_ok = cov
                .get("whole_file_sha256_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let f_comp = cov
                .get("functions_complete")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let f_part = cov
                .get("functions_partial")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let f_unrec = cov
                .get("functions_unrecovered")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            println!(
                "  {} ({}) coverage: mode={mode} bytes={rbytes}/{ebytes} missing={mbytes} (pc={pc} vma={vma}) sha256_verified={sha_ok} funcs=complete:{f_comp}/partial:{f_part}/unrecovered:{f_unrec}",
                col.dim(&d.drift_id),
                d.path
            );
        }
        if d.reconstructed_unit_count > 0 || d.elf_classification.is_some() {
            if let Some(ref prev) = d.preview_text {
                println!(
                    "  {} ({}) preview: {}",
                    col.dim(&d.drift_id),
                    d.path,
                    truncate_display(prev, 120)
                );
            }
        }
        render_drift_aead_decrypt(d, true, col);
    }
}

fn render_drift_aead_decrypt(d: &DriftFileView, include_hex: bool, col: &Colorizer) {
    let status = match d.decrypted_status.as_deref() {
        Some("tag_verified") => "tag_verified",
        Some("format_verified") => "format_verified",
        _ => return,
    };
    let b = d.decrypted_basis.as_ref();
    let cipher = b
        .and_then(|v| v.get("cipher"))
        .and_then(Value::as_str)
        .unwrap_or("AEAD");
    let layout = b
        .and_then(|v| v.get("layout"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let nonce = b
        .and_then(|v| v.get("nonce_hex"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let key_label = b
        .and_then(|v| v.get("key_label"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let key_sha = b
        .and_then(|v| v.get("key_sha256_prefix"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let owner_pod = b
        .and_then(|v| v.get("key_owner_pod_uid"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    if status == "tag_verified" {
        println!(
            "  {}  file={}  {cipher}  layout={layout}  nonce={nonce}  key={key_label} ({key_sha})  owner_pod={owner_pod}  {}",
            col.bold("AEAD DECRYPT"),
            truncate_display(&safe_text(&d.path), 48),
            col.green("tag=VERIFIED (128-bit)")
        );
    } else {
        let verification = b
            .and_then(|v| v.get("verification"))
            .and_then(Value::as_str)
            .unwrap_or("verified");
        println!(
            "  {}  file={}  {cipher}  layout={layout}  iv={nonce}  key={key_label} ({key_sha})  owner_pod={owner_pod}  {}",
            col.bold("FILE DECRYPT"),
            truncate_display(&safe_text(&d.path), 48),
            col.green(&format!("verify={verification}"))
        );
    }
    if let Some(ref dprev) = d.decrypted_preview_utf8 {
        recovered_text("DECRYPTED FILE DATA", dprev, col);
    }
    if include_hex {
        if let Some(ref dhex) = d.decrypted_preview_hex {
            println!(
                "  DECRYPTED HEX  {}",
                truncate_display(&safe_text(dhex), 256)
            );
        }
    }
}

pub fn render_drift(items: &[DriftFileView], col: &Colorizer) {
    if items.is_empty() {
        println!("0 drift files");
        return;
    }
    println!(
        "{} ({} drift artifacts)",
        col.bold("File & Executable Memory Findings (drift)"),
        items.len()
    );
    println!("{}", col.dim("Observed file and memory state. Change since startup requires a baseline or other evidence."));
    render_drift_lines(items, items.len(), col);
}

pub fn render_timeline(entries: &[TimelineEntry], col: &Colorizer) {
    println!("{}", col.bold("Evidence Timeline"));
    println!(
        "{}",
        col.dim("UTC capture times, per-node boot times, and undated remnants are separate.")
    );
    if entries.is_empty() {
        println!("0 timeline entries");
        return;
    }
    let mut idx = 0usize;
    while idx < entries.len() {
        let node = &entries[idx].node_name;
        let domain = &entries[idx].clock_domain;
        let mut end = idx + 1;
        while end < entries.len()
            && &entries[end].node_name == node
            && &entries[end].clock_domain == domain
        {
            end += 1;
        }
        let slice = &entries[idx..end];
        evidence_divider(&format!("{node} / {domain} ({} events)", slice.len()), col);
        if col.detail {
            let rows: Vec<Vec<String>> = slice
                .iter()
                .map(|e| {
                    vec![
                        e.timestamp_display.clone(),
                        e.kind.clone(),
                        safe_text(&e.summary),
                        safe_text(&e.time_basis),
                    ]
                })
                .collect();
            print_table(&["TIME", "EVENT", "EVIDENCE", "TIME_BASIS"], &rows, col);
        } else {
            let rows: Vec<Vec<String>> = slice
                .iter()
                .map(|e| {
                    vec![
                        e.timestamp_display.clone(),
                        e.kind.clone(),
                        safe_text(&e.summary),
                    ]
                })
                .collect();
            print_table(&["TIME", "EVENT", "EVIDENCE"], &rows, col);
        }
        idx = end;
    }
}

fn render_diagnostics(diags: &[DiagnosticView], col: &Colorizer) {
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

fn diff_side_label(side: &str) -> &str {
    match side {
        "left_only" => "- baseline",
        "right_only" => "+ target",
        "changed" => "~ changed",
        other => other,
    }
}

fn is_key_runtime_diff_object(g: &rrudrok_storage::diff::GoObjectFieldDiff) -> bool {
    g.category.is_some()
        || g.side == "changed"
        || g.type_name.starts_with("tls.")
        || g.type_name.starts_with("x509.")
        || g.type_name.starts_with("gcm.")
        || g.type_name.starts_with("aes.")
        || g.type_name.starts_with("net.")
        || g.type_name.starts_with("http.Serve")
}

pub fn render_diff(v: &DiffView, col: &Colorizer) {
    if v.pairs.is_empty() {
        println!("0 pod diff pairs (mode={})", v.mode);
        if !v.unmatched_groups.is_empty() {
            println!("  unmatched_groups: {}", v.unmatched_groups.join(", "));
        }
        return;
    }
    println!(
        "{} (mode={}, {} pair(s))",
        col.bold("Pod Comparison"),
        v.mode,
        v.pairs.len()
    );
    for pair in &v.pairs {
        evidence_divider(&format!("Workload: {}", pair.workload_stem), col);
        println!(
            "  {} {} (node={}, uid={})",
            col.dim("[-] BASELINE:"),
            col.bold(pair.baseline.pod_name.as_deref().unwrap_or("-")),
            pair.baseline.node_name,
            pair.baseline.pod_uid,
        );
        println!(
            "  {} {} (node={}, uid={})",
            col.cyan("[+] TARGET  :"),
            col.bold(pair.target.pod_name.as_deref().unwrap_or("-")),
            pair.target.node_name,
            pair.target.pod_uid,
        );
        let key_go_diffs: Vec<&rrudrok_storage::diff::GoObjectFieldDiff> = if col.detail {
            pair.go_object_diffs.iter().collect()
        } else {
            pair.go_object_diffs
                .iter()
                .filter(|g| is_key_runtime_diff_object(g))
                .collect()
        };
        let hidden_go_count = pair
            .go_object_diffs
            .len()
            .saturating_sub(key_go_diffs.len());
        println!(
            "  Summary     : processes {} | drift {} | network {} | credentials {} | key objects {} | path UID conflicts {}",
            pair.process_diffs.len(),
            pair.drift_diffs.len(),
            pair.network_diffs.len(),
            pair.credential_diffs.len(),
            key_go_diffs.len(),
            pair.process_path_uid_conflicts.len(),
        );
        if !pair.process_diffs.is_empty() {
            let rows: Vec<Vec<String>> = pair
                .process_diffs
                .iter()
                .map(|p| {
                    vec![
                        diff_side_label(&p.side).to_string(),
                        p.kind.clone(),
                        p.host_pid
                            .map(|x| x.to_string())
                            .unwrap_or_else(|| "-".into()),
                        safe_text(&p.comm),
                        safe_text(p.exe_path.as_deref().unwrap_or("-")),
                        safe_text(p.go_module_path.as_deref().unwrap_or("-")),
                    ]
                })
                .collect();
            println!("\n  [Process Differences]");
            print_table(
                &["SIDE", "KIND", "PID", "COMM", "EXE", "GO_MODULE"],
                &rows,
                col,
            );
        }
        if !pair.process_path_uid_conflicts.is_empty() {
            println!("\n  [Process EXE Path UID Conflicts]");
            println!("  EXE path references a different Pod UID than the stored process assignment. Side labels use the stored assignment.");
            let rows: Vec<Vec<String>> = pair
                .process_path_uid_conflicts
                .iter()
                .map(|p| {
                    vec![
                        p.side.clone(),
                        p.host_pid.to_string(),
                        safe_text(&p.assigned_pod_uid),
                        safe_text(&p.exe_path_pod_uid),
                        safe_text(&p.exe_path),
                    ]
                })
                .collect();
            print_table(
                &["SIDE", "PID", "PROCESS_POD_UID", "EXE_PATH_POD_UID", "EXE"],
                &rows,
                col,
            );
        }
        if !pair.drift_diffs.is_empty() {
            let rows: Vec<Vec<String>> = pair
                .drift_diffs
                .iter()
                .map(|d| {
                    vec![
                        diff_side_label(&d.side).to_string(),
                        d.drift_kind.clone(),
                        safe_text(&d.path),
                        d.elf_classification.clone().unwrap_or_else(|| "-".into()),
                    ]
                })
                .collect();
            println!("\n  [Drift Differences]");
            print_table(&["SIDE", "KIND", "PATH", "ELF_CLASS"], &rows, col);
        }
        if !key_go_diffs.is_empty() {
            let rows: Vec<Vec<String>> = key_go_diffs
                .iter()
                .map(|g| {
                    vec![
                        diff_side_label(&g.side).to_string(),
                        g.category.clone().unwrap_or_else(|| "-".into()),
                        safe_text(&g.type_name),
                        safe_text(&g.field_path),
                        safe_text(g.left_value.as_deref().unwrap_or("-")),
                        safe_text(g.right_value.as_deref().unwrap_or("-")),
                    ]
                })
                .collect();
            println!("\n  [Key Runtime Object Differences]");
            print_table(
                &["SIDE", "CAT", "TYPE", "FIELD", "BASELINE", "TARGET"],
                &rows,
                col,
            );
            if hidden_go_count > 0 {
                println!(
                    "{}",
                    col.dim(&format!(
                        "  (+{hidden_go_count} Go stdlib/internal types hidden; pass --detail to show)"
                    ))
                );
            }
        }
        if !pair.goroutine_diffs.left_only_funcs.is_empty()
            || !pair.goroutine_diffs.right_only_funcs.is_empty()
            || pair.goroutine_diffs.left_count != pair.goroutine_diffs.right_count
        {
            println!(
                "\n  [Goroutine Differences] baseline={} target={}",
                pair.goroutine_diffs.left_count, pair.goroutine_diffs.right_count
            );
            if !pair.goroutine_diffs.left_only_funcs.is_empty() {
                println!(
                    "    baseline_only : {}",
                    pair.goroutine_diffs.left_only_funcs.join(", ")
                );
            }
            if !pair.goroutine_diffs.right_only_funcs.is_empty() {
                println!(
                    "    target_only   : {}",
                    pair.goroutine_diffs.right_only_funcs.join(", ")
                );
            }
        }
        if !pair.network_diffs.is_empty() {
            let rows: Vec<Vec<String>> = pair
                .network_diffs
                .iter()
                .map(|n| {
                    vec![
                        diff_side_label(&n.side).to_string(),
                        n.kind.clone(),
                        safe_text(&n.summary),
                    ]
                })
                .collect();
            println!("\n  [Network Differences]");
            print_table(&["SIDE", "KIND", "SUMMARY"], &rows, col);
        }
        if !pair.credential_diffs.is_empty() {
            let rows: Vec<Vec<String>> = pair
                .credential_diffs
                .iter()
                .map(|c| {
                    vec![
                        diff_side_label(&c.side).to_string(),
                        c.secret_kind.clone(),
                        safe_text(&c.key_or_label),
                        c.anomaly_code.clone().unwrap_or_else(|| "-".into()),
                        safe_text(&c.details),
                    ]
                })
                .collect();
            println!("\n  [Credential Differences]");
            print_table(&["SIDE", "KIND", "LABEL", "ANOMALY", "DETAILS"], &rows, col);
        }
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
        println!("{}", col.cyan(line));
    }
}

fn observed_value<T: std::fmt::Display>(v: &rrudrok_core::isolation::Observed<T>) -> String {
    v.value
        .as_ref()
        .map(|v| safe_text(&v.to_string()))
        .unwrap_or_else(|| format!("unknown ({})", safe_text(&v.reasons.join(", "))))
}
fn isolation_subject(t: &rrudrok_core::isolation::TaskIsolationRecord) -> String {
    match (&t.namespace, &t.pod_name) {
        (Some(ns), Some(name)) => safe_text(&format!("{ns}/{name}")),
        _ => safe_text(t.pod_uid.as_deref().unwrap_or("unattributed")),
    }
}
pub fn render_share_host(v: &rrudrok_storage::isolation::IsolationView, col: &Colorizer) {
    println!("{}", col.cyan("RRUDROK  Host sharing"));
    println!("{}", col.badge(&v.feature_status.to_uppercase()));
    for r in &v.reasons {
        println!("  {}", safe_text(r));
    }
    let rows = v
        .tasks
        .iter()
        .map(|t| {
            vec![
                isolation_subject(t),
                t.host_tid.to_string(),
                safe_text(&t.comm),
                t.comparisons
                    .iter()
                    .map(|c| safe_text(&c.namespace))
                    .collect::<Vec<_>>()
                    .join("\n"),
                t.comparisons
                    .iter()
                    .map(|c| safe_text(&c.state))
                    .collect::<Vec<_>>()
                    .join("\n"),
                t.comparisons
                    .iter()
                    .map(|c| {
                        if c.state == "unknown" {
                            safe_text(&c.reasons.join(", "))
                        } else {
                            "observed".into()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ]
        })
        .collect::<Vec<_>>();
    print_table(
        &[
            "POD",
            "TID",
            "PROCESS",
            "NAMESPACE",
            "HOST RELATION",
            "RECOVERY",
        ],
        &rows,
        col,
    );
    println!(
        "Tasks {} returned / {} matched",
        v.tasks.len(),
        v.total_matched
    );
    if col.detail {
        for scope in &v.scopes {
            println!(
                "Capture scan node={} processes={} tasks={} thread_walk={}",
                safe_text(&scope.scope.node_name),
                scope.stats.get("selected_processes").copied().unwrap_or(0),
                scope.stats.get("observed_tasks").copied().unwrap_or(0),
                if scope.stats.get("thread_walk_complete") == Some(&1) {
                    "complete"
                } else {
                    "partial"
                }
            );
        }
    }
    if !v.summary.is_empty() {
        println!(
            "Summary {}",
            v.summary
                .iter()
                .map(|(k, x)| format!("{}={}", safe_text(k), safe_text(x)))
                .collect::<Vec<_>>()
                .join("  ")
        );
    }
    for t in &v.tasks {
        if col.detail {
            println!(
                "\nProcess pid={} tid={} comm={}",
                t.host_tgid,
                t.host_tid,
                safe_text(&t.comm)
            );
            let c = &t.credentials;
            println!(
                "  Credentials kernel euid={}  namespace euid={}",
                observed_value(&c.euid),
                c.namespace_ids
                    .get("euid")
                    .map(observed_value)
                    .unwrap_or_else(|| "unknown".into())
            );
            println!(
                "  User NS     {}",
                t.comparisons
                    .iter()
                    .find(|x| x.namespace == "user")
                    .map(|x| safe_text(&x.state))
                    .unwrap_or_else(|| "unknown".into())
            );
            println!(
                "  Capabilities effective={}",
                c.capabilities
                    .effective
                    .value
                    .map(|n| format!("{n:#x}"))
                    .unwrap_or_else(|| "unknown".into())
            );
            if let Some(names) = c.capabilities.names.get("effective") {
                println!("               {}", safe_text(&names.join(", ")));
            }
            println!(
                "  Restrictions seccomp={}  no_new_privs={}",
                observed_value(&c.seccomp_mode),
                observed_value(&c.no_new_privs)
            );
            if !t.reasons.is_empty() {
                println!("  Limits       {}", safe_text(&t.reasons.join(", ")));
            }
        }
        println!("Evidence {}", safe_text(&t.id));
    }
    println!("Observed sharing and restrictions describe recovered task state.");
}
fn access_fd_mode(a: &rrudrok_core::isolation::HostAccessRecord) -> String {
    if a.fd_flags.value.is_some_and(|f| f & 0x20_0000 != 0) {
        return "path-only".into();
    }
    match a.fd_mode.value.map(|m| m & 3) {
        Some(1) => "read",
        Some(2) => "write",
        Some(3) => "read-write",
        Some(_) => "other",
        None => "unknown",
    }
    .into()
}
fn mount_flag_mode(flags: u64) -> &'static str {
    if flags & 0x40 != 0 {
        "ro"
    } else {
        "rw"
    }
}
pub fn render_host_access(v: &rrudrok_storage::isolation::HostAccessView, col: &Colorizer) {
    println!("{}", col.cyan("RRUDROK  Host access"));
    println!("{}", col.badge(&v.feature_status.to_uppercase()));
    for r in &v.reasons {
        println!("  {}", safe_text(r));
    }
    let rows = v
        .accesses
        .iter()
        .map(|a| {
            let task = v.tasks.iter().find(|t| t.id == a.task_id);
            vec![
                task.map(isolation_subject)
                    .unwrap_or_else(|| "unknown".into()),
                observed_value(&a.container_path),
                if a.host_paths.is_empty() {
                    "unresolved".into()
                } else {
                    a.host_paths
                        .iter()
                        .map(|p| safe_text(p))
                        .collect::<Vec<_>>()
                        .join("\n")
                },
                a.mount_flags
                    .value
                    .map(|f| mount_flag_mode(f).into())
                    .unwrap_or_else(|| "unknown".into()),
                a.fd.map(|fd| {
                    format!(
                        "tid={} fd={} {}",
                        task.map(|t| t.host_tid).unwrap_or_default(),
                        fd,
                        access_fd_mode(a)
                    )
                })
                .unwrap_or_else(|| "no FD in this record".into()),
                safe_text(&a.facts.join(", ")),
            ]
        })
        .collect::<Vec<_>>();
    print_table(
        &[
            "POD",
            "CONTAINER PATH",
            "HOST MAPPING",
            "MOUNT",
            "HOLDER",
            "OBSERVED",
        ],
        &rows,
        col,
    );
    println!(
        "Resources {} returned / {} matched",
        v.accesses.len(),
        v.total_matched
    );
    for a in &v.accesses {
        if col.detail {
            println!("\nResource {}", observed_value(&a.container_path));
            println!("  Kind   {}", safe_text(&a.resource_kind));
            println!(
                "  Host   {}",
                if a.host_paths.is_empty() {
                    "unresolved".into()
                } else {
                    a.host_paths
                        .iter()
                        .map(|x| safe_text(x))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            println!(
                "  Mount  {}",
                a.mount_flags
                    .value
                    .map(mount_flag_mode)
                    .unwrap_or("unknown")
            );
            if let Some(fd) = a.fd {
                println!("  FD     {}  mode={}", fd, access_fd_mode(a));
            }
            if !a.control_connection_ids.is_empty() {
                println!(
                    "  Control {}",
                    safe_text(&a.control_connection_ids.join("\n          "))
                );
            }
            if !a.control_call_ids.is_empty() {
                println!(
                    "  Calls   {}",
                    safe_text(&a.control_call_ids.join("\n          "))
                );
            }
            if !a.reasons.is_empty() {
                println!("  Limits {}", safe_text(&a.reasons.join(", ")));
            }
        }
        println!("Evidence {}", safe_text(&a.id));
    }
    println!("FD held does not prove completed I/O or RPC sender. Mount flags alone do not establish permission.");
}
pub fn render_isolation_inspect(v: &Value, col: &Colorizer) {
    use rrudrok_core::isolation::{HostAccessRecord, KernelEvidenceRef, TaskIsolationRecord};
    println!("{}", col.cyan("RRUDROK  Kernel evidence"));
    let mut evidence: Vec<KernelEvidenceRef> = Vec::new();
    if let Some(scope) = v.get("scope") {
        for key in ["node_name", "capture_id", "boot_id"] {
            if let Some(s) = scope.get(key).and_then(Value::as_str) {
                println!("{}  {}", key, safe_text(s));
            }
        }
    }
    if v.get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| s.starts_with("host-access:"))
    {
        if let Ok(a) = serde_json::from_value::<HostAccessRecord>(v.clone()) {
            println!("\nSubject {}", safe_text(&a.task_id));
            println!("Resource {}", safe_text(&a.resource_kind));
            println!("\nObject chain");
            println!(
                "  task -> files -> FD {} -> file {}",
                a.fd.map(|n| n.to_string())
                    .unwrap_or_else(|| "not applicable".into()),
                a.file
                    .map(|n| format!("{n:#x}"))
                    .unwrap_or_else(|| "not applicable".into())
            );
            if let Some(p) = &a.path.value {
                println!("  f_path mount={:#x} dentry={:#x}", p.mnt, p.dentry);
            }
            if let Some(sk) = a.sk {
                println!("  socket -> sk {sk:#x}");
            }
            println!("\nPath mapping");
            println!("  Container {}", observed_value(&a.container_path));
            println!(
                "  Host      {}",
                if a.host_paths.is_empty() {
                    "unresolved".into()
                } else {
                    a.host_paths
                        .iter()
                        .map(|x| safe_text(x))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            println!(
                "  Basis     {}",
                if a.host_paths.is_empty() {
                    "host mapping unresolved"
                } else {
                    "recovered mount and dentry relationships"
                }
            );
            println!(
                "  Mount     {}",
                a.mount_flags
                    .value
                    .map(mount_flag_mode)
                    .unwrap_or("unknown")
            );
            println!("  FD mode   {}", access_fd_mode(&a));
            println!("\nFacts  {}", safe_text(&a.facts.join(", ")));
            println!("Limits {}", safe_text(&a.reasons.join(", ")));
            for id in a
                .control_connection_ids
                .iter()
                .chain(a.control_call_ids.iter())
            {
                println!("Control {}", safe_text(id));
            }
            evidence.extend(a.path.evidence);
            evidence.extend(a.container_path.evidence);
            evidence.extend(a.mount_flags.evidence);
            evidence.extend(a.fd_flags.evidence);
            evidence.extend(a.fd_mode.evidence);
            evidence.extend(a.socket_attachment.evidence);
            evidence.extend(a.filesystem.evidence);
            evidence.extend(a.namespace_target.evidence);
            evidence.extend(a.device_major.evidence);
        }
    } else if let Ok(t) = serde_json::from_value::<TaskIsolationRecord>(v.clone()) {
        println!(
            "\nSubject {} tid={} tgid={} {}",
            isolation_subject(&t),
            t.host_tid,
            t.host_tgid,
            safe_text(&t.comm)
        );
        println!("Task    {:#x}", t.task_address);
        for c in &t.comparisons {
            println!("  {:8} {}", safe_text(&c.namespace), safe_text(&c.state));
            evidence.extend(c.task.evidence.clone());
            evidence.extend(c.host.evidence.clone());
        }
        println!(
            "\nCredentials kernel euid={} namespace euid={}",
            observed_value(&t.credentials.euid),
            t.credentials
                .namespace_ids
                .get("euid")
                .map(observed_value)
                .unwrap_or_else(|| "unknown".into())
        );
        println!(
            "Capabilities userns={} effective={}",
            observed_value(&t.credentials.capabilities.user_namespace),
            observed_value(&t.credentials.capabilities.effective)
        );
        println!(
            "Restrictions seccomp={} no_new_privs={}",
            observed_value(&t.credentials.seccomp_mode),
            observed_value(&t.credentials.no_new_privs)
        );
        println!("Limits {}", safe_text(&t.reasons.join(", ")));
        evidence.extend(t.credentials.euid.evidence);
        evidence.extend(t.credentials.capabilities.effective.evidence);
        evidence.extend(t.credentials.no_new_privs.evidence);
    }
    if !evidence.is_empty() {
        println!("\nSource fields");
        let mut seen = std::collections::BTreeSet::new();
        for e in evidence {
            if seen.insert((e.address, e.length, e.object_type.clone(), e.field.clone())) {
                println!(
                    "  {}.{}  va={:#x}  bytes={}  {}",
                    safe_text(&e.object_type),
                    safe_text(&e.field),
                    e.address,
                    e.length,
                    safe_text(&e.state)
                );
            }
        }
    }
    if let Some(id) = v.get("id").and_then(Value::as_str) {
        println!("Evidence {}", safe_text(id));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_primary_rust_source_is_rendered_as_a_body() {
        use serde_json::json;
        let c = json!({"pseudocode":{"text":"f() {}"}});
        assert!(super::primary_rust_body(&c).is_none());
        let old =
            json!({"rust_like":{"language":"rust","text":"fn f() {}","status":{"complete":true}}});
        assert!(super::primary_rust_body(&old).is_none());
        let current = json!({"rust_like":{"payload":{"primary":true,"language":"rust","text":"fn f() {}","status":{"complete":false}}}});
        assert_eq!(
            super::primary_rust_body(&current),
            Some(("fn f() {}", false))
        );
    }
    use super::*;

    #[test]
    fn ansi_stripping_and_visible_width_preserve_table_column_alignment() {
        let plain = "SANDBOX_DEAD_RESIDUAL";
        let colored = Colorizer::new("always").badge(plain);
        assert_ne!(colored, plain);
        assert_eq!(strip_ansi(&colored), plain);
        assert_eq!(visible_width(&colored), plain.len());

        let padded_plain = pad_display(plain, 28);
        let padded_colored = pad_display(&colored, 28);
        assert_eq!(visible_width(&padded_plain), 28);
        assert_eq!(visible_width(&padded_colored), 28);
        assert_eq!(strip_ansi(&padded_colored), padded_plain);
    }

    #[test]
    fn readonly_mount_bit_is_distinct_from_nosuid() {
        assert_eq!(mount_flag_mode(0x40), "ro");
        assert_eq!(mount_flag_mode(0x01), "rw");
        assert_eq!(mount_flag_mode(0x20), "rw");
    }

    #[test]
    fn section_filter_matches_numbers_and_aliases() {
        let f = vec!["01".to_string(), "tty".to_string()];
        assert!(section_enabled(&f, "01", &["boundary"]));
        assert!(section_enabled(&f, "04", &["tty", "pty"]));
        assert!(!section_enabled(&f, "02", &["slab"]));
        assert!(section_enabled(&[], "08", &["gaps"]));
    }

    #[test]
    fn virtual_tty_screen_applies_sgr_backspace_and_blocks_osc_injection() {
        let stream =
            "\\u001b]0;EVIL_TITLE\\u0007\\u001b[32mroot@pod\\u001b[0m:# idd\\u0008\r\nuid=0(root)";
        let plain_lines = emulate_virtual_tty_lines(stream, 60, false);
        assert_eq!(plain_lines, vec!["root@pod:# id", "uid=0(root)"]);

        let colored_lines = emulate_virtual_tty_lines(stream, 60, true);
        assert!(colored_lines[0].contains("\x1b[32mroot@pod\x1b[0m"));
        assert!(!colored_lines[0].contains("EVIL_TITLE"));
        assert!(!colored_lines[0].contains('\x07'));
    }
}
