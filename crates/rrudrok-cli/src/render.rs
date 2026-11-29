//! Neutral Unicode-aware terminal rendering for `show` and `analyze`.

macro_rules! println {
    () => { crate::terminal::line(format_args!("")) };
    ($($arg:tt)*) => { crate::terminal::line(format_args!($($arg)*)) };
}

use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::diff::DiffView;
use rrudrok_storage::reader::{
    BetweenView, CaseProcessEntry, ChainView, DiagnosticView, DriftFileView, NodeView, PodCaseView,
    PodView, ProcessView, SecretLineageView, SessionBufferView, SummaryView, TimelineEntry,
};
use rrudrok_storage::{ClusterWriteSummary, SaveFileResult, SingleNodeWriteSummary};
use serde_json::Value;
use unicode_width::UnicodeWidthStr;

pub struct Colorizer {
    enabled: bool,
    pub detail: bool,
}

pub fn render_external_containers(rows: &[ProcessView], col: &Colorizer) {
    println!("{}", col.bold("External container processes"));
    if rows.is_empty() {
        println!("No external container Core targets in this analysis.");
        return;
    }
    for row in rows {
        println!(
            "node={} container={} pid={} start_ticks={} process={} match={} runtime={} target={}",
            row.node_name,
            row.container_id.as_deref().unwrap_or("unknown"),
            row.host_pid,
            row.starttime_ticks
                .map(|n| n.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            row.comm,
            row.match_status,
            row.runtime_family.as_deref().unwrap_or("unknown"),
            row.target_id.as_deref().unwrap_or("unknown"),
        );
    }
}

impl Colorizer {
    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn new(mode: &str) -> Self {
        use std::io::IsTerminal;
        let enabled = match mode {
            "always" => {
                enable_windows_ansi();
                true
            }
            "never" => false,
            _ => std::io::stdout().is_terminal() && enable_windows_ansi(),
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

#[cfg(windows)]
fn enable_windows_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    // A legacy Windows console needs this flag before ANSI colors are interpreted.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
                || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0)
    }
}

#[cfg(not(windows))]
fn enable_windows_ansi() -> bool {
    true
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
            ("Pods reconstructed", c.pods),
            ("PodDump matched targets", c.matched_targets),
            ("Pod / node relations", c.horizontal_relations),
            ("Cross-layer evidence chains", c.cross_layer_chains),
            ("Secrets & SA tokens", c.secrets),
            ("Session buffers", c.session_buffers),
            ("Typed runtime requests", c.runtime_requests),
            ("Container drift findings", c.drift_files),
            ("Reconstructed fileless ELFs", c.reconstructed_elfs),
        ]
        .into_iter()
        .map(|(name, count)| vec![name.into(), count.to_string()])
        .collect();
        print_table(&["EVIDENCE", "COUNT"], &rows, col);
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
    println!("{}", col.bold("Kubernetes Evidence Counts"));
    let c = &v.counts;
    println!(
        "  nodes={}  pods={}  matched_targets={}  inputs={}",
        c.nodes, c.pods, c.matched_targets, c.inputs
    );
    println!(
        "  relations={}  chains={}  secrets={}  sessions={}  requests={}",
        c.horizontal_relations,
        c.cross_layer_chains,
        c.secrets,
        c.session_buffers,
        c.runtime_requests
    );
    println!(
        "  drift_files={}  reconstructed_elfs={}  diagnostics={}",
        c.drift_files, c.reconstructed_elfs, c.diagnostics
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

    if crate::pod_show::selected(sections, "01") {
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

    if crate::pod_show::selected(sections, "02") {
        section_header("02", "Pod Container Processes & Interactive TTY", col);
        if v.processes.is_empty() && v.tty_buffers.is_empty() {
            println!("  (no matched container processes or interactive TTY buffers)");
        } else {
            for cp in &v.processes {
                render_case_process(cp, col);
            }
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
                if !col.detail {
                    continue;
                }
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
        }
    }

    if crate::pod_show::selected(sections, "03") {
        section_header("03", "Pod & Cross-Node Communication Relations", col);
        if v.relations.is_empty() {
            println!("  (no pod or cross-node communication relations matched this pod)");
        } else {
            println!("  relations={}", v.relations.len());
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
    }

    if crate::pod_show::selected(sections, "04") {
        section_header("04", "Cross-Layer Semantic Evidence Chains", col);
        if v.chains.is_empty() {
            println!("  (no cross-layer chains linked to this pod)");
        } else {
            render_chain_lines(&v.chains, v.chains.len(), col);
        }
    }

    if crate::pod_show::selected(sections, "05") {
        section_header("05", "ServiceAccount JWTs, Secrets & K8s API Usage", col);
        if v.secrets.is_empty() {
            println!("  (no unmasked secrets or ServiceAccount JWTs linked to this pod)");
        } else {
            render_secret_lines(&v.secrets, v.secrets.len(), col);
        }
        let api_requested = sections
            .iter()
            .any(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "api" | "api-usage"));
        if (col.detail || api_requested)
            && (v.api.total_tokens > 0 || v.api.total_requests > 0 || api_requested)
        {
            println!();
            crate::api_render::render(&v.api, col);
        }
    }

    if crate::pod_show::selected(sections, "06") {
        section_header("06", "Recovered Pod Sessions & Decrypted Payloads", col);
        if v.sessions.is_empty() {
            println!("  (no recovered session buffers matched this pod)");
        } else {
            render_session_lines(&v.sessions, v.sessions.len(), col);
        }
    }

    if crate::pod_show::selected(sections, "07") {
        section_header("07", "Container Drift, Fileless ELF & File Decryption", col);
        if v.drift_files.is_empty() {
            println!("  (no post-start container drift findings matched this pod)");
        } else {
            render_drift_lines(&v.drift_files, v.drift_files.len(), col);
        }
    }

    if crate::pod_show::selected(sections, "08") {
        section_header("08", "Runtime Control Sockets", col);
        render_control_sockets(&v.control, col);
    }

    if crate::pod_show::selected(sections, "09") {
        section_header("09", "Host Sharing & Host Access Paths", col);
        render_share_host(&v.share_host, col);
        println!();
        render_host_access(&v.host_access, col);
    }

    if crate::pod_show::selected(sections, "10") {
        section_header("10", "Provenance & Evidence Gaps", col);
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
    if !col.detail {
        println!(
            "  PID {}  {}  {}  {}",
            p.host_pid,
            brief(&p.comm, 20),
            brief(&rt, 24),
            brief(cp.exe_path.as_deref().unwrap_or("unknown executable"), 44)
        );
        return;
    }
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
    if !cp.stack_argv.is_empty() && cp.stack_argv != cp.cmdline {
        println!("    stack argv : {}", cp.stack_argv.join(" "));
    }
    if !cp.environ.is_empty() {
        println!("    environ : {}", cp.environ.join("  "));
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

fn subprocess_command(c: &ChainView) -> Option<String> {
    let mut summary = c.payload_summary.as_deref()?.trim();
    if let Some(pid) = c.dst_pid {
        if let Some(command) = summary.strip_suffix(&format!(" child_pid={pid}")) {
            summary = command;
        }
    }
    let path = c.src_endpoint.as_deref()?;
    // The stored summary combines the executable path with args, whose first
    // element is often the same path (argv[0]). Show it only once.
    let args = summary.strip_prefix(path)?.trim_start();
    let args = args
        .strip_prefix(path)
        .and_then(|rest| rest.strip_prefix(' '))
        .unwrap_or(args);
    Some(format!("{path} {args}").trim().to_string())
}

fn render_subprocess_chain(c: &ChainView, col: &Colorizer) {
    evidence_divider(&c.chain_id, col);
    println!(
        "{}  {}",
        col.cyan("Subprocess command"),
        col.badge(&c.confidence)
    );
    println!(
        "  Source       {} / {}",
        c.src_node.as_deref().unwrap_or("unknown node"),
        c.src_pod_name.as_deref().unwrap_or("unknown Pod")
    );
    println!(
        "  Process      {}{}",
        c.src_comm.as_deref().unwrap_or("unknown"),
        c.src_pid
            .map(|pid| format!(" (PID {pid})"))
            .unwrap_or_default()
    );
    if let Some(command) = subprocess_command(c) {
        let args: Vec<_> = command.split_whitespace().collect();
        if args.first().is_some_and(|path| path.ends_with("/crictl")) {
            println!("  Program      {}", col.cyan(args[0]));
            let endpoint = args.windows(2).find(|pair| pair[0] == "--runtime-endpoint");
            if let Some(pair) = endpoint {
                println!("  Runtime      {}", pair[1]);
            }
            if let Some(index) = args.iter().position(|arg| *arg == "exec") {
                println!("  Action       exec in existing container");
                if let Some(container) = args.get(index + 1) {
                    println!("  Container    {container}");
                }
                if args.len() > index + 2 {
                    println!("  Run          {}", col.cyan(&args[index + 2..].join(" ")));
                }
            } else {
                let action = args
                    .iter()
                    .position(|arg| *arg == "ps")
                    .map(|index| ("ps", index));
                if let Some((name, index)) = action {
                    println!("  Action       {name}");
                    if args.len() > index + 1 {
                        println!("  Arguments    {}", args[index + 1..].join(" "));
                    }
                } else {
                    recovered_text("COMMAND", &command, col);
                }
            }
        } else {
            recovered_text("COMMAND", &command, col);
        }
    } else if let Some(summary) = c.payload_summary.as_deref() {
        recovered_text("COMMAND RECORD", summary, col);
    }
    if let Some(pid) = c.dst_pid {
        if let Some(pod) = c.dst_pod_name.as_deref() {
            println!("  Child        PID {pid}, mapped to {pod}");
        } else {
            println!("  Child        reported PID {pid}; process and Pod not matched");
        }
    }
    if let Some(address) = c.src_runtime_actor.as_deref() {
        println!("  Memory       {address}");
    }
    println!("  Limit        Command record; completion and exit status not established here.");
}

fn render_chain_lines(chains: &[ChainView], limit: usize, col: &Colorizer) {
    if !col.detail {
        for c in chains.iter().take(limit) {
            if c.chain_kind == "exec_subprocess_chain" {
                let command = subprocess_command(c).unwrap_or_default();
                let action = if command.split_whitespace().any(|arg| arg == "exec") {
                    "exec"
                } else if command.split_whitespace().any(|arg| arg == "ps") {
                    "ps"
                } else {
                    "command"
                };
                let program = c
                    .src_endpoint
                    .as_deref()
                    .and_then(|path| path.rsplit('/').next())
                    .unwrap_or("subprocess");
                println!(
                    "  {}  {}  {} {}",
                    brief(&c.chain_id, 32),
                    col.badge(&c.confidence),
                    program,
                    action
                );
                println!(
                    "    {} in {}  (use --detail for command and limits)",
                    c.src_comm.as_deref().unwrap_or("unknown process"),
                    c.src_pod_name.as_deref().unwrap_or("unknown Pod")
                );
                continue;
            }
            println!(
                "  {}  {}  {}",
                brief(&c.chain_id, 32),
                brief(&c.chain_kind, 44),
                col.badge(&c.confidence)
            );
            if matches!(
                c.chain_kind.as_str(),
                "privilege_escalation_chain"
                    | "parent_child_credential_snapshot"
                    | "credential_pod_mismatch"
                    | "audited_file_change"
                    | "k8s_api_change"
                    | "authorized_key_present"
                    | "host_cron_chain"
            ) {
                if let Some(summary) = c.payload_summary.as_deref() {
                    println!("    {}", brief(summary, 103));
                    continue;
                }
            }
            let source = format_chain_side(c, false, false);
            let target = format_chain_side(c, true, false);
            println!("    {}  |  {}", brief(&source, 51), brief(&target, 51));
        }
        println!("Use --detail or show chains <ID> --detail for the evidence.");
        return;
    }
    for c in chains.iter().take(limit) {
        if c.chain_kind == "exec_subprocess_chain" {
            render_subprocess_chain(c, col);
            continue;
        }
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
            if let Some(image) = b
                .get("digest")
                .or_else(|| b.pointer("/local_build_event/config_digest"))
                .and_then(Value::as_str)
            {
                println!("    image digest    : {}", safe_text(image));
            }
            if let Some(offset) = b
                .pointer("/local_build_event/entry_offset")
                .and_then(Value::as_u64)
            {
                println!("    journal entry   : {offset:#x}");
            }
            if !basis_parts.is_empty() {
                println!("    basis           : {}", basis_parts.join("  "));
            }
            if col.detail {
                if let Some(file) = b.pointer("/source/path").and_then(Value::as_str) {
                    let location =
                        if let Some(offset) = b.pointer("/source/offset").and_then(Value::as_u64) {
                            format!(" at byte {offset:#x}")
                        } else if let Some(line) = b.get("line").and_then(Value::as_u64) {
                            format!(" at line {line}")
                        } else {
                            String::new()
                        };
                    println!("    source record   : {}{}", safe_text(file), location);
                }
                if let Some(id) = b
                    .get("audit_id")
                    .or_else(|| b.get("event"))
                    .and_then(Value::as_str)
                {
                    println!("    audit event     : {}", safe_text(id));
                }
                if let Some(fp) = b.get("key_sha256_hex").and_then(Value::as_str) {
                    println!("    key SHA-256     : {}", safe_text(fp));
                }
                if let Some(lines) = b.get("matching_schedules").and_then(Value::as_array) {
                    for row in lines.iter().take(3) {
                        if let (Some(path), Some(line), Some(text)) = (
                            row["path"].as_str(),
                            row["line"].as_u64(),
                            row["text"].as_str(),
                        ) {
                            println!(
                                "    candidate line  : {}:{}  {}",
                                safe_text(path),
                                line,
                                brief(&safe_text(text), 100)
                            );
                        }
                    }
                    if lines.len() > 3 {
                        println!("    {} more candidate lines in --json", lines.len() - 3);
                    }
                }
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
        } else if let Some(ps) = c.payload_summary.as_ref().filter(|ps| {
            !col.detail
                && !ps.is_empty()
                && matches!(
                    c.chain_kind.as_str(),
                    "privilege_escalation_chain"
                        | "host_service_chain"
                        | "host_cron_chain"
                        | "k8s_controller_chain"
                        | "host_image_build_chain"
                        | "rbac_binding_chain"
                )
        }) {
            println!(
                "    basis           : {}",
                truncate_display(&safe_text(ps), 140)
            );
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

pub fn render_attack(rows: &[rrudrok_storage::attack::AttackMapping], col: &Colorizer) {
    use rrudrok_storage::attack::MappingStatus;
    println!("{}", col.bold("ATT&CK behavior mappings"));
    if rows.is_empty() {
        println!("No matching evidence in this selection. Use --matrix to see available rules and evidence requirements.");
        return;
    }
    for row in rows {
        let status = match row.status {
            MappingStatus::Observed => col.green("OBSERVED"),
            MappingStatus::InsufficientEvidence => col.yellow("INSUFFICIENT EVIDENCE"),
        };
        println!("{}  {}  {}", row.technique.id, row.technique.name, status);
        println!("  {}", safe_text(&row.behavior));
        println!(
            "  Node {} | Evidence {}",
            safe_text(&row.node),
            safe_text(&row.evidence_ids.join(", "))
        );
        if col.detail || row.status == MappingStatus::InsufficientEvidence {
            println!("  {}", row.limitation);
        }
        if col.detail {
            println!(
                "  Run {} | Boot {} | Pod UID {}",
                safe_text(&row.run_id),
                safe_text(row.boot_id.as_deref().unwrap_or("unknown")),
                safe_text(row.pod_uid.as_deref().unwrap_or("unknown"))
            );
            println!(
                "  ATT&CK definition v{}  {}",
                row.technique.definition_version, row.technique.url
            );
            for check in &row.conditions {
                println!(
                    "  [{}] {}",
                    if check.met { "CONFIRMED" } else { "MISSING" },
                    check.condition
                );
            }
            for line in crate::attack_evidence::explain(row) {
                println!("  {}  {}", line.label, safe_text(&line.value));
            }
        }
    }
    println!(
        "OBSERVED describes the recorded behavior. Use --detail for source fields and record IDs."
    );
}

pub fn render_attack_chain_summary(
    chains: &[rrudrok_storage::attack::AttackBehaviorChain],
    col: &Colorizer,
) {
    println!(
        "\n{} ({} connected chains; run `rrudrok show attack --chains` for full pivots):",
        col.bold("Multi-stage behavior chains"),
        chains.len()
    );
    for c in chains.iter().take(5) {
        let seq = c
            .stages
            .iter()
            .map(|s| s.technique_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "  {}  [{}]  nodes={}  pods={}  {}",
            safe_text(&c.chain_id),
            c.order_status,
            safe_text(&c.nodes.join(",")),
            c.pod_uids.len(),
            safe_text(&seq)
        );
    }
}

pub fn render_attack_chains(
    chains: &[rrudrok_storage::attack::AttackBehaviorChain],
    col: &Colorizer,
) {
    println!("{}", col.bold("ATT&CK multi-stage behavior chains"));
    if chains.is_empty() {
        println!("No connected multi-stage chains matched this selection.");
        return;
    }
    for c in chains {
        println!(
            "\n{}  order={}  nodes={}  pods={}",
            col.cyan(&safe_text(&c.chain_id)),
            c.order_status,
            safe_text(&c.nodes.join(",")),
            if c.pod_uids.is_empty() {
                "host".to_string()
            } else {
                safe_text(&c.pod_uids.join(",")).to_string()
            }
        );
        println!("  Tactics     {}", safe_text(&c.tactics.join(", ")));
        for s in &c.stages {
            println!(
                "  Stage {:>2}    {} ({})  [{}]  node={}  pod={}  pid={}",
                s.step_index,
                s.technique_id,
                safe_text(&s.technique_name),
                s.tactic,
                safe_text(&s.node),
                safe_text(
                    s.pod_name
                        .as_deref()
                        .or(s.pod_uid.as_deref())
                        .unwrap_or("host")
                ),
                s.host_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into())
            );
            if col.detail {
                println!("              {}", safe_text(&s.behavior));
                println!(
                    "              Evidence: {}",
                    safe_text(&s.evidence_ids.join(", "))
                );
            }
        }
        if !c.pivots.is_empty() {
            println!("  Pivots:");
            for p in &c.pivots {
                println!(
                    "    [record {} {} {}] {}  {}  (anchor={})",
                    p.from_stage,
                    if p.time_ordered { "->" } else { "<->" },
                    p.to_stage,
                    p.kind,
                    safe_text(&p.summary),
                    safe_text(&p.anchor_id)
                );
            }
        }
        println!("  Limitation  {}", c.limitation);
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

fn mismatched_holders(s: &SecretLineageView) -> std::collections::BTreeSet<&str> {
    let recorded = s
        .basis
        .as_ref()
        .and_then(|b| b["mismatched_holder_pods"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let observed = s
        .sightings
        .iter()
        .filter_map(|sg| sg.pod_uid.as_deref())
        .filter(|uid| s.jwt_pod_uid.as_deref().is_some_and(|claim| claim != *uid));
    recorded.chain(observed).collect()
}

fn render_secret_lines(secrets: &[SecretLineageView], limit: usize, col: &Colorizer) {
    if !col.detail {
        for s in secrets.iter().take(limit) {
            let mismatch = s.basis.as_ref().is_some_and(|b| {
                b["holder_mismatch"] == true || b["anomaly_code"] == "TOKEN_POD_UID_MISMATCH"
            });
            let status = if mismatch {
                "TOKEN_POD_UID_MISMATCH"
            } else if s.cross_node_spread {
                "CROSS_NODE_SPREAD"
            } else if s.cross_pod_spread {
                "CROSS_POD_SPREAD"
            } else {
                "LOCAL"
            };
            if mismatch {
                let holders = mismatched_holders(s);
                let extra = holders.len().saturating_sub(1);
                let more = if extra > 0 {
                    format!(" (+{extra})")
                } else {
                    String::new()
                };
                println!(
                    "  {status}  {}  claim pod UID={}  holder pod UID={}{}",
                    brief(&s.key_or_label, 30),
                    brief(s.jwt_pod_uid.as_deref().unwrap_or("unavailable"), 48),
                    brief(holders.first().copied().unwrap_or("unavailable"), 48),
                    more
                );
                continue;
            }
            let example = s
                .sightings
                .first()
                .map(|sg| {
                    format!(
                        "{} / {}",
                        sg.pod_name.as_deref().unwrap_or(&sg.node_name),
                        sg.location_kind
                    )
                })
                .unwrap_or_default();
            println!(
                "  {}  {}  ({} sightings)  {}",
                status,
                brief(&s.key_or_label, 32),
                s.sighting_count,
                brief(&example, 40)
            );
        }
        println!("Use --detail for the raw value and all sighting locations.");
        return;
    }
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
        let holders = mismatched_holders(s);
        if holder_mismatch {
            println!(
                "    Claim Pod UID     : {}",
                safe_text(s.jwt_pod_uid.as_deref().unwrap_or("unavailable"))
            );
            for uid in &holders {
                let name = s
                    .sightings
                    .iter()
                    .find(|sg| sg.pod_uid.as_deref() == Some(*uid))
                    .and_then(|sg| sg.pod_name.as_deref());
                println!(
                    "    Mismatched Holder: {} ({})",
                    safe_text(uid),
                    safe_text(name.unwrap_or("name unavailable"))
                );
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
                    } else if sg
                        .pod_uid
                        .as_deref()
                        .is_some_and(|uid| holders.contains(uid))
                    {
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

pub(super) fn brief(value: &str, max: usize) -> String {
    let safe = safe_text(value);
    let mut chars = safe
        .split_whitespace()
        .flat_map(|w| w.chars().chain(std::iter::once(' ')));
    let preview: String = chars.by_ref().take(max).collect();
    if chars.any(|c| c != ' ') {
        format!("{}…", preview.trim_end())
    } else {
        preview.trim_end().to_owned()
    }
}

fn recovered_text(label: &str, value: &str, col: &Colorizer) {
    println!("  {label}");
    for line in value.lines() {
        println!("    {}", col.cyan(&safe_text(line)));
    }
}

fn render_session_lines(sessions: &[SessionBufferView], limit: usize, col: &Colorizer) {
    if !col.detail {
        for s in sessions.iter().take(limit) {
            println!(
                "  {}  {}  {} B  {}  {}",
                brief(&s.protocol, 12),
                brief(&s.source_kind, 24),
                s.byte_length,
                brief(s.pod_name.as_deref().unwrap_or(&s.node_name), 24),
                brief(
                    s.path_or_uri
                        .as_deref()
                        .or(s.method_or_status.as_deref())
                        .or(s.remote_endpoint.as_deref())
                        .unwrap_or("-"),
                    30
                )
            );
        }
        println!("Use --detail for endpoints and recovered data.");
        return;
    }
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

pub fn render_controllers(items: &[rrudrok_storage::reader::ControllerView], col: &Colorizer) {
    println!(
        "{} ({} observations)",
        col.cyan("Recovered controller definitions"),
        items.len()
    );
    for (index, item) in items.iter().enumerate() {
        println!();
        println!("{}", col.dim(&"-".repeat(crate::terminal::width().min(80))));
        println!(
            "{}",
            col.cyan(&format!(
                "Controller {} / {}  [#{}]",
                index + 1,
                items.len(),
                item.id
            ))
        );
        if !col.detail {
            controller_field(2, "Summary", &item.summary, col);
        } else if let Some(definition) = item.definition.as_ref() {
            let kind = definition
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("Controller");
            let name = definition.pointer("/metadata/name").and_then(Value::as_str);
            let namespace = definition
                .pointer("/metadata/namespace")
                .and_then(Value::as_str);
            controller_field(2, "Kind", kind, col);
            if let Some(name) = name {
                let qualified =
                    namespace.map_or_else(|| name.to_owned(), |ns| format!("{ns}/{name}"));
                controller_field(2, "Name", &qualified, col);
            } else {
                controller_field(2, "Summary", &item.summary, col);
            }
            if let Some(schedule) = definition.pointer("/spec/schedule").and_then(Value::as_str) {
                controller_field(2, "Schedule", schedule, col);
            }
        } else {
            controller_field(2, "Summary", &item.summary, col);
        }
        controller_field(2, "Node", &item.node_name, col);
        if col.detail {
            let pid = item
                .host_pid
                .map_or_else(|| "-".to_owned(), |pid| pid.to_string());
            controller_field(2, "Evidence", &format!("{}  PID {pid}", item.source), col);
            if let Some(obj) = &item.definition {
                render_controller_definition(obj, col);
            } else {
                controller_field(2, "Definition", "unavailable", col);
            }
        }
    }
    if col.detail && !items.is_empty() {
        println!();
        println!("Use --json for the full recovered definition.");
        println!(
            "{}",
            col.yellow("Declared settings do not prove execution.")
        );
    }
}

fn controller_field(indent: usize, label: &str, value: &str, col: &Colorizer) {
    let leading = " ".repeat(indent);
    let padded_label = format!("{label:<14}");
    let prefix_width = indent + padded_label.len() + 2;
    let continuation = " ".repeat(prefix_width);
    let available = crate::terminal::width().saturating_sub(prefix_width).max(2);
    for (index, line) in crate::terminal::wrap(&safe_text(value), available)
        .into_iter()
        .enumerate()
    {
        let value = match label {
            "Kind" | "Schedule" => col.yellow(&line),
            "Name" | "Container" | "Init container" => col.bold(&line),
            "Privileged" if value == "true" => col.yellow(&line),
            _ => line,
        };
        if index == 0 {
            println!("{leading}{}  {value}", col.cyan(&padded_label));
        } else {
            println!("{continuation}{value}");
        }
    }
}

fn controller_block(label: &str, value: &str, col: &Colorizer) {
    println!("      {}", col.yellow(label));
    for line in value.lines() {
        let prefix = "        ";
        for part in crate::terminal::wrap(
            &safe_text(line),
            crate::terminal::width().saturating_sub(prefix.len()),
        ) {
            println!("{prefix}{part}");
        }
    }
}

fn render_controller_definition(definition: &Value, col: &Colorizer) {
    let pod_spec = definition
        .pointer("/spec/template/spec")
        .or_else(|| definition.pointer("/spec/jobTemplate/spec/template/spec"));
    let Some(pod_spec) = pod_spec else {
        println!("    {}", col.cyan("Definition"));
        for line in serde_json::to_string_pretty(definition)
            .unwrap_or_else(|_| definition.to_string())
            .lines()
        {
            controller_block_line(line);
        }
        return;
    };

    if let Some(replicas) = definition.pointer("/spec/replicas").and_then(Value::as_u64) {
        controller_field(2, "Replicas", &replicas.to_string(), col);
    }
    if let Some(selectors) = pod_spec.get("nodeSelector").and_then(Value::as_object) {
        for (key, value) in selectors {
            if let Some(value) = value.as_str() {
                controller_field(2, "Node selector", &format!("{key}={value}"), col);
            }
        }
    }

    for (field, label) in [
        ("initContainers", "Init container"),
        ("containers", "Container"),
    ] {
        let Some(containers) = pod_spec.get(field).and_then(Value::as_array) else {
            continue;
        };
        for container in containers {
            let name = container.get("name").and_then(Value::as_str).unwrap_or("-");
            println!();
            controller_field(2, label, name, col);
            if let Some(image) = container.get("image").and_then(Value::as_str) {
                controller_field(4, "Image", image, col);
            }
            if let Some(privileged) = container
                .pointer("/securityContext/privileged")
                .and_then(Value::as_bool)
            {
                controller_field(4, "Privileged", &privileged.to_string(), col);
            }
            render_controller_argv("Command", container.get("command"), col);
            render_controller_argv("Args", container.get("args"), col);
            if let Some(mounts) = container.get("volumeMounts").and_then(Value::as_array) {
                for mount in mounts {
                    let path = mount
                        .get("mountPath")
                        .and_then(Value::as_str)
                        .unwrap_or("-");
                    let name = mount.get("name").and_then(Value::as_str).unwrap_or("-");
                    let read_only = mount
                        .get("readOnly")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    controller_field(
                        4,
                        "Mount",
                        &format!(
                            "{path} <- {name}{}",
                            if read_only { " (read-only)" } else { "" }
                        ),
                        col,
                    );
                }
            }
        }
    }

    if let Some(volumes) = pod_spec.get("volumes").and_then(Value::as_array) {
        for volume in volumes {
            let name = volume.get("name").and_then(Value::as_str).unwrap_or("-");
            if let Some(claim) = volume
                .pointer("/persistentVolumeClaim/claimName")
                .and_then(Value::as_str)
            {
                controller_field(2, "Volume", &format!("{name}  PVC {claim}"), col);
            } else if let Some(path) = volume.pointer("/hostPath/path").and_then(Value::as_str) {
                controller_field(2, "Volume", &format!("{name}  hostPath"), col);
                controller_field(4, "Path", path, col);
            } else {
                controller_field(2, "Volume", &format!("{name}  (other source)"), col);
            }
        }
    }
}

fn render_controller_argv(label: &str, value: Option<&Value>, col: &Colorizer) {
    let Some(parts) = value.and_then(Value::as_array) else {
        return;
    };
    let parts: Vec<&str> = parts.iter().filter_map(Value::as_str).collect();
    if parts.is_empty() {
        return;
    }
    if parts
        .iter()
        .all(|part| !part.contains('\n') && !part.contains('\r'))
    {
        controller_field(4, label, &parts.join(" "), col);
    } else {
        for part in parts {
            if part.contains('\n') {
                controller_block("Script", part, col);
            } else {
                controller_field(4, label, part, col);
            }
        }
    }
}

fn controller_block_line(line: &str) {
    for part in crate::terminal::wrap(&safe_text(line), crate::terminal::width().saturating_sub(6))
    {
        println!("      {part}");
    }
}

// Present identical recovered fragments once per node, with every physical location traceable.
fn process_name_evidence(names: &rrudrok_storage::reader::ProcessNames, detail: bool) -> String {
    let label = |v: Option<&str>| {
        let value = v.unwrap_or("unavailable");
        if detail {
            safe_text(value)
        } else if value.chars().count() > 46 && value.contains('/') {
            format!("…/{}", brief(value.rsplit('/').next().unwrap_or(value), 44))
        } else {
            brief(value, 46)
        }
    };
    let mut pairs = vec![format!(
        "executable={}  displayed name (comm)={}",
        label(names.executable.as_deref()),
        label(names.comm.as_deref())
    )];
    let arg_names_differ = names
        .argv0
        .as_ref()
        .zip(names.stack_argv0.as_ref())
        .is_some_and(|(a, b)| a != b);
    if arg_names_differ || (detail && (names.argv0.is_some() || names.stack_argv0.is_some())) {
        pairs.push(format!(
            "argv[0]={}  stack argv[0]={}",
            label(names.argv0.as_deref()),
            label(names.stack_argv0.as_deref())
        ));
    }
    if let Some(module) = &names.go_module {
        pairs.push(format!("Go module={}", label(Some(module))));
    }
    pairs.join("  ")
}

fn render_drift_lines(items: &[DriftFileView], limit: usize, col: &Colorizer) {
    if !col.detail {
        for d in items.iter().take(limit) {
            if let Some(names) = d.process_names() {
                println!(
                    "  {}  identity_mismatch  pid={}  {}",
                    brief(&d.drift_id, 20),
                    d.host_pid.map_or_else(|| "?".into(), |p| p.to_string()),
                    process_name_evidence(&names, false)
                );
                continue;
            }
            println!(
                "  {}  {}  {}  {}{}",
                brief(&d.drift_id, 20),
                brief(&d.drift_kind, 25),
                brief(&d.path, 36),
                if d.backing_source == "kernel_page_residual" {
                    if d.fragment_locations.is_empty() {
                        "memory fragment".into()
                    } else {
                        format!("partial SSH key locations: {}", d.fragment_locations.len())
                    }
                } else {
                    d.recovered_bytes
                        .map(|n| format!("{n} B"))
                        .unwrap_or_else(|| "unknown bytes".into())
                },
                if d.decrypted_status.as_deref() == Some("tag_verified") {
                    "  verified decryption"
                } else {
                    ""
                }
            );
        }
        println!("Use --detail for file evidence and recovered data.");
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
        if let Some(names) = d.process_names() {
            println!(
                "  {}  {}",
                safe_text(&d.drift_id),
                process_name_evidence(&names, true)
            );
            continue;
        }
        if d.backing_source == "kernel_page_residual" {
            println!("  {}  memory fragment  {}", d.drift_id, safe_text(&d.path));
            if let Some(reason) = d
                .basis
                .as_ref()
                .and_then(|b| b.pointer("/extra/reason"))
                .and_then(Value::as_str)
            {
                println!("    Evidence  {}", safe_text(reason));
            }
            for (address, ids) in &d.fragment_locations {
                println!("    0x{address:x}  {}", ids.join(", "));
            }
            if let Some(preview) = &d.preview_text {
                recovered_text("Recovered text", preview, col);
            }
            continue;
        }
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
        if col.detail {
            for process in &pair.process_diffs {
                println!(
                    "    {} pid={}  {}",
                    diff_side_label(&process.side),
                    process
                        .host_pid
                        .map_or_else(|| "?".into(), |p| p.to_string()),
                    safe_text(&process.details)
                );
            }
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
                        d.process_names
                            .as_ref()
                            .map(|n| process_name_evidence(n, col.detail))
                            .or_else(|| {
                                d.sha256.as_ref().map(|h| {
                                    if col.detail {
                                        format!("sha256={}", safe_text(h))
                                    } else {
                                        format!("sha256={}", brief(h, 16))
                                    }
                                })
                            })
                            .unwrap_or_default(),
                    ]
                })
                .collect();
            println!("\n  [Drift Differences]");
            print_table(
                &["SIDE", "KIND", "PATH", "ELF_CLASS", "EVIDENCE"],
                &rows,
                col,
            );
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
    for r in v
        .reasons
        .iter()
        .take(if col.detail { usize::MAX } else { 1 })
    {
        println!(
            "  {}",
            if col.detail {
                safe_text(r)
            } else {
                brief(r, 80)
            }
        );
    }
    if !col.detail {
        for t in &v.tasks {
            let relations = t
                .comparisons
                .iter()
                .map(|c| format!("{}={}", c.namespace, c.state))
                .collect::<Vec<_>>()
                .join(" ");
            println!(
                "  {}  pid={} tid={}  {}  {}",
                brief(&isolation_subject(t), 24),
                t.host_tgid,
                t.host_tid,
                brief(&t.comm, 18),
                brief(&relations, 40)
            );
        }
        println!(
            "{} returned / {} matched. Use --detail for evidence.",
            v.tasks.len(),
            v.total_matched
        );
        return;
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
            if matches!((c.uid.value, c.euid.value), (Some(u), Some(eu)) if u != eu) {
                println!(
                    "  Credentials kernel uid={} euid={} suid={}  namespace euid={}",
                    observed_value(&c.uid),
                    observed_value(&c.euid),
                    observed_value(&c.suid),
                    c.namespace_ids
                        .get("euid")
                        .map(observed_value)
                        .unwrap_or_else(|| "unknown".into())
                );
            } else {
                println!(
                    "  Credentials kernel euid={}  namespace euid={}",
                    observed_value(&c.euid),
                    c.namespace_ids
                        .get("euid")
                        .map(observed_value)
                        .unwrap_or_else(|| "unknown".into())
                );
            }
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
    for r in v
        .reasons
        .iter()
        .take(if col.detail { usize::MAX } else { 1 })
    {
        println!(
            "  {}",
            if col.detail {
                safe_text(r)
            } else {
                brief(r, 80)
            }
        );
    }
    if !col.detail {
        for a in &v.accesses {
            println!(
                "  {}  {}  ->  {}",
                brief(&a.resource_kind, 18),
                brief(&observed_value(&a.container_path), 32),
                brief(
                    a.host_paths
                        .first()
                        .map(String::as_str)
                        .unwrap_or("unresolved"),
                    35
                )
            );
        }
        println!(
            "{} returned / {} matched. Use --detail for evidence.",
            v.accesses.len(),
            v.total_matched
        );
        return;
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

fn format_bit_offset(bit_offset: u64) -> String {
    if bit_offset % 8 == 0 {
        format!("+{:#x}", bit_offset / 8)
    } else {
        format!("+{:#x}+{}b", bit_offset / 8, bit_offset % 8)
    }
}

fn format_structure_value(field: &Value) -> String {
    if let Some(val) = field.get("unsigned_bits").and_then(|v| v.as_u64()) {
        if val >= 10 {
            format!("{val} ({val:#x})")
        } else {
            val.to_string()
        }
    } else if let Some(hex) = field.get("storage_hex").and_then(|v| v.as_str()) {
        safe_text(hex)
    } else {
        "-".to_string()
    }
}

pub fn render_structure(v: &Value, offset: usize, limit: usize, all: bool, col: &Colorizer) {
    let type_name = v.get("type").and_then(|x| x.as_str()).unwrap_or("-");
    let address = v.get("address").and_then(|x| x.as_str()).unwrap_or("-");
    let node = v.get("node").and_then(|x| x.as_str()).unwrap_or("-");
    let boot = v.get("boot_id").and_then(|x| x.as_str()).unwrap_or("-");
    let size_bytes = v.get("size_bytes").and_then(|x| x.as_u64()).unwrap_or(0);
    let available_bytes = v
        .get("available_bytes")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let fragments = v
        .get("source_fragments")
        .and_then(|x| x.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let status = if size_bytes == 0 || available_bytes == 0 {
        "UNAVAILABLE"
    } else if available_bytes >= size_bytes {
        "COMPLETE"
    } else {
        "PARTIAL"
    };

    println!(
        "{}  {} @ {}  {}",
        col.bold("Structure"),
        col.cyan(&safe_text(type_name)),
        safe_text(address),
        col.badge(status)
    );
    println!(
        "  node={}  boot_id={}  bytes={}/{}  fragments={}",
        safe_text(node),
        safe_text(boot),
        available_bytes,
        size_bytes,
        fragments
    );

    let empty = Vec::new();
    let fields = v.get("fields").and_then(|x| x.as_array()).unwrap_or(&empty);
    let total = fields.len();
    if total == 0 {
        println!("0 fields");
        return;
    }
    let page_limit = if all { total } else { limit.max(1) };
    let selected: Vec<&Value> = fields.iter().skip(offset).take(page_limit).collect();
    println!(
        "  Fields: {} of {} (offset {})",
        selected.len(),
        total,
        offset
    );
    if selected.is_empty() {
        println!("0 fields in requested slice (total {total})");
        return;
    }
    let rows: Vec<Vec<String>> = selected
        .iter()
        .map(|f| {
            let member = f.get("member").and_then(|x| x.as_str()).unwrap_or("-");
            let ftype = f.get("type").and_then(|x| x.as_str()).unwrap_or("-");
            let bit_off = f.get("bit_offset").and_then(|x| x.as_u64()).unwrap_or(0);
            let bit_w = f
                .get("bit_width")
                .and_then(|x| x.as_u64())
                .map(|w| w.to_string())
                .unwrap_or_else(|| "-".into());
            let fstatus = f
                .get("status")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown");
            vec![
                safe_text(member),
                safe_text(ftype),
                format_bit_offset(bit_off),
                bit_w,
                col.badge(fstatus),
                format_structure_value(f),
            ]
        })
        .collect();
    print_table(
        &["FIELD", "TYPE", "OFFSET", "BITS", "STATUS", "VALUE"],
        &rows,
        col,
    );
    if offset + selected.len() < total {
        println!(
            "{}",
            col.dim(&format!(
                "Next: --offset {}   |   All fields: --all",
                offset + selected.len()
            ))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_structure_formats_partial_fields_and_pagination() {
        let data = serde_json::json!({
            "node": "worker-1",
            "boot_id": "boot-123",
            "type": "task_struct",
            "address": "0xffff888001000000",
            "size_bytes": 64,
            "available_bytes": 32,
            "source_fragments": [{"offset": 0, "length": 32}],
            "fields": [
                {"member": "pid", "type": "int", "bit_offset": 0, "bit_width": 32, "status": "available", "unsigned_bits": 42},
                {"member": "cred", "type": "void *", "bit_offset": 64, "bit_width": 64, "status": "read_error", "storage_hex": "0000000000000000"}
            ]
        });
        let col = Colorizer::new("never");
        render_structure(&data, 0, 1, false, &col);
        render_structure(&data, 0, 16, true, &col);
    }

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
    fn section_names_and_numbers_share_one_parser() {
        use crate::pod_show::{parse_section, selected};
        let sections = ["boundary", "7"].map(|v| parse_section(v).unwrap());
        assert!(selected(&sections, "01") && selected(&sections, "07"));
        assert!(!selected(&sections, "04"));
        assert!(parse_section("missing").is_err());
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
