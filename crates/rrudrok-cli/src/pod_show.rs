//! Selection and presentation of the saved Pod dossier.
use crate::render::{brief, render_pod_case, Colorizer};
use crate::ShowCmd;
use anyhow::{ensure, Result};
use rrudrok_storage::{reader::PodCaseView, AnalysisReader, QueryFilter};
use serde_json::Value;

macro_rules! screen {
    ($($arg:tt)*) => {crate::terminal::line(format_args!($($arg)*))};
}

const SECTIONS: &[(&str, &[&str], &[&str])] = &[
    (
        "01",
        &["boundary", "header", "capture"],
        &[
            "capture_window_start",
            "capture_window_end",
            "clock_domain",
            "capture_boundary",
        ],
    ),
    (
        "02",
        &["containers", "tree", "tty", "pty"],
        &[
            "processes",
            "tty_buffers",
            "syscall_buffers",
            "runtime_objects",
            "runtime_roots",
            "evidence_links",
            "goroutines_total",
            "code_units_total",
            "filtered_boilerplate_objects",
        ],
    ),
    (
        "03",
        &["between", "relations", "peer", "net"],
        &["relations", "sockets", "timewait_sockets"],
    ),
    ("04", &["chains", "chain", "cross_layer"], &["chains"]),
    (
        "05",
        &["secrets", "secret", "lineage", "jwt", "api", "api-usage"],
        &["secrets", "api"],
    ),
    (
        "06",
        &["sessions", "session", "requests", "http", "tls", "wire"],
        &["sessions"],
    ),
    (
        "07",
        &["drift", "elf", "container_drift"],
        &["drift_files", "vfs_residuals", "carved_artifacts"],
    ),
    ("08", &["control", "control-sockets"], &["control"]),
    (
        "09",
        &["share-host", "host-access", "isolation"],
        &["share_host", "host_access"],
    ),
    (
        "10",
        &["gaps", "provenance", "boundary_gaps"],
        &["evidence_gaps", "slab_decay", "slab_namespaces"],
    ),
];

pub(super) fn parse_section(value: &str) -> std::result::Result<String, String> {
    let key = value.trim().to_ascii_lowercase();
    if key == "all" {
        return Ok(key);
    }
    for &(number, aliases, _) in SECTIONS {
        if key == number || key == number.trim_start_matches('0') || aliases.contains(&key.as_str())
        {
            return Ok(if key == "api" || key == "api-usage" {
                "api".into()
            } else {
                number.to_owned()
            });
        }
    }
    Err(format!(
        "Unknown Pod section '{value}'. Choose 01..10 or a section name."
    ))
}

pub(super) fn selected(sections: &[String], num: &str) -> bool {
    sections.is_empty()
        || sections
            .iter()
            .any(|s| s == "all" || s == num || (s == "api" && num == "05"))
}

fn project(v: &PodCaseView, sections: &[String]) -> Result<Value> {
    let mut value = serde_json::to_value(v)?;
    if !sections.is_empty() {
        if let Some(map) = value.as_object_mut() {
            map.retain(|k, _| {
                k == "pod"
                    || SECTIONS
                        .iter()
                        .any(|(n, _, fields)| selected(sections, n) && fields.contains(&k.as_str()))
            });
        }
    }
    Ok(value)
}

fn overview(v: &PodCaseView) {
    let pod = &v.pod;
    screen!(
        "POD CASE  {}/{}  [{}]",
        brief(pod.pod_namespace.as_deref().unwrap_or("-"), 32),
        brief(pod.pod_name.as_deref().unwrap_or("-"), 48),
        brief(&pod.state, 24)
    );
    screen!(
        "Node {}   UID {}",
        brief(&pod.node_name, 32),
        brief(&pod.pod_uid, 64)
    );
    screen!(
        "Processes {}   Go goroutines {}   Runtime objects {}",
        v.processes.len(),
        v.goroutines_total,
        v.runtime_objects.len()
    );
    screen!(
        "Relations {}   Chains {}   Secrets {}   Sessions {}   Drift {}",
        v.relations.len(),
        v.chains.len(),
        v.secrets.len(),
        v.sessions.len(),
        v.drift_files.len()
    );
    screen!(
        "Control calls {}   Host access records {}   Evidence gaps {}",
        v.control.calls.len(),
        v.host_access.total_matched,
        v.evidence_gaps.len()
    );
    if let Some(chain) = v.chains.first() {
        screen!(
            "Chain   {} [{}]  {}",
            brief(&chain.chain_kind, 32),
            brief(&chain.confidence, 12),
            brief(chain.payload_summary.as_deref().unwrap_or(""), 72)
        );
    }
    if let Some(gap) = v.evidence_gaps.first() {
        screen!(
            "Gap     {}  {}",
            brief(&gap.code, 36),
            brief(&gap.message, 68)
        );
    }
    screen!("Open a section with --section chains,secrets,drift or 01..10. Use --detail for full records.");
}

fn page<T>(rows: &mut Vec<T>, offset: usize, limit: usize) {
    let start = offset.min(rows.len());
    rows.truncate(start.saturating_add(limit));
    rows.drain(..start);
}

fn page_sections(
    v: &mut PodCaseView,
    sections: &[String],
    offset: usize,
    limit: usize,
    print_counts: bool,
) {
    macro_rules! lists {
        ($section:literal, $($list:expr),+) => {
            if selected(sections,$section) {
                $(let total=$list.len();
                page(&mut $list,offset,limit);
                if print_counts && total>$list.len() {
                    screen!("{}: {} of {} (offset {}). Use --all for all matches.",stringify!($list).trim_start_matches("v."),$list.len(),total,offset);
                })+
            }
        };
    }
    lists!(
        "02",
        v.processes,
        v.tty_buffers,
        v.syscall_buffers,
        v.runtime_objects,
        v.runtime_roots,
        v.evidence_links
    );
    lists!("03", v.relations, v.sockets, v.timewait_sockets);
    lists!("04", v.chains);
    lists!("05", v.secrets, v.api.tokens, v.api.requests);
    lists!("06", v.sessions);
    lists!("07", v.drift_files, v.vfs_residuals, v.carved_artifacts);
    lists!(
        "08",
        v.control.connections,
        v.control.calls,
        v.control.evidence
    );
    lists!("09", v.share_host.tasks, v.host_access.accesses);
    lists!("10", v.evidence_gaps, v.slab_decay, v.slab_namespaces);
}

pub(super) fn show(
    reader: &AnalysisReader,
    cmd: &ShowCmd,
    filter: &QueryFilter,
    selector: Option<&str>,
    sections: &[String],
    json_out: bool,
    col: &Colorizer,
) -> Result<()> {
    ensure!(
        cmd.pid.is_none() && cmd.target_id.is_none(),
        "Pod dossiers are Pod-scoped; use a process-filterable view for --pid or --target-id"
    );
    ensure!(
        selector.is_none() || cmd.pod.is_none(),
        "Specify the Pod once, as a selector or with --pod"
    );
    let cases = if let Some(sel) = selector {
        vec![reader.pod_case_on_node(sel, cmd.node.as_deref())?]
    } else {
        ensure!(
            cmd.all || cmd.pod.is_some(),
            "Specify a pod selector or --all"
        );
        reader.cases(filter)?
    };
    let offset = if selector.is_some() { cmd.offset } else { 0 };
    let explicit_page = selector.is_some() && (cmd.limit.is_some() || offset > 0);
    if cases.is_empty() && !json_out {
        screen!("No matching Pod cases.");
    }
    let mut projected = Vec::new();
    for (i, mut case) in cases.into_iter().enumerate() {
        if !json_out {
            case.drift_files = rrudrok_storage::reader::drift_summary(case.drift_files);
            case.chains.sort_by_key(|c| c.is_sandbox_self_reference());
        }
        if !json_out && i > 0 {
            screen!("");
        }
        if !json_out
            && sections.is_empty()
            && !cmd.detail
            && !explicit_page
            && !(cmd.all && selector.is_some())
        {
            overview(&case);
            continue;
        }
        if !json_out || explicit_page {
            page_sections(
                &mut case,
                sections,
                offset,
                filter.effective_limit(),
                !json_out,
            );
        }
        if json_out {
            projected.push(project(&case, sections)?);
        } else {
            render_pod_case(&case, sections, col);
        }
    }
    if json_out {
        let result = if selector.is_some() {
            projected.pop().expect("single Pod selected")
        } else {
            Value::Array(projected)
        };
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    Ok(())
}
