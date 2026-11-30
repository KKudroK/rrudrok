use anyhow::Result;
use clap::ValueEnum;
use rrudrok_storage::flow_tree::{CallExpansion, ExpandedCall, MAX_FLOW_DEPTH};
use rrudrok_storage::reader::{
    FunctionFlowArgument, FunctionFlowBlock, FunctionFlowCall, FunctionFlowEdge, FunctionFlowView,
};
use rrudrok_storage::AnalysisReader;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

const COMPACT_BLOCKS: usize = 20;
const COMPACT_CALLS_PER_BLOCK: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RenderMode {
    Summary,
    Compact,
    CallsOnly,
    Detail,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Language {
    Go,
    Rust,
    C,
    #[value(alias = "c++")]
    Cpp,
}

impl Language {
    pub(crate) fn storage_name(self) -> &'static str {
        match self {
            Self::Go => "go",
            Self::Rust => "rust",
            Self::C => "c",
            Self::Cpp => "c++",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Representation {
    Pseudocode,
    Disassembly,
    Both,
}

pub(crate) fn parse_depth(input: &str) -> Result<usize, String> {
    input
        .parse::<usize>()
        .ok()
        .filter(|depth| *depth <= MAX_FLOW_DEPTH)
        .ok_or_else(|| format!("expected a depth from 0 to {MAX_FLOW_DEPTH}"))
}

pub(crate) struct DisplayOptions<'a> {
    pub selected: bool,
    pub detail: bool,
    pub json: bool,
    pub depth: usize,
    pub representation: Option<Representation>,
    pub callee: &'a [String],
    pub calls_only: bool,
}

#[derive(Serialize)]
struct SavedRepresentation {
    kind: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload: Option<Value>,
}

#[derive(Serialize)]
struct DisplayFlow {
    #[serde(flatten)]
    flow: FunctionFlowView,
    #[serde(skip_serializing_if = "Option::is_none")]
    expansion: Option<CallExpansion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    callee_filter: Option<CalleeFilter>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    saved_representations: Vec<SavedRepresentation>,
    #[serde(skip)]
    return_labels: HashMap<String, ReturnLabels>,
}

type ReturnLabels = HashMap<String, ReturnLabel>;

struct ReturnLabel {
    text: String,
    assign: bool,
}

#[derive(Serialize)]
struct CalleeFilter {
    names: Vec<String>,
    unfiltered_calls: usize,
    matched_calls: usize,
}

pub(crate) fn display(
    reader: &AnalysisReader,
    flows: Vec<FunctionFlowView>,
    options: DisplayOptions<'_>,
) -> Result<()> {
    let needles: Vec<_> = options
        .callee
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let displayed = flows
        .into_iter()
        .map(|mut flow| {
            let mut expansion = (options.depth > 0)
                .then(|| reader.expand_function_flow(&flow, options.depth))
                .transpose()?;
            let mut return_labels = HashMap::new();
            if !options.json && !options.detail && (options.selected || options.calls_only) {
                collect_return_labels(
                    &flow,
                    expansion.as_ref().map_or(&[], |tree| &tree.calls),
                    &mut return_labels,
                );
            }
            let callee_filter = (!needles.is_empty()).then(|| {
                let unfiltered_calls = flow.calls.len();
                let matched_calls = retain_matching_calls(
                    &mut flow,
                    expansion.as_mut().map(|tree| &mut tree.calls),
                    &needles,
                    &mut HashSet::new(),
                );
                CalleeFilter {
                    names: options.callee.to_vec(),
                    unfiltered_calls,
                    matched_calls,
                }
            });
            let saved_representations = options
                .representation
                .map(|representation| load_representations(reader, &flow, representation))
                .transpose()?
                .unwrap_or_default();
            Ok(DisplayFlow {
                flow,
                expansion,
                callee_filter,
                saved_representations,
                return_labels,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if options.json {
        let json = serde_json::to_string_pretty(&displayed)?;
        let mut safe_json = String::with_capacity(json.len());
        for ch in json.chars() {
            if matches!(ch, '\x7f'..='\u{009f}') || changes_text_direction(ch) {
                let _ = write!(safe_json, "\\u{:04x}", u32::from(ch));
            } else {
                safe_json.push(ch);
            }
        }
        println!("{safe_json}");
    } else {
        let text = render(
            &displayed,
            options.selected,
            options.detail,
            options.calls_only,
        );
        crate::terminal::line(format_args!("{}", text.trim_end_matches('\n')));
    }
    Ok(())
}

fn saved_callee_name(call: &FunctionFlowCall) -> Option<&str> {
    matches!(
        call.target_status.as_str(),
        "resolved_name" | "resolved_slot_name"
    )
    .then_some(call.target_name.as_deref())
    .flatten()
}

fn collect_return_labels(
    flow: &FunctionFlowView,
    expanded: &[ExpandedCall],
    by_function: &mut HashMap<String, ReturnLabels>,
) {
    by_function.entry(flow.unit_id.clone()).or_insert_with(|| {
        let used: HashSet<_> = flow
            .calls
            .iter()
            .flat_map(|call| &call.arguments)
            .filter_map(|arg| arg.source.as_ref())
            .filter(|source| source.kind == "call_return")
            .filter_map(|source| source.pc.as_deref())
            .collect();
        let mut counts = HashMap::new();
        for name in flow.calls.iter().filter_map(saved_callee_name) {
            *counts.entry(name).or_insert(0) += 1;
        }
        let mut ordinal = HashMap::new();
        let mut labels = HashMap::new();
        for (index, call) in flow.calls.iter().enumerate() {
            let name = saved_callee_name(call);
            let position = name.map(|name| {
                let seen = ordinal.entry(name).or_insert(0);
                *seen += 1;
                *seen
            });
            if !used.contains(call.pc.as_str()) {
                continue;
            }
            let (text, assign) = match name.zip(position) {
                Some((name, _)) if counts.get(name) == Some(&1) => {
                    (format!("result of {}", one_line(name)), false)
                }
                Some((name, position)) => (format!("{} result {position}", one_line(name)), true),
                None => (format!("result of call {}", index + 1), true),
            };
            labels.insert(call.pc.clone(), ReturnLabel { text, assign });
        }
        labels
    });
    for site in expanded {
        if let Some(child) = &site.function {
            collect_return_labels(child, &site.children, by_function);
        }
    }
}

fn retain_matching_calls(
    flow: &mut FunctionFlowView,
    expanded: Option<&mut Vec<ExpandedCall>>,
    needles: &[String],
    matching_bodies: &mut HashSet<String>,
) -> usize {
    let matches = |call: &FunctionFlowCall| {
        matches!(
            call.target_status.as_str(),
            "resolved_name" | "resolved_slot_name"
        ) && call.target_name.as_ref().is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            needles.iter().any(|needle| name.contains(needle))
        })
    };
    let matching_pcs: HashSet<_> = flow
        .calls
        .iter()
        .filter(|call| matches(call))
        .map(|call| call.pc.clone())
        .collect();
    let mut matching_paths = HashSet::new();
    let mut total = matching_pcs.len();
    if let Some(expanded) = expanded {
        expanded.retain_mut(|call| {
            if let Some(child) = &mut call.function {
                let matches = retain_matching_calls(
                    child,
                    Some(&mut call.children),
                    needles,
                    matching_bodies,
                );
                if matches > 0 {
                    total += matches;
                    matching_paths.insert(call.pc.clone());
                    if let Some(target) = &call.target {
                        matching_bodies.insert(target.clone());
                    }
                }
            } else if call.status == "already_shown"
                && call
                    .target
                    .as_ref()
                    .is_some_and(|target| matching_bodies.contains(target))
            {
                matching_paths.insert(call.pc.clone());
            }
            matching_pcs.contains(&call.pc) || matching_paths.contains(&call.pc)
        });
    }
    flow.calls
        .retain(|call| matching_pcs.contains(&call.pc) || matching_paths.contains(&call.pc));
    total
}

fn load_representations(
    reader: &AnalysisReader,
    flow: &FunctionFlowView,
    representation: Representation,
) -> Result<Vec<SavedRepresentation>> {
    let mut detail = reader
        .code_unit_detail_in_source(
            &flow.node_name,
            flow.source_node_id.as_deref(),
            &flow.unit_id,
            &flow.target_id,
        )?
        .and_then(|unit| unit.detail)
        .and_then(|mut value| value.as_object_mut().map(std::mem::take))
        .unwrap_or_default();
    let pseudocode = || {
        let rust = flow.dialect.as_deref() == Some("rust") && detail.contains_key("rust_like");
        if rust {
            "rust_like"
        } else {
            "pseudocode"
        }
    };
    let kinds: Vec<_> = match representation {
        Representation::Pseudocode => vec![pseudocode()],
        Representation::Disassembly => vec!["disassembly"],
        Representation::Both => vec![pseudocode(), "disassembly"],
    };
    Ok(kinds
        .into_iter()
        .map(|kind| {
            let payload = detail.remove(kind);
            SavedRepresentation {
                kind,
                status: if payload.is_some() {
                    "available"
                } else {
                    "unavailable"
                },
                payload,
            }
        })
        .collect())
}

fn one_line(value: &str) -> String {
    let mut safe = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() || changes_text_direction(ch) {
            let _ = write!(safe, "\\u{{{:04x}}}", u32::from(ch));
        } else {
            safe.push(ch);
        }
    }
    safe
}

fn changes_text_direction(ch: char) -> bool {
    matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn render(flows: &[DisplayFlow], selected: bool, detail: bool, calls_only: bool) -> String {
    if flows.is_empty() {
        return "No recovered functions match this selection.\n".to_string();
    }
    let mut out = String::from(
        "Program flow from saved code. Paths and arguments describe what the code could do.\n",
    );
    let calls_only =
        !detail && (calls_only || flows.iter().any(|item| item.callee_filter.is_some()));
    if calls_only {
        let _ = writeln!(
            out,
            "Calls are listed in code order. They may belong to different paths. Use --detail to see those paths."
        );
    } else if selected || detail {
        let _ = writeln!(
            out,
            "Block links show possible paths. Use --detail to see every block."
        );
    }
    for item in flows {
        let mode = if detail {
            RenderMode::Detail
        } else if calls_only {
            RenderMode::CallsOnly
        } else if selected {
            RenderMode::Compact
        } else {
            RenderMode::Summary
        };
        render_function(&mut out, &item.flow, mode, "", &item.return_labels);
        if let Some(filter) = &item.callee_filter {
            if item.expansion.is_some() {
                let _ = writeln!(
                    out,
                    "  Callee name filter found {} across the examined paths.",
                    count(filter.matched_calls, "matching call", "matching calls")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  Callee name filter matched {} of {}.",
                    filter.matched_calls,
                    count(filter.unfiltered_calls, "call", "calls")
                );
            }
        }
        if let Some(expansion) = &item.expansion {
            if !expansion.calls.is_empty() {
                let _ = writeln!(out, "  Calls within this target");
                render_expansion(
                    &mut out,
                    &item.flow,
                    &expansion.calls,
                    mode,
                    "    ",
                    &item.return_labels,
                );
            }
            if expansion.truncated {
                let _ = writeln!(out, "  Call expansion reached its size limit.");
            }
        }
        for representation in &item.saved_representations {
            render_representation(&mut out, representation);
        }
    }
    if !selected && !detail && !calls_only {
        let _ = writeln!(
            out,
            "Select a function by name, ID, or address to see its flow."
        );
    }
    out
}

fn count(n: usize, singular: &str, plural: &str) -> String {
    let unit = if n == 1 { singular } else { plural };
    format!("{n} {unit}")
}

fn render_function(
    out: &mut String,
    flow: &FunctionFlowView,
    mode: RenderMode,
    indent: &str,
    return_labels: &HashMap<String, ReturnLabels>,
) {
    let detail = mode == RenderMode::Detail;
    let language = match flow.dialect.as_deref() {
        Some("go") => "Go".to_owned(),
        Some("rust") => "Rust".to_owned(),
        Some("c") => "C".to_owned(),
        Some("c++" | "cpp") => "C++".to_owned(),
        Some(other) => one_line(other),
        None => "Unknown language".to_owned(),
    };
    let _ = write!(out, "\n{indent}{} [{language}]", one_line(&flow.name));
    if matches!(mode, RenderMode::Compact | RenderMode::CallsOnly) {
        match flow.status.as_str() {
            "partial" => {
                let _ = write!(out, " | Some calls or paths may be missing");
            }
            "unavailable" => {
                let _ = write!(out, " | Call information unavailable");
            }
            _ => {}
        }
        out.push('\n');
        let _ = write!(out, "{indent}  Node {}", one_line(&flow.node_name));
    } else {
        if let Some(address) = &flow.start_addr {
            let _ = write!(out, " @ {}", one_line(address));
        }
        let _ = writeln!(out, " | {}", one_line(&flow.status));
        let _ = write!(
            out,
            "{indent}  Node {} | Target {}",
            one_line(&flow.node_name),
            one_line(&flow.target_id)
        );
    }
    if let Some(pid) = flow.host_pid {
        let _ = write!(out, " | PID {pid}");
    }
    if let Some(pod) = &flow.pod_name {
        let _ = write!(out, " | Pod ");
        if let Some(namespace) = &flow.pod_namespace {
            let _ = write!(out, "{}/", one_line(namespace));
        }
        let _ = write!(out, "{}", one_line(pod));
    } else if let Some(uid) = &flow.pod_uid {
        let _ = write!(out, " | Pod UID {}", one_line(uid));
    }
    if let Some(file) = &flow.source_file {
        let _ = write!(out, " | {}", one_line(file));
        if let Some(line) = flow.source_line {
            let _ = write!(out, ":{line}");
        }
    }
    out.push('\n');
    if let (true, Some(source)) = (detail, &flow.source_node_id) {
        let _ = writeln!(out, "{indent}  Capture source {}", one_line(source));
    }
    if detail {
        let _ = writeln!(out, "{indent}  Function ID {}", one_line(&flow.unit_id));
    }
    if mode == RenderMode::CallsOnly {
        if flow.calls.is_empty() {
            let _ = writeln!(out, "{indent}  No saved call sites in this selection.");
        } else {
            render_simple_calls(
                out,
                flow.calls.iter(),
                return_labels.get(&flow.unit_id),
                indent,
            );
        }
        return;
    }
    let branch_count = flow
        .edges
        .iter()
        .filter(|edge| edge.kind == "branch_true")
        .count();
    let repeat = if flow.edges.iter().any(|edge| edge.in_cycle) {
        " | possible repeat"
    } else {
        ""
    };
    if !flow.blocks.is_empty() || !flow.calls.is_empty() {
        let _ = writeln!(
            out,
            "{indent}  {} | {}{repeat}",
            count(flow.calls.len(), "call", "calls"),
            count(branch_count, "branch", "branches")
        );
    }
    if flow.cfg_closed == Some(false) {
        let _ = writeln!(out, "{indent}  Some control-flow destinations are unknown.");
    }
    if !flow.gaps.is_empty() {
        let _ = writeln!(
            out,
            "{indent}  {}.",
            count(
                flow.gaps.len(),
                "missing or unreadable code range",
                "missing or unreadable code ranges"
            )
        );
        if detail {
            for gap in &flow.gaps {
                let _ = writeln!(out, "{indent}    {}", one_line(&gap.to_string()));
            }
        }
    }
    for issue in &flow.issues {
        let _ = writeln!(out, "{indent}  Coverage: {}", one_line(issue));
    }
    if mode != RenderMode::Summary {
        render_blocks(out, flow, mode, indent, return_labels.get(&flow.unit_id));
    }
    if detail {
        for item in &flow.evidence {
            let reference = item.record_id.as_deref().map(one_line);
            let _ = write!(
                out,
                "{indent}  Saved {}: {}",
                one_line(&item.kind),
                one_line(&item.status)
            );
            if let Some(reference) = reference {
                let _ = write!(out, " ({reference})");
            }
            out.push('\n');
        }
    }
}

fn render_simple_calls<'a>(
    out: &mut String,
    calls: impl Iterator<Item = &'a FunctionFlowCall>,
    return_labels: Option<&ReturnLabels>,
    indent: &str,
) {
    for call in calls {
        let _ = write!(out, "{indent}    ");
        if let Some(alias) = return_labels
            .and_then(|labels| labels.get(&call.pc))
            .filter(|label| label.assign)
        {
            let _ = write!(out, "{} = ", alias.text);
        }
        let name = saved_callee_name(call);
        if call.tail {
            let _ = write!(out, "Possible final jump to ");
        }
        let _ = write!(
            out,
            "{}(",
            name.map_or_else(|| "unknown function".to_owned(), one_line)
        );
        if call.arguments.is_empty() && call.arg_status != "identified" {
            out.push('?');
        }
        for (index, arg) in call.arguments.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{}={}",
                one_line(&arg.name),
                simple_argument(arg, return_labels)
            );
        }
        if call.signature_basis.as_deref() == Some("observed_callee_input_uses") {
            let _ = write!(
                out,
                "{}…",
                if call.arguments.is_empty() { "" } else { ", " }
            );
        }
        let _ = writeln!(out, ")");
    }
}

fn simple_argument(arg: &FunctionFlowArgument, labels: Option<&ReturnLabels>) -> String {
    if let Some(captured) = &arg.captured_text {
        return format!(
            "\"{}\"",
            one_line(&captured.replace('\\', "\\\\").replace('"', "\\\""))
        );
    }
    let class = arg.value_class.as_deref();
    let low32 = arg
        .value
        .as_deref()
        .and_then(|value| value.strip_prefix("low32("))
        .and_then(|value| value.strip_suffix(')'));
    let width_bits = arg.width_bits.or_else(|| low32.map(|_| 32));
    let source = arg.source.as_ref();
    let mut text = match source.map(|source| source.kind.as_str()) {
        Some("function_parameter" | "function_receiver") => match source {
            Some(source) if source.name.is_some() => format!(
                "incoming {}",
                one_line(source.name.as_deref().unwrap_or_default())
            ),
            Some(source) if source.kind == "function_receiver" => "incoming receiver".into(),
            Some(source) if source.ordinal.is_some() => {
                format!("incoming parameter {}", source.ordinal.unwrap_or_default())
            }
            _ => "incoming value".into(),
        },
        Some("abi_integer_slot" | "abi_integer_slots") => {
            source.and_then(|source| source.ordinal).map_or_else(
                || "incoming value".into(),
                |slot| format!("incoming value {slot}"),
            )
        }
        Some("process_argv_element") => source
            .and_then(|source| source.argv_index)
            .map_or_else(|| "?".into(), |index| format!("argv[{index}]")),
        Some("stack_local") if class == Some("buffer") => "local buffer".into(),
        Some("stack_local") => "local value".into(),
        Some("call_return") => source.map_or_else(
            || "?".into(),
            |source| {
                if let Some(label) = source
                    .pc
                    .as_deref()
                    .and_then(|pc| labels.and_then(|labels| labels.get(pc)))
                {
                    label.text.clone()
                } else if let Some(name) = &source.name {
                    format!("result of a call to {}", one_line(name))
                } else {
                    "result of an earlier call".into()
                }
            },
        ),
        _ if class == Some("scalar") && arg.status == "constant" => low32
            .or(arg.value.as_deref())
            .map_or_else(|| "?".to_owned(), |value| display_scalar(&arg.name, value)),
        _ if class == Some("buffer") && (arg.length.is_some() || arg.capacity.is_some()) => {
            "buffer".into()
        }
        _ if class == Some("string") && arg.length.is_some() => "text".into(),
        _ => "?".into(),
    };
    if let Some(width) = width_bits.filter(|_| text != "?" && !arg.whole_return) {
        text = format!("lower {width} bits of {text}");
    }
    if let Some(length) = arg.length {
        let unit = if length == 1 { "byte" } else { "bytes" };
        let _ = write!(text, " ({length} {unit})");
    }
    if let Some(capacity) = arg.capacity {
        let _ = write!(text, " (capacity {capacity})");
    }
    text
}

fn display_scalar(name: &str, value: &str) -> String {
    if matches!(
        name,
        "count" | "length" | "len" | "size" | "capacity" | "bytes" | "nbytes" | "nmemb"
    ) {
        if let Some(number) = value
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        {
            return number.to_string();
        }
    }
    one_line(value)
}

fn block_labels(blocks: &[FunctionFlowBlock]) -> HashMap<&str, usize> {
    blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start.as_str(), index + 1))
        .collect()
}

fn render_blocks(
    out: &mut String,
    flow: &FunctionFlowView,
    mode: RenderMode,
    indent: &str,
    return_labels: Option<&ReturnLabels>,
) {
    let detail = mode == RenderMode::Detail;
    let labels = block_labels(&flow.blocks);
    let mut calls = HashMap::<Option<&str>, Vec<&FunctionFlowCall>>::new();
    for call in &flow.calls {
        let block = call.block.as_deref().filter(|key| labels.contains_key(key));
        calls.entry(block).or_default().push(call);
    }
    let mut edges = HashMap::<&str, Vec<&FunctionFlowEdge>>::new();
    for edge in &flow.edges {
        edges.entry(edge.source.as_str()).or_default().push(edge);
    }
    let mut shown = 0;
    for (index, block) in flow.blocks.iter().enumerate() {
        let block_calls = calls.get(&Some(block.start.as_str()));
        let transitions = edges
            .get(block.start.as_str())
            .map_or(&[][..], Vec::as_slice);
        let simple = block_calls.is_none()
            && block.terminator == "fallthrough"
            && transitions
                .iter()
                .all(|edge| edge.status == "resolved" && !edge.in_cycle);
        if !detail && (simple || shown >= COMPACT_BLOCKS) {
            continue;
        }
        shown += 1;
        let _ = write!(out, "{indent}  Block {}", index + 1);
        if detail {
            let _ = write!(
                out,
                " @ {} to {} ({})",
                one_line(&block.start),
                one_line(&block.end),
                count(block.instructions, "instruction", "instructions")
            );
        }
        out.push('\n');
        if let Some(calls) = block_calls {
            render_calls(out, calls, mode, indent, return_labels);
        }
        render_transitions(out, block, transitions, &labels, detail, indent);
    }
    if flow.blocks.len() > shown {
        let _ = writeln!(
            out,
            "{indent}  {}. Use --detail to show all.",
            count(flow.blocks.len() - shown, "more block", "more blocks")
        );
    }
    if let Some(calls) = calls.get(&None) {
        let _ = writeln!(out, "{indent}  Calls with no saved block");
        render_calls(out, calls, mode, indent, return_labels);
    }
}

fn render_calls(
    out: &mut String,
    calls: &[&FunctionFlowCall],
    mode: RenderMode,
    indent: &str,
    return_labels: Option<&ReturnLabels>,
) {
    if mode != RenderMode::Detail {
        render_simple_calls(
            out,
            calls.iter().copied().take(COMPACT_CALLS_PER_BLOCK),
            return_labels,
            indent,
        );
        if calls.len() > COMPACT_CALLS_PER_BLOCK {
            let _ = writeln!(
                out,
                "{indent}    {}. Use --detail to show all.",
                count(
                    calls.len() - COMPACT_CALLS_PER_BLOCK,
                    "more call",
                    "more calls"
                )
            );
        }
        return;
    }
    let detail = mode == RenderMode::Detail;
    for call in calls {
        let label = call
            .target_name
            .as_deref()
            .or(call.target.as_deref())
            .map_or_else(|| "unknown function".to_string(), one_line);
        let named = matches!(
            call.target_status.as_str(),
            "resolved_name" | "resolved_slot_name"
        );
        let prefix = match (call.kind.as_str(), call.tail, named) {
            ("syscall", _, _) => "System call ",
            ("tail_indirect" | "indirect_branch", true, true) => "Possible indirect tail call ",
            ("tail_indirect" | "indirect_branch", true, false) => {
                "Indirect jump beyond recovered range to "
            }
            (_, true, true) => "Possible tail call ",
            (_, true, false) => "Jump beyond recovered range to ",
            ("indirect_branch", _, _) => "Indirect jump ",
            ("indirect" | "indirect_call" | "tail_indirect", _, _) => "Indirect call ",
            _ => "",
        };
        let _ = write!(out, "{indent}    {prefix}{label}(");
        if call.arguments.is_empty() && call.arg_status != "identified" {
            out.push('?');
        }
        for (index, arg) in call.arguments.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{}=", one_line(&arg.name));
            if let Some(captured) = &arg.captured_text {
                let _ = write!(
                    out,
                    "\"{}\" [captured]",
                    one_line(&captured.replace('\\', "\\\\").replace('"', "\\\""))
                );
            } else if let Some(value) = &arg.value {
                if arg.status == "prior_call_return" {
                    render_prior_return(out, value);
                } else {
                    out.push_str(&one_line(value));
                }
            } else {
                out.push('?');
            }
        }
        if call.signature_basis.as_deref() == Some("observed_callee_input_uses") {
            let _ = write!(
                out,
                "{}…",
                if call.arguments.is_empty() { "" } else { ", " }
            );
        }
        out.push(')');
        if detail
            || matches!(
                call.target_status.as_str(),
                "unresolved" | "unverified_name" | "resolved_slot_name"
            )
        {
            let _ = write!(
                out,
                " [target: {}]",
                one_line(&call.target_status).replace('_', " ")
            );
        }
        if detail {
            let _ = write!(out, " @ {}", one_line(&call.pc));
            if let (Some(_), Some(addr)) = (&call.target_name, &call.target) {
                let _ = write!(out, " -> {}", one_line(addr));
            }
        }
        out.push('\n');
        if detail {
            let arg_status = match call.arg_status.as_str() {
                "unknown_signature" => "parameter layout unknown".to_string(),
                "identified" => "identified from code".to_string(),
                "partial" => "partly identified from code".to_string(),
                other => one_line(other),
            };
            let _ = writeln!(out, "{indent}      Arguments: {arg_status}");
            if let Some(basis) = &call.target_basis {
                let _ = writeln!(
                    out,
                    "{indent}      Target derived from {}",
                    one_line(basis).replace('_', " ")
                );
            }
            if let Some(slot) = &call.target_slot {
                let _ = writeln!(out, "{indent}      Target pointer slot {}", one_line(slot));
            }
            if let Some(basis) = &call.signature_basis {
                let _ = writeln!(
                    out,
                    "{indent}      Argument layout from {}",
                    one_line(basis)
                );
            }
            for candidate in &call.legacy_arg_candidates {
                let _ = writeln!(
                    out,
                    "{indent}      Unverified saved argument candidate: {}",
                    one_line(candidate)
                );
            }
            for arg in &call.arguments {
                let _ = write!(out, "{indent}      {}", one_line(&arg.name));
                if !arg.location.is_empty() {
                    let _ = write!(out, " at {}", one_line(&arg.location));
                }
                if !arg.origin_pcs.is_empty() {
                    let origins = arg
                        .origin_pcs
                        .iter()
                        .map(|pc| one_line(pc))
                        .collect::<Vec<_>>();
                    let _ = write!(out, " from {}", origins.join(", "));
                }
                let _ = write!(out, " [{}]", one_line(&arg.status).replace('_', " "));
                if let Some(width) = arg.width_bits {
                    let _ = write!(out, " | lower {width} bits");
                }
                if let (Some(_), Some(pointer)) = (&arg.captured_text, &arg.value) {
                    let _ = write!(out, " | captured text at {}", one_line(pointer));
                }
                out.push('\n');
                if let Some(source) = &arg.source {
                    let _ = write!(
                        out,
                        "{indent}        Source: {}",
                        one_line(&source.kind).replace('_', " ")
                    );
                    if let Some(name) = &source.name {
                        let _ = write!(out, " {}", one_line(name));
                    }
                    if let Some(ordinal) = source.ordinal {
                        let _ = write!(out, " #{ordinal}");
                    }
                    if let Some(index) = source.argv_index {
                        let _ = write!(out, " argv[{index}]");
                    }
                    if let Some(pc) = &source.pc {
                        let _ = write!(out, " @ {}", one_line(pc));
                    }
                    out.push('\n');
                    if !source.startup_proof_pcs.is_empty() {
                        let proof = source
                            .startup_proof_pcs
                            .iter()
                            .map(|pc| one_line(pc))
                            .collect::<Vec<_>>();
                        let _ = writeln!(
                            out,
                            "{indent}        Startup instructions {}",
                            proof.join(", ")
                        );
                    }
                }
                if let Some(input) = &arg.input_use {
                    let _ = writeln!(
                        out,
                        "{indent}        Used by {} as {} @ {} (input slot {})",
                        one_line(&input.callee),
                        one_line(&input.role),
                        one_line(&input.pc),
                        input.slot
                    );
                }
            }
        }
        if matches!(
            call.reachability.as_str(),
            "unresolved" | "budget_exhausted"
        ) {
            let _ = writeln!(
                out,
                "{indent}      Reachability {}",
                one_line(&call.reachability).replace('_', " ")
            );
        }
    }
}

fn render_prior_return(out: &mut String, value: &str) {
    if let Some(pc) = value.strip_prefix("return from ") {
        let _ = write!(out, "return@{}", one_line(pc));
    } else if let Some(pc) = value
        .strip_prefix("low32(return from ")
        .and_then(|pc| pc.strip_suffix(')'))
    {
        let _ = write!(out, "low32(return@{})", one_line(pc));
    } else {
        out.push_str(&one_line(value));
    }
}

fn render_transitions(
    out: &mut String,
    block: &FunctionFlowBlock,
    edges: &[&FunctionFlowEdge],
    labels: &HashMap<&str, usize>,
    detail: bool,
    indent: &str,
) {
    match block.terminator.as_str() {
        "return" => {
            let _ = writeln!(out, "{indent}    Returns");
        }
        "trap" => {
            let _ = writeln!(out, "{indent}    Raises a machine trap");
        }
        "conditional_jump" => {
            if detail {
                let _ = write!(out, "{indent}    Branch condition");
                if let Some(condition) = &block.condition {
                    let _ = write!(out, " {}", one_line(condition));
                }
            } else {
                let _ = write!(out, "{indent}    Branch");
            }
            if let (true, Some(pc)) = (detail, &block.terminator_pc) {
                let _ = write!(out, " @ {}", one_line(pc));
            }
            out.push('\n');
        }
        _ => {}
    }
    for edge in edges {
        let direction = match edge.kind.as_str() {
            "branch_true" => "If taken".to_string(),
            "branch_false" => "Otherwise".to_string(),
            "fallthrough" => "Continues to".to_string(),
            "jump" => "Jumps to".to_string(),
            "tail_call" => "Jumps beyond recovered range to".to_string(),
            "indirect_jump" => "Indirect jump to".to_string(),
            other => one_line(other),
        };
        let target = match edge.target.as_deref() {
            Some(addr) if labels.contains_key(addr) => format!("block {}", labels[addr]),
            Some(addr) if detail => one_line(addr),
            Some(_) => "a location outside the recovered blocks".to_string(),
            None => "unknown destination".to_string(),
        };
        let _ = write!(out, "{indent}    {direction} {target}");
        if edge.status != "resolved" {
            let _ = write!(out, " [{}]", one_line(&edge.status));
        }
        if edge.in_cycle {
            let _ = write!(out, " [repeat path]");
        }
        out.push('\n');
    }
    if edges.is_empty() && !matches!(block.terminator.as_str(), "return" | "trap") {
        let _ = writeln!(out, "{indent}    Next destination unknown.");
    }
}

fn render_expansion(
    out: &mut String,
    parent: &FunctionFlowView,
    calls: &[ExpandedCall],
    mode: RenderMode,
    indent: &str,
    return_labels: &HashMap<String, ReturnLabels>,
) {
    for call in calls {
        if let Some(function) = &call.function {
            if mode == RenderMode::Detail {
                let _ = writeln!(out, "{indent}At {}:", one_line(&call.pc));
            }
            render_function(out, function, mode, indent, return_labels);
            render_expansion(
                out,
                function,
                &call.children,
                mode,
                &format!("{indent}  "),
                return_labels,
            );
        } else if mode != RenderMode::Detail {
            let name = parent
                .calls
                .iter()
                .find(|site| site.pc == call.pc)
                .and_then(saved_callee_name)
                .unwrap_or("Unknown function");
            let state = match call.status {
                "recursive" => "may call itself",
                "already_shown" => "already shown above",
                "unavailable" => "function body unavailable",
                _ => "function body could not be followed",
            };
            let _ = writeln!(out, "{indent}{} | {state}", one_line(name));
        } else {
            let target = call
                .target
                .as_deref()
                .map_or_else(|| "unknown destination".to_owned(), one_line);
            let _ = writeln!(
                out,
                "{indent}At {} -> {target} [{}]",
                one_line(&call.pc),
                one_line(call.status)
            );
        }
    }
}

fn render_representation(out: &mut String, representation: &SavedRepresentation) {
    let listing_only = representation
        .payload
        .as_ref()
        .and_then(|payload| payload.get("mode"))
        .and_then(Value::as_str)
        == Some("machine_listing");
    let title = if representation.kind == "disassembly" || listing_only {
        "Saved machine instructions"
    } else {
        "Saved pseudocode (generated from machine code)"
    };
    let _ = writeln!(out, "  {title}");
    let Some(payload) = representation.payload.as_ref() else {
        let _ = writeln!(out, "    Representation unavailable.");
        return;
    };
    let Some(text) = payload.get("text").and_then(Value::as_str) else {
        let _ = writeln!(out, "    Representation text unavailable.");
        return;
    };
    if listing_only {
        let _ = writeln!(out, "    Pseudocode was unavailable for this function.");
    } else if payload
        .get("status")
        .and_then(|status| status.get("complete"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        let _ = writeln!(out, "    Partial reconstruction.");
    }
    let mut source = HashMap::new();
    if let Some(lines) = payload.get("line_map").and_then(Value::as_array) {
        for line in lines {
            if let (Some(number), Some(pcs)) = (
                line.get("line").and_then(Value::as_u64),
                line.get("pcs").and_then(Value::as_array),
            ) {
                let pcs = pcs
                    .iter()
                    .filter_map(Value::as_str)
                    .map(one_line)
                    .collect::<Vec<_>>();
                if !pcs.is_empty() {
                    source.entry(number).or_insert_with(|| pcs.join(", "));
                }
            }
        }
    }
    for (index, line) in text.split_terminator('\n').enumerate() {
        let number = (index + 1) as u64;
        if let Some(pcs) = source.get(&number) {
            let _ = writeln!(out, "    {number:>4} [{}] {}", pcs, one_line(line));
        } else {
            let _ = writeln!(out, "    {number:>4} {}", one_line(line));
        }
    }
}
