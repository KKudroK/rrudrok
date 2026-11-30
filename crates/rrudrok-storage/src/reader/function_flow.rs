//! Static function paths and their stored machine-code evidence.

use super::{
    read_record_at, AnalysisReader, CodeUnitView, QueryFilter, MAX_CODE_DETAIL_RECORD_BYTES,
};
use anyhow::Result;
use rrudrok_core::elf_image::safe_text;
use rrudrok_runtime::{CodeRepRecord, EvidenceRecordItem, TargetAnalysisResult};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct FunctionFlowView {
    pub node_name: String,
    pub source_node_id: Option<String>,
    pub target_id: String,
    pub unit_id: String,
    pub name: String,
    pub dialect: Option<String>,
    pub host_pid: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub start_addr: Option<String>,
    pub end_addr: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<i64>,
    pub status: String,
    pub issues: Vec<String>,
    pub gaps: Vec<Value>,
    pub cfg_closed: Option<bool>,
    pub execution_history: bool,
    pub precomputed: bool,
    pub blocks: Vec<FunctionFlowBlock>,
    pub edges: Vec<FunctionFlowEdge>,
    pub calls: Vec<FunctionFlowCall>,
    pub evidence: Vec<FunctionFlowEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowBlock {
    pub start: String,
    pub end: String,
    pub instructions: usize,
    pub terminator: String,
    /// Address of the final instruction, when retained in the disassembly.
    pub terminator_pc: Option<String>,
    /// Conditional jump mnemonic from the stored disassembly.
    pub condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowEdge {
    pub source: String,
    pub target: Option<String>,
    pub kind: String,
    pub status: String,
    /// The edge belongs to a cycle in the resolved static graph.
    #[serde(default)]
    pub in_cycle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowCall {
    pub pc: String,
    pub block: Option<String>,
    pub target: Option<String>,
    pub target_name: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target_status: String,
    pub target_basis: Option<String>,
    #[serde(default)]
    pub arg_status: String,
    #[serde(default)]
    pub arguments: Vec<FunctionFlowArgument>,
    #[serde(default, alias = "args", skip_serializing_if = "Vec::is_empty")]
    pub legacy_arg_candidates: Vec<String>,
    pub signature_basis: Option<String>,
    pub target_slot: Option<String>,
    #[serde(default)]
    pub reachability: String,
    #[serde(default)]
    pub tail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowArgument {
    pub name: String,
    pub location: String,
    pub status: String,
    pub value: Option<String>,
    pub captured_text: Option<String>,
    pub origin_pcs: Vec<String>,
    #[serde(default)]
    pub source: Option<FunctionFlowArgumentSource>,
    #[serde(default)]
    pub value_class: Option<String>,
    #[serde(default)]
    pub length: Option<u64>,
    #[serde(default)]
    pub capacity: Option<u64>,
    #[serde(default)]
    pub width_bits: Option<u8>,
    #[serde(default)]
    pub whole_return: bool,
    #[serde(default)]
    pub input_use: Option<FunctionFlowInputUse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowArgumentSource {
    pub kind: String,
    pub name: Option<String>,
    pub ordinal: Option<usize>,
    pub pc: Option<String>,
    /// Zero-based Linux process argument index when startup binding is verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup_proof_pcs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowInputUse {
    pub slot: usize,
    pub pc: String,
    pub callee: String,
    pub role: String,
    #[serde(default)]
    pub value_class: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFlowEvidence {
    pub kind: String,
    pub status: String,
    pub record_id: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredFunctionFlow {
    status: String,
    issues: Vec<String>,
    gaps: Vec<Value>,
    cfg_closed: Option<bool>,
    blocks: Vec<FunctionFlowBlock>,
    edges: Vec<FunctionFlowEdge>,
    calls: Vec<FunctionFlowCall>,
    evidence: Vec<FunctionFlowEvidence>,
}

#[derive(Default)]
struct FlowProcess {
    host_pid: Option<i64>,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    pod_namespace: Option<String>,
}

struct FlowScope<'a> {
    conn: &'a Connection,
    root: &'a Path,
    caps: &'a super::DbCapabilities,
}

impl AnalysisReader {
    /// Read compact static paths for the selected page of indexed functions.
    pub fn function_flows(&self, filter: &QueryFilter) -> Result<Vec<FunctionFlowView>> {
        let units = self.code_with_selection(filter, None, true)?;
        units
            .into_iter()
            .map(|unit| self.load_function_flow(unit))
            .collect()
    }

    /// Find a callee by exact start address in the same target and capture source.
    /// When a source is omitted, the node name must uniquely identify a source.
    pub fn function_flow_at(
        &self,
        node: &str,
        source_node_id: Option<&str>,
        target_id: &str,
        start_addr: &str,
    ) -> Result<Option<FunctionFlowView>> {
        let Some(addr) = address(start_addr) else {
            return Ok(None);
        };
        let Some(scope) = self.function_flow_scope(node, source_node_id) else {
            return Ok(None);
        };
        if !scope.caps.has_table("code_units") || !scope.caps.has_table("code_ranges") {
            return Ok(None);
        }
        let mut stmt = scope.conn.prepare_cached(
            "SELECT cu.unit_id FROM code_ranges cr JOIN code_units cu USING(unit_id)
             WHERE cr.ordinal=0 AND cr.address_space='virtual' AND cr.start_addr=?1
               AND cu.target_id=?2 AND cu.kind='function' LIMIT 2",
        )?;
        let mut rows = stmt.query(params![addr.to_be_bytes().as_slice(), target_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let unit_id: String = row.get(0)?;
        if rows.next()?.is_some() {
            return Ok(None);
        }
        self.function_flow_by_id(node, source_node_id, target_id, &unit_id)
    }

    /// Read a single function given its index identifier and exact capture target.
    pub fn function_flow_by_id(
        &self,
        node: &str,
        source_node_id: Option<&str>,
        target_id: &str,
        unit_id: &str,
    ) -> Result<Option<FunctionFlowView>> {
        if self.function_flow_scope(node, source_node_id).is_none() {
            return Ok(None);
        }
        let filter = QueryFilter {
            limit: 1,
            ..Default::default()
        };
        self.code_with_selection(
            &filter,
            Some((node, source_node_id, unit_id, target_id)),
            true,
        )?
        .pop()
        .map(|unit| self.load_function_flow(unit))
        .transpose()
    }

    fn function_flow_scope(
        &self,
        node: &str,
        source_node_id: Option<&str>,
    ) -> Option<FlowScope<'_>> {
        if self.sub_nodes.is_empty() {
            return (source_node_id.is_none() && self.default_node_name() == node).then_some(
                FlowScope {
                    conn: &self.conn,
                    root: &self.out_dir,
                    caps: &self.caps,
                },
            );
        }
        let mut sources = self.sub_nodes.iter().filter(|source| {
            source.node_name == node && source_node_id.is_none_or(|id| source.node_id == id)
        });
        let source = sources.next()?;
        if sources.next().is_some() {
            return None;
        }
        Some(FlowScope {
            conn: &source.conn,
            root: &source.dir,
            caps: &source.caps,
        })
    }

    fn load_function_flow(&self, unit: CodeUnitView) -> Result<FunctionFlowView> {
        let scope = self.function_flow_scope(&unit.node_name, unit.source_node_id.as_deref());
        let process = match &scope {
            Some(scope) => scope.process(&unit.target_id)?,
            None => FlowProcess::default(),
        };
        let mut flow = FunctionFlowView {
            node_name: unit.node_name,
            source_node_id: unit.source_node_id,
            target_id: unit.target_id,
            unit_id: unit.unit_id,
            name: unit.name,
            dialect: unit.dialect,
            host_pid: process.host_pid,
            pod_uid: process.pod_uid,
            pod_name: process.pod_name,
            pod_namespace: process.pod_namespace,
            start_addr: unit.start_addr,
            end_addr: unit.end_addr,
            source_file: unit.source_file,
            source_line: unit.source_line,
            status: "unavailable".into(),
            issues: Vec::new(),
            gaps: Vec::new(),
            cfg_closed: None,
            execution_history: false,
            precomputed: false,
            blocks: Vec::new(),
            edges: Vec::new(),
            calls: Vec::new(),
            evidence: Vec::new(),
        };
        let Some(scope) = scope else {
            flow.issues.push("capture_source_unavailable".into());
            return Ok(flow);
        };
        if scope.caps.has_table("function_flow_views") {
            let saved: Option<String> = scope
                .conn
                .prepare_cached("SELECT flow_json FROM function_flow_views WHERE unit_id=?1")?
                .query_row([&flow.unit_id], |row| row.get(0))
                .optional()?;
            if let Some(saved) = saved {
                flow.precomputed = true;
                match serde_json::from_str::<StoredFunctionFlow>(&saved) {
                    Ok(body) => body.apply(&mut flow),
                    Err(_) => flow.issues.push("invalid_saved_function_flow".into()),
                }
                return Ok(flow);
            }
            let finalized = scope.caps.has_table("storage_state") && scope.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_state WHERE key='function_flow_views_version')",
                [], |row| row.get(0),
            )?;
            if finalized {
                flow.precomputed = true;
                flow.issues.push("control_flow_unavailable".into());
                return Ok(flow);
            }
        }

        let mut body = StoredFunctionFlow::default();
        let records = scope.legacy_records(&flow.unit_id, &mut body)?;
        body.read_observations(records.get("function"), records.get("control_flow"));
        if !body.blocks.is_empty() {
            // Legacy records contain the analyzer's graph but no checked anchors.
            body.issues.push("precomputed_flow_unavailable".into());
            body.cfg_closed = None;
            for edge in &mut body.edges {
                if edge.status == "resolved" {
                    edge.status = "recorded".into();
                }
            }
            for call in &mut body.calls {
                normalize_call(call, None);
            }
        }
        body.set_status();
        body.apply(&mut flow);
        Ok(flow)
    }
}

impl StoredFunctionFlow {
    fn read_observations(&mut self, function: Option<&Value>, cfg: Option<&Value>) {
        if let Some(function) = function {
            self.issues.extend(
                function["issues"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(safe_text),
            );
            if let Some(gaps) = function["gaps"].as_array() {
                self.gaps.clone_from(gaps);
            }
            if function["processing_complete"].as_bool() == Some(false) {
                self.issues.push("incomplete_machine_code".into());
            }
        }
        let Some(cfg) = cfg else {
            self.issues.push("control_flow_unavailable".into());
            return;
        };
        self.cfg_closed = cfg["cfg_closed"].as_bool();
        self.blocks = parse_rows(&cfg["blocks"], "block", &mut self.issues);
        self.edges = parse_rows(&cfg["edges"], "edge", &mut self.issues);
        self.calls = parse_rows(&cfg["calls"], "call", &mut self.issues);
        if self.blocks.is_empty() {
            self.issues.push("no_decoded_blocks".into());
        }
    }

    fn set_status(&mut self) {
        if self.cfg_closed == Some(false)
            || self.edges.iter().any(|edge| edge.status == "unresolved")
        {
            self.issues.push("unresolved_control_flow".into());
        }
        self.issues.sort_unstable();
        self.issues.dedup();
        self.status = if self.blocks.is_empty() {
            "unavailable"
        } else if self.issues.is_empty() && self.gaps.is_empty() {
            "available"
        } else {
            "partial"
        }
        .into();
    }

    fn apply(self, view: &mut FunctionFlowView) {
        view.status = self.status;
        view.issues = self.issues;
        view.gaps = self.gaps;
        view.cfg_closed = self.cfg_closed;
        view.blocks = self.blocks;
        view.edges = self.edges;
        view.calls = self.calls;
        view.evidence = self.evidence;
    }
}

/// Materialize the annotated graph from the runtime worker's records before the
/// writer publishes the catalog. Raw disassembly stays in its evidence pack.
pub(crate) fn store_function_flows(
    conn: &Connection,
    target: &TargetAnalysisResult,
    records: &HashMap<&str, &EvidenceRecordItem>,
) -> Result<()> {
    let applicable: HashSet<_> = target
        .code_reps
        .iter()
        .filter(|rep| rep.kind == "control_flow")
        .map(|rep| rep.unit_id.as_str())
        .collect();
    if applicable.is_empty() {
        return Ok(());
    }
    let mut by_unit: HashMap<&str, Vec<&CodeRepRecord>> = HashMap::new();
    for rep in &target.code_reps {
        if matches!(rep.kind.as_str(), "control_flow" | "disassembly")
            && applicable.contains(rep.unit_id.as_str())
        {
            by_unit.entry(&rep.unit_id).or_default().push(rep);
        }
    }
    let mut put = conn.prepare_cached(
        "INSERT OR REPLACE INTO function_flow_views(unit_id,flow_json) VALUES (?1,?2)",
    )?;
    for unit in &target.code_units {
        let Some(representations) = by_unit
            .get(unit.unit_id.as_str())
            .filter(|_| unit.kind == "function")
        else {
            continue;
        };
        let mut body = StoredFunctionFlow::default();
        let find_record = |id: &str| {
            records
                .get(id)
                .filter(|record| record.target_id == unit.target_id)
                .map(|record| &record.payload)
        };
        let function = find_record(&unit.record_id);
        if function.is_some() {
            body.evidence.push(FunctionFlowEvidence {
                kind: "function".into(),
                status: "recorded".into(),
                record_id: Some(unit.record_id.clone()),
            });
        }
        let mut selected = HashMap::new();
        let mut conflicts = HashSet::new();
        for rep in representations {
            let kind = rep.kind.as_str();
            let payload = find_record(&rep.record_id).filter(|payload| payload.is_object());
            let status = if let Some(payload) = payload {
                if let Some(previous) = selected.insert(kind, payload) {
                    if previous != payload {
                        conflicts.insert(kind);
                    }
                }
                rep.status.clone()
            } else {
                body.issues.push(format!("{kind}_record_unavailable"));
                "unavailable".into()
            };
            body.evidence.push(FunctionFlowEvidence {
                kind: rep.kind.clone(),
                status,
                record_id: Some(rep.record_id.clone()),
            });
        }
        for kind in conflicts {
            selected.remove(kind);
            body.issues.push(format!("conflicting_{kind}_records"));
        }
        body.evidence
            .sort_by(|a, b| (&a.kind, &a.record_id).cmp(&(&b.kind, &b.record_id)));
        body.read_observations(function, selected.get("control_flow").copied());
        if !body.blocks.is_empty() {
            link_machine_evidence(&mut body, selected.get("disassembly").copied());
            if body.blocks.is_empty() {
                body.issues.push("no_valid_block_ranges".into());
            }
            mark_cycles(&body.blocks, &mut body.edges);
        }
        body.set_status();
        put.execute(params![unit.unit_id, serde_json::to_string(&body)?])?;
    }
    Ok(())
}

impl FlowScope<'_> {
    fn process(&self, target: &str) -> Result<FlowProcess> {
        if !self.caps.has_table("processes") {
            return Ok(FlowProcess::default());
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT host_pid,pod_uid,pod_name,pod_namespace FROM processes WHERE target_id=?1 LIMIT 2",
        )?;
        let mut rows = stmt.query([target])?;
        let Some(row) = rows.next()? else {
            return Ok(FlowProcess::default());
        };
        let process = FlowProcess {
            host_pid: row.get(0)?,
            pod_uid: crate::net::normalize_pod_uid(row.get::<_, Option<String>>(1)?.as_deref()),
            pod_name: row.get(2)?,
            pod_namespace: row.get(3)?,
        };
        Ok(if rows.next()?.is_some() {
            FlowProcess::default()
        } else {
            process
        })
    }

    fn legacy_records(
        &self,
        unit_id: &str,
        flow: &mut StoredFunctionFlow,
    ) -> Result<HashMap<String, Value>> {
        let mut records = HashMap::new();
        if !self.caps.has_table("record_refs") {
            return Ok(records);
        }
        let mut stmt = self.conn.prepare_cached(if self.caps.has_table("code_representations") {
            "SELECT rep.kind,rep.status,rep.record_id,rr.path,rr.byte_offset,rr.byte_length
             FROM code_representations rep LEFT JOIN record_refs rr ON rr.record_id=rep.record_id
             WHERE rep.unit_id=?1 AND rep.kind IN ('control_flow','disassembly')
             UNION ALL
             SELECT 'function','recorded',cu.record_id,rr.path,rr.byte_offset,rr.byte_length
             FROM code_units cu LEFT JOIN record_refs rr ON rr.record_id=cu.record_id
             WHERE cu.unit_id=?1 ORDER BY 1,3"
        } else {
            "SELECT 'function','recorded',cu.record_id,rr.path,rr.byte_offset,rr.byte_length
             FROM code_units cu LEFT JOIN record_refs rr ON rr.record_id=cu.record_id WHERE cu.unit_id=?1"
        })?;
        let mut rows = stmt.query([unit_id])?;
        while let Some(row) = rows.next()? {
            let kind: String = row.get(0)?;
            let status: String = row.get(1)?;
            let record_id: Option<String> = row.get(2)?;
            let path: Option<String> = row.get(3)?;
            let offset: Option<i64> = row.get(4)?;
            let length: Option<i64> = row.get(5)?;
            if kind == "disassembly" {
                let status = if path.is_some() && offset.is_some() && length.is_some() {
                    "recorded"
                } else {
                    "unavailable"
                };
                flow.evidence.push(FunctionFlowEvidence {
                    kind,
                    status: status.into(),
                    record_id,
                });
                continue;
            }
            let value = match (path.as_deref(), length) {
                (Some(path), Some(len)) if (1..=MAX_CODE_DETAIL_RECORD_BYTES).contains(&len) => {
                    read_record_at(self.conn, self.root, path, offset, length)
                        .filter(Value::is_object)
                }
                _ => None,
            };
            let status = if let Some(value) = value {
                if records.get(&kind).is_some_and(|first| first != &value) {
                    flow.issues.push(format!("conflicting_{kind}_records"));
                }
                records.entry(kind.clone()).or_insert(value);
                status
            } else if length.is_some_and(|len| len > MAX_CODE_DETAIL_RECORD_BYTES) {
                flow.issues.push(format!("{kind}_record_over_read_limit"));
                "over_read_limit".into()
            } else {
                if record_id.is_some() {
                    flow.issues.push(format!("{kind}_record_unreadable"));
                }
                "unavailable".into()
            };
            flow.evidence.push(FunctionFlowEvidence {
                kind,
                status,
                record_id,
            });
        }
        if flow
            .issues
            .iter()
            .any(|issue| issue == "conflicting_control_flow_records")
        {
            records.remove("control_flow");
        }
        Ok(records)
    }
}

pub(super) fn matches_dialect(dialect: Option<&str>, filter: Option<&str>) -> bool {
    fn normalized(value: &str) -> &str {
        match value {
            "cpp" | "c++" => "c++",
            other => other,
        }
    }
    filter.is_none_or(|wanted| {
        dialect.is_some_and(|actual| {
            let wanted = normalized(wanted);
            let actual = normalized(actual);
            actual.eq_ignore_ascii_case(wanted)
                || (wanted == "native" && matches!(actual, "c" | "c++"))
        })
    })
}

fn address(value: &str) -> Option<u64> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    u64::from_str_radix(value, 16).ok()
}

fn parse_rows<T: serde::de::DeserializeOwned>(
    value: &Value,
    kind: &str,
    issues: &mut Vec<String>,
) -> Vec<T> {
    let Some(rows) = value.as_array() else {
        issues.push(format!("{kind}_records_unavailable"));
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| match T::deserialize(row) {
            Ok(row) => Some(row),
            Err(_) => {
                issues.push(format!("invalid_{kind}_record"));
                None
            }
        })
        .collect()
}

fn link_machine_evidence(flow: &mut StoredFunctionFlow, disassembly: Option<&Value>) {
    let mut instruction_ends = HashMap::new();
    let mut instruction_mnemonics = HashMap::new();
    for insn in disassembly
        .and_then(|v| v["instructions"].as_array())
        .into_iter()
        .flatten()
    {
        let Some((pc, ip, size, mnemonic)) = insn["pc"].as_str().and_then(|pc| {
            Some((
                pc,
                address(pc)?,
                insn["size"].as_u64()?,
                insn["mnemonic"].as_str()?,
            ))
        }) else {
            continue;
        };
        if let Some(end) = ip.checked_add(size) {
            instruction_ends.insert(end, (pc, ip, mnemonic));
            instruction_mnemonics.insert(ip, mnemonic);
        }
    }

    let stored_block_count = flow.blocks.len();
    flow.blocks.retain(|block| {
        address(&block.start)
            .zip(address(&block.end))
            .is_some_and(|(start, end)| start < end)
    });
    if flow.blocks.len() != stored_block_count {
        flow.issues.push("invalid_block_range".into());
    }
    flow.blocks.sort_by_key(|block| address(&block.start));
    let mut ranges = Vec::with_capacity(flow.blocks.len());
    for (index, block) in flow.blocks.iter_mut().enumerate() {
        let start = address(&block.start).unwrap();
        let end = address(&block.end).unwrap();
        ranges.push((start, end, index));
        block.terminator_pc = None;
        block.condition = None;
        if let Some((pc, _, mnemonic)) =
            instruction_ends.get(&end).filter(|(_, ip, _)| *ip >= start)
        {
            block.terminator_pc = Some((*pc).to_string());
            if block.terminator == "conditional_jump" {
                block.condition = Some((*mnemonic).to_string());
            }
        }
    }
    let ends: HashMap<_, _> = ranges
        .iter()
        .map(|(start, end, _)| (*start, *end))
        .collect();
    for edge in &mut flow.edges {
        edge.in_cycle = false;
        let from_end = address(&edge.source).and_then(|ip| ends.get(&ip));
        let target = edge.target.as_deref().and_then(address);
        if from_end.is_none()
            || (matches!(edge.kind.as_str(), "fallthrough" | "branch_false")
                && from_end.copied() != target)
            || (edge.status == "resolved"
                && edge.kind != "tail_call"
                && target.is_none_or(|ip| !ends.contains_key(&ip)))
        {
            edge.status = "unresolved".into();
        }
    }
    let outgoing: HashSet<_> = flow
        .edges
        .iter()
        .filter_map(|edge| Some((address(&edge.source)?, edge.kind.as_str())))
        .collect();
    let mut missing = Vec::new();
    for block in &flow.blocks {
        let start = address(&block.start).unwrap();
        let expected: &[&str] = match block.terminator.as_str() {
            "conditional_jump" => &["branch_true", "branch_false"],
            "indirect_jump" => &["indirect_jump"],
            "jump" => &["jump"],
            "tail_call" => &["tail_call"],
            "fallthrough" => &["fallthrough"],
            _ => &[],
        };
        for &kind in expected {
            if !outgoing.contains(&(start, kind)) {
                missing.push(FunctionFlowEdge {
                    source: block.start.clone(),
                    target: None,
                    kind: kind.into(),
                    status: "unresolved".into(),
                    in_cycle: false,
                });
            }
        }
    }
    flow.edges.extend(missing);

    for call in &mut flow.calls {
        call.block = address(&call.pc).and_then(|ip| {
            let index = ranges.partition_point(|(start, _, _)| *start <= ip);
            let (_, end, block) = ranges.get(index.checked_sub(1)?)?;
            (ip < *end).then(|| flow.blocks[*block].start.clone())
        });
        let mnemonic = address(&call.pc)
            .and_then(|ip| instruction_mnemonics.get(&ip))
            .copied();
        normalize_call(call, mnemonic);
    }
    flow.calls.sort_by_key(|call| address(&call.pc));
    if flow.edges.iter().any(|edge| edge.status == "unresolved") {
        flow.cfg_closed = Some(false);
    }
}

fn normalize_call(call: &mut FunctionFlowCall, mnemonic: Option<&str>) {
    if call.kind.is_empty() {
        call.kind = match (call.tail, call.target.is_some(), mnemonic) {
            (_, _, Some("syscall")) => "syscall",
            (true, true, _) => "tail_direct",
            (true, false, _) => "indirect_branch",
            (false, true, _) => "direct",
            (false, false, Some("call")) => "indirect",
            _ => "unknown",
        }
        .into();
    }
    if call.target_status.is_empty() {
        call.target_status = match (call.target.is_some(), call.target_name.is_some()) {
            (true, true) => "resolved_name",
            (true, false) => "resolved_address",
            (false, true) => "unverified_name",
            (false, false) => "unresolved",
        }
        .into();
    }
    if !call.arguments.is_empty()
        || !(call.arg_status.is_empty() || call.arg_status == "unknown_signature")
    {
        call.legacy_arg_candidates.clear();
    }
    if call.arg_status.is_empty() {
        call.arg_status = "unavailable".into();
    }
    if call.reachability.is_empty() {
        call.reachability = "unknown".into();
    }
}

fn mark_cycles(blocks: &[FunctionFlowBlock], edges: &mut [FunctionFlowEdge]) {
    let block_indices: HashMap<_, _> = blocks
        .iter()
        .enumerate()
        .filter_map(|(index, block)| Some((address(&block.start)?, index)))
        .collect();
    let endpoints = |edge: &FunctionFlowEdge| {
        if edge.status != "resolved" || edge.kind == "tail_call" {
            return None;
        }
        Some((
            *block_indices.get(&address(&edge.source)?)?,
            *block_indices.get(&address(edge.target.as_deref()?)?)?,
        ))
    };
    let mut forward = vec![Vec::new(); blocks.len()];
    let mut reverse = vec![Vec::new(); blocks.len()];
    for edge in edges.iter() {
        if let Some((src, dst)) = endpoints(edge) {
            forward[src].push(dst);
            reverse[dst].push(src);
        }
    }
    // Strongly connected components, using explicit stacks for large functions.
    let mut seen = vec![false; blocks.len()];
    let mut finish = Vec::with_capacity(blocks.len());
    for start in 0..blocks.len() {
        if seen[start] {
            continue;
        }
        seen[start] = true;
        let mut stack = vec![(start, 0)];
        while let Some((node, next)) = stack.last_mut() {
            if let Some(&dst) = forward[*node].get(*next) {
                *next += 1;
                if !seen[dst] {
                    seen[dst] = true;
                    stack.push((dst, 0));
                }
            } else {
                finish.push(*node);
                stack.pop();
            }
        }
    }
    let mut components = vec![usize::MAX; blocks.len()];
    for start in finish.into_iter().rev() {
        if components[start] != usize::MAX {
            continue;
        }
        components[start] = start;
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            for &dst in &reverse[node] {
                if components[dst] == usize::MAX {
                    components[dst] = start;
                    stack.push(dst);
                }
            }
        }
    }
    for edge in edges {
        edge.in_cycle =
            endpoints(edge).is_some_and(|(src, dst)| components[src] == components[dst]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn analyzing_flow_clears_fallthrough_that_crosses_missing_bytes() {
        let mut body = StoredFunctionFlow::default();
        body.read_observations(None, Some(&json!({
            "cfg_closed":true,
            "blocks":[
                {"start":"0x100","end":"0x110","instructions":1,"terminator":"conditional_jump"},
                {"start":"0x140","end":"0x141","instructions":1,"terminator":"return"}
            ],
            "edges":[{"source":"0x100","target":"0x140","kind":"branch_false","status":"resolved"}],
            "calls":[]
        })));
        link_machine_evidence(&mut body, None);
        mark_cycles(&body.blocks, &mut body.edges);
        body.set_status();
        assert_eq!(body.status, "partial");
        assert_eq!(body.cfg_closed, Some(false));
        assert_eq!(body.edges[0].status, "unresolved");
        assert_eq!(body.edges[1].kind, "branch_true");
        assert!(body.edges[1].target.is_none());
        assert!(body.edges.iter().all(|edge| !edge.in_cycle));
    }
}
