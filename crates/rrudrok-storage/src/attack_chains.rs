//! Reconstruct connected multi-stage ATT&CK behavior chains strictly from verified forensic pivots.
use super::{AttackMapping, MappingStatus};
use crate::reader::{AnalysisReader, QueryFilter};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize)]
pub struct ChainStage {
    pub step_index: usize,
    pub boot_id: Option<String>,
    pub run_id: String,
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: &'static str,
    pub node: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub behavior: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainPivot {
    pub kind: &'static str,
    pub from_stage: usize,
    pub to_stage: usize,
    pub summary: String,
    pub anchor_id: String,
    pub time_ordered: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackBehaviorChain {
    pub chain_id: String,
    pub nodes: Vec<String>,
    pub pod_uids: Vec<String>,
    pub tactics: Vec<String>,
    pub technique_ids: Vec<String>,
    pub order_status: &'static str,
    pub stages: Vec<ChainStage>,
    pub pivots: Vec<ChainPivot>,
    pub limitation: &'static str,
}

pub(crate) fn primary_tactic(id: &str) -> (u8, &'static str) {
    match id {
        "T1190" | "T1133" => (0, "Initial Access"),
        "T1078" | "T1078.001" | "T1078.003" => (0, "Initial Access"),
        "T1059" | "T1059.013" | "T1609" | "T1610" | "T1053" | "T1053.003" | "T1053.007"
        | "T1204" | "T1204.003" => (1, "Execution"),
        "T1098" | "T1098.006" | "T1136" | "T1136.001" | "T1543" | "T1543.005" | "T1525" => {
            (2, "Persistence")
        }
        "T1611" | "T1068" => (3, "Privilege Escalation"),
        "T1612" | "T1070" | "T1036" | "T1036.005" | "T1036.010" => (4, "Stealth"),
        "T1685" => (5, "Defense Impairment"),
        "T1110" | "T1110.001" | "T1110.003" | "T1110.004" | "T1528" | "T1552" | "T1552.001"
        | "T1552.007" => (6, "Credential Access"),
        "T1613" | "T1046" | "T1069" => (7, "Discovery"),
        "T1550" | "T1550.001" => (8, "Lateral Movement"),
        "T1485" | "T1490" | "T1496" | "T1496.001" | "T1496.002" | "T1498" | "T1499" => {
            (9, "Impact")
        }
        _ => (10, "Other"),
    }
}

#[derive(Clone, Debug)]
struct ProcNode {
    ppid: i64,
    start: i64,
}

#[derive(Clone)]
struct Edge {
    u: usize,
    v: usize,
    directed: bool,
    kind: &'static str,
    summary: String,
    anchor: String,
}

fn str_field<'a>(b: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| b.get(*k).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

fn proc_key(m: &AttackMapping) -> Option<String> {
    let b = m.basis.as_ref()?;
    str_field(b, &["process_key"])
        .map(str::to_string)
        .or_else(|| {
            b.pointer("/workload_task/process_key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

fn host_pid(m: &AttackMapping) -> Option<i64> {
    let b = m.basis.as_ref()?;
    b.get("pid")
        .and_then(Value::as_i64)
        .or_else(|| b.pointer("/workload_task/pid").and_then(Value::as_i64))
        .filter(|&p| p > 0)
}

fn actor_pod_uid(m: &AttackMapping) -> Option<String> {
    m.pod_uid.clone().filter(|s| !s.is_empty())
}

fn container_hex_id(m: &AttackMapping) -> Option<String> {
    let b = m.basis.as_ref()?;
    let raw = str_field(b, &["container_id"])
        .or_else(|| {
            b.pointer("/workload_task/container_id")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            b.pointer("/account_record/container")
                .and_then(Value::as_str)
        })?;
    (raw.len() == 64 && raw.bytes().all(|c| c.is_ascii_hexdigit()))
        .then(|| raw.to_ascii_lowercase())
}

fn json_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn audit_session(b: &Value) -> Option<(u64, u64)> {
    let uid = json_u64(&b["login_uid"])?;
    let ses = json_u64(&b["session"])?;
    (uid != u32::MAX as u64 && ses != 0 && ses != u32::MAX as u64).then_some((uid, ses))
}

// Use only comparable API server wall-clock times. Other clocks never order two actions.
fn api_time(m: &AttackMapping) -> Option<i64> {
    let b = m.basis.as_ref()?;
    (b["source"]["type"] == "apiserver_audit").then_some(())?;
    chrono::DateTime::parse_from_rfc3339(b["time"].as_str()?)
        .ok()?
        .timestamp_nanos_opt()
}

// Audit file IDs are local to a capture, including when a deployment is shown on its worker.
fn audit_clock(m: &AttackMapping) -> Option<(&str, &str, &str)> {
    let b = m.basis.as_ref()?;
    let explicit_node = str_field(b, &["audit_node"]);
    let node = explicit_node.unwrap_or(&m.node);
    let boot = if explicit_node.is_some() {
        str_field(b, &["audit_boot_id", "audit_boot"])?
    } else {
        m.boot_id.as_deref()?
    };
    Some((node, boot, str_field(&b["source"], &["file_id"])?))
}

type ProcIndex = BTreeMap<(String, String, i64), ProcNode>;

fn load_proc_index(reader: &AnalysisReader) -> Result<ProcIndex> {
    let mut out = BTreeMap::new();
    let collect = |conn: &rusqlite::Connection,
                   caps: &crate::reader::DbCapabilities,
                   out: &mut ProcIndex|
     -> Result<()> {
        if !caps.has_col("processes", "node_name") {
            return Ok(());
        }
        let sql = if caps.has_table("capture_nodes") {
            "SELECT p.node_name,r.boot_id,p.host_pid,min(p.ppid),min(p.starttime_ticks)
            FROM processes p
            JOIN (
                SELECT node_name, min(boot_id) AS boot_id
                FROM capture_nodes
                GROUP BY node_name
                HAVING count(DISTINCT boot_id)=1 AND count(boot_id)=count(*) AND min(boot_id)<>''
            ) r ON r.node_name=p.node_name
            WHERE p.host_pid>0 AND p.starttime_ticks>0 AND p.ppid IS NOT NULL
            GROUP BY p.node_name,r.boot_id,p.host_pid HAVING count(*)=1"
        } else {
            "SELECT p.node_name,r.boot_id,p.host_pid,min(p.ppid),min(p.starttime_ticks)
            FROM processes p JOIN analysis_runs r ON r.node_name=p.node_name
            WHERE p.host_pid>0 AND p.starttime_ticks>0 AND r.boot_id<>'' AND p.ppid IS NOT NULL
            GROUP BY p.node_name,r.boot_id,p.host_pid HAVING count(*)=1"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            out.insert(
                (r.get(0)?, r.get(1)?, r.get(2)?),
                ProcNode {
                    ppid: r.get(3)?,
                    start: r.get(4)?,
                },
            );
        }
        Ok(())
    };
    if reader.sub_nodes.is_empty() {
        collect(&reader.conn, &reader.caps, &mut out)?;
    }
    for sub in &reader.sub_nodes {
        if reader
            .sub_nodes
            .iter()
            .filter(|s| s.node_name == sub.node_name)
            .count()
            == 1
        {
            collect(&sub.conn, &sub.caps, &mut out)?;
        }
    }
    Ok(out)
}

fn process_identity(m: &AttackMapping) -> Option<(i64, i64)> {
    let key = proc_key(m)?;
    let (pid, start) = key.split_once(':')?;
    let pair = (pid.parse().ok()?, start.parse().ok()?);
    (pair.0 > 0
        && pair.1 > 0
        && host_pid(m) == Some(pair.0)
        && m.basis.as_ref()?["start_ticks"]
            .as_i64()
            .is_none_or(|n| n == pair.1))
    .then_some(pair)
}

fn ancestor(
    procs: &ProcIndex,
    m: &AttackMapping,
    parent: (i64, i64),
    mut child: (i64, i64),
) -> bool {
    let Some(boot) = &m.boot_id else { return false };
    let task = |pid| procs.get(&(m.node.clone(), boot.clone(), pid));
    for _ in 0..32 {
        let Some(c) = task(child.0).filter(|p| p.start == child.1) else {
            return false;
        };
        let Some(p) = task(c.ppid).filter(|p| p.start <= c.start) else {
            return false;
        };
        child = (c.ppid, p.start);
        if child == parent {
            return true;
        }
    }
    false
}

// Runtime image records identify both the digest role and the consuming Pod.
type SupplyContext = BTreeSet<(String, String, String, String)>;

fn load_supply_context(reader: &AnalysisReader) -> Result<SupplyContext> {
    let rows = reader.chains_by_stored_kind(
        &QueryFilter {
            all: true,
            detail: true,
            ..Default::default()
        },
        &["runtime_image_match"],
    )?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let (node, pod, digest, kind) = super::image_key(r, r.basis.as_ref()?)?;
            Some((node.into(), pod.into(), digest.into(), kind.into()))
        })
        .collect())
}

type PodLocations = BTreeMap<String, BTreeSet<String>>;

fn captured_pod_locations(reader: &AnalysisReader) -> Result<PodLocations> {
    let mut places = PodLocations::new();
    for table in ["pod_inventory", "processes"] {
        if !reader.caps.has_col(table, "pod_uid") {
            continue;
        }
        let sql = format!(
            "SELECT DISTINCT pod_uid,node_name FROM {table} WHERE pod_uid<>'' AND node_name<>''"
        );
        let mut stmt = reader.conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            places.entry(row.get(0)?).or_default().insert(row.get(1)?);
        }
    }
    Ok(places)
}

fn assemble_from_mappings(
    mappings: &[AttackMapping],
    procs: &ProcIndex,
    supply: &SupplyContext,
    captured: &PodLocations,
) -> Vec<AttackBehaviorChain> {
    let obs: Vec<&AttackMapping> = mappings
        .iter()
        .filter(|m| m.status == MappingStatus::Observed)
        .collect();
    if obs.len() < 2 {
        return Vec::new();
    }
    let n = obs.len();
    let mut edges: Vec<Edge> = Vec::new();

    let mut node_boots = BTreeMap::<_, BTreeSet<_>>::new();
    let mut pod_scopes = BTreeMap::<_, BTreeSet<_>>::new();
    for m in &obs {
        node_boots
            .entry((&m.run_id, &m.node))
            .or_default()
            .insert(&m.boot_id);
        if let Some(uid) = &m.pod_uid {
            pod_scopes
                .entry((&m.run_id, uid))
                .or_default()
                .insert((&m.node, &m.boot_id));
        }
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let a = obs[i];
            let b = obs[j];
            let ba = a.basis.as_ref().unwrap_or(&Value::Null);
            let bb = b.basis.as_ref().unwrap_or(&Value::Null);
            let Some((boot_a, boot_b)) = a.boot_id.as_deref().zip(b.boot_id.as_deref()) else {
                continue;
            };
            let local = a.node == b.node;
            if boot_a.is_empty()
                || boot_b.is_empty()
                || a.node.is_empty()
                || b.node.is_empty()
                || a.run_id.is_empty()
                || a.run_id != b.run_id
                || (local && boot_a != boot_b)
            {
                continue;
            }

            if !local
                && (node_boots[&(&a.run_id, &a.node)].len() != 1
                    || node_boots[&(&b.run_id, &b.node)].len() != 1
                    || [a, b].iter().any(|m| {
                        m.pod_uid.as_ref().is_some_and(|uid| {
                            pod_scopes[&(&m.run_id, uid)].len() != 1
                                || captured
                                    .get(uid)
                                    .is_some_and(|ns| ns.len() != 1 || !ns.contains(&m.node))
                        })
                    }))
            {
                continue;
            }
            let mut link = |kind, anchor: String, summary: String| {
                let times = audit_clock(a)
                    .zip(audit_clock(b))
                    .filter(|(x, y)| x == y)
                    .and_then(|_| api_time(a).zip(api_time(b)))
                    .filter(|(x, y)| x != y);
                let (u, v) = if times.is_some_and(|(x, y)| x > y) {
                    (j, i)
                } else {
                    (i, j)
                };
                edges.push(Edge {
                    u,
                    v,
                    directed: times.is_some(),
                    kind,
                    summary,
                    anchor,
                });
            };
            if local {
                let lineage = process_identity(a)
                    .zip(process_identity(b))
                    .filter(|&(pa, pb)| {
                        pa == pb || ancestor(procs, a, pa, pb) || ancestor(procs, a, pb, pa)
                    });
                if let Some((pa, pb)) = lineage {
                    link(
                        "process_lineage",
                        format!("{}:{} / {}:{}", pa.0, pa.1, pb.0, pb.1),
                        "Shared captured process or verified kernel ancestry".into(),
                    );
                } else if let Some(uid) = a
                    .pod_uid
                    .as_ref()
                    .filter(|s| !s.is_empty() && Some(*s) == b.pod_uid.as_ref())
                {
                    link(
                        "pod_sandbox",
                        uid.clone(),
                        format!("Shared Pod UID on {}", a.node),
                    );
                } else if let Some(cid) = container_hex_id(a).filter(|s| {
                    Some(s) == container_hex_id(b).as_ref()
                        && (a.pod_uid.is_none() || b.pod_uid.is_none())
                }) {
                    link(
                        "container_sandbox",
                        cid,
                        format!("Shared container ID on {}", a.node),
                    );
                }
            }
            for (src, dst, sb, db) in [(a, b, ba, bb), (b, a, bb, ba)] {
                if let Some(uid) = dst.pod_uid.as_deref().filter(|s| !s.is_empty()) {
                    if src.pod_uid.is_some() && src.pod_uid.as_deref() != Some(uid) {
                        for (key, node_key) in [
                            ("bound_pod", ""),
                            ("source_pod", "source_node"),
                            ("target_pod", "target_node"),
                            ("downstream_pod_uid", "downstream_node"),
                        ] {
                            let node_ok = sb.get(node_key).and_then(Value::as_str).map_or_else(
                                || {
                                    local
                                        || (key == "bound_pod"
                                            && crate::attribution::audit_uuid(uid))
                                },
                                |node| node == dst.node,
                            );
                            if sb[key].as_str() == Some(uid) && node_ok {
                                link(
                                    "cross_pod_credential_or_session",
                                    format!("{key}:{uid}"),
                                    format!("{} references Pod {uid}", src.technique.id),
                                );
                            }
                        }
                    }
                    if local
                        && src.technique.id == "T1612"
                        && src.built_image_used_by_pod == Some(true)
                        && src.pod_uid.as_deref() == Some(uid)
                    {
                        link(
                            "host_to_workload_image",
                            uid.into(),
                            "Built image matched to the captured workload".into(),
                        );
                    }
                    if matches!(src.technique.id, "T1610" | "T1609" | "T1059.013")
                        && sb["object_uid"].as_str() == Some(uid)
                        && (src.technique.id == "T1610" || sb["resource"] == "pods")
                    {
                        link(
                            "control_plane_to_workload",
                            uid.into(),
                            "API operation identifies this Pod UID".into(),
                        );
                    }
                    if matches!(src.technique.id, "T1525" | "T1612") {
                        let (digest, role) = if src.technique.id == "T1525" {
                            (sb["digest"].as_str(), "manifest")
                        } else {
                            (
                                sb.pointer("/local_build_event/config_digest")
                                    .and_then(Value::as_str),
                                "config",
                            )
                        };
                        if let Some(d) = digest.and_then(super::manifest_digest).filter(|d| {
                            supply.contains(&(
                                dst.node.clone(),
                                uid.into(),
                                (*d).into(),
                                role.into(),
                            ))
                        }) {
                            link(
                                "image_supply_chain",
                                d.into(),
                                format!("Same {role} digest in the image operation and Pod status"),
                            );
                        }
                    }
                }
                let bound = str_field(sb, &["bound_pod_uid"])
                    .or_else(|| sb.pointer("/audit/bound_pod_uid").and_then(Value::as_str));
                if let Some(uid) = bound.filter(|s| {
                    !s.is_empty()
                        && (Some(*s) == dst.pod_uid.as_deref()
                            || Some(*s) == db["bound_pod_uid"].as_str())
                        && (local || captured.get(*s).is_some_and(|ns| ns.len() == 1))
                        && src.technique.id != dst.technique.id
                }) {
                    link(
                        "control_plane_to_workload",
                        uid.into(),
                        "API authentication identifies the same bound Pod UID".into(),
                    );
                }
                if local
                    && src.pod_uid.is_none()
                    && dst.pod_uid.is_none()
                    && sb["source"]["type"] == "linux_audit"
                    && db["source"]["type"] == "linux_audit"
                {
                    let ref_event = str_field(sb, &["reference_event"]).filter(|e| {
                        Some(*e) == db["event"].as_str()
                            && sb["reference_account"].is_string()
                            && sb["reference_account"] == db["account"]
                            && sb["source"]["file_id"].is_string()
                            && sb["source"]["file_id"] == db["source"]["file_id"]
                            && sb["reference_offset"].is_u64()
                            && sb["reference_offset"] == db["source"]["offset"]
                    });
                    if let Some(event) = ref_event {
                        link(
                            "host_audit_session",
                            event.into(),
                            "Linux audit records reference the same source event".into(),
                        );
                    } else if sb["boot_id"].as_str() == Some(boot_a)
                        && db["boot_id"].as_str() == Some(boot_a)
                    {
                        if let Some((uid, ses)) =
                            audit_session(sb).filter(|s| Some(*s) == audit_session(db))
                        {
                            link(
                                "host_audit_session",
                                format!("{uid}:{ses}"),
                                "Same boot-scoped Linux login session".into(),
                            );
                        }
                    }
                }
            }
        }
    }

    if edges.is_empty() {
        return Vec::new();
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (ei, e) in edges.iter().enumerate() {
        adj[e.u].push(ei);
        adj[e.v].push(ei);
    }

    let mut visited = vec![false; n];
    let mut chains = Vec::new();
    for start in 0..n {
        if visited[start] || adj[start].is_empty() {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::from([start]);
        visited[start] = true;
        while let Some(cur) = q.pop_front() {
            comp.push(cur);
            for &ei in &adj[cur] {
                let nxt = if edges[ei].u == cur {
                    edges[ei].v
                } else {
                    edges[ei].u
                };
                if !visited[nxt] {
                    visited[nxt] = true;
                    q.push_back(nxt);
                }
            }
        }
        // Several technique labels can describe one operation. Distinct runtime patterns on one
        // shared Go object can still represent separate behaviors, whereas multi-label emissions
        // sharing the same pattern on one observation cannot form a multi-event chain alone.
        let observations: BTreeSet<_> = comp
            .iter()
            .map(|&idx| {
                let m = obs[idx];
                let b = m.basis.as_ref().unwrap_or(&Value::Null);
                if let Some(id) = str_field(b, &["audit_id", "response_audit_id"]) {
                    (Some(id), None)
                } else {
                    (
                        None,
                        Some((
                            &m.node,
                            &m.boot_id,
                            &m.evidence_ids,
                            str_field(b, &["pattern"]),
                        )),
                    )
                }
            })
            .collect();
        if observations.len() < 2 {
            continue;
        }
        let base_ids: BTreeSet<&str> = comp
            .iter()
            .map(|&idx| {
                obs[idx]
                    .technique
                    .id
                    .split('.')
                    .next()
                    .unwrap_or(obs[idx].technique.id)
            })
            .collect();
        let pod_set: BTreeSet<String> = comp
            .iter()
            .filter_map(|&idx| actor_pod_uid(obs[idx]))
            .collect();
        let container_set: BTreeSet<String> = comp
            .iter()
            .filter_map(|&idx| container_hex_id(obs[idx]))
            .collect();
        let node_set: BTreeSet<String> = comp.iter().map(|&idx| obs[idx].node.clone()).collect();
        if base_ids.len() < 2 && pod_set.len() < 2 && node_set.len() < 2 && container_set.len() < 2
        {
            continue;
        }

        let members: BTreeSet<_> = comp.iter().copied().collect();
        let comp_edges: Vec<&Edge> = edges
            .iter()
            .filter(|e| members.contains(&e.u) && members.contains(&e.v))
            .collect();
        let has_directed = comp_edges.iter().any(|e| e.directed);

        // Stable display positions. Only pivots marked time_ordered compare event times.
        comp.sort_by_key(|&idx| {
            let m = obs[idx];
            (
                audit_clock(m).zip(api_time(m)),
                primary_tactic(m.technique.id).0,
                m.node.clone(),
                m.pod_uid.clone().unwrap_or_default(),
                m.technique.id.to_string(),
                m.evidence_ids.first().cloned().unwrap_or_default(),
            )
        });
        let mut pos_of = BTreeMap::new();
        for (step_idx, &orig_idx) in comp.iter().enumerate() {
            pos_of.insert(orig_idx, step_idx);
        }

        let stages: Vec<ChainStage> = comp
            .iter()
            .enumerate()
            .map(|(step_idx, &orig_idx)| {
                let m = obs[orig_idx];
                ChainStage {
                    step_index: step_idx + 1,
                    boot_id: m.boot_id.clone(),
                    run_id: m.run_id.clone(),
                    technique_id: m.technique.id.to_string(),
                    technique_name: m.technique.name.to_string(),
                    tactic: primary_tactic(m.technique.id).1,
                    node: m.node.clone(),
                    pod_uid: m.pod_uid.clone(),
                    pod_name: m.pod_name.clone(),
                    process_key: proc_key(m),
                    host_pid: host_pid(m),
                    behavior: m.behavior.clone(),
                    evidence_ids: m.evidence_ids.clone(),
                }
            })
            .collect();

        let mut seen_pivots = BTreeSet::new();
        let mut pivots = Vec::new();
        for e in comp_edges {
            let (Some(&su), Some(&sv)) = (pos_of.get(&e.u), pos_of.get(&e.v)) else {
                continue;
            };
            let (from_stage, to_stage) = if e.directed || su <= sv {
                (su + 1, sv + 1)
            } else {
                (sv + 1, su + 1)
            };
            if seen_pivots.insert((e.kind, from_stage, to_stage, e.anchor.clone())) {
                pivots.push(ChainPivot {
                    kind: e.kind,
                    from_stage,
                    to_stage,
                    summary: e.summary.clone(),
                    anchor_id: e.anchor.clone(),
                    time_ordered: e.directed,
                });
            }
        }

        let tactics: Vec<String> = stages
            .iter()
            .map(|s| s.tactic.to_string())
            .collect::<Vec<_>>()
            .into_iter()
            .fold(Vec::new(), |mut acc, t| {
                if !acc.contains(&t) {
                    acc.push(t);
                }
                acc
            });
        let technique_ids: Vec<String> = stages
            .iter()
            .map(|s| s.technique_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut hasher = Sha256::new();
        for s in &stages {
            // Length-delimited identity prevents ambiguous concatenation across captures.
            for part in std::iter::once(s.run_id.as_str())
                .chain([
                    s.node.as_str(),
                    s.boot_id.as_deref().unwrap_or(""),
                    s.pod_uid.as_deref().unwrap_or(""),
                    s.technique_id.as_str(),
                ])
                .chain(s.evidence_ids.iter().map(String::as_str))
            {
                hasher.update((part.len() as u64).to_be_bytes());
                hasher.update(part.as_bytes());
            }
            hasher.update((s.evidence_ids.len() as u64).to_be_bytes());
        }
        let cid = format!("attack_chain:{}", &hex::encode(hasher.finalize())[..16]);

        chains.push(AttackBehaviorChain {
            chain_id: cid,
            nodes: node_set.into_iter().collect(),
            pod_uids: pod_set.into_iter().collect(),
            tactics,
            technique_ids,
            order_status: if has_directed {
                "partially_ordered"
            } else {
                "unordered"
            },
            stages,
            pivots,
            limitation: "Chain links reflect shared process ancestry, pod sandbox, controller UID, token lineage, or corroborated HTTP/audit pivots; they do not establish single-actor intent.",
        });
    }

    chains.sort_by(|a, b| {
        (b.stages.len(), b.technique_ids.len(), &a.chain_id).cmp(&(
            a.stages.len(),
            a.technique_ids.len(),
            &b.chain_id,
        ))
    });
    chains
}

pub fn chains_from_records(
    reader: &AnalysisReader,
    rows: &[AttackMapping],
) -> Result<Vec<AttackBehaviorChain>> {
    Ok(assemble_from_mappings(
        rows,
        &load_proc_index(reader)?,
        &load_supply_context(reader)?,
        &captured_pod_locations(reader)?,
    ))
}

pub(super) fn build(
    reader: &AnalysisReader,
    filter: &QueryFilter,
    malicious_images: &[String],
) -> Result<Vec<AttackBehaviorChain>> {
    let full = QueryFilter {
        all: true,
        detail: true,
        offset: 0,
        ..Default::default()
    };
    let mappings = reader.attack_mappings_with_images(&full, None, malicious_images)?;
    let mut chains = chains_from_records(reader, &mappings)?;

    if filter.node.is_some()
        || filter.pod.is_some()
        || filter.pid.is_some()
        || filter.target_id.is_some()
    {
        let scoped = reader.attack_mappings_with_images(
            &QueryFilter {
                all: true,
                detail: true,
                offset: 0,
                query: None,
                ..filter.clone()
            },
            None,
            malicious_images,
        )?;
        let selected: BTreeSet<_> = scoped
            .iter()
            .map(|r| (r.node.as_str(), r.technique.id, &r.evidence_ids))
            .collect();
        chains.retain(|c| {
            c.stages.iter().any(|s| {
                selected.contains(&(s.node.as_str(), s.technique_id.as_str(), &s.evidence_ids))
            })
        });
    }
    if let Some(q) = &filter.query {
        chains.retain(|c| {
            c.chain_id.eq_ignore_ascii_case(q)
                || c.technique_ids.iter().any(|t| t.eq_ignore_ascii_case(q))
        });
    }
    Ok(chains
        .into_iter()
        .skip(filter.offset)
        .take(filter.effective_limit())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack::technique;
    use serde_json::json;

    fn mk_mapping(id: &str, node: &str, pod: &str, basis: Value, evid: &str) -> AttackMapping {
        AttackMapping {
            technique: technique(id).unwrap(),
            status: MappingStatus::Observed,
            behavior: format!("Observed {id}"),
            limitation: "test",
            run_id: "r1".into(),
            node: node.into(),
            boot_id: Some("boot-1".into()),
            pod_uid: (!pod.is_empty()).then(|| pod.into()),
            pod_name: (!pod.is_empty()).then(|| format!("name-{pod}")),
            built_image_used_by_pod: None,
            evidence_ids: vec![evid.into()],
            conditions: vec![],
            basis: Some(basis),
        }
    }

    #[test]
    fn links_process_lineage_and_cross_node_token_without_merging_unrelated_pods() {
        let procs = BTreeMap::from([
            (
                ("n1".into(), "boot-1".into(), 100),
                ProcNode { ppid: 1, start: 10 },
            ),
            (
                ("n1".into(), "boot-1".into(), 101),
                ProcNode {
                    ppid: 100,
                    start: 20,
                },
            ),
        ]);
        let mappings = vec![
            mk_mapping(
                "T1059",
                "n1",
                "pod-a",
                json!({"process_key":"100:10","pid":100,"start_ticks":10}),
                "e1",
            ),
            mk_mapping(
                "T1528",
                "n1",
                "pod-a",
                json!({"process_key":"101:20","pid":101,"start_ticks":20,"parent_process_key":"100:10","target_pod":"pod-b","target_node":"n2"}),
                "e2",
            ),
            mk_mapping(
                "T1552.007",
                "n2",
                "pod-b",
                json!({"process_key":"200:5","pid":200,"start_ticks":5}),
                "e3",
            ),
            mk_mapping(
                "T1070",
                "n1",
                "unrelated-pod",
                json!({"process_key":"300:99","pid":300,"start_ticks":99}),
                "e4",
            ),
        ];
        let chains = assemble_from_mappings(
            &mappings,
            &procs,
            &SupplyContext::default(),
            &PodLocations::new(),
        );
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].stages.len(), 3);
        assert_eq!(chains[0].nodes, vec!["n1", "n2"]);
        assert!(chains[0].pivots.iter().any(|p| p.kind == "process_lineage"));
        assert!(chains[0]
            .pivots
            .iter()
            .any(|p| p.kind == "cross_pod_credential_or_session"));
    }

    #[test]
    fn does_not_promote_single_technique_plus_parent_id_to_chain() {
        let mappings = vec![
            mk_mapping(
                "T1036",
                "n1",
                "pod-a",
                json!({"process_key":"10:1","pid":10,"start_ticks":1}),
                "e1",
            ),
            mk_mapping(
                "T1036.005",
                "n1",
                "pod-a",
                json!({"process_key":"10:1","pid":10,"start_ticks":1}),
                "e2",
            ),
        ];
        let chains = assemble_from_mappings(
            &mappings,
            &BTreeMap::new(),
            &SupplyContext::default(),
            &PodLocations::new(),
        );
        assert!(chains.is_empty());
    }

    #[test]
    fn links_host_audit_session_container_sandbox_image_supply_and_sa_downstream() {
        let cid = "a".repeat(64);
        let digest = format!("sha256:{}", "b".repeat(64));
        let mappings = vec![
            mk_mapping(
                "T1133",
                "n1",
                "",
                json!({"boot_id":"boot-1","source":{"type":"linux_audit"},"login_uid":1000,"session":7,"time_seconds":100,"account":"op"}),
                "h1",
            ),
            mk_mapping(
                "T1685",
                "n1",
                "",
                json!({"boot_id":"boot-1","source":{"type":"linux_audit"},"login_uid":1000,"session":7,"event":"101.000:1","executable":"/usr/sbin/auditctl"}),
                "h2",
            ),
            mk_mapping(
                "T1204.003",
                "n1",
                "",
                json!({"boot_id":"boot-1","source":{"type":"linux_audit"},"login_uid":1000,"session":7,"time_us":102_000_000,"container_id":cid,"digest":digest}),
                "h3",
            ),
            mk_mapping(
                "T1059",
                "n1",
                "",
                json!({"process_key":"500:50","pid":500,"start_ticks":50,"container_id":cid}),
                "c1",
            ),
            mk_mapping(
                "T1525",
                "n1",
                "",
                json!({"registry_pod":"pod-reg","digest":digest}),
                "r1",
            ),
            mk_mapping(
                "T1136",
                "n1",
                "pod-src",
                json!({"downstream_pod_uid":"pod-dst","namespace":"app"}),
                "sa1",
            ),
            mk_mapping(
                "T1613",
                "n1",
                "pod-dst",
                json!({"process_key":"700:70","pid":700,"start_ticks":70}),
                "d1",
            ),
        ];
        let mut supply = SupplyContext::default();
        supply.insert(("n1".into(), "pod-src".into(), digest, "manifest".into()));
        let chains =
            assemble_from_mappings(&mappings, &BTreeMap::new(), &supply, &PodLocations::new());
        assert_eq!(chains.len(), 2);
        let kinds: BTreeSet<_> = chains
            .iter()
            .flat_map(|c| c.pivots.iter().map(|p| p.kind))
            .collect();
        assert!(kinds.contains("host_audit_session"));
        assert!(kinds.contains("container_sandbox"));
        assert!(kinds.contains("image_supply_chain"));
        assert!(kinds.contains("cross_pod_credential_or_session"));
        let total_stages: usize = chains.iter().map(|c| c.stages.len()).sum();
        assert_eq!(total_stages, 7);
    }
    #[test]
    fn recycled_process_names_and_different_captures_do_not_link() {
        let p = mk_mapping("T1059", "n", "", json!({"pid":9,"process_key":"9:10"}), "p");
        let c = mk_mapping(
            "T1552",
            "n",
            "",
            json!({"pid":10,"process_key":"10:30"}),
            "c",
        );
        let index = ProcIndex::from([
            (
                ("n".into(), "boot-1".into(), 9),
                ProcNode { ppid: 1, start: 20 },
            ),
            (
                ("n".into(), "boot-1".into(), 10),
                ProcNode { ppid: 9, start: 30 },
            ),
        ]);
        assert!(assemble_from_mappings(
            &[p, c],
            &index,
            &SupplyContext::default(),
            &PodLocations::new()
        )
        .is_empty());
        for other_run in [false, true] {
            let a = mk_mapping("T1610", "n", "pod-a", json!({"object_uid":"pod-a"}), "a");
            let mut b = mk_mapping("T1070", "n", "pod-a", json!({}), "b");
            if other_run {
                b.run_id = "other".into();
            } else {
                b.boot_id = Some("other".into());
            }
            assert!(assemble_from_mappings(
                &[a, b],
                &index,
                &SupplyContext::default(),
                &PodLocations::new()
            )
            .is_empty());
        }
    }

    #[test]
    fn a_sandbox_association_has_no_implied_time_order() {
        let a = mk_mapping("T1059", "n", "pod-a", json!({"timestamp_ns":12}), "a");
        let b = mk_mapping("T1070", "n", "pod-a", json!({"time_seconds":42}), "b");
        let chains = assemble_from_mappings(
            &[a, b],
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new(),
        );
        assert_eq!(chains[0].order_status, "unordered");
        assert!(chains[0].pivots.iter().all(|p| !p.time_ordered));
    }
    #[test]
    fn one_api_request_with_two_labels_is_one_event() {
        let basis = json!({"audit_id":"same-request"});
        let rows = [
            mk_mapping("T1059", "node", "pod", basis.clone(), "e1"),
            mk_mapping("T1609", "node", "pod", basis, "e2"),
        ];
        assert!(assemble_from_mappings(
            &rows,
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new()
        )
        .is_empty());
    }

    #[test]
    fn distinct_runtime_patterns_on_same_object_link_while_duplicate_labels_do_not() {
        let history = json!({"process_key":"10:1","pid":10,"start_ticks":1,"pattern":"typed_password_history"});
        let login =
            json!({"process_key":"10:1","pid":10,"start_ticks":1,"pattern":"typed_login_session"});
        let same_pattern = [
            mk_mapping("T1110", "n1", "pod-a", history.clone(), "obj:1"),
            mk_mapping("T1110.001", "n1", "pod-a", history.clone(), "obj:1"),
        ];
        assert!(assemble_from_mappings(
            &same_pattern,
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new()
        )
        .is_empty());

        let distinct_patterns = [
            mk_mapping("T1110", "n1", "pod-a", history, "obj:1"),
            mk_mapping("T1078", "n1", "pod-a", login, "obj:1"),
        ];
        let chains = assemble_from_mappings(
            &distinct_patterns,
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new(),
        );
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].stages.len(), 2);
        assert_eq!(chains[0].pivots[0].kind, "process_lineage");
    }

    #[test]
    fn cross_node_bound_pod_uuid_links_when_pod_scope_is_unique() {
        let victim_uid = "3b6689a4-c862-46d7-8f4a-a614a0411812";
        let actor_uid = "1b2ea96d-f213-4090-8726-9f2430961d68";
        let rows = [
            mk_mapping(
                "T1610",
                "n2",
                victim_uid,
                json!({"object_uid": victim_uid}),
                "chain:worker:1",
            ),
            mk_mapping(
                "T1550.001",
                "n1",
                actor_uid,
                json!({"bound_pod": victim_uid, "audit_id": "audit-1"}),
                "api:1",
            ),
        ];
        let chains = assemble_from_mappings(
            &rows,
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new(),
        );
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].nodes, vec!["n1", "n2"]);
        assert_eq!(chains[0].pivots[0].kind, "cross_pod_credential_or_session");
    }
    #[test]
    fn different_audit_nodes_cannot_order_events_on_the_same_worker() {
        let a = json!({"audit_node":"control","audit_boot_id":"control-boot","audit_id":"a","source":{"type":"apiserver_audit","file_id":"1"},"time":"2026-01-01T00:00:00Z"});
        let b = json!({"audit_id":"b","source":{"type":"apiserver_audit","file_id":"1"},"time":"2026-01-01T00:00:01Z"});
        let rows = [
            mk_mapping("T1610", "worker", "pod", a, "r1"),
            mk_mapping("T1609", "worker", "pod", b, "r2"),
        ];
        let chains = assemble_from_mappings(
            &rows,
            &ProcIndex::new(),
            &SupplyContext::new(),
            &PodLocations::new(),
        );
        assert_eq!(chains[0].order_status, "unordered");
        assert!(chains[0].pivots.iter().all(|p| !p.time_ordered));
    }
}
