//! Reconstruct connected multi-stage ATT&CK behavior chains strictly from verified forensic pivots.
use super::{AttackMapping, MappingStatus};
use crate::reader::{matches_pod_filter, AnalysisReader, QueryFilter};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize)]
pub struct ChainStage {
    pub step_index: usize,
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
    if let Some(u) = m.pod_uid.as_ref().filter(|s| !s.is_empty()) {
        return Some(u.clone());
    }
    let b = m.basis.as_ref()?;
    str_field(
        b,
        &[
            "bound_pod_uid",
            "object_uid",
            "registry_pod",
            "source_pod_uid",
        ],
    )
    .map(str::to_string)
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

fn image_digests_of(m: &AttackMapping) -> Vec<String> {
    let Some(b) = m.basis.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cand in [
        str_field(b, &["digest"]),
        b.get("image")
            .and_then(Value::as_str)
            .and_then(|s| s.rsplit_once('@').map(|(_, d)| d)),
        b.pointer("/runtime_image/digest").and_then(Value::as_str),
        b.pointer("/local_build_event/config_digest")
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if cand.starts_with("sha256:") && cand.len() == 71 && !out.iter().any(|x| x == cand) {
            out.push(cand.to_ascii_lowercase());
        }
    }
    out
}

fn timestamp_key(m: &AttackMapping) -> Option<i64> {
    let b = m.basis.as_ref()?;
    if let Some(t) = str_field(b, &["time"])
        .or_else(|| b.pointer("/audit/time").and_then(Value::as_str))
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .and_then(|dt| dt.timestamp_nanos_opt())
    {
        return Some(t);
    }
    if let Some(ns) = b.get("timestamp_ns").and_then(Value::as_i64) {
        return Some(ns);
    }
    if let Some(us) = b.get("time_us").and_then(Value::as_u64) {
        return Some((us as i64).saturating_mul(1_000));
    }
    if let Some(s) = b.get("time_seconds").and_then(Value::as_u64) {
        return Some((s as i64).saturating_mul(1_000_000_000));
    }
    if let Some(id) = str_field(b, &["event"]) {
        if let Some((sec, _)) = id.split_once('.') {
            if let Ok(s) = sec.parse::<i64>() {
                return Some(s.saturating_mul(1_000_000_000));
            }
        }
    }
    None
}

fn is_ancestor(
    procs: &BTreeMap<(String, i64), ProcNode>,
    node: &str,
    anc_pid: i64,
    anc_start: Option<i64>,
    mut cur_pid: i64,
    cur_start: Option<i64>,
) -> bool {
    if anc_pid <= 0 || cur_pid <= 0 || anc_pid == cur_pid {
        return false;
    }
    let mut visited = BTreeSet::new();
    for _ in 0..32 {
        if !visited.insert(cur_pid) {
            break;
        }
        let Some(p) = procs.get(&(node.to_string(), cur_pid)) else {
            break;
        };
        if let Some(cs) = cur_start {
            if p.start > cs {
                break;
            }
        }
        if p.ppid == anc_pid {
            return anc_start.is_none_or(|a| p.start >= a);
        }
        if p.ppid <= 1 {
            break;
        }
        cur_pid = p.ppid;
    }
    false
}

fn load_proc_index(reader: &AnalysisReader) -> BTreeMap<(String, i64), ProcNode> {
    let mut out = BTreeMap::new();
    let collect_from = |conn: &rusqlite::Connection,
                        caps: &crate::reader::DbCapabilities,
                        map: &mut BTreeMap<(String, i64), ProcNode>| {
        if !caps.has_table("processes") || !caps.has_col("processes", "node_name") {
            return;
        }
        if let Ok(mut stmt) = conn.prepare(
            "SELECT node_name, host_pid, ppid, starttime_ticks FROM processes WHERE host_pid>0 AND starttime_ticks>0",
        ) {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    if let (Ok(node), Ok(pid), Ok(ppid), Ok(start)) = (
                        r.get::<_, String>(0),
                        r.get::<_, i64>(1),
                        r.get::<_, i64>(2),
                        r.get::<_, i64>(3),
                    ) {
                        map.insert((node, pid), ProcNode { ppid, start });
                    }
                }
            }
        }
    };
    if reader.sub_nodes.is_empty() {
        collect_from(&reader.conn, &reader.caps, &mut out);
    } else {
        for sub in &reader.sub_nodes {
            collect_from(&sub.conn, &sub.caps, &mut out);
        }
    }
    out
}

fn load_pod_lookup(reader: &AnalysisReader) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    if !reader.caps.has_table("pod_inventory") {
        return out;
    }
    if let Ok(mut stmt) = reader.conn.prepare(
        "SELECT pod_namespace, pod_name, pod_uid FROM pod_inventory WHERE pod_namespace<>'' AND pod_name<>'' AND pod_uid<>''",
    ) {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let (Ok(ns), Ok(name), Ok(uid)) = (
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(2),
                ) {
                    out.entry((ns, name)).or_insert(uid);
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
struct SupplyContext {
    // (node, digest) -> Vec<pod_uid>
    digest_pods: BTreeMap<(String, String), BTreeSet<String>>,
    // (workload_pod_uid, receiver_pod_uid, event_marker)
    flow_edges: Vec<(String, String, String)>,
}

fn load_supply_context(reader: &AnalysisReader) -> SupplyContext {
    let mut ctx = SupplyContext::default();
    if let Ok(flows) = reader.image_flows(&QueryFilter {
        all: true,
        ..Default::default()
    }) {
        for f in flows {
            if let (Some(w_pod), Some(img)) = (&f.workload.pod_uid, &f.image_identity) {
                ctx.digest_pods
                    .entry((f.node_name.clone(), img.digest.to_ascii_lowercase()))
                    .or_default()
                    .insert(w_pod.clone());
                if f.relation == "image_and_workload_post_memory_correlation" {
                    if let Some(r_pod) = &f.receiver_post.pod_uid {
                        if w_pod != r_pod {
                            ctx.flow_edges.push((
                                w_pod.clone(),
                                r_pod.clone(),
                                f.event_marker.clone(),
                            ));
                        }
                    }
                }
            }
        }
    }
    if let Ok(rows) = reader.chains_by_stored_kind(
        &QueryFilter {
            all: true,
            detail: true,
            offset: 0,
            ..Default::default()
        },
        &["runtime_image_match"],
    ) {
        for r in rows {
            if let (Some(node), Some(pod), Some(b)) =
                (&r.src_node, &r.dst_pod_uid, r.basis.as_ref())
            {
                if let Some(d) = b["digest"].as_str().filter(|s| s.starts_with("sha256:")) {
                    ctx.digest_pods
                        .entry((node.clone(), d.to_ascii_lowercase()))
                        .or_default()
                        .insert(pod.clone());
                }
            }
        }
    }
    ctx
}

fn assemble_from_mappings(
    mappings: &[AttackMapping],
    procs: &BTreeMap<(String, i64), ProcNode>,
    pods_by_name: &BTreeMap<(String, String), String>,
    supply: &SupplyContext,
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

    for i in 0..n {
        for j in (i + 1)..n {
            let a = obs[i];
            let b = obs[j];
            let ba = a.basis.as_ref().unwrap_or(&Value::Null);
            let bb = b.basis.as_ref().unwrap_or(&Value::Null);
            let same_boot = a.node == b.node && a.boot_id.is_some() && a.boot_id == b.boot_id;

            // 1. Same captured process or verified kernel ancestor-descendant tree.
            let pk_a = proc_key(a);
            let pk_b = proc_key(b);
            let pid_a = host_pid(a);
            let pid_b = host_pid(b);
            let mut linked_proc = false;
            if same_boot {
                if let (Some(ka), Some(kb)) = (&pk_a, &pk_b) {
                    if ka == kb {
                        let (directed, u, v) = match (timestamp_key(a), timestamp_key(b)) {
                            (Some(ta), Some(tb)) if ta < tb => (true, i, j),
                            (Some(ta), Some(tb)) if tb < ta => (true, j, i),
                            _ => (false, i, j),
                        };
                        edges.push(Edge {
                            u,
                            v,
                            directed,
                            kind: "process_lineage",
                            summary: format!("Shared captured process {ka} on {}", a.node),
                            anchor: ka.clone(),
                        });
                        linked_proc = true;
                    } else if let (Some(pa), Some(pb)) = (pid_a, pid_b) {
                        let sa = ba.get("start_ticks").and_then(Value::as_i64);
                        let sb = bb.get("start_ticks").and_then(Value::as_i64);
                        if is_ancestor(procs, &a.node, pa, sa, pb, sb)
                            || bb.get("parent_process_key").and_then(Value::as_str) == Some(ka)
                        {
                            edges.push(Edge {
                                u: i,
                                v: j,
                                directed: true,
                                kind: "process_lineage",
                                summary: format!("Parent {ka} spawned descendant {kb}"),
                                anchor: format!("{ka}->{kb}"),
                            });
                            linked_proc = true;
                        } else if is_ancestor(procs, &a.node, pb, sb, pa, sa)
                            || ba.get("parent_process_key").and_then(Value::as_str) == Some(kb)
                        {
                            edges.push(Edge {
                                u: j,
                                v: i,
                                directed: true,
                                kind: "process_lineage",
                                summary: format!("Parent {kb} spawned descendant {ka}"),
                                anchor: format!("{kb}->{ka}"),
                            });
                            linked_proc = true;
                        }
                    }
                }
            }

            // 2. Shared Pod sandbox (distinct from process_lineage).
            if !linked_proc && same_boot && a.pod_uid.is_some() && a.pod_uid == b.pod_uid {
                let uid = a.pod_uid.as_deref().unwrap_or("");
                edges.push(Edge {
                    u: i,
                    v: j,
                    directed: false,
                    kind: "pod_sandbox",
                    summary: format!("Observed inside Pod {uid} on {}", a.node),
                    anchor: uid.to_string(),
                });
            }

            // 2b. Shared standalone or runtime container sandbox (exact 64-hex container_id).
            if !linked_proc && same_boot {
                if let (Some(ca), Some(cb)) = (container_hex_id(a), container_hex_id(b)) {
                    if ca == cb && !(a.pod_uid.is_some() && a.pod_uid == b.pod_uid) {
                        let a_start = matches!(a.technique.id, "T1204" | "T1204.003");
                        let b_start = matches!(b.technique.id, "T1204" | "T1204.003");
                        let (directed, u, v) = if a_start && !b_start {
                            (true, i, j)
                        } else if b_start && !a_start {
                            (true, j, i)
                        } else {
                            (false, i, j)
                        };
                        edges.push(Edge {
                            u,
                            v,
                            directed,
                            kind: "container_sandbox",
                            summary: format!(
                                "Shared container sandbox {} on {}",
                                &ca[..12],
                                a.node
                            ),
                            anchor: ca,
                        });
                    }
                }
            }

            // 3. Cross-pod / cross-node HTTP, token, and credential pivots.
            let check_cross_pod = |src_idx: usize,
                                   dst_idx: usize,
                                   src: &AttackMapping,
                                   dst: &AttackMapping,
                                   sb: &Value,
                                   _db: &Value|
             -> Option<Edge> {
                let dst_pod = dst.pod_uid.as_deref()?;
                for key in [
                    "bound_pod",
                    "source_pod",
                    "target_pod",
                    "downstream_pod_uid",
                ] {
                    if sb.get(key).and_then(Value::as_str) == Some(dst_pod)
                        && src.pod_uid.as_deref() != Some(dst_pod)
                    {
                        return Some(Edge {
                            u: src_idx,
                            v: dst_idx,
                            directed: matches!(key, "target_pod" | "downstream_pod_uid"),
                            kind: "cross_pod_credential_or_session",
                            summary: format!(
                                "{} links Pod {} and {}",
                                src.technique.id,
                                src.pod_uid.as_deref().unwrap_or("-"),
                                dst_pod
                            ),
                            anchor: format!("{key}:{dst_pod}"),
                        });
                    }
                }
                None
            };
            if let Some(edge) =
                check_cross_pod(i, j, a, b, ba, bb).or_else(|| check_cross_pod(j, i, b, a, bb, ba))
            {
                edges.push(edge);
            }

            // 4. Control-plane / image build / ServiceAccount pivots to workload Pods.
            let check_upstream = |up_idx: usize,
                                  dn_idx: usize,
                                  up: &AttackMapping,
                                  dn: &AttackMapping,
                                  ub: &Value,
                                  db: &Value|
             -> Option<Edge> {
                let dn_actor_pod = actor_pod_uid(dn);
                if up.technique.id == "T1612"
                    && up.built_image_used_by_pod == Some(true)
                    && up.pod_uid.is_some()
                    && up.pod_uid == dn.pod_uid
                    && up.pod_uid.is_some()
                {
                    return Some(Edge {
                        u: up_idx,
                        v: dn_idx,
                        directed: true,
                        kind: "host_to_workload_image",
                        summary: format!(
                            "Local build on {} supplies image for Pod {}",
                            up.node,
                            dn.pod_uid.as_deref().unwrap_or("")
                        ),
                        anchor: up.evidence_ids.first().cloned().unwrap_or_default(),
                    });
                }
                let created_pod = str_field(ub, &["object_uid", "pod_uid", "registry_pod"])
                    .map(str::to_string)
                    .or_else(|| {
                        if matches!(up.technique.id, "T1609" | "T1059.013") {
                            let ns = str_field(ub, &["namespace"])?;
                            let name = str_field(ub, &["object_name"])?;
                            pods_by_name
                                .get(&(ns.to_string(), name.to_string()))
                                .cloned()
                        } else {
                            None
                        }
                    });
                if let (Some(cpod), Some(dpod)) = (&created_pod, &dn.pod_uid) {
                    if cpod == dpod && up_idx != dn_idx && up.technique.id != dn.technique.id {
                        return Some(Edge {
                            u: up_idx,
                            v: dn_idx,
                            directed: true,
                            kind: "control_plane_to_workload",
                            summary: format!(
                                "{} ({}) targets Pod {dpod}",
                                up.technique.id, up.node
                            ),
                            anchor: cpod.clone(),
                        });
                    }
                }
                // Link two Kubernetes API actions sharing bound_pod_uid or named SA delegation.
                let up_bpod = str_field(ub, &["bound_pod_uid", "bound_pod"])
                    .or_else(|| ub.pointer("/audit/bound_pod_uid").and_then(Value::as_str));
                let dn_bpod = str_field(db, &["bound_pod_uid", "bound_pod"])
                    .or_else(|| db.pointer("/audit/bound_pod_uid").and_then(Value::as_str));
                if let (Some(u1), Some(u2)) = (up_bpod, dn_bpod.or(dn_actor_pod.as_deref())) {
                    if u1 == u2 && up.technique.id != dn.technique.id {
                        let (dir, s_u, s_v) = match (timestamp_key(up), timestamp_key(dn)) {
                            (Some(t1), Some(t2)) if t1 < t2 => (true, up_idx, dn_idx),
                            (Some(t1), Some(t2)) if t2 < t1 => (true, dn_idx, up_idx),
                            _ => (false, up_idx, dn_idx),
                        };
                        return Some(Edge {
                            u: s_u,
                            v: s_v,
                            directed: dir,
                            kind: "control_plane_to_workload",
                            summary: format!("Shared API bound Pod credential {u1}"),
                            anchor: u1.to_string(),
                        });
                    }
                }
                if up.technique.id == "T1098.006" {
                    let granted_sas: BTreeSet<String> = ub["subjects"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|s| s["kind"] == "ServiceAccount")
                        .filter_map(|s| {
                            Some(format!(
                                "system:serviceaccount:{}:{}",
                                s["namespace"].as_str().filter(|x| !x.is_empty()).or_else(
                                    || str_field(
                                        ub.get("object").unwrap_or(&Value::Null),
                                        &["namespace"]
                                    )
                                )?,
                                s["name"].as_str()?
                            ))
                        })
                        .collect();
                    let dn_user = str_field(db, &["authenticated_user", "service_account"])
                        .or_else(|| {
                            db.pointer("/audit/authenticated_user")
                                .and_then(Value::as_str)
                        });
                    if dn_user.is_some_and(|u| granted_sas.contains(u)) {
                        return Some(Edge {
                            u: up_idx,
                            v: dn_idx,
                            directed: true,
                            kind: "control_plane_to_workload",
                            summary: format!(
                                "RBAC binding {} granted ServiceAccount {}",
                                up.evidence_ids
                                    .first()
                                    .map(String::as_str)
                                    .unwrap_or("rbac"),
                                dn_user.unwrap_or("")
                            ),
                            anchor: dn_user.unwrap_or("").to_string(),
                        });
                    }
                }
                if matches!(up.technique.id, "T1525" | "T1612") {
                    if let Some(dpod) = dn.pod_uid.as_deref() {
                        let up_digests = image_digests_of(up);
                        let dn_digests = image_digests_of(dn);
                        let matched_digest = up_digests.iter().find(|d| {
                            dn_digests.contains(d)
                                || supply
                                    .digest_pods
                                    .get(&(up.node.clone(), (*d).clone()))
                                    .is_some_and(|pods| pods.contains(dpod))
                        });
                        if let Some(d) = matched_digest {
                            return Some(Edge {
                                u: up_idx,
                                v: dn_idx,
                                directed: true,
                                kind: "image_supply_chain",
                                summary: format!(
                                    "Image digest {} links {} on {} to Pod {}",
                                    &d[..19.min(d.len())],
                                    up.technique.id,
                                    up.node,
                                    dpod
                                ),
                                anchor: d.clone(),
                            });
                        }
                    }
                }
                if let (Some(upod), Some(dpod)) = (up.pod_uid.as_deref(), dn.pod_uid.as_deref()) {
                    if let Some((_, _, marker)) = supply
                        .flow_edges
                        .iter()
                        .find(|(w, r, _)| w == upod && r == dpod)
                    {
                        return Some(Edge {
                            u: up_idx,
                            v: dn_idx,
                            directed: true,
                            kind: "image_supply_chain",
                            summary: format!(
                                "Image flow marker {marker} links Pod {upod} and Pod {dpod}"
                            ),
                            anchor: marker.clone(),
                        });
                    }
                }
                None
            };
            if let Some(edge) =
                check_upstream(i, j, a, b, ba, bb).or_else(|| check_upstream(j, i, b, a, bb, ba))
            {
                edges.push(edge);
            }

            // 5. Host audit pivots (shared account/event reference or shared Linux audit login session).
            if same_boot && a.pod_uid.is_none() && b.pod_uid.is_none() {
                let ref_hit = (ba["reference_account"].is_string()
                    && ba["reference_account"] == bb["account"]
                    && ba["reference_event"] == bb["event"])
                    || (bb["reference_account"].is_string()
                        && bb["reference_account"] == ba["account"]
                        && bb["reference_event"] == ba["event"]);
                let same_created_account = a.technique.id != b.technique.id
                    && str_field(ba, &["account"]).is_some()
                    && str_field(ba, &["account"]) == str_field(bb, &["account"])
                    && str_field(ba, &["event"]) != str_field(bb, &["event"]);
                let shared_ses = a.technique.id != b.technique.id
                    && audit_session(ba)
                        .zip(audit_session(bb))
                        .is_some_and(|(x, y)| x == y);
                if ref_hit || same_created_account || shared_ses {
                    let (dir, s_u, s_v) = match (timestamp_key(a), timestamp_key(b)) {
                        (Some(t1), Some(t2)) if t1 < t2 => (true, i, j),
                        (Some(t1), Some(t2)) if t2 < t1 => (true, j, i),
                        _ => (false, i, j),
                    };
                    if let Some((uid, ses)) = audit_session(ba)
                        .filter(|_| shared_ses && !ref_hit && !same_created_account)
                    {
                        edges.push(Edge {
                            u: s_u,
                            v: s_v,
                            directed: dir,
                            kind: "host_audit_session",
                            summary: format!(
                                "Shared Linux audit login session (auid={uid}, ses={ses}) on {}",
                                a.node
                            ),
                            anchor: format!("auid={uid}:ses={ses}"),
                        });
                    } else {
                        let acct =
                            str_field(ba, &["account", "reference_account"]).unwrap_or("account");
                        edges.push(Edge {
                            u: s_u,
                            v: s_v,
                            directed: dir,
                            kind: "host_audit_session",
                            summary: format!(
                                "Linux audit account linkage for '{acct}' on {}",
                                a.node
                            ),
                            anchor: acct.to_string(),
                        });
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

        let comp_edges: Vec<&Edge> = edges
            .iter()
            .filter(|e| comp.contains(&e.u) && comp.contains(&e.v))
            .collect();
        let has_directed = comp_edges.iter().any(|e| e.directed);

        // Deterministic causal/tactic topological ordering within component.
        comp.sort_by_key(|&idx| {
            let m = obs[idx];
            (
                timestamp_key(m).unwrap_or(i64::MAX),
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
            hasher.update(s.technique_id.as_bytes());
            hasher.update(b"|");
            hasher.update(s.node.as_bytes());
            hasher.update(b"|");
            for eid in &s.evidence_ids {
                hasher.update(eid.as_bytes());
                hasher.update(b",");
            }
            hasher.update(b";");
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
                "unordered_concurrent"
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
    let procs = load_proc_index(reader);
    let pods_by_name = load_pod_lookup(reader);
    let supply = load_supply_context(reader);
    let mut chains = assemble_from_mappings(&mappings, &procs, &pods_by_name, &supply);

    if filter.node.is_some()
        || filter.pod.is_some()
        || filter.pid.is_some()
        || filter.query.is_some()
    {
        chains.retain(|c| {
            if let Some(q) = &filter.query {
                if !c.chain_id.eq_ignore_ascii_case(q)
                    && !c.technique_ids.iter().any(|t| t.eq_ignore_ascii_case(q))
                {
                    return false;
                }
            }
            if let Some(node_q) = &filter.node {
                let nq = node_q.to_ascii_lowercase();
                if !c.nodes.iter().any(|n| n.to_ascii_lowercase().contains(&nq)) {
                    return false;
                }
            }
            if let Some(pod_q) = &filter.pod {
                let hit = c.stages.iter().any(|s| {
                    matches_pod_filter(pod_q, s.pod_uid.as_deref(), s.pod_name.as_deref(), None)
                }) || c
                    .pod_uids
                    .iter()
                    .any(|uid| matches_pod_filter(pod_q, Some(uid), None, None));
                if !hit {
                    return false;
                }
            }
            if let Some(pid_q) = filter.pid {
                if !c.stages.iter().any(|s| s.host_pid == Some(pid_q)) {
                    return false;
                }
            }
            true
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
            (("n1".into(), 100), ProcNode { ppid: 1, start: 10 }),
            (
                ("n1".into(), 101),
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
                json!({"process_key":"101:20","pid":101,"start_ticks":20,"parent_process_key":"100:10","bound_pod":"pod-b"}),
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
            &BTreeMap::new(),
            &SupplyContext::default(),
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
            &BTreeMap::new(),
            &SupplyContext::default(),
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
                json!({"login_uid":1000,"session":7,"time_seconds":100,"account":"op"}),
                "h1",
            ),
            mk_mapping(
                "T1685",
                "n1",
                "",
                json!({"login_uid":1000,"session":7,"event":"101.000:1","executable":"/usr/sbin/auditctl"}),
                "h2",
            ),
            mk_mapping(
                "T1204.003",
                "n1",
                "",
                json!({"login_uid":1000,"session":7,"time_us":102_000_000,"container_id":cid,"digest":digest}),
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
        supply
            .digest_pods
            .insert(("n1".into(), digest), BTreeSet::from(["pod-src".into()]));
        supply
            .flow_edges
            .push(("pod-src".into(), "pod-dst".into(), "marker-123".into()));
        let chains = assemble_from_mappings(&mappings, &BTreeMap::new(), &BTreeMap::new(), &supply);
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
}
